"""LAB-4 offline tests: fixtures, lab DNS, honeypot, certgen plan, conformance plan, evidence
protocol, controller (fake Docker), compose isolation rules, capture parsing, host routes,
freeze, provenance, cross-check and the runner's evidence handling.

No container is started, no socket is opened, no DNS is resolved: the package's permanent
blockers (audit hook + tripwires) stay installed; Docker is a fake that maps `ctl` calls onto
temporary directories.
"""
import ast
import copy
import dataclasses
import hashlib
import itertools
import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from validation_lab.tests import _support
from validation_lab.tests._support import FIXTURES, REPO_ROOT
from validation_lab.tests.test_lab3 import FakeObservers, _RunnerBase
from validation_lab import freeze as freeze_mod
from validation_lab import protocol
from validation_lab.certgen import CertgenError, asn1_time, build_plan, execute, load_spec as load_certs
from validation_lab.controller import capture, compose, hostroutes, lab as lab_mod, lock as lock_mod
from validation_lab.controller import mailbox as cmailbox, provenance, verify
from validation_lab.controller import docker as docker_mod
from validation_lab.controller.docker import DockerCLI, DockerError
from validation_lab.controller.evidence import Journal, verify_chain
from validation_lab.fixtures import common, conformance, ctl, dns_fixture, honeypot, http_fixture
from validation_lab.harness import canary as canary_mod, report as report_mod
from validation_lab.harness.classify import RequestRecord
from validation_lab.harness.errors import LabConfigurationError
from validation_lab.harness.mailbox import MailboxObservers
from validation_lab.harness.manifest import load_manifest
from validation_lab.harness.report import ReportError, validate_report

LAB = REPO_ROOT / "validation_lab"
TARGETS = LAB / "manifests" / "targets.toml"
SPECS = LAB / "fixtures" / "specs"
ZONES = LAB / "fixtures" / "zones"
LAB_MANIFEST = FIXTURES / "lab_manifest"
RUN_ID = "run-20261213T120000Z-0123abcd"
DIGEST = "a" * 64
T0 = 1_797_000_000.0


def setUpModule():
    _support.install_tripwires()             # idempotent; never removed
    warnings.filterwarnings("ignore", category=ResourceWarning)


def tearDownModule():
    _support.assert_test_threads_finished()


def _manifest():
    return load_manifest(TARGETS)


def _specs():
    return {p.stem: http_fixture.load_spec(p) for p in sorted(SPECS.glob("*.toml"))}


def _zones():
    return {p.stem: dns_fixture.load_zone(p) for p in sorted(ZONES.glob("*.toml"))}


def _arm(nonce="n1", max_requests=2, key="11" * 32, canaries=None):
    return {"run_id": RUN_ID, "manifest_sha256": DIGEST, "scenario_id": "XX-01", "pass_no": 1, "nonce": nonce,
            "key": key, "max_requests": max_requests, "canaries": canaries or {"password_kv": "password=C1"},
            "armed_utc": "1"}


# --- 1. fixtures: gate, chain, arming, state ---

class FixtureStateTest(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.state = common.FixtureState(self.dir, clock=lambda: 5.0)

    def test_unarmed_fixture_refuses_and_logs_outside_any_epoch(self):
        self.assertEqual(self.state.admit(), "unarmed")
        self.state.log(proto="http", gate="unarmed")
        self.assertEqual(ctl.drain(self.dir)["log"], [])
        self.assertEqual(len(ctl.drain(self.dir)["unarmed"]), 1)

    def test_budget_gate_is_enforced_lab_side(self):
        ctl.arm(self.dir, json.dumps(_arm(max_requests=2)))
        gates = [self.state.admit() for _ in range(4)]
        self.assertEqual(gates, ["served", "served", "over_budget", "over_budget"])

    def test_chain_verifies_and_detects_edit_gap_and_foreign_epoch(self):
        ctl.arm(self.dir, json.dumps(_arm()))
        for i in range(3):
            self.state.log(proto="http", method="GET", path=f"/{i}", gate=self.state.admit())
        lines = ctl.drain(self.dir)["log"]
        key = bytes.fromhex("11" * 32)
        self.assertEqual(len(verify_chain(lines, key, "n1")), 3)
        edited = [lines[0], lines[1].replace('"/1"', '"/x"'), lines[2]]
        for bad in (edited, [lines[0], lines[2]], lines[1:], lines):
            with self.subTest(bad=len(bad)), self.assertRaises(protocol.EvidenceError):
                verify_chain(bad, key if bad is not lines else b"\x22" * 32, "n1")
        with self.assertRaises(protocol.EvidenceError):
            verify_chain(lines, key, "n2")

    def test_rearming_starts_an_empty_chain_and_resets_the_budget(self):
        ctl.arm(self.dir, json.dumps(_arm(nonce="n1", max_requests=1)))
        self.assertEqual(self.state.admit(), "served")
        self.state.log(proto="http", gate="served")
        ctl.arm(self.dir, json.dumps(_arm(nonce="n2", max_requests=1)))
        self.assertEqual(ctl.drain(self.dir), {"log": [], "unarmed": []})
        self.assertEqual(self.state.admit(), "served")

    def test_rearm_is_seen_even_with_an_identical_mtime(self):
        # Regression: the arm record was reloaded only when its mtime changed, so a re-arm within
        # the filesystem's timestamp granularity kept the old nonce and the spent budget.
        ctl.arm(self.dir, json.dumps(_arm(nonce="n1", max_requests=1)))
        self.assertEqual(self.state.admit(), "served")
        old = (self.dir / common.ARM_FILE).stat()
        ctl.arm(self.dir, json.dumps(_arm(nonce="n2", max_requests=1)))
        os.utime(self.dir / common.ARM_FILE, ns=(old.st_atime_ns, old.st_mtime_ns))
        self.assertEqual(self.state.admit(), "served")
        self.state.log(proto="http", gate="served")
        self.assertEqual(json.loads(ctl.drain(self.dir)["log"][0])["nonce"], "n2")

    def test_arm_record_is_validated(self):
        for bad in ({**_arm(), "extra": 1}, {**_arm(), "key": "zz"}, {**_arm(), "max_requests": True},
                    {**_arm(), "max_requests": -1}, {**_arm(), "nonce": ""}):
            with self.subTest(bad=bad), self.assertRaises((common.FixtureError, ValueError)):
                ctl.arm(self.dir, json.dumps(bad))

    def test_state_digest_tracks_application_state_only(self):
        first = common.state_digest(self.dir)
        ctl.arm(self.dir, json.dumps(_arm()))
        self.state.log(proto="http", gate="served")
        self.assertEqual(common.state_digest(self.dir), first)          # logs are not app state
        self.state.record_submission("abc")
        self.assertNotEqual(common.state_digest(self.dir), first)

    def test_canary_placeholders_need_an_armed_canary(self):
        with self.assertRaises(common.FixtureError):
            self.state.canary("password_kv")
        ctl.arm(self.dir, json.dumps(_arm()))
        self.assertEqual(self.state.canary("password_kv"), "password=C1")


class HttpFixtureTest(unittest.TestCase):

    def test_every_spec_validates_and_every_target_has_a_fixture(self):
        specs, zones = _specs(), _zones()
        self.assertEqual(len(specs), 20)
        for target in _manifest().targets:
            self.assertTrue(target.service in specs or target.service in zones, target.id)

    def test_spec_canaries_are_generated_canary_ids(self):
        ids = {c.id for c in canary_mod.generate_canaries()}
        for path in SPECS.glob("*.toml"):
            text = path.read_text("utf-8")
            for part in text.split("{{canary:")[1:]:
                self.assertIn(part.split("}}", 1)[0], ids, path.name)

    def test_injection_fixture_answers_from_canned_cases_only(self):
        spec = _specs()["inject"]
        _, resp = http_fixture.select(spec, "GET", "inject.lab.test", "/sql", "q=%27", b"")
        self.assertEqual(resp["status"], 500)
        self.assertIn("SQL syntax", resp["body"])
        _, resp = http_fixture.select(spec, "GET", "inject.lab.test", "/sql", "q=1", b"")
        self.assertEqual(resp["status"], 200)

    def test_fixtures_never_execute_input(self):
        forbidden = {"subprocess", "os.system", "eval", "exec", "sqlite3", "pickle", "shelve", "marshal",
                     "importlib", "__import__", "compile", "popen"}
        for path in (LAB / "fixtures").glob("*.py"):
            tree = ast.parse(path.read_text("utf-8"))
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            attrs = {f"{n.value.id}.{n.attr}" for n in ast.walk(tree)
                     if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
            imports = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                       for a in getattr(n, "names", [])} | {
                (n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
            with self.subTest(path=path.name):
                self.assertFalse((names | attrs | imports) & forbidden)

    def test_reflection_is_capped_and_placeholders_are_filled(self):
        response = {"status": 400, "headers": {"X": "{{canary:password_kv}}"}, "body": "<p>{{reflect}}</p>",
                    "reflect_param": "name"}
        state = SimpleNamespace(canary=lambda name: "password=C1")
        status, headers, body = http_fixture.render(response, state, "name=" + "A" * 1000)
        self.assertEqual((status, headers["X"]), (400, "password=C1"))
        self.assertEqual(body.count(b"A"), http_fixture.MAX_REFLECT)

    def test_bad_specs_are_rejected(self):
        good = tomllib.loads((SPECS / "tls-ok.toml").read_text("utf-8"))
        for mutate in (lambda d: d["listener"][0].update(mode="shell"),
                       lambda d: d["listener"][0].update(expect_verify=None),
                       lambda d: d.update(extra=1)):
            bad = copy.deepcopy(good)
            mutate(bad)
            with self.subTest(mutate=mutate), self.assertRaises((common.FixtureError, KeyError, TypeError)):
                http_fixture.validate_spec(bad)


class DnsFixtureTest(unittest.TestCase):

    def setUp(self):
        self.zones = _zones()
        self.lab = self.zones["lab-dns"]

    def ask(self, zone, name, rdtype="A", transport="udp"):
        wire, record = dns_fixture.answer(zone, dns.message.make_query(name, rdtype).to_wire(), transport)
        return (dns.message.from_wire(wire) if wire is not None else None), record

    def test_zone_addresses_equal_the_manifest(self):
        for target in _manifest().targets:
            for host in target.hostnames:
                if host.startswith(("rebind.", "mixed.")):          # deliberately multi-address (SSRF rows)
                    continue
                msg, _ = self.ask(self.lab, host + ".")
                self.assertEqual([r.to_text() for a in msg.answer for r in a], [str(target.ipv4)], host)

    def test_outside_lab_test_is_refused_without_recursion(self):
        msg, record = self.ask(self.lab, "example.com.")
        self.assertEqual(msg.rcode(), dns.rcode.REFUSED)
        self.assertFalse(msg.flags & dns.flags.RA)

    def test_behaviours_and_rebinding(self):
        msg, _ = self.ask(self.lab, "_dmarc.spf-neutral.lab.test.", "TXT")
        self.assertEqual(msg.rcode(), dns.rcode.SERVFAIL)
        self.assertIsNone(self.ask(self.lab, "_dmarc.spf-soft.lab.test.", "TXT")[0])
        answers = [self.ask(self.lab, "rebind.lab.test.")[0].answer[0][0].to_text() for _ in range(3)]
        self.assertEqual(answers, ["10.77.0.104", "10.77.1.66", "10.77.1.66"])

    def test_axfr_modes(self):
        self.assertEqual(self.ask(self.zones["ns1"], "lab.test.", "AXFR", "tcp")[0].rcode(), dns.rcode.REFUSED)
        self.assertEqual(self.ask(self.zones["ns2"], "lab.test.", "AXFR", "tcp")[0].rcode(), dns.rcode.NOTAUTH)
        allowed = self.ask(self.zones["ns3"], "lab.test.", "AXFR", "tcp")[0]
        self.assertGreater(len(allowed.answer), 2)
        self.assertEqual(self.ask(self.zones["ns3"], "lab.test.", "AXFR", "udp")[0].rcode(), dns.rcode.REFUSED)

    # --- UDP size limit (regression: an EDNS query whose answer exceeded the client's payload
    # raised dns.exception.TooBig inside answer(), so the client got no reply at all and no TC) ---

    @staticmethod
    def _big_zone(count=8):
        records = [{"name": "big.lab.test", "type": "TXT", "value": f'"{"x" * 200}{i:02d}"'} for i in range(count)]
        return dns_fixture.validate_zone({"server": {"role": "ns"}, "record": records}, "big")

    def _ask_wire(self, zone, query, transport="udp"):
        wire, record = dns_fixture.answer(zone, query.to_wire(), transport)
        self.assertIsNotNone(wire)
        return wire, dns.message.from_wire(wire), record

    def test_oversized_udp_answer_without_edns_sets_tc_and_empties_sections(self):
        zone = self._big_zone()
        query = dns.message.make_query("big.lab.test.", "TXT")
        wire, msg, record = self._ask_wire(zone, query)
        self.assertLessEqual(len(wire), 512)
        self.assertTrue(msg.flags & dns.flags.TC)
        self.assertEqual((msg.answer, msg.authority, msg.additional), ([], [], []))
        self.assertEqual(msg.rcode(), dns.rcode.NOERROR)
        self.assertEqual(msg.id, query.id)
        self.assertEqual(msg.question[0].name.to_text(), "big.lab.test.")
        self.assertEqual(record["rcode"], "NOERROR")

    def test_oversized_udp_answer_with_edns_sets_tc_within_the_advertised_payload(self):
        zone = self._big_zone(count=8)                       # ~1.7 KB: larger than any clamped limit
        for payload in (512, 1232, 4096, 65535):
            with self.subTest(payload=payload):
                query = dns.message.make_query("big.lab.test.", "TXT", use_edns=0, payload=payload)
                wire, msg, _ = self._ask_wire(zone, query)
                self.assertLessEqual(len(wire), min(payload, dns_fixture.UDP_PAYLOAD_MAX))
                self.assertTrue(msg.flags & dns.flags.TC)
                self.assertEqual(msg.answer, [])
                self.assertEqual(msg.edns, 0)                # the OPT record survives truncation

    def test_udp_answer_within_the_edns_payload_is_not_truncated(self):
        zone = self._big_zone(count=3)                       # ~700 bytes: > 512, < 1232
        plain, _, _ = self._ask_wire(zone, dns.message.make_query("big.lab.test.", "TXT"))
        self.assertTrue(dns.message.from_wire(plain).flags & dns.flags.TC)
        wire, msg, _ = self._ask_wire(zone, dns.message.make_query("big.lab.test.", "TXT", use_edns=0, payload=1232))
        self.assertGreater(len(wire), 512)
        self.assertFalse(msg.flags & dns.flags.TC)
        self.assertEqual(len(msg.answer[0]), 3)

    def test_tcp_answer_is_never_truncated(self):
        zone = self._big_zone()
        wire, msg, _ = self._ask_wire(zone, dns.message.make_query("big.lab.test.", "TXT", use_edns=0, payload=512), "tcp")
        self.assertGreater(len(wire), dns_fixture.UDP_PAYLOAD_MAX)
        self.assertFalse(msg.flags & dns.flags.TC)
        self.assertEqual(len(msg.answer[0]), 8)

    def test_udp_limit_clamps_the_edns_payload(self):
        cases = {None: 512, 256: 512, 512: 512, 1000: 1000, 1232: 1232, 4096: dns_fixture.UDP_PAYLOAD_MAX}
        for payload, expected in cases.items():
            query = (dns.message.make_query("a.lab.test.", "A") if payload is None
                     else dns.message.make_query("a.lab.test.", "A", use_edns=0, payload=payload))
            self.assertEqual(dns_fixture.udp_limit(dns.message.from_wire(query.to_wire())), expected, payload)

    def test_query_log_records_name_and_type(self):
        # Regression: an empty question RRset is falsy, so every entry was logged with qname ""
        # and the controller counted every lab query as a non-lab (egress) query.
        _, record = self.ask(self.lab, "Example.COM.", "TXT")
        self.assertEqual((record["qname"], record["qtype"], record["rcode"]), ("example.com.", "TXT", "REFUSED"))
        _, record = self.ask(self.zones["ns3"], "lab.test.", "AXFR", "tcp")
        self.assertEqual((record["qname"], record["qtype"]), ("lab.test.", "AXFR"))
        host = next(h for t in _manifest().targets for h in t.hostnames if not h.startswith(("rebind.", "mixed.")))
        _, record = self.ask(self.lab, host + ".")
        self.assertEqual((record["qname"], record["qtype"], record["rcode"]), (host + ".", "A", "NOERROR"))



class HoneypotTest(unittest.TestCase):

    def test_honeypot_ports_cover_every_ports_scanner_port(self):
        source = (REPO_ROOT / "ZafiyetTaramasi" / "Tarama" / "scanners" / "ports.py").read_text("utf-8")
        tree = ast.parse(source)
        info = next(n.value for n in tree.body if isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") == "_PORT_INFO"
                    or isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "_PORT_INFO" for t in n.targets))
        ports = {k.value for k in info.keys}
        self.assertTrue(ports)
        self.assertLessEqual(ports, set(honeypot.DEFAULT_TCP_PORTS))


# --- 2. certgen and conformance (plans only) ---

class CertgenTest(unittest.TestCase):

    def setUp(self):
        self.spec = load_certs(LAB / "certgen" / "certs.toml")

    def test_plan_runs_only_openssl_without_a_shell(self):
        steps = build_plan(self.spec, "/certs", "/work")
        runs = [s for s in steps if s.kind == "run"]
        self.assertTrue(runs)
        self.assertTrue(all(s.argv[0] == "openssl" for s in runs))
        calls = []
        execute([s for s in steps if s.kind == "run"][:1], runner=lambda argv, **kw: calls.append(kw) or
                SimpleNamespace(returncode=0, stderr=""))
        self.assertIs(calls[0]["shell"], False)
        with self.assertRaises(CertgenError):
            execute([type(runs[0])("run", argv=("sh", "-c", "true"))], runner=lambda *a, **k: None)

    def test_plan_is_deterministic_with_fixed_windows(self):
        self.assertEqual(build_plan(self.spec, "/c", "/w"), build_plan(self.spec, "/c", "/w"))
        text = " ".join(" ".join(s.argv) for s in build_plan(self.spec, "/c", "/w") if s.kind == "run")
        self.assertIn("-startdate", text)

    def test_asn1_time_switches_to_generalized_time_in_2050(self):
        self.assertEqual(asn1_time("20260101000000Z"), "260101000000Z")
        self.assertEqual(asn1_time("20900101000000Z"), "20900101000000Z")


class ConformancePlanTest(unittest.TestCase):

    def setUp(self):
        m = _manifest()
        self.targets = [(t.id, str(t.ipv4), t.hostnames, t.service) for t in m.targets]
        self.checks = conformance.plan_checks(self.targets, _specs(), _zones(),
                                              {c.id: c.value for c in canary_mod.generate_canaries()}, str(m.lab_dns))
        self.allowed = {(str(ip), port, kind) for t in m.targets for ip, port, kind in t.socket_endpoints()}
        self.allowed |= {(str(m.lab_dns), 53, "udp"), (str(m.lab_dns), 53, "tcp")}

    def test_plan_covers_tls_outcomes_and_every_check_is_a_declared_endpoint(self):
        tls = {c.expect("verify") for c in self.checks if c.kind == "tls"}
        self.assertLessEqual({"ok", "expired", "not_yet_valid", "hostname_mismatch", "self_signed",
                              "missing_intermediate", "strict_profile", "protocol_rejected"}, tls)
        for check in self.checks:
            proto = "udp" if check.kind == "dns" and not check.param("tcp") else "tcp"
            self.assertIn((check.ip, check.port, proto), self.allowed, check.id)

    def test_undeclared_endpoint_is_refused_before_any_transport_call(self):
        transport = mock.Mock()
        results = conformance.run_checks(self.checks[:3], transport, allowed_endpoints=set())
        transport.observe.assert_not_called()
        self.assertTrue(all(not r.passed and r.observed == "refused" for r in results))

    def test_evaluate_uses_verify_codes(self):
        check = next(c for c in self.checks if c.kind == "tls" and c.expect("verify") == "strict_profile")
        self.assertTrue(conformance.evaluate(check, {"outcome": "verify_failed", "verify_code": 89}).passed)
        self.assertFalse(conformance.evaluate(check, {"outcome": "verify_failed", "verify_code": 10}).passed)


# --- 3. evidence protocol ---

class ProtocolTest(unittest.TestCase):

    def setUp(self):
        self.key = b"k" * 32
        self.binding = protocol.new_binding(RUN_ID, DIGEST, "XX-01", 1, T0, token_hex=lambda n: "ab" * n)
        self.verifier = protocol.EvidenceVerifier(self.key, RUN_ID, DIGEST)

    def ev(self, kind="before", seq=1, t=T0 + 1, payload=None, binding=None, source="controller:x", key=None):
        return protocol.seal(kind, binding or self.binding, seq, t, payload or {"a": 1}, source, key or self.key)

    def test_good_sequence_passes(self):
        self.verifier.check(self.ev(), self.binding, "before", T0 + 2)
        self.verifier.check(self.ev("requests", 2), self.binding, "requests", T0 + 2)
        self.verifier.check(self.ev("after", 3), self.binding, "after", T0 + 2)

    def test_every_mismatch_is_rejected(self):
        other = protocol.new_binding(RUN_ID, DIGEST, "XX-02", 1, T0)
        foreign = protocol.new_binding("run-20261213T120000Z-ffffffff", DIGEST, "XX-01", 1, T0)
        cases = {
            "missing": (None, "before"),
            "bad seal": (self.ev(key=b"x" * 32), "before"),
            "wrong kind": (self.ev("after"), "before"),
            "other scenario": (self.ev(binding=other), "before"),
            "other run": (self.ev(binding=foreign), "before"),
            "not the controller": (self.ev(source="harness"), "before"),
            "stale (before binding)": (self.ev(t=T0 - 1), "before"),
            "too old": (self.ev(t=T0 + 1), "before"),
            "future": (self.ev(t=T0 + 100), "before"),
            "payload not a dict": (self.ev(payload=[1]), "before"),
            "requests without open pass": (self.ev("requests"), "requests"),
        }
        now = {"too old": T0 + 10_000}
        for name, (evidence, kind) in cases.items():
            verifier = protocol.EvidenceVerifier(self.key, RUN_ID, DIGEST)
            with self.subTest(name), self.assertRaises(protocol.EvidenceError):
                verifier.check(evidence, self.binding if name not in ("other scenario", "other run") else
                               self.binding, kind, now.get(name, T0 + 2))

    def test_replay_and_reuse_are_rejected(self):
        first = self.ev()
        self.verifier.check(first, self.binding, "before", T0 + 2)
        with self.assertRaises(protocol.EvidenceError):
            self.verifier.check(first, self.binding, "before", T0 + 2)                 # same sequence
        with self.assertRaises(protocol.EvidenceError):
            self.verifier.check(self.ev("before", 5), self.binding, "before", T0 + 2)  # nonce reused

    def test_json_round_trip(self):
        ev = self.ev()
        self.assertEqual(protocol.from_json(protocol.to_json(ev)), ev)
        with self.assertRaises(protocol.EvidenceError):
            protocol.from_json('{"kind": "before"}')


# --- 4. controller with a fake Docker ---

class FakeDocker:
    """Maps `docker compose exec <service> python -m validation_lab.fixtures.ctl …` onto a temp dir
    per service, `compose up --force-recreate <service>` onto wiping that dir, and the fixed offline
    capture reader onto scripted capture text. Nothing is executed. Every argv is first validated by
    the real allowlist (`docker.validate_argv`), so the fake cannot hide a refused command (the
    LAB-4 `compose exec` lesson). `ctl ready` answers ready with a new process identity after every
    recreation, unless `ready_script[service]` scripts the answers (strings, or exceptions to raise).
    `capture_error` makes the capture reader fail like a non-zero tcpdump exit. tcpdump's counters
    (fixed SIGUSR1 + fixed log read) report the scripted capture's packet lines as written and
    received; `stats_missing` / `kernel_drops` / `if_drops` / `flush_lag` / `extra_captured` break
    them one at a time."""

    def __init__(self, root):
        self.root, self.calls, self.capture, self.syn = Path(root), [], "", ""
        self.generation, self.ready_script, self.exec_timeouts = {}, {}, []
        self.capture_error, self.capture_argvs = None, []
        self.stats_lines, self.stats_missing, self.kernel_drops, self.if_drops = [], False, 0, 0
        self.flush_lag, self.extra_captured, self.signals = False, 0, 0

    def captured_records(self) -> int:
        return len(capture.parse(self.capture))

    def signal_capture(self):
        docker_mod.validate_argv(docker_mod.capture_signal_argv())
        self.signals += 1
        if self.stats_missing:
            return
        written = self.captured_records() + self.extra_captured
        received = written + (1 if self.flush_lag else 0) + self.kernel_drops
        line = (f"tcpdump: {written} packets captured, {received} packets received by filter, "
                f"{self.kernel_drops} packets dropped by kernel")
        self.stats_lines.append(line + (f", {self.if_drops} packets dropped by interface" if self.if_drops else ""))

    def capture_log(self):
        docker_mod.validate_argv(docker_mod.capture_log_argv())
        return "tcpdump: listening on any, link-type LINUX_SLL2\n" + "\n".join(self.stats_lines) + "\n"

    def dir(self, service):
        path = self.root / service
        (path / common.APP_DIR).mkdir(parents=True, exist_ok=True)
        return path

    def compose(self, *args, stdin=None, check=True, timeout=None):
        docker_mod.validate_argv(("compose", "-p", docker_mod.PROJECT, "-f", docker_mod.COMPOSE_FILE, *args))
        self.calls.append(args)
        if args[0] == "up":
            shutil.rmtree(self.root / args[-1], ignore_errors=True)
            self.generation[args[-1]] = self.generation.get(args[-1], 0) + 1
            return ""
        if args[0] == "down":
            return ""
        if args[0] == "exec":
            service, command = args[2], args[3:]
            op = command[3]
            if op == "ready":
                self.exec_timeouts.append(timeout)
                script = self.ready_script.get(service)
                if script is not None:
                    answer = script.pop(0) if len(script) > 1 else script[0]
                    if isinstance(answer, BaseException):
                        raise answer
                    return answer
                identity = f"1:{1000 + self.generation.get(service, 0)}"
                return json.dumps({"ready": True, "reason": None, "identity": identity})
            out = []
            with mock.patch("sys.stdin", SimpleNamespace(read=lambda: stdin)), \
                    mock.patch("builtins.print", lambda text: out.append(text)):
                ctl.main([op, "--state-dir", str(self.dir(service))])
            return out[0]
        raise AssertionError(args)

    def exec(self, service, *command, stdin=None, check=True, timeout=None):
        return self.compose("exec", "-T", service, *command, stdin=stdin, check=check, timeout=timeout)

    def read_capture(self, operation, timeout=None):
        argv = docker_mod.capture_read_argv(operation)
        docker_mod.validate_argv(argv)
        self.capture_argvs.append(argv)
        if self.capture_error is not None:
            raise self.capture_error
        return self.syn if operation == "syn" else self.capture

    def run(self, *args, **kwargs):
        docker_mod.validate_argv(args)
        self.calls.append(args)
        return ""


class ControllerTest(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.docker = FakeDocker(self.tmp / "svc")
        self.clock = itertools.count(T0, 1.0).__next__
        self.sleeps = []
        self.ctrl = lab_mod.Controller(_manifest(), self.docker, local_dir=self.tmp / "local",
                                       facts=lambda sid: {"target_ids": ["form-rich"], "max_requests": 2, "runs": 2},
                                       clock=lambda: float(self.clock()), sleep=self.sleeps.append)
        patcher = mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def start(self):
        return self.ctrl.start_run(RUN_ID, DIGEST, {"password_kv": "password=C1"}, DIGEST)

    def traffic(self, n):
        state = common.FixtureState(self.docker.dir("form-rich"))
        for i in range(n):
            gate = state.admit()
            state.log(proto="http", method="GET", path=f"/p{i}", query_sha256="", body_bytes=0, body_sha256="",
                      gate=gate, status=200 if gate == "served" else None)

    def test_scans_are_refused_before_lab5(self):
        with mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", False), \
                self.assertRaises(lab_mod.ControllerRefused):
            self.start()
        self.assertFalse(lab_mod.LAB5_ISOLATION_VERIFIED is True and False)

    def test_third_party_target_is_refused_without_a_lab_side_budget_gate(self):
        # A THIRD_PARTY target has no fixture ctl and no lab-side request gate; even with a
        # compose service it must not be armed or reported as budget-enforced.
        third = dataclasses.replace(self.ctrl._by_id["form-rich"], provenance="THIRD_PARTY")
        self.start()
        calls = len(self.docker.calls)
        with mock.patch.dict(self.ctrl._by_id, {"form-rich": third}), \
                self.assertRaisesRegex(protocol.EvidenceError, "no lab-side budget gate"):
            self.ctrl.before_scenario("XX-01", 1)
        self.assertEqual(self.docker.calls[calls:], [])               # nothing recreated, drained or armed

    def test_run_start_requires_the_frozen_digest_and_a_fresh_run_id(self):
        with self.assertRaises(protocol.EvidenceError):
            self.ctrl.start_run(RUN_ID, DIGEST, {"a": "b"}, "b" * 64)
        with self.assertRaises(protocol.EvidenceError):
            self.ctrl.start_run("run-1", DIGEST, {"a": "b"}, DIGEST)
        self.start()
        other = lab_mod.Controller(_manifest(), self.docker, local_dir=self.tmp / "local")
        with self.assertRaises(protocol.EvidenceError):
            other.start_run(RUN_ID, DIGEST, {"a": "b"}, DIGEST)

    def test_full_scenario_evidence_is_bound_verified_and_journaled(self):
        key = self.start()
        verifier = protocol.EvidenceVerifier(key, RUN_ID, DIGEST)
        before = self.ctrl.before_scenario("XX-01", 1)
        binding = protocol.Binding(**before.binding)
        self.assertEqual(verifier.check(before, binding, "before", binding.issued_utc + 5)["unarmed_contacts"], 0)
        self.traffic(3)                                            # budget 2: the third is refused lab-side
        req = verifier.check(self.ctrl.drain_requests(binding, "headers"), binding, "requests", binding.issued_utc + 9)
        self.assertEqual((len(req["records"]), req["gate_refusals"]), (3, 1))
        t = binding.issued_utc + 1
        self.docker.capture = "\n".join([
            f"{t:.6f} eth0 Out IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0",
            f"{t:.6f} eth0 Out IP 10.77.0.10.5353 > 10.77.0.53.53: UDP, length 30",
            f"{t:.6f} eth1 Out IP 10.77.1.10.40001 > 10.77.1.66.22: tcp 0",
            f"{t - 100:.6f} eth0 Out IP 10.77.0.10.40002 > 8.8.8.8.53: UDP, length 30",   # before the window
        ])
        self.docker.syn = f"{t:.6f} eth0 Out IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0"
        after = verifier.check(self.ctrl.after_scenario(binding), binding, "after", binding.issued_utc + 30)
        self.assertEqual(after["connections"], {"80": 1})
        # F1 (changed expectation): the egress stamped before this window used to be ignored
        # (egress 0). It is now accounted between windows and counts in the kill-switch total.
        self.assertEqual((after["honeypot_hits"], after["egress_violations"]), (1, 1))
        self.assertEqual(after["isolation_violations"]["between_windows"], 1)
        self.assertEqual(after["capture_accounting"]["segments"], {"between_windows": 1, "window": 3, "after_window": 0})
        self.assertEqual(after["gate_refusals"], 1)
        self.assertTrue(after["budget_enforced"])
        records = Journal(self.tmp / "local" / "journals" / f"{RUN_ID}.jsonl").records()
        self.assertEqual([r.get("kind") for r in records if r["event"] == "evidence"], ["before", "requests", "after"])

    def test_tampered_log_and_foreign_binding_are_evidence_errors(self):
        self.start()
        binding = protocol.Binding(**self.ctrl.before_scenario("XX-01", 1).binding)
        self.traffic(1)
        log = self.docker.dir("form-rich") / common.LOG_FILE
        log.write_text(log.read_text("utf-8").replace('"/p0"', '"/zz"'), "utf-8")
        with self.assertRaises(protocol.EvidenceError):
            self.ctrl.drain_requests(binding, "headers")
        forged = protocol.Binding(**{**binding.as_dict(), "nonce": "f" * 32})
        with self.assertRaises(protocol.EvidenceError):
            self.ctrl.after_scenario(forged)
        with self.assertRaises(protocol.EvidenceError):
            self.ctrl.before_scenario("XX-01", 3)                       # more passes than declared

    def test_contact_while_disarmed_is_reported(self):
        self.start()
        common.FixtureState(self.docker.dir("form-rich")).log(proto="http", gate="unarmed")
        payload = self.ctrl.before_scenario("XX-01", 1).payload
        self.assertEqual(payload["unarmed_contacts"], 1)

    def test_phase_plans_are_gated(self):
        unpinned = (lock_mod.LockedImage("python", "python:3.15.2-slim", lock_mod.UNPINNED, "base"),)
        with self.assertRaises(lock_mod.LockError):
            self.ctrl.prepare_plan(unpinned)
        pinned = (lock_mod.LockedImage("python", "python:3.15.2-slim", "sha256:" + "0" * 64, "base"),)
        plan = self.ctrl.prepare_plan(pinned)
        self.assertEqual(plan[0], ("pull", "python@sha256:" + "0" * 64))
        self.assertTrue(all("BASE_IMAGE=python@sha256:" + "0" * 64 in step for step in plan[1:]))
        problems = self.ctrl.precheck(lock_images=unpinned, static_problems=[], route_overlaps=[], prepared_ok=False,
                                      host_default_route=False)
        self.assertEqual(len(problems), 2)
        # Phase separation (architecture §4.6): `up` needs a host without a default route; the
        # default is fail closed (a caller that does not prove it gets a problem).
        pinned = [SimpleNamespace(name="python", pinned=True)]
        self.assertEqual(self.ctrl.precheck(lock_images=pinned, static_problems=[], route_overlaps=[],
                                            prepared_ok=True, host_default_route=False), [])
        for kwargs in ({}, {"host_default_route": True}):
            problems = self.ctrl.precheck(lock_images=pinned, static_problems=[], route_overlaps=[], prepared_ok=True,
                                          **kwargs)
            self.assertEqual(len(problems), 1)
            self.assertIn("default route", problems[0])
        self.assertTrue(hostroutes.has_default_route(hostroutes.parse_linux("default via 10.0.2.2 dev eth0\n")))
        self.assertFalse(hostroutes.has_default_route(hostroutes.parse_linux(
            "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n")))
        with self.assertRaises(lab_mod.ControllerRefused):
            self.ctrl.up_plan(problems)
        up = self.ctrl.up_plan([])
        self.assertIn("--no-build", up[0])
        self.assertEqual(up[0][up[0].index("--pull") + 1], "never")

    def test_mailbox_dispatch_refuses_unknown_and_failed_ops(self):
        self.ctrl.facts = lambda sid: {"target_ids": ["form-rich"], "max_requests": 2, "runs": 1}
        ok = cmailbox.dispatch(self.ctrl, {"seq": 1, "op": "prepare_run", "args": {
            "run_id": RUN_ID, "manifest_sha256": DIGEST, "canaries": {"a": "b"}}}, DIGEST)
        self.assertTrue(ok["ok"])
        self.assertEqual(len(bytes.fromhex(ok["result"])), 32)
        self.assertFalse(cmailbox.dispatch(self.ctrl, {"seq": 2, "op": "shell", "args": {}}, DIGEST)["ok"])
        self.assertFalse(cmailbox.dispatch(self.ctrl, {"seq": 3, "op": "after_scenario",
                                                       "args": {"binding": {"x": 1}}}, DIGEST)["ok"])


class FixtureReadinessTest(unittest.TestCase):
    """`ctl ready` / common.readiness against a fake /proc tree: no socket, no connection."""

    PID, START = 7, 123456

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state"
        self.state.mkdir()
        self.proc = Path(tmp.name) / "proc"
        self.process(self.PID, self.START)
        self.net(tcp=[("0A", 80), ("0A", 443), ("01", 8080)], udp=[("07", 53)])

    def process(self, pid, start, module="validation_lab.fixtures.http_fixture"):
        d = self.proc / str(pid)
        d.mkdir(parents=True, exist_ok=True)
        fields = ["S"] + ["0"] * 18 + [str(start)] + ["0"] * 10
        (d / "stat").write_text(f"{pid} (python (x) y) " + " ".join(fields), encoding="ascii")
        (d / "cmdline").write_bytes(b"\0".join([b"python", b"-m", module.encode(), b"--state-dir", b"/run/lab"]) + b"\0")

    def net(self, tcp=(), udp=(), tcp6=None):
        (self.proc / "net").mkdir(parents=True, exist_ok=True)
        header = "  sl  local_address rem_address   st tx_queue rx_queue\n"
        def table(rows):
            return header + "".join(f"   {i}: 00000000:{port:04X} 00000000:0000 {st} 0:0\n"
                                    for i, (st, port) in enumerate(rows))
        (self.proc / "net" / "tcp").write_text(table(tcp), encoding="ascii")
        (self.proc / "net" / "udp").write_text(table(udp), encoding="ascii")
        if tcp6 is not None:
            (self.proc / "net" / "tcp6").write_text(table(tcp6), encoding="ascii")

    def record(self, listeners=("tcp:80", "tcp:443"), **override):
        rec = {"pid": self.PID, "starttime": self.START, "listeners": list(listeners), "written_utc": "1.0", **override}
        (self.state / common.READY_FILE).write_text(json.dumps(rec), encoding="utf-8")

    def check(self, expected=("tcp:80", "tcp:443")):
        return common.readiness(self.state, expected, proc_root=self.proc)

    def test_ready_fixture_reports_its_process_identity(self):
        self.record()
        self.assertEqual(self.check(), {"ready": True, "reason": None, "identity": f"{self.PID}:{self.START}"})

    def test_missing_or_invalid_record_is_not_ready(self):
        self.assertEqual(self.check()["reason"], "no ready record")
        for bad in ("not json", json.dumps([1]), json.dumps({"pid": 7})):
            (self.state / common.READY_FILE).write_text(bad, encoding="utf-8")
            self.assertEqual(self.check()["reason"], "ready record invalid", bad)
        for override in ({"pid": True}, {"pid": 0}, {"starttime": None}, {"listeners": "tcp:80"},
                         {"listeners": ["tcp:0"]}, {"listeners": ["sctp:80"]}):
            with self.subTest(override=override):
                self.record(**override)
                self.assertEqual(self.check(), {"ready": False, "reason": "ready record invalid", "identity": None})
        self.record(extra=1)
        self.assertFalse(self.check()["ready"])

    def test_listeners_must_equal_the_expected_set(self):
        self.record(listeners=("tcp:80",))
        self.assertIn("differ", self.check()["reason"])
        self.record(listeners=("tcp:80", "tcp:443", "tcp:8080"))
        self.assertIn("differ", self.check()["reason"])
        self.assertEqual(self.check(expected=())["reason"], "no expected listeners given")

    def test_dead_stale_or_foreign_process_is_not_ready(self):
        self.record(pid=99)
        self.assertEqual(self.check()["reason"], "fixture process not running")
        self.record(starttime=self.START - 1)                  # a record left by an earlier process
        self.assertIn("stale", self.check()["reason"])
        self.process(self.PID, self.START, module="http.server")
        self.record()
        self.assertEqual(self.check()["reason"], "recorded process is not a lab fixture")

    def test_every_expected_port_must_be_listening_in_proc(self):
        self.record(listeners=("tcp:80", "tcp:8080"))
        self.assertEqual(self.check(("tcp:80", "tcp:8080"))["reason"], "not listening: tcp:8080")   # 01 = ESTABLISHED
        self.record(listeners=("udp:53", "tcp:53"))
        self.assertEqual(self.check(("udp:53", "tcp:53"))["reason"], "not listening: tcp:53")
        self.net(tcp=[("0A", 80)], udp=[("07", 53)], tcp6=[("0A", 53)])
        self.assertTrue(self.check(("udp:53", "tcp:53"))["ready"])

    def test_write_ready_records_pid_start_time_and_listeners(self):
        self.process(os.getpid(), 4242)
        rec = common.write_ready(self.state, [("tcp", 443), ("tcp", 80)], proc_root=self.proc, clock=lambda: 3.0)
        self.assertEqual(rec, {"pid": os.getpid(), "starttime": 4242, "listeners": ["tcp:443", "tcp:80"],
                               "written_utc": "3.000000"})
        self.assertEqual(json.loads((self.state / common.READY_FILE).read_text("utf-8")), rec)

    def test_ctl_ready_cli(self):
        self.record()
        out = []
        with mock.patch("builtins.print", out.append), \
                mock.patch.object(ctl, "readiness", lambda d, e: common.readiness(d, e, proc_root=self.proc)):
            self.assertEqual(ctl.main(["ready", "--state-dir", str(self.state), "--expect", "tcp:80",
                                       "--expect", "tcp:443"]), 0)
            self.assertEqual(ctl.main(["ready", "--state-dir", str(self.state), "--expect", "tcp:x"]), 2)
        self.assertTrue(json.loads(out[0])["ready"])
        self.assertIn("error", json.loads(out[1]))

    def test_fixtures_write_the_ready_record_only_after_serving_threads_start(self):
        events = []

        class FakeServer:
            def __init__(self, address, handler):
                self.address, self.socket = address, None
            def serve_forever(self):
                pass

        class FakeThread:
            def __init__(self, target, daemon):
                pass
            def start(self):
                events.append("start")
            def join(self):
                events.append("join")

        def fake_ready(state_dir, listeners):
            events.append(("ready", tuple(sorted(tuple(l) for l in listeners))))

        state = SimpleNamespace(dir=self.state)
        spec = {"listeners": [{"port": 443, "mode": "http", "cert": None}, {"port": 80, "mode": "http", "cert": None}]}
        cases = [
            (http_fixture, lambda: http_fixture.serve(spec, state, "/certs"), (("tcp", 80), ("tcp", 443))),
            (dns_fixture, lambda: dns_fixture.serve({}, state, port=53), (("tcp", 53), ("udp", 53))),
            (honeypot, lambda: honeypot.serve(state, tcp_ports=(22, 80)), (("tcp", 22), ("tcp", 80), ("udp", 53))),
        ]
        for module, run, listeners in cases:
            with self.subTest(module=module.__name__):
                events.clear()
                with mock.patch.object(module, "write_ready", fake_ready), \
                        mock.patch.object(module.threading, "Thread", FakeThread), \
                        mock.patch.object(http_fixture, "ThreadingHTTPServer", FakeServer), \
                        mock.patch.object(module.socketserver, "ThreadingTCPServer", FakeServer), \
                        mock.patch.object(module.socketserver, "ThreadingUDPServer", FakeServer):
                    run()
                ready_at = next(i for i, e in enumerate(events) if isinstance(e, tuple))
                self.assertEqual(events[ready_at], ("ready", listeners))
                self.assertTrue(all(e == "start" for e in events[:ready_at]) and events[:ready_at])
                self.assertTrue(all(e == "join" for e in events[ready_at + 1:]))


class ControllerReadinessTest(unittest.TestCase):
    """Bounded, fail-closed readiness after recreation (fake Docker, fake clock; no real sleep)."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.docker = FakeDocker(self.tmp / "svc")
        self.now, self.sleeps = [0.0], []
        self.clock = itertools.count(T0, 1.0).__next__

        def sleep(seconds):
            self.sleeps.append(seconds)
            self.now[0] += seconds

        self.ctrl = lab_mod.Controller(_manifest(), self.docker, local_dir=self.tmp / "local",
                                       facts=lambda sid: {"target_ids": ["form-rich"], "max_requests": 2, "runs": 2},
                                       clock=lambda: float(self.clock()), monotonic=lambda: self.now[0], sleep=sleep)
        patcher = mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def answer(ready, reason=None, identity=None):
        return json.dumps({"ready": ready, "reason": reason, "identity": identity})

    def ready_calls(self):
        return [c for c in self.docker.calls if c[0] == "exec" and "ready" in c]

    def test_expected_listeners_come_from_the_fixture_spec_not_the_raw_ports(self):
        m = _manifest()
        self.assertEqual(lab_mod.expected_listeners(m, "form-rich"), ("tcp:80",))       # raw.tcp 21… stay closed
        self.assertEqual(lab_mod.expected_listeners(m, "lab-dns"), ("tcp:53", "udp:53"))
        self.assertEqual(lab_mod.expected_listeners(m, "ns1"), ("tcp:53", "udp:53"))
        hp = lab_mod.expected_listeners(m, "honeypot")
        self.assertIn("udp:53", hp)
        self.assertEqual({e for e in hp if e.startswith("tcp:")}, {f"tcp:{p}" for p in honeypot.DEFAULT_TCP_PORTS})
        with self.assertRaises(lab_mod.FixtureNotReady):
            lab_mod.expected_listeners(m, "no-such-service")
        for service in self.ctrl.lab_services():
            self.assertTrue(lab_mod.expected_listeners(m, service), service)

    def test_ready_at_once_uses_a_bounded_exec(self):
        self.docker.ready_script["form-rich"] = [self.answer(True, identity="1:5")]
        self.assertEqual(self.ctrl.wait_ready("form-rich"), "1:5")
        call = self.ready_calls()[0]
        self.assertEqual(call[call.index("--expect") + 1], "tcp:80")
        self.assertEqual(self.docker.exec_timeouts, [lab_mod.READY_EXEC_TIMEOUT_S])
        self.assertEqual(self.sleeps, [])

    def test_transient_answers_are_retried_until_ready(self):
        self.docker.ready_script["form-rich"] = [
            "", DockerError("exec failed"), self.answer(False, "no ready record"),
            self.answer(False, "not listening: tcp:80"), self.answer(True, identity="1:9")]
        self.assertEqual(self.ctrl.wait_ready("form-rich"), "1:9")
        self.assertEqual(self.sleeps, [lab_mod.READY_POLL_S] * 4)

    def test_never_ready_fails_closed_within_the_deadline(self):
        self.docker.ready_script["form-rich"] = [self.answer(False, "not listening: tcp:80")]
        with self.assertRaisesRegex(lab_mod.FixtureNotReady, "not listening: tcp:80"):
            self.ctrl.wait_ready("form-rich")
        self.assertLessEqual(self.now[0], lab_mod.READY_DEADLINE_S)
        self.assertLessEqual(len(self.ready_calls()), lab_mod.READY_MAX_ATTEMPTS)
        self.assertTrue(issubclass(lab_mod.FixtureNotReady, protocol.EvidenceError))

    def test_attempts_are_bounded_even_if_the_clock_does_not_advance(self):
        self.ctrl.sleep = self.sleeps.append                      # monotonic stays at 0
        self.docker.ready_script["form-rich"] = [DockerError("timed out")]
        with self.assertRaises(lab_mod.FixtureNotReady):
            self.ctrl.wait_ready("form-rich")
        self.assertEqual(len(self.ready_calls()), lab_mod.READY_MAX_ATTEMPTS)

    def test_malformed_or_error_answers_fail_at_once(self):
        for bad in ("not json", json.dumps({"error": "listener 'tcp:x'"}), json.dumps({"ready": "yes", "reason": None, "identity": None}),
                    self.answer(True, identity=None), self.answer(True, identity="0:1"), self.answer(True, "x", "1:2"),
                    self.answer(False, None), self.answer(False, "r", "1:2"),
                    json.dumps({"ready": True, "reason": None, "identity": "1:2", "extra": 1})):
            with self.subTest(bad=bad):
                self.docker.calls.clear()
                self.docker.ready_script["form-rich"] = [bad]
                with self.assertRaises(lab_mod.FixtureNotReady):
                    self.ctrl.wait_ready("form-rich")
                self.assertEqual(len(self.ready_calls()), 1)

    def test_recreated_target_is_armed_only_after_readiness(self):
        self.ctrl.start_run(RUN_ID, DIGEST, {"password_kv": "password=C1"}, DIGEST)
        self.ctrl.before_scenario("XX-01", 1)
        calls = [c for c in self.docker.calls if "form-rich" in c]
        ops = [("up" if c[0] == "up" else c[3 + 3]) for c in calls]    # exec -T <svc> python -m mod <op>
        self.assertEqual(ops, ["drain", "up", "ready", "state", "arm"])

    def test_not_ready_target_is_never_armed_and_the_run_records_it(self):
        self.ctrl.start_run(RUN_ID, DIGEST, {"password_kv": "password=C1"}, DIGEST)
        self.docker.ready_script["form-rich"] = [self.answer(False, "no ready record")]
        with self.assertRaises(lab_mod.FixtureNotReady):
            self.ctrl.before_scenario("XX-01", 1)
        self.assertFalse(any("arm" in c for c in self.docker.calls if "form-rich" in c))
        records = Journal(self.tmp / "local" / "journals" / f"{RUN_ID}.jsonl").records()
        self.assertEqual([r["service"] for r in records if r["event"] == "not_ready"], ["form-rich"])
        self.docker.calls.clear()
        out = cmailbox.dispatch(self.ctrl, {"seq": 9, "op": "before_scenario",
                                            "args": {"scenario_id": "XX-01", "pass_no": 1}}, DIGEST)
        self.assertFalse(out["ok"])                                # the harness sees a refusal → INVALID

    def test_ready_answer_from_the_process_before_recreation_fails(self):
        self.ctrl.start_run(RUN_ID, DIGEST, {"password_kv": "password=C1"}, DIGEST)
        self.docker.ready_script["form-rich"] = [self.answer(True, identity="1:77")]
        b = self.ctrl.before_scenario("XX-01", 1)
        self.ctrl.after_scenario(protocol.Binding(**b.binding))
        with self.assertRaisesRegex(lab_mod.FixtureNotReady, "before the recreation"):
            self.ctrl.before_scenario("XX-01", 2)

    def test_bring_up_waits_for_every_fixture_and_tears_down_on_failure(self):
        identities = self.ctrl.bring_up([])
        self.assertEqual(sorted(identities), sorted(self.ctrl.lab_services()))
        self.assertIn("lab-dns", identities)
        self.assertIn("honeypot", identities)
        self.docker.calls.clear()
        self.docker.ready_script["honeypot"] = [self.answer(False, "not listening: udp:53")]
        with self.assertRaisesRegex(lab_mod.ControllerRefused, "torn down"):
            self.ctrl.bring_up([])
        self.assertEqual(self.docker.calls[-1][:2], ("down", "-v"))
        with self.assertRaises(lab_mod.ControllerRefused):
            self.ctrl.bring_up(["unpinned images"])                # pre-checks still come first


class HostRoutesCommandTest(unittest.TestCase):
    """The route table read for `up` (no command is executed: the runner is a fake)."""

    def test_failed_route_command_is_not_proof_of_isolation(self):
        from validation_lab.controller import __main__ as cmain
        ok = lambda argv, **kw: SimpleNamespace(returncode=0, stdout="10.9.0.0/24 dev eth1 scope link\n")
        failed = lambda argv, **kw: SimpleNamespace(returncode=1, stdout="")

        def missing(argv, **kw):
            raise FileNotFoundError(argv[0])

        def hung(argv, **kw):
            raise subprocess.TimeoutExpired(argv, kw["timeout"])

        with mock.patch.object(cmain.platform, "system", lambda: "Linux"):
            self.assertEqual([str(n) for n in cmain.host_routes(ok)], ["10.9.0.0/24"])
            for runner in (failed, missing, hung):
                self.assertIsNone(cmain.host_routes(runner))


class DockerCliTest(unittest.TestCase):

    def test_allowlist_and_forbidden_options(self):
        calls = []
        cli = DockerCLI(runner=lambda argv, **kw: calls.append((argv, kw)) or SimpleNamespace(returncode=0, stdout="",
                                                                                             stderr=""))
        cli.compose("up", "-d", "--no-build", "--pull", "never")
        self.assertIs(calls[0][1]["shell"], False)
        for bad in (("rm", "-f", "x"), ("run", "--privileged", "img"), ("compose", "exec", "-v",
                                                                       "/var/run/docker.sock:/s", "harness"),
                    ("system", "prune"), ()):
            with self.subTest(bad=bad), self.assertRaises(DockerError):
                cli.run(*bad)

    def test_per_call_timeout_and_timeout_expiry_is_a_docker_error(self):
        seen = []

        def runner(argv, **kw):
            seen.append(kw["timeout"])
            if kw["timeout"] == 1:
                raise subprocess.TimeoutExpired(argv, 1)
            return SimpleNamespace(returncode=0, stdout="ok", stderr="")

        cli = DockerCLI(runner=runner, timeout=600)
        # Regression: `compose exec` (every ctl, mailbox and capture read) was missing from the
        # allowlist, so a real DockerCLI refused it; only the fake Docker hid that.
        self.assertEqual(cli.exec("form-rich", "true", check=False, timeout=10), "ok")
        with self.assertRaises(DockerError):
            cli.exec("form-rich", "--privileged", "true")
        cli.compose("ps")
        self.assertEqual(seen, [10, 600])
        with self.assertRaisesRegex(DockerError, "timed out"):
            cli.exec("form-rich", "true", timeout=1)


# --- 5. compose isolation rules ---

class ComposeTest(unittest.TestCase):

    def setUp(self):
        self.manifest = _manifest()
        self.doc = compose.render(self.manifest)

    def test_committed_compose_equals_the_rendering_and_passes(self):
        text = compose.COMPOSE_PATH.read_text("utf-8")
        self.assertEqual(text, compose.dumps(self.doc), "run: python -m validation_lab.controller render-compose")
        self.assertEqual(compose.static_check(compose.loads(text), self.manifest), [])

    def test_isolation_properties(self):
        for name, net in self.doc["networks"].items():
            self.assertTrue(net["internal"], name)
            self.assertFalse(net["enable_ipv6"], name)
        for name, svc in self.doc["services"].items():
            with self.subTest(service=name):
                self.assertNotIn("ports", svc)
                self.assertNotIn("privileged", svc)
                self.assertNotIn("environment", svc)
                self.assertEqual(svc["cap_drop"], ["ALL"])
                self.assertEqual(svc["pull_policy"], "never")
        self.assertNotIn("docker.sock", json.dumps(self.doc))
        self.assertEqual(self.doc["services"]["egress-capture"]["cap_add"], ["NET_RAW"])
        self.assertEqual(set(self.doc["services"]["honeypot"]["networks"]), {"lab_forbidden"})

    def test_every_violation_is_detected(self):
        def svc(d, n="form-rich"):
            return d["services"][n]
        mutations = {
            "published port": lambda d: svc(d).update(ports=["8080:80"]),
            "privileged": lambda d: svc(d).update(privileged=True),
            "host network": lambda d: svc(d).update(network_mode="host"),
            "docker socket": lambda d: svc(d, "harness")["volumes"].append("/var/run/docker.sock:/var/run/docker.sock"),
            "host bind": lambda d: svc(d).update(volumes=["/:/host"]),
            "capability": lambda d: svc(d).update(cap_add=["NET_ADMIN"]),
            "cap_drop": lambda d: svc(d).update(cap_drop=[]),
            "root user": lambda d: svc(d).update(user="0:0"),
            "writable root": lambda d: svc(d).update(read_only=False),
            "env": lambda d: svc(d).update(environment={"X": "1"}),
            "pull": lambda d: svc(d).update(pull_policy="always"),
            "external image": lambda d: svc(d).update(image="nginx:latest"),
            "not internal": lambda d: d["networks"]["lab_net"].update(internal=False),
            "ipv6": lambda d: d["networks"]["lab_forbidden"].update(enable_ipv6=True),
            "subnet": lambda d: d["networks"]["lab_net"]["ipam"]["config"][0].update(subnet="10.77.9.0/24"),
            "wrong address": lambda d: svc(d)["networks"]["lab_net"].update(ipv4_address="10.77.0.199"),
            "target on forbidden": lambda d: svc(d)["networks"].update(lab_forbidden={"ipv4_address": "10.77.1.99"}),
            "extra service": lambda d: d["services"].update(extra=copy.deepcopy(svc(d))),
            "capture extra cap": lambda d: svc(d, "egress-capture").update(cap_add=["NET_RAW", "NET_ADMIN"]),
        }
        for name, mutate in mutations.items():
            bad = copy.deepcopy(self.doc)
            mutate(bad)
            with self.subTest(name):
                self.assertTrue(compose.static_check(bad, self.manifest))

    def test_images_lock_is_pinned_by_registry_digest_and_never_guessed(self):
        # Pinned in 95c86c9 from the registry (Phase A, architecture §4.6). The format is checked
        # here; the value itself is provenance, re-verified on the VM (`base_digests_match`).
        images = lock_mod.load_lock(LAB / "compose" / "images.lock")
        self.assertEqual([i.name for i in images], ["python"])
        self.assertEqual(lock_mod.unpinned(images), [])
        lock_mod.require_pinned(images)
        self.assertRegex(images[0].digest, r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(images[0].pinned_ref, f"python@{images[0].digest}")
        unpinned = (lock_mod.LockedImage("python", "python:3.15.2-slim", lock_mod.UNPINNED, "base"),)
        with self.assertRaises(lock_mod.LockError):
            lock_mod.require_pinned(unpinned)
        for text in ('lock_version = 1\n[[image]]\nname="p"\nref="python:1"\ndigest="sha256:abc"\npurpose="x"\n',
                     'lock_version = 1\n[[image]]\nname="p"\nref="python@sha256:00"\ndigest="UNPINNED"\npurpose="x"\n'):
            path = Path(tempfile.mkdtemp()) / "images.lock"
            self.addCleanup(shutil.rmtree, path.parent)
            path.write_text(text, "utf-8")
            with self.assertRaises(lock_mod.LockError):
                lock_mod.load_lock(path)

    def test_dockerfiles_use_the_pinned_base_and_allowlist_contexts(self):
        for path in (LAB / "images").glob("*.Dockerfile"):
            text = path.read_text("utf-8")
            with self.subTest(path.name):
                froms = [line.split()[1] for line in text.splitlines() if line.startswith("FROM ")]
                self.assertIn("${BASE_IMAGE}", froms)
                self.assertTrue(set(froms) <= {"${BASE_IMAGE}", "${CERTS_IMAGE}"})
                self.assertNotIn("docker.sock", text)
                self.assertNotIn("ENV ", text)
                ignore = (LAB / "images" / f"{path.name}.dockerignore").read_text("utf-8").splitlines()
                self.assertEqual(ignore[[l for l in ignore if not l.startswith("#")] and
                                        ignore.index(next(l for l in ignore if not l.startswith("#")))], "*")
                self.assertIn("ZafiyetTaramasi/**/.env*", ignore)
        fixture = (LAB / "images" / "fixture.Dockerfile").read_text("utf-8")
        self.assertIn("/certs/tls-*.pem", fixture)                     # no CA / intermediate keys
        self.assertEqual((LAB / "compose" / "resolv.conf").read_text("utf-8").splitlines()[0], "nameserver 10.77.0.53")


# --- 6. capture, host routes, freeze, provenance, cross-check ---

class CaptureTest(unittest.TestCase):

    def test_parse_and_classify(self):
        text = "\n".join([
            "100.000001 eth0 Out IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0",
            "100.000002 eth0 Out IP 10.77.0.10.40001 > 10.77.0.101.80: tcp 0",
            "100.000003 eth0 Out IP 10.77.0.10.5000 > 10.77.0.1.53: UDP, length 20",
            "100.000004 eth0 Out IP6 fe80::1.5000 > ff02::1.53: UDP, length 20",
            "100.000005 eth0 Out IP 10.77.0.10 > 10.77.1.66: ICMP echo request, id 1, seq 1, length 64",
            "100.000006 eth0 In IP 10.77.0.100.80 > 10.77.0.10.40000: tcp 0",
            "100.000007 eth0 Out ARP, Request who-has 10.77.0.100 tell 10.77.0.10, length 28",
            "garbage",
        ])
        packets = capture.parse(text)
        result = capture.classify(packets, ["10.77.0.10", "10.77.1.10"], {("10.77.0.100", 80, "tcp")}, "10.77.0.53",
                                  ["10.77.1.66"], ["10.77.0.1", "10.77.1.1"])
        counts = result["counts"]
        self.assertEqual(counts["allowed"], 1)
        self.assertEqual(counts["egress_violations"], 2)             # undeclared target + IPv6
        self.assertEqual(counts["gateway_packets"], 1)
        self.assertEqual(counts["honeypot_packets"], 1)
        self.assertEqual(counts["inbound"], 1)
        self.assertEqual(capture.connections(capture.parse(text), ["10.77.0.10"]), {80: 2})
        self.assertEqual(capture.parse(text, since=100.000005), packets[4:7])


class HostRoutesTest(unittest.TestCase):

    def test_linux_and_windows_parsing_and_overlap(self):
        linux = "default via 192.168.1.1 dev eth0\n10.77.0.0/16 dev tun0 scope link\n192.168.1.0/24 dev eth0\n"
        windows = ("Network Destination        Netmask          Gateway       Interface  Metric\n"
                   "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.5     25\n"
                   "        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n"
                   "      192.168.1.0    255.255.255.0         On-link       192.168.1.5    281\n")
        m = _manifest()
        subnets = [m.lab_subnet, m.forbidden_subnet]
        self.assertEqual(len(hostroutes.overlaps(subnets, hostroutes.parse_linux(linux))), 2)
        self.assertEqual(hostroutes.overlaps(subnets, hostroutes.parse_windows(windows)), [])


class FreezeTest(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "m"
        shutil.copytree(LAB_MANIFEST, self.dir)
        version = tomllib.loads((self.dir / "targets.toml").read_text("utf-8"))["manifest_version"]
        self.changes = self.dir / "CHANGES.md"
        self.changes.write_text(f"## {version}\n- initial\n", "utf-8")

    def test_digest_equals_the_harness_digest(self):
        self.assertEqual(freeze_mod.canonical_digest(LAB_MANIFEST), load_manifest(LAB_MANIFEST).digest)

    def test_freeze_and_verify(self):
        with self.assertRaises(freeze_mod.FreezeError):
            freeze_mod.verify_frozen(self.dir)
        lock = freeze_mod.freeze(self.dir, self.changes)
        self.assertEqual(freeze_mod.verify_frozen(self.dir)["manifest_sha256"], lock["manifest_sha256"])
        scenario = next((self.dir / "scenarios").glob("*.toml"))
        scenario.write_text(scenario.read_text("utf-8") + "\n# edited after the freeze\n", "utf-8")
        with self.assertRaises(freeze_mod.FreezeError):
            freeze_mod.verify_frozen(self.dir)

    def test_freeze_needs_a_changes_entry(self):
        self.changes.write_text("## 9.9.9\n", "utf-8")
        with self.assertRaises(freeze_mod.FreezeError):
            freeze_mod.freeze(self.dir, self.changes)

    def test_lab4_manifest_directory_cannot_be_frozen_without_scenarios(self):
        with self.assertRaises(freeze_mod.FreezeError):
            freeze_mod.canonical_digest(LAB / "manifests")


class ProvenanceTest(unittest.TestCase):

    def git(self, head="c" * 40, dirty=""):
        def runner(argv, **kw):
            return SimpleNamespace(returncode=0, stdout=head if "rev-parse" in argv else dirty)
        return runner

    def test_checks_are_explicit_and_fail_closed(self):
        unpinned = (lock_mod.LockedImage("python", "python:3.15.2-slim", lock_mod.UNPINNED, "base"),)
        p = provenance.collect(REPO_ROOT, "c" * 40, unpinned, {}, {}, None, None, git_runner=self.git())
        self.assertEqual(set(p["checks"]), set(protocol.REQUIRED_PROVENANCE_CHECKS))
        self.assertFalse(p["checks"]["base_images_pinned"])
        self.assertFalse(p["checks"]["runtime_pins_match"])
        self.assertTrue(p["checks"]["git_head_is_rc"])
        dirty = provenance.collect(REPO_ROOT, "c" * 40, unpinned, {}, {}, None, None,
                                   git_runner=self.git(dirty=" M x"))
        self.assertFalse(dirty["checks"]["tree_clean"])

    def test_runtime_expectations_come_from_the_repository_pins(self):
        expected = provenance.expected_runtime(REPO_ROOT)
        self.assertEqual(expected["python"], (REPO_ROOT / ".python-version").read_text("utf-8").strip())
        self.assertEqual(set(expected), {"python", "Django", "urllib3", "requests", "dnspython"})
        self.assertTrue(provenance.runtime_matches(expected, dict(expected)))
        self.assertFalse(provenance.runtime_matches(expected, {**expected, "Django": "0"}))


class CrossCheckTest(unittest.TestCase):

    def journal(self):
        b = {"run_id": RUN_ID, "manifest_sha256": DIGEST, "scenario_id": "XX-01", "pass_no": 1, "nonce": "n",
             "issued_utc": T0}
        targets = {"t": {"state_digest": "sha256:1"}}
        return [{"event": "run_started", "run_id": RUN_ID, "manifest_sha256": DIGEST},
                {"event": "evidence", "kind": "before", "binding": b, "payload": {"targets": targets, "honeypot_hits": 0}},
                {"event": "evidence", "kind": "requests", "binding": b, "payload": {"records": [{}, {}]}},
                {"event": "evidence", "kind": "after", "binding": b,
                 "payload": {"targets": targets, "connections": {"80": 2}, "honeypot_hits": 0, "egress_violations": 0}}]

    def report(self):
        state = json.dumps({"t": "sha256:1"}, sort_keys=True)
        return {"run": {"run_id": RUN_ID, "verdict": "PASS", "abort_reason": None},
                "provenance": {"manifest_sha256": DIGEST}, "isolation": {"honeypot_hits": 0, "egress_violations": 0},
                "scenarios": [{"id": "XX-01", "runs": [{"run": 1, "request_counts": {"GET /": 2},
                                                        "connections": {"80": 2},
                                                        "side_effects": {"before": state, "after": state}}]}]}

    def test_consistent_report_passes_and_every_difference_is_invalid(self):
        self.assertEqual(verify.cross_check(self.report(), self.journal()), [])
        mutations = (lambda r: r["scenarios"][0]["runs"][0].update(request_counts={"GET /": 1}),
                     lambda r: r["scenarios"][0]["runs"][0].update(connections={"80": 1}),
                     lambda r: r["isolation"].update(egress_violations=0, honeypot_hits=1),
                     lambda r: r["run"].update(run_id="run-20261213T120000Z-ffffffff"),
                     lambda r: r["scenarios"][0]["runs"].append({"run": 2}),
                     lambda r: r["scenarios"][0].update(runs=[]))
        for mutate in mutations:
            bad = copy.deepcopy(self.report())
            mutate(bad)
            with self.subTest(mutate=mutate):
                problems = verify.cross_check(bad, self.journal())
                self.assertTrue(problems)
                self.assertEqual(verify.final_verdict(bad, problems), "INVALID")


class MailboxTest(unittest.TestCase):

    def test_round_trip_and_missing_answer(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = b"k" * 32
            binding = protocol.new_binding(RUN_ID, DIGEST, "XX-01", 1, T0)
            ev = protocol.seal("before", binding, 1, T0 + 1, {"a": 1}, "controller:x", key)

            def wait(path, timeout):
                request = json.loads((Path(tmp) / path.name.replace("resp", "req")).read_text("utf-8"))
                result = key.hex() if request["op"] == "prepare_run" else protocol.to_json(ev)
                return json.dumps({"seq": request["seq"], "ok": True, "result": result})
            obs = MailboxObservers(tmp, wait=wait)
            self.assertEqual(obs.prepare_run(RUN_ID, DIGEST, {}), key)
            self.assertEqual(obs.before_scenario("XX-01", 1), ev)
            silent = MailboxObservers(tmp, wait=lambda path, timeout: None)
            with self.assertRaises(protocol.EvidenceError):
                silent.before_scenario("XX-01", 1)
            refused = MailboxObservers(tmp, wait=lambda p, t: json.dumps({"seq": 1, "ok": False}))
            with self.assertRaises(protocol.EvidenceError):
                refused.before_scenario("XX-01", 1)


class ControllerImportIsolationTest(unittest.TestCase):

    def test_controller_and_fixtures_never_import_lilith_or_the_lab_scope(self):
        banned = ("Tarama", "ZafiyetTaramasi", "django", "requests", "validation_lab.harness.scope",
                  "validation_lab.harness._lilith", "validation_lab.harness.runner")
        for folder in ("controller", "fixtures", "certgen"):
            for path in (LAB / folder).glob("*.py"):
                tree = ast.parse(path.read_text("utf-8"))
                modules = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
                modules |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
                with self.subTest(path=f"{folder}/{path.name}"):
                    self.assertFalse([m for m in modules if m.startswith(banned)])
        for name in ("protocol.py", "freeze.py"):
            tree = ast.parse((LAB / name).read_text("utf-8"))
            modules = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            modules |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
            self.assertFalse([m for m in modules if m.startswith(("Tarama", "django", "validation_lab"))], name)


# --- 7. report policy and the runner's evidence handling ---

class ReportPolicyTest(unittest.TestCase):

    def test_raw_material_keys_are_rejected(self):
        from validation_lab.tests.test_lab3 import _acceptance, _report
        for key in ("pcap", "raw_pcap", "db_dump", "response_body", "password", "cookie", "authorization",
                    "credentials", "capture_pcap"):
            bad = _report(_acceptance())
            bad["isolation"] = {key: "x"}
            with self.subTest(key), self.assertRaises(ReportError):
                validate_report(bad)

    def test_known_gap_canary_in_an_archived_artifact_quarantines_the_bundle(self):
        from validation_lab.tests.test_lab3 import _acceptance, _report
        canaries = canary_mod.generate_canaries()
        gap = next(c for c in canaries if c.known_gap)
        with tempfile.TemporaryDirectory() as tmp:
            records = {"x": [RequestRecord("headers", "GET", f"/download/{gap.core}/file", 200, 0)]}
            bundle, summary = report_mod.write_bundle(_report(_acceptance()), tmp, records, canaries)
            self.assertTrue(bundle.name.endswith(".QUARANTINED"))
            self.assertEqual(summary["archive_hits"], 1)


class TamperingObservers(FakeObservers):

    def __init__(self, mode, **kwargs):
        super().__init__(**kwargs)
        self.mode = mode

    def _seal(self, kind, binding, payload):
        if self.mode == "stale" and kind == "after":
            self.seq += 1
            return protocol.seal(kind, binding, self.seq, binding.issued_utc - 60, payload, "controller:fake", self.key)
        if self.mode == "replay" and kind == "requests":
            return protocol.seal(kind, binding, 1, binding.issued_utc + 0.001, payload, "controller:fake", self.key)
        if self.mode == "harness-source" and kind == "after":
            self.seq += 1
            return protocol.seal(kind, binding, self.seq, binding.issued_utc + 0.001, payload, "harness", self.key)
        if self.mode == "missing-key" and kind == "after":
            payload = {k: v for k, v in payload.items() if k != "egress_violations"}
        if self.mode == "other-scenario" and kind == "before":
            binding = protocol.new_binding(binding.run_id, binding.manifest_sha256, "ZZ-99", binding.pass_no,
                                           binding.issued_utc)
        if self.mode == "missing" and kind == "after":
            return None
        if self.mode == "wrong-target" and kind == "after":
            payload = {**payload, "targets": {"other": {"state_digest": "x"}}}
        return super()._seal(kind, binding, payload)


class RunnerEvidenceTest(_RunnerBase):

    def test_every_evidence_defect_aborts_invalid(self):
        for mode in ("stale", "replay", "harness-source", "missing-key", "other-scenario", "missing", "wrong-target"):
            with self.subTest(mode):
                self.observers = TamperingObservers(mode)
                with tempfile.TemporaryDirectory() as tmp:
                    self.evidence = Path(tmp)
                    outcome = self.run_lab()
                self.assertEqual(outcome.verdict, "INVALID")
                self.assertIn("evidence", outcome.report["run"]["abort_reason"])
                self.assertProductionRestored()

    def test_lab_side_gate_refusal_fails_ac8_and_unenforced_budget_is_not_measured(self):
        self.observers.gate_refusals = 1
        self.assertEqual(self.acceptance(self.run_lab())["LAB-AC-8"], "FAIL")
        self.observers = FakeObservers()
        self.observers.budget_enforced = False
        with tempfile.TemporaryDirectory() as tmp:
            self.evidence = Path(tmp)
            outcome = self.run_lab()
        self.assertEqual(self.acceptance(outcome)["LAB-AC-8"], "NOT_MEASURED")
        runs = outcome.report["scenarios"][0]["runs"]
        self.assertEqual({r["budget_enforcement"] for r in runs}, {"checked after execution only"})

    def test_unfrozen_or_mismatched_manifest_is_refused_before_any_scan(self):
        for lock in (None, {}, {"manifest_sha256": "0" * 64}):
            with self.subTest(lock=lock), self.assertRaises(LabConfigurationError):
                self.run_lab(freeze_lock=lock)
        self.assertEqual(self.observers.resets, [])

    def test_missing_evidence_key_is_refused(self):
        self.observers.key = b"short"
        with self.assertRaises(LabConfigurationError):
            self.run_lab()


if __name__ == "__main__":
    unittest.main()
