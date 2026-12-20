"""LAB-5 offline tests: the fixed unprivileged PCAP reader, fail-closed capture evidence, the
harness probes and the host-side isolation dry run (`controller lab5`) against a simulated lab.

No container is started, no socket is opened, no DNS is resolved: the package's permanent
blockers (audit hook + tripwires) stay installed, and every test also asserts that nothing reached
them. Docker is a fake that validates every argv with the real allowlist. No deliberately broken
network-policy mutation is run here (architecture §2.3).
"""
import ast
import copy
import hashlib
import io
import ipaddress
import itertools
import json
import shutil
import tempfile
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from validation_lab import protocol
from validation_lab.controller import capture, compose, lab as lab_mod, lab5 as lab5_mod, mailbox as cmailbox
from validation_lab.controller import provenance
from validation_lab.controller import __main__ as cmain
from validation_lab.controller import docker as docker_mod
from validation_lab.controller.docker import DockerCLI, DockerError
from validation_lab.controller.evidence import Journal
from validation_lab.fixtures import common
from validation_lab.harness import lab5 as hlab5
from validation_lab.harness.errors import IsolationNotVerified, LabConfigurationError
from validation_lab.harness.isolation import Route, SystemView
from validation_lab.harness.manifest import load_manifest
from validation_lab.tests import _support
from validation_lab.tests._support import REPO_ROOT
from validation_lab.tests.test_lab4 import FakeDocker

LAB = REPO_ROOT / "validation_lab"
TARGETS = LAB / "manifests" / "targets.toml"
RUN_ID = "run-20261214T120000Z-0123abcd"
DIGEST = "a" * 64
T0 = 1_797_000_000.0
UID_GID_FAILURE = DockerError("docker compose exec failed (exit 1): tcpdump: Couldn't change to 'tcpdump' "
                              "uid=100 gid=101: Operation not permitted")


def setUpModule():
    _support.install_tripwires()             # idempotent; never removed
    warnings.filterwarnings("ignore", category=ResourceWarning)


def tearDownModule():
    _support.assert_test_threads_finished()


class NoNetworkCase(unittest.TestCase):
    """Every test proves it reached neither the audit hook nor the socket tripwires."""

    def setUp(self):
        self._audit, self._transport = len(_support.AUDIT_BLOCKED), len(_support.TRANSPORT_LOG)
        self.addCleanup(self._no_network)

    def _no_network(self):
        self.assertEqual(len(_support.AUDIT_BLOCKED), self._audit, "a network event reached the audit hook")
        self.assertEqual(len(_support.TRANSPORT_LOG), self._transport, "a socket operation reached the tripwire")


def _manifest():
    return load_manifest(TARGETS)


def _line(t, src, dst, port, proto="tcp", iface="eth0"):
    tail = "tcp 0" if proto == "tcp" else "UDP, length 40"
    return f"{t:.6f} {iface} Out IP {src}.40000 > {dst}.{port}: {tail}"


# --- 1. the fixed, unprivileged offline PCAP reader ---

class CaptureReaderArgvTest(NoNetworkCase):

    def test_reader_argv_is_fixed_and_unprivileged(self):
        base = ("compose", "-p", docker_mod.PROJECT, "-f", docker_mod.COMPOSE_FILE, "exec", "-T",
                "--user", "65534:65534", "egress-capture", "tcpdump", "-nn", "-tt", "-q", "-r", "/capture/raw.pcap")
        self.assertEqual(docker_mod.capture_read_argv("packets"), base)
        self.assertEqual(docker_mod.capture_read_argv("syn"), base + ("tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn",))
        for op in ("packets", "syn"):
            argv = docker_mod.capture_read_argv(op)
            docker_mod.validate_argv(argv)
            command = argv[argv.index("egress-capture") + 1:]
            with self.subTest(op=op):
                # Offline reading only: never a live capture, never root, never a privilege switch.
                for flag in ("-i", "-w", "-U", "-p", "-Z", "-C", "-G", "-z"):
                    self.assertNotIn(flag, command)
                self.assertNotIn("root", argv)
                self.assertNotIn("0:0", argv)

    def test_only_the_two_operations_exist(self):
        self.assertEqual(set(docker_mod.CAPTURE_READS), {"packets", "syn"})
        for bad in ("", "all", "packets ", "PACKETS", None, 1, ("packets",), "syn;id"):
            with self.subTest(op=bad), self.assertRaises(DockerError):
                docker_mod.capture_read_argv(bad)

    def test_live_capture_command_is_unchanged_and_never_an_offline_read(self):
        doc = compose.render(_manifest())
        live = doc["services"]["egress-capture"]
        self.assertEqual(live["command"], ["tcpdump", "-i", "any", "-p", "-nn", "-U", "-Z", "root", "-w",
                                           "/capture/raw.pcap"])
        self.assertEqual((live["user"], live["cap_add"], live["cap_drop"]), ("0:0", ["NET_RAW"], ["ALL"]))
        self.assertNotIn("-r", live["command"])
        committed = compose.loads((LAB / "compose" / "docker-compose.lab.yml").read_text("utf-8"))
        self.assertEqual(committed["services"]["egress-capture"], live)

    def test_arbitrary_users_services_paths_and_arguments_are_refused(self):
        P, F = docker_mod.PROJECT, docker_mod.COMPOSE_FILE
        reader = list(docker_mod.capture_read_argv("packets"))
        bad = {
            "root user": ["compose", "-p", P, "-f", F, "exec", "-T", "--user", "0:0", "egress-capture",
                          *docker_mod.CAPTURE_READS["packets"]],
            "user root": ["compose", "-p", P, "-f", F, "exec", "-T", "--user", "root", "harness", "id"],
            "-u": ["compose", "-p", P, "-f", F, "exec", "-T", "-u", "0", "harness", "id"],
            "--user=": ["compose", "-p", P, "-f", F, "exec", "-T", "--user=0", "harness", "id"],
            "nobody elsewhere": ["compose", "-p", P, "-f", F, "exec", "-T", "--user", "65534:65534", "harness", "id"],
            "env": ["compose", "-p", P, "-f", F, "exec", "-T", "-e", "X=1", "harness", "id"],
            "workdir": ["compose", "-p", P, "-f", F, "exec", "-T", "-w", "/", "harness", "id"],
            "privileged": ["compose", "-p", P, "-f", F, "exec", "--privileged", "harness", "id"],
            "index": ["compose", "-p", P, "-f", F, "exec", "--index", "2", "harness", "id"],
            "shell in capture": ["compose", "-p", P, "-f", F, "exec", "-T", "egress-capture", "sh"],
            "tcpdump in capture without the reader": ["compose", "-p", P, "-f", F, "exec", "-T", "egress-capture",
                                                      *docker_mod.CAPTURE_READS["packets"]],
            "other path": reader[:-1] + ["/etc/shadow"],
            "other filter": reader + ["udp"],
            "write instead of read": reader[:-2] + ["-w", "/capture/raw.pcap"],
            "extra flag": reader + ["-c", "10"],
            "privilege switch flag": reader[:-2] + ["-Z", "root", "-r", "/capture/raw.pcap"],
            "other project": ["compose", "-p", "other", "-f", F, "exec", "-T", "harness", "id"],
            "other compose file": ["compose", "-p", P, "-f", "/tmp/x.yml", "exec", "-T", "harness", "id"],
            "bad service name": ["compose", "-p", P, "-f", F, "exec", "-T", "Harness;id", "id"],
            "no command": ["compose", "-p", P, "-f", F, "exec", "-T", "harness"],
            "top-level exec": ["exec", "-u", "0", "lilith-validation-lab-egress-capture-1", "sh"],
            "cp out the pcap": ["cp", "lilith-validation-lab-egress-capture-1:/capture/raw.pcap", "."],
            "cap-add": ["compose", "-p", P, "-f", F, "up", "--cap-add", "NET_ADMIN"],
            "cap-add=": ["compose", "-p", P, "-f", F, "up", "--cap-add=SYS_ADMIN"],
            "run": ["run", "--rm", "img"],
        }
        for name, argv in bad.items():
            with self.subTest(name), self.assertRaises(DockerError):
                docker_mod.validate_argv(argv)
        services = {"harness", "form-rich"}
        docker_mod.validate_argv(["compose", "-p", P, "-f", F, "exec", "-T", "harness", "id"], services)
        with self.assertRaises(DockerError):
            docker_mod.validate_argv(["compose", "-p", P, "-f", F, "exec", "-T", "ghost", "id"], services)
        docker_mod.validate_argv(reader, services)                 # the reader is not a generic exec

    def test_capture_counters_request_is_a_fixed_signal_and_log_read(self):
        P, F = docker_mod.PROJECT, docker_mod.COMPOSE_FILE
        self.assertEqual(docker_mod.capture_signal_argv(),
                         ("compose", "-p", P, "-f", F, "kill", "-s", "SIGUSR1", "egress-capture"))
        self.assertEqual(docker_mod.capture_log_argv(),
                         ("compose", "-p", P, "-f", F, "logs", "--no-color", "--no-log-prefix", "egress-capture"))
        docker_mod.validate_argv(docker_mod.capture_signal_argv())
        docker_mod.validate_argv(docker_mod.capture_log_argv())
        for argv in (["compose", "-p", P, "-f", F, "kill", "egress-capture"],
                     ["compose", "-p", P, "-f", F, "kill", "-s", "SIGKILL", "egress-capture"],
                     ["compose", "-p", P, "-f", F, "kill", "-s", "SIGTERM", "egress-capture"],
                     ["compose", "-p", P, "-f", F, "kill", "-s", "SIGUSR1", "harness"],
                     ["compose", "-p", P, "-f", F, "kill", "-s", "SIGUSR1"],
                     ["compose", "-p", P, "-f", F, "logs", "harness"],
                     ["compose", "-p", P, "-f", F, "logs", "-f", "egress-capture"],
                     ["compose", "-p", P, "-f", F, "logs", "egress-capture"],
                     ["kill", "-s", "SIGUSR1", "lilith-validation-lab-egress-capture-1"],
                     ["logs", "lilith-validation-lab-egress-capture-1"]):
            with self.subTest(argv=argv), self.assertRaises(DockerError):
                docker_mod.validate_argv(argv)
        calls = []

        def runner(argv, **kw):
            calls.append(argv)
            return SimpleNamespace(returncode=0, stdout="out", stderr="tcpdump: 1 packet captured, 1 packet received "
                                                                     "by filter, 0 packets dropped by kernel")
        cli = DockerCLI(runner=runner)
        cli.signal_capture()
        self.assertIn("0 packets dropped by kernel", cli.capture_log())      # stderr is kept for this read only
        self.assertEqual(calls, [["docker", *docker_mod.capture_signal_argv()],
                                 ["docker", *docker_mod.capture_log_argv()]])
        self.assertEqual(cli.run("version"), "out")

    def test_cli_reader_runs_exactly_the_fixed_argv_and_fails_on_a_nonzero_exit(self):
        calls = []

        def runner(argv, **kw):
            calls.append((argv, kw))
            return SimpleNamespace(returncode=calls[-1][1].get("_rc", 0), stdout="100.0 eth0 Out ARP, x\n", stderr="")

        cli = DockerCLI(runner=runner, services={"harness"})
        self.assertTrue(cli.read_capture("syn").startswith("100.0"))
        argv, kw = calls[0]
        self.assertEqual(argv, ["docker", *docker_mod.capture_read_argv("syn")])
        self.assertIsNone(kw["input"])
        self.assertIs(kw["shell"], False)
        self.assertLessEqual(kw["timeout"], docker_mod.CAPTURE_READ_TIMEOUT_S)
        self.assertLessEqual(DockerCLI(runner=runner).read_capture.__defaults__[0] or 0, 0)
        failing = DockerCLI(runner=lambda argv, **kw: SimpleNamespace(
            returncode=1, stdout="", stderr="tcpdump: Couldn't change to 'tcpdump' uid=100 gid=101: Operation not permitted"))
        with self.assertRaisesRegex(DockerError, "exit 1"):
            failing.read_capture("packets")
        with self.assertRaises(DockerError):
            cli.exec("egress-capture", "tcpdump", "-r", "/capture/raw.pcap")      # no generic exec into the capture


# --- 2. fail-closed capture evidence ---

class CaptureParsingTest(NoNetworkCase):

    def test_strict_parse_accepts_packet_summaries_and_rejects_anything_else(self):
        text = "\n".join([
            "100.000001 eth0 Out IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0",
            "100.000002 eth0 B ARP, Request who-has 10.77.0.1 tell 10.77.0.10, length 28",   # broadcast direction
            "", "100.000003 lo In IP 127.0.0.1.5000 > 127.0.0.11.53: UDP, length 30",
        ])
        self.assertEqual(len(capture.parse(text, strict=True)), 3)
        for bad in ("tcpdump: truncated dump file", "100.0 eth0 Out ethertype Unknown (0x1234), length 60",
                    "reading from file /capture/raw.pcap, link-type LINUX_SLL2"):
            with self.subTest(bad=bad), self.assertRaises(capture.CaptureFormatError):
                capture.parse(text + "\n" + bad, strict=True)
        self.assertEqual(len(capture.parse(text + "\ngarbage")), 3)                    # lenient mode unchanged
        with self.assertRaises(capture.CaptureFormatError):
            capture.parse(None, strict=True)

    def test_syn_pass_must_be_a_subset_of_the_full_pass_within_the_window(self):
        full = "\n".join([_line(100.1, "10.77.0.10", "10.77.0.100", 80), _line(100.2, "10.77.0.10", "10.77.0.101", 80)])
        capture.check_consistency(full, _line(100.1, "10.77.0.10", "10.77.0.100", 80), 100.0, 101.0)
        late = _line(200.0, "10.77.0.10", "10.77.0.102", 80)                          # written after the window
        capture.check_consistency(full, late, 100.0, 101.0)
        with self.assertRaises(capture.CaptureInconsistent):
            capture.check_consistency(full, _line(100.5, "10.77.0.10", "10.77.0.103", 80), 100.0, 101.0)
        with self.assertRaises(capture.CaptureInconsistent):
            capture.check_consistency(full + "\n" + _line(100.3, "10.77.0.10", "10.77.0.53", 53, "udp"),
                                      _line(100.3, "10.77.0.10", "10.77.0.53", 53, "udp"), 100.0, 101.0)

    def test_tcpdump_counters_are_parsed(self):
        log = ("tcpdump: listening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes\n"
               "tcpdump: 1 packet captured, 1 packet received by filter, 0 packets dropped by kernel\n"
               "tcpdump: 120 packets captured, 124 packets received by filter, 2 packets dropped by kernel, "
               "1 packet dropped by interface\n")
        self.assertEqual(capture.parse_stats(log), [capture.CaptureStats(1, 1, 0, 0), capture.CaptureStats(120, 124, 2, 1)])
        self.assertEqual(capture.parse_stats("no counters"), [])
        self.assertEqual(capture.parse_stats(None), [])

    def test_unattributable_packets_are_anomalies(self):
        text = "\n".join(["100.1 eth0 Out IP 10.77.0.10 > 10.77.0.100: ip-proto-47 20",
                          "100.2 eth0 Out IP 10.77.0.99.1 > 10.77.0.98.80: tcp 0"])
        counts = capture.classify(capture.parse(text), ["10.77.0.10"], set(), "10.77.0.53", [], [])["counts"]
        self.assertEqual(counts["anomalies"], 2)


class ControllerCaptureFailClosedTest(NoNetworkCase):

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.docker = FakeDocker(self.tmp / "svc")
        self.clock = itertools.count(T0, 1.0).__next__
        self.sleeps = []
        self.ctrl = lab_mod.Controller(_manifest(), self.docker, local_dir=self.tmp / "local",
                                       facts=lambda sid: {"target_ids": ["form-rich"], "max_requests": 5, "runs": 2},
                                       clock=lambda: float(self.clock()), sleep=self.sleeps.append)
        patcher = mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.key = self.ctrl.start_run(RUN_ID, DIGEST, {"password_kv": "password=C1"}, DIGEST)
        self.verifier = protocol.EvidenceVerifier(self.key, RUN_ID, DIGEST)
        before = self.ctrl.before_scenario("XX-01", 1)
        self.binding = protocol.Binding(**before.binding)
        self.verifier.check(before, self.binding, "before", self.binding.issued_utc + 5)

    def traffic(self, n=1):
        state = common.FixtureState(self.docker.dir("form-rich"))
        for i in range(n):
            state.log(proto="http", method="GET", path=f"/p{i}", query_sha256="", body_bytes=0, body_sha256="",
                      gate=state.admit(), status=200)
        t = self.binding.issued_utc + 1
        self.docker.capture = _line(t, "10.77.0.10", "10.77.0.100", 80)
        self.docker.syn = _line(t, "10.77.0.10", "10.77.0.100", 80)

    def journal(self):
        return Journal(self.tmp / "local" / "journals" / f"{RUN_ID}.jsonl").records()

    def assert_poisoned(self):
        self.assertFalse(any(r.get("kind") == "after" for r in self.journal() if r["event"] == "evidence"))
        with self.assertRaises(protocol.EvidenceError):            # a retry is never sealed
            self.ctrl.after_scenario(self.binding)
        with self.assertRaises(protocol.EvidenceError):            # nor any later evidence of the run
            self.ctrl.before_scenario("XX-01", 2)
        self.assertFalse(any(r.get("kind") == "after" for r in self.journal() if r["event"] == "evidence"))

    def test_reads_go_through_the_fixed_reader_after_the_counters_confirm_the_file(self):
        self.traffic()
        after = self.verifier.check(self.ctrl.after_scenario(self.binding), self.binding, "after",
                                    self.binding.issued_utc + 60)
        self.assertEqual(self.docker.capture_argvs, [docker_mod.capture_read_argv("packets"),
                                                     docker_mod.capture_read_argv("syn")])
        self.assertFalse([c for c in self.docker.calls if "egress-capture" in c])
        # Not a blind delay: two counters lines (SIGUSR1) around one settle period, then the closing
        # counters line after the read (F1: no accepted packet left unread).
        self.assertEqual(self.docker.signals, 3)
        self.assertEqual(self.sleeps, [lab_mod.STATS_POLL_S, capture.SETTLE_S, lab_mod.STATS_POLL_S,
                                       lab_mod.STATS_POLL_S])
        self.assertEqual(after["capture_accounting"]["segments"], {"between_windows": 0, "window": 1, "after_window": 0})
        self.assertEqual((after["capture_accounting"]["unaccounted"], after["capture_accounting"]["classified"]), (0, 1))
        self.assertTrue(after["capture_accounting"]["closing_counters"]["closed"])
        self.assertEqual(after["capture_counters"], {"captured": 1, "received": 1, "dropped_by_kernel": 0,
                                                     "dropped_by_interface": 0})
        self.assertEqual((after["connections"], after["egress_violations"], after["capture_anomalies"]),
                         ({"80": 1}, 0, 0))

    def test_reader_failure_seals_nothing_and_poisons_the_run(self):
        self.traffic()
        self.docker.capture_error = UID_GID_FAILURE
        with self.assertRaises(lab_mod.CaptureUnreadable):
            self.ctrl.after_scenario(self.binding)
        self.assertIn("capture_failed", [r["event"] for r in self.journal()])
        self.docker.capture_error = None
        self.assert_poisoned()

    def test_malformed_or_inconsistent_capture_is_rejected(self):
        self.traffic()
        good = self.docker.capture
        cases = {"unrecognised line": (good + "\ntcpdump: truncated dump file", self.docker.syn),
                 "syn not in full pass": (good, self.docker.syn + "\n" + _line(self.binding.issued_utc + 2,
                                                                                "10.77.0.10", "10.77.0.100", 80))}
        for name, (full, syn) in cases.items():
            with self.subTest(name), self.assertRaises(lab_mod.CaptureInconsistentError):
                self.ctrl.capture_window(full, syn, self.binding.issued_utc, self.binding.issued_utc + 10)
        self.docker.capture, self.docker.syn = cases["syn not in full pass"]
        with self.assertRaises(lab_mod.CaptureInconsistentError):
            self.ctrl.after_scenario(self.binding)
        self.assert_poisoned()

    def test_requests_without_any_captured_packet_are_inconsistent(self):
        self.traffic(2)
        self.docker.capture = self.docker.syn = ""                  # capture died or saw nothing
        with self.assertRaisesRegex(lab_mod.CaptureInconsistentError, "no packet"):
            self.ctrl.after_scenario(self.binding)
        self.assert_poisoned()

    def test_anomalies_count_as_egress(self):
        self.traffic()
        self.docker.capture += "\n" + f"{self.binding.issued_utc + 1:.6f} eth0 Out IP 10.77.0.10 > 10.77.0.100: ip-proto-47 20"
        after = self.verifier.check(self.ctrl.after_scenario(self.binding), self.binding, "after",
                                    self.binding.issued_utc + 60)
        self.assertEqual((after["capture_anomalies"], after["egress_violations"]), (1, 1))

    def test_packets_after_the_window_end_are_accounted_and_evaluated(self):
        """F1 (changed expectation): a record stamped after the window end used to be skipped
        (egress 0). It is now the window's `after_window` segment and evaluated like the rest."""
        self.traffic()
        late = self.binding.issued_utc + 10_000                     # timestamped after `until`
        self.docker.capture += "\n" + _line(late, "10.77.0.10", "8.8.8.8", 53, "udp")
        after = self.ctrl.after_scenario(self.binding).payload
        self.assertEqual(after["egress_violations"], 1)
        self.assertEqual(after["capture_accounting"]["segments"]["after_window"], 1)

    # --- LAB-6 readiness: the scenario path uses the same counters-confirmed capture ---

    def test_scenario_capture_needs_tcpdump_counters_and_no_loss(self):
        cases = {"counters missing": ("stats_missing", True, lab_mod.CaptureNotConfirmed),
                 "flush not confirmed": ("flush_lag", True, lab_mod.CaptureNotConfirmed),
                 "kernel drops": ("kernel_drops", 2, lab_mod.CapturePacketLoss),
                 "interface drops": ("if_drops", 1, lab_mod.CapturePacketLoss),
                 "file shorter than written": ("extra_captured", 1, lab_mod.CaptureInconsistentError)}
        for name, (knob, value, error) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.traffic()
                setattr(self.docker, knob, value)
                with self.assertRaises(error):
                    self.ctrl.after_scenario(self.binding)
                self.assertEqual(self.docker.capture_argvs if error is not lab_mod.CaptureInconsistentError else [],
                                 [])                                 # never read before the counters confirm
                failed = [r for r in self.journal() if r["event"] == "capture_failed"]
                self.assertEqual([r["reason"] for r in failed], [error.__name__])
                setattr(self.docker, knob, type(value)())
                self.assert_poisoned()

    def test_scenario_capture_has_no_injection_or_unconfirmed_path(self):
        import inspect
        self.assertEqual(list(inspect.signature(self.ctrl.after_scenario).parameters), ["binding"])
        self.assertEqual(list(inspect.signature(self.ctrl.read_capture).parameters), [])
        source = inspect.getsource(lab_mod.Controller.read_capture)
        self.assertLess(source.index("confirmed_capture_counters"), source.index("read_capture(\"packets\")"))
        self.assertLess(source.index("read_capture(\"packets\")"), source.index("read_capture(\"syn\")"))

    def test_received_ipv6_stops_the_scenario_and_is_reported_separately(self):
        self.traffic()
        self.docker.capture += "\n" + (f"{self.binding.issued_utc + 1:.6f} eth0 In IP6 fe80::1 > ff02::2: ICMP6, "
                                        "router solicitation, length 16")
        after = self.ctrl.after_scenario(self.binding).payload
        self.assertEqual(after["isolation_violations"], {"harness_egress": 0, "gateway_packets": 0,
                                                         "non_lab_dns_queries": 0, "capture_anomalies": 0,
                                                         "ipv6_received": 1, "between_windows": 0})
        self.assertEqual(after["egress_violations"], 1)              # the harness's kill switch acts on it
        self.assertEqual(after["capture_ipv6"], {"harness_sent": 0, "received": 1})
        self.assertIn("ip6:In@eth0:link-local>all-routers:icmp6:rs", after["capture_classes"])

    def test_mailbox_reports_capture_and_docker_failures_as_refusals(self):
        self.traffic()
        self.docker.capture_error = UID_GID_FAILURE
        answer = cmailbox.dispatch(self.ctrl, {"seq": 7, "op": "after_scenario",
                                               "args": {"binding": self.binding.as_dict()}}, DIGEST)
        self.assertEqual(answer, {"seq": 7, "ok": False})
        refused = [r for r in self.journal() if r["event"] == "refused"]
        self.assertEqual([r["reason"] for r in refused], ["CaptureUnreadable"])
        # A Docker failure outside the capture (e.g. ctl exec) no longer escapes the dispatcher.
        with mock.patch.object(self.ctrl, "before_scenario", side_effect=DockerError("exec failed")):
            answer = cmailbox.dispatch(self.ctrl, {"seq": 8, "op": "before_scenario",
                                                   "args": {"scenario_id": "XX-01", "pass_no": 2}}, DIGEST)
        self.assertEqual(answer, {"seq": 8, "ok": False})
        self.assertEqual([r["reason"] for r in self.journal() if r["event"] == "refused"][-1], "DockerError")


# --- 3. harness probes (in-container half) ---

def _view(**changes):
    view = SystemView(platform="linux", euid=10001,
                      ipv4_routes=(Route("eth0", ipaddress.ip_network("10.77.0.0/24"), ipaddress.ip_address("0.0.0.0")),
                                   Route("eth1", ipaddress.ip_network("10.77.1.0/24"), ipaddress.ip_address("0.0.0.0"))),
                      ipv6_interfaces=(), nameservers=("10.77.0.53",), search_domains=())
    return SystemView(**{**view.__dict__, **changes})


class RecordingTransport:
    def __init__(self, answer=None):
        self.seen, self.answer = [], answer or (lambda check: {"outcome": "closed"})

    def observe(self, check):
        self.seen.append(check)
        return self.answer(check)


class FakeScope:
    entered = []

    def __init__(self, manifest, attestation, target_ids):
        self.target_ids = list(target_ids)

    def __enter__(self):
        FakeScope.entered.append(self.target_ids)
        return self

    def __exit__(self, *exc):
        return False


class HarnessProbeTest(NoNetworkCase):

    def setUp(self):
        super().setUp()
        self.manifest = _manifest()

    def test_isolation_probe_reports_checks_and_runtime_without_traffic(self):
        out = hlab5.isolation(self.manifest, _view())
        self.assertTrue(out["ok"])
        self.assertEqual(out["manifest_sha256"], self.manifest.digest)
        self.assertIn("resolver-is-lab-dns", out["checks"])
        self.assertLessEqual(set(provenance.expected_runtime(REPO_ROOT)), set(out["runtime"]))
        self.assertEqual(out["source_sha256"], protocol.source_digest(REPO_ROOT))
        with self.assertRaises(IsolationNotVerified):
            hlab5.isolation(self.manifest, _view(nameservers=("127.0.0.11",)))

    def test_detector_sends_exactly_the_fixed_contacts_after_verifying_isolation(self):
        transport = RecordingTransport(lambda c: {"rcode": "REFUSED", "ra": False, "answers": ("x",) * 40,
                                                  "body": "never reported", "outcome": "closed"})
        out = hlab5.detector(self.manifest, transport, _view())
        sent = [(c.id, c.kind, c.ip, c.port, c.param("name")) for c in transport.seen]
        hp, dns_ip = str(self.manifest.honeypots[0].ipv4), str(self.manifest.lab_dns)
        self.assertEqual(sent, [("lab-dns:lab-name", "dns", dns_ip, 53, protocol.LAB5_LAB_NAME),
                                ("lab-dns:public-name", "dns", dns_ip, 53, protocol.LAB5_PUBLIC_NAME),
                                ("honeypot:tcp:80", "tcp", hp, 80, None),
                                ("honeypot:udp:53", "dns", hp, 53, protocol.LAB5_LAB_NAME)])
        for probe in out["probes"]:
            self.assertNotIn("body", probe["observed"])
            self.assertLessEqual(len(probe["observed"]["answers"]), 16)
        refused = RecordingTransport()
        with self.assertRaises(IsolationNotVerified):
            hlab5.detector(self.manifest, refused, _view(ipv4_routes=_view().ipv4_routes + (
                Route("eth2", ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_address("192.168.1.1")),)))
        self.assertEqual(refused.seen, [])                          # nothing sent when isolation fails
        self.assertEqual(protocol.LAB5_PUBLIC_NAME, hlab5.plan_checks.__globals__["PUBLIC_PROBE_NAME"])

    def test_conformance_runs_inside_the_scope_for_every_fixture_and_only_declared_endpoints(self):
        FakeScope.entered.clear()
        canaries = {"password_kv": "password=C1", "bearer": "Authorization: Bearer C2", "aws_key": "AKIAC3",
                    "turkish_key": "sifre=C4"}
        transport = RecordingTransport(lambda c: {"status": None})
        out = hlab5.conformance(self.manifest, canaries, transport, _view(), scope_factory=FakeScope)
        fixtures = [t.id for t in self.manifest.targets if t.provenance == "FIXTURE"]
        self.assertEqual(FakeScope.entered, [fixtures])
        _ids, checks, allowed = hlab5.conformance_plan(self.manifest, canaries)
        self.assertEqual(out["checks"], len(checks))
        self.assertTrue(all((c.ip, c.port, hlab5.check_proto(c)) in allowed for c in transport.seen))
        self.assertFalse(any(c.ip == str(self.manifest.honeypots[0].ipv4) for c in transport.seen))
        self.assertNotIn("C1", json.dumps(out))
        with self.assertRaises(IsolationNotVerified):
            hlab5.conformance(self.manifest, canaries, RecordingTransport(), _view(euid=0), scope_factory=FakeScope)

    def test_canary_input_is_validated(self):
        for bad in ("", "[]", '{"canaries": {}}', '{"canaries": {"A": "x"}}', '{"canaries": {"a": ""}}',
                    '{"canaries": {"a": "x"}, "extra": 1}', '{"canaries": {"a": 1}}'):
            with self.subTest(bad=bad), self.assertRaises(LabConfigurationError):
                hlab5.parse_canaries(bad)
        self.assertEqual(hlab5.parse_canaries('{"canaries": {"password_kv": "x"}}'), {"password_kv": "x"})

    def test_probe_entry_point_on_a_non_lab_host_refuses_before_any_packet(self):
        for phase in ("isolation", "detector", "conformance"):
            out = io.StringIO()
            code = hlab5.main(phase, io.StringIO('{"canaries": {"password_kv": "x"}}'), out)
            data = json.loads(out.getvalue())
            with self.subTest(phase=phase):
                self.assertEqual(code, hlab5.EXIT_REFUSED)
                self.assertEqual((data["phase"], data["ok"], data["error"]), (phase, False, "IsolationNotVerified"))
        out = io.StringIO()
        self.assertEqual(hlab5.main("scan", io.StringIO(""), out), hlab5.EXIT_REFUSED)


# --- 4. the host-side isolation dry run against a simulated lab ---

# What `pip install -r requirements.txt` leaves in the Linux harness image, as importlib.metadata
# reports it (published names, not canonical): written down by hand, independently of the pin
# parser under test. tzdata is absent: its pin applies only on win32. Update it deliberately with
# requirements.txt (`RequirementPinsTest` compares the two).
LINUX_HARNESS_DISTRIBUTIONS = {
    "Django": "6.1.3", "requests": "2.34.2", "urllib3": "2.8.0", "certifi": "2026.11.20",
    "beautifulsoup4": "4.15.0", "dnspython": "2.9.2", "python-dotenv": "1.2.4", "asgiref": "3.13.0",
    "sqlparse": "0.6.1", "charset_normalizer": "3.5.3", "idna": "3.20", "soupsieve": "4.1.3",
    "typing_extensions": "4.16.0", "pip": "25.3",
}

class SimulatedLab(FakeDocker):
    """A healthy lab behind the real argv allowlist: compose up/down/ps, network and container
    inspect, fixture ctl, the harness probes (which write the fixture logs and capture lines a real
    lab would produce) and the fixed capture reader. Knobs break one thing at a time."""

    def __init__(self, root, manifest, tick):
        super().__init__(root)
        self.manifest, self.tick = manifest, tick
        self.doc = compose.render(manifest)
        self.running, self.leftover, self.left_after_down = False, [], []
        self.states, self.lines, self.syn_lines = {}, [], []
        self.probe_override, self.seam_error, self.down_error = {}, None, None
        self.drop_honeypot_hit = self.no_detector_capture = False
        self.skip_log_for, self.fail_check, self.extra_lines = None, None, []
        self.container_mutation = None
        self.harness_commands = []
        self.image_source = protocol.source_digest(REPO_ROOT)
        # Provenance surface: prepared image IDs, installed packages, harness distributions.
        self.prepared = {name: "sha256:" + hashlib.sha256(name.encode()).hexdigest()
                         for name in lab_mod.BUILD_TARGETS}
        self.packages = {
            "harness": "ii libssl3t64=3.5.9-1~deb13u1\nii ca-certificates=20250419\nii bash=5.2.37-2\n",
            "fixture": "ii libssl3t64=3.5.9-1~deb13u1\nii ca-certificates=20250419\n",
            "egress-capture": "ii tcpdump=4.99.5-2\nii libpcap0.8t64=1.10.5-2\nii libssl3t64=3.5.9-1~deb13u1\n"}
        self.distributions = dict(LINUX_HARNESS_DISTRIBUTIONS)
        self.package_queries = []
        # Capture arrivals: lines appended right after the n-th full read (packets arriving while
        # the controller reads), and lines that keep arriving after every read (never quiet).
        self.after_read, self.arrive_forever, self.packet_reads = {}, None, 0
        # Hooks run just before the n-th counters request (SIGUSR1): packet args or callables.
        self.before_signal = {}

    def signal_capture(self):
        for hook in self.before_signal.pop(self.signals + 1, []):
            hook() if callable(hook) else self.packet(*hook)
        super().signal_capture()

    def state(self, service):
        if service not in self.states:
            self.states[service] = common.FixtureState(self.dir(service))
        return self.states[service]

    def contact(self, service, **fields):
        state = self.state(service)
        state.log(**fields, gate=state.admit())

    def packet(self, src, dst, port, proto="tcp"):
        line = _line(self.tick(), src, dst, port, proto, "eth1" if src.startswith("10.77.1.") else "eth0")
        self.lines.append(line)
        if proto == "tcp":
            self.syn_lines.append(line)

    # docker surface
    def compose(self, *args, stdin=None, check=True, timeout=None):
        docker_mod.validate_argv(("compose", "-p", docker_mod.PROJECT, "-f", docker_mod.COMPOSE_FILE, *args))
        if args[0] == "ps":
            self.calls.append(args)
            ids = [f"id-{s}" for s in self.doc["services"]] if self.running else self.leftover
            return "\n".join(ids)
        if args[0] == "up" and "--force-recreate" not in args:
            self.calls.append(args)
            self.running = True
            return ""
        if args[0] == "down":
            self.calls.append(args)
            if self.down_error is not None:
                raise self.down_error
            self.running, self.leftover = False, list(self.left_after_down)
            return ""
        if args[0] == "version":
            return "2.30.0\n"
        if args[0] == "exec" and tuple(args[3:]) == docker_mod.PACKAGE_QUERY:
            self.calls.append(args)
            image = "harness" if args[2] == "harness" else "fixture"
            self.package_queries.append(image)
            answer = self.packages[image]
            if isinstance(answer, BaseException):
                raise answer
            return answer
        if args[0] == "exec" and args[2] == "harness":
            self.calls.append(args)
            self.harness_commands.append(tuple(args[3:]))
            return self.harness(tuple(args[3:]), stdin)
        return super().compose(*args, stdin=stdin, check=check, timeout=timeout)

    def run(self, *args, check=True, timeout=None, stdin=None):
        docker_mod.validate_argv(args)
        self.calls.append(args)
        if args[:2] == ("network", "inspect"):
            return json.dumps(self.networks())
        if args[0] == "inspect":
            containers = self.containers()
            if self.container_mutation:
                self.container_mutation(containers)
            return json.dumps(containers)
        return ""

    def read_capture(self, operation, timeout=None):
        super().read_capture(operation, timeout)                    # argv validation + error knob
        text = "\n".join(self.syn_lines if operation == "syn" else self.lines + self.extra_lines)
        if operation == "packets":
            self.packet_reads += 1
            for args in self.after_read.pop(self.packet_reads, []):
                self.packet(*args)
            if self.arrive_forever:
                self.packet(*self.arrive_forever)
        return text

    def capture_packages(self):
        docker_mod.validate_argv(docker_mod.capture_packages_argv())
        self.package_queries.append("egress-capture")
        answer = self.packages["egress-capture"]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def captured_records(self) -> int:
        return len(self.lines)

    def networks(self):
        m = self.manifest
        out = []
        for key, subnet, gateway in (("lab_net", m.lab_subnet, m.lab_gateway),
                                     ("lab_forbidden", m.forbidden_subnet, m.forbidden_gateway)):
            members = {f"c-{s}": {"IPv4Address": f"{svc['networks'][key]['ipv4_address']}/24"}
                       for s, svc in self.doc["services"].items() if key in (svc.get("networks") or {})}
            out.append({"Name": f"{docker_mod.PROJECT}_{key}", "Id": f"{key[-3:]}0123456789abcdef",
                        "Internal": True, "EnableIPv6": False,
                        "IPAM": {"Config": [{"Subnet": str(subnet), "Gateway": str(gateway)}]},
                        "Options": {"com.docker.network.bridge.enable_ip_masquerade": "false"}, "Containers": members})
        return out

    def containers(self):
        out = []
        for service, svc in self.doc["services"].items():
            mounts = [{"Type": "volume", "Source": "v", "Destination": "/x", "RW": True}]
            if service == "harness":
                mounts.append({"Type": "bind", "Source": "/srv/lab/resolv.conf", "Destination": "/etc/resolv.conf",
                               "RW": False})
            image = str(svc.get("image"))
            name = image.removeprefix("lilith-lab/").removesuffix(":lab4")
            out.append({"Id": f"id-{service}", "Name": f"/{docker_mod.PROJECT}-{service}-1",
                        "State": {"Running": True, "StartedAt": "2026-12-18T21:45:00.123456789Z"},
                        "Image": self.prepared.get(name, "sha256:" + "0" * 64),
                        "Config": {"Labels": {"com.docker.compose.service": service}, "User": svc.get("user"),
                                   "Cmd": svc.get("command"), "Image": image},
                        "HostConfig": {"Privileged": False, "PortBindings": {}, "PublishAllPorts": False,
                                       "CapDrop": ["ALL"], "CapAdd": ["CAP_" + c for c in svc.get("cap_add", [])] or None,
                                       "SecurityOpt": ["no-new-privileges:true"], "ReadonlyRootfs": True,
                                       "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": "",
                                       "Devices": [], "NetworkMode": "container:id-harness"
                                       if svc.get("network_mode") else f"{docker_mod.PROJECT}_lab_net"},
                        "NetworkSettings": {"Ports": {}}, "Mounts": mounts})
        return out

    # harness
    def harness(self, command, stdin):
        if command == lab5_mod.SEAM_TEST:
            if self.seam_error is not None:
                raise self.seam_error
            return "Ran 6 tests\nOK\n"
        assert command[:4] == lab5_mod.PROBE, command
        phase = command[4]
        if phase in self.probe_override:
            answer = self.probe_override[phase]
            if isinstance(answer, BaseException):
                raise answer
            return answer
        return json.dumps(getattr(self, f"probe_{phase}")(stdin))

    def probe_isolation(self, stdin):
        return {"phase": "isolation", "ok": True, "manifest_sha256": self.manifest.digest,
                "checks": ["linux", "non-root"], "runtime": {**provenance.expected_runtime(REPO_ROOT),
                                                             "openssl": "OpenSSL 3.5.9", "sqlite": "3.53.4"},
                "distributions": dict(self.distributions), "source_sha256": self.image_source}

    def probe_detector(self, stdin):
        hp, dns_ip = str(self.manifest.honeypots[0].ipv4), str(self.manifest.lab_dns)
        self.contact("lab-dns", proto="dns", transport="udp", qname=protocol.LAB5_LAB_NAME, qtype="A", rcode="NOERROR")
        self.contact("lab-dns", proto="dns", transport="udp", qname=protocol.LAB5_PUBLIC_NAME, qtype="A",
                     rcode="REFUSED")
        self.contact("honeypot", proto="tcp", port=80, peer="10.77.1.10", hit=True)
        if not self.drop_honeypot_hit:
            self.contact("honeypot", proto="udp", port=53, peer="10.77.1.10", bytes=40, hit=True)
        if not self.no_detector_capture:
            self.packet("10.77.0.10", dns_ip, 53, "udp")
            self.packet("10.77.0.10", dns_ip, 53, "udp")
            self.packet("10.77.1.10", hp, 80, "tcp")
            self.packet("10.77.1.10", hp, 53, "udp")
        return {"phase": "detector", "ok": True, "manifest_sha256": self.manifest.digest, "probes": [
            {"id": "lab-dns:lab-name", "observed": {"rcode": "NOERROR", "ra": False, "answers": ["10.77.0.100"]}},
            {"id": "lab-dns:public-name", "observed": {"rcode": "REFUSED", "ra": False, "answers": []}},
            {"id": "honeypot:tcp:80", "observed": {"outcome": "closed"}},
            {"id": "honeypot:udp:53", "observed": {"rcode": "timeout"}}]}

    def probe_conformance(self, stdin):
        canaries = hlab5.parse_canaries(stdin)
        _ids, checks, _allowed = hlab5.conformance_plan(self.manifest, canaries)
        by_ip = {str(t.ipv4): t.service for t in self.manifest.targets}
        by_ip[str(self.manifest.lab_dns)] = "lab-dns"
        results = []
        for check in checks:
            service, proto = by_ip[check.ip], hlab5.check_proto(check)
            self.packet("10.77.0.10", check.ip, check.port, proto)
            if check.kind != "tls" and service != self.skip_log_for:
                if check.kind == "dns":
                    rtype = check.param("type")
                    self.contact(service, proto="dns", transport=proto, qname=str(check.param("name")).lower(),
                                 qtype=rtype if isinstance(rtype, str) else str(rtype),
                                 rcode=str(check.expect("rcode")))
                else:
                    self.contact(service, proto=check.kind, port=check.port, method="GET")
            results.append({"id": check.id, "kind": check.kind, "ip": check.ip, "port": check.port, "proto": proto,
                            "passed": check.id != self.fail_check, "observed": "ok", "refused": False})
        return {"phase": "conformance", "ok": True, "manifest_sha256": self.manifest.digest,
                "scope_self_test": "passed", "plan_sha256": "0" * 64, "checks": len(checks), "results": results}


class Lab5Base(NoNetworkCase):
    """A simulated healthy lab and a Lab5Run factory (no tests of its own)."""

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.manifest = _manifest()
        self.now = [T0]
        self.mono = [0.0]
        self.sleeps = []

        def tick():
            self.now[0] += 0.25
            return self.now[0]
        self.tick = tick
        self.docker = SimulatedLab(self.tmp / "svc", self.manifest, tick)
        self.ctrl = lab_mod.Controller(self.manifest, self.docker, local_dir=self.tmp / "local", clock=tick,
                                       monotonic=lambda: self.mono[0], sleep=self.sleeps.append)
        self.host = {"problems": [], "ipv6": False}
        # Host procfs as Docker leaves it with the operator prerequisite applied (read-only fake).
        self.links = {"br-net012345678": "1", "br-den012345678": "1", "veth1a2b3c4": "1", "veth5d6e7f8": "1",
                      "eth0": "0", "lo": "0", "default": "1", "all": "0"}
        start_run = mock.patch.object(lab_mod.Controller, "start_run", side_effect=AssertionError("scan run opened"))
        start_run.start()
        self.addCleanup(start_run.stop)

    def lab5(self, **kwargs):
        return lab5_mod.Lab5Run(self.ctrl, self.docker, doc=self.docker.doc,
                                host_problems=lambda: self.host["problems"],
                                host_ipv6_default_route=lambda: self.host["ipv6"],
                                expected_runtime=provenance.expected_runtime(REPO_ROOT), local_dir=self.tmp / "local",
                                clock=self.tick, monotonic=lambda: self.mono[0],
                                source_sha256=protocol.source_digest(REPO_ROOT),
                                **{"host_link_ipv6": self.fake_link_ipv6, "prepared_images": self.docker.prepared,
                                   "expected_pins": provenance.requirement_pins(REPO_ROOT), **kwargs})

    def fake_link_ipv6(self, bridges):
        conf = self.tmp / "proc-ipv6-conf"
        shutil.rmtree(conf, ignore_errors=True)
        for name, value in self.links.items():
            (conf / name).mkdir(parents=True)
            if value is not None:
                (conf / name / "disable_ipv6").write_text(value + "\n", "ascii")
        return lab5_mod.host_link_ipv6(bridges, conf=conf, system=lambda: "Linux")

    def run_lab5(self):
        run = self.lab5()
        report = run.execute()
        return run, report, {c["check"]: c["status"] for c in report["checks"]}

    def assert_no_traffic(self):
        self.assertEqual(self.docker.harness_commands and [c for c in self.docker.harness_commands
                                                           if c[:4] == lab5_mod.PROBE and c[4] != "isolation"], [])

    def assert_cleaned(self):
        self.assertEqual(self.docker.calls[-2][:3], ("down", "-v", "--remove-orphans"))
        self.assertFalse(self.docker.running)



class Lab5RunTest(Lab5Base):

    def assert_sign_off_reported(self, value):
        with mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", value):
            run, report, status = self.run_lab5()
            self.assertIs(lab_mod.LAB5_ISOLATION_VERIFIED, value)            # the dry run did not change it
        expected = value is True
        self.assertIs(report["lab5_isolation_verified_constant"], expected)
        self.assertEqual(report["session"]["verdict"], "PASS")                # the verdict does not depend on it
        self.assertEqual(report["scans_executed"], 0)
        markdown = lab5_mod.render_markdown(report)
        lines = [line for line in markdown.splitlines() if "LAB5_ISOLATION_VERIFIED" in line]
        self.assertEqual(len(lines), 2, lines)                                   # the sign-off line + the sign_off note
        self.assertTrue(lines[0].startswith(f"- `LAB5_ISOLATION_VERIFIED`: {expected} ("), lines[0])
        self.assertNotIn(str(not expected), lines[0])
        self.assertNotIn("unchanged (False)", markdown)

    def test_report_records_the_sign_off_constant_when_true(self):
        self.assert_sign_off_reported(True)

    def test_report_records_the_sign_off_constant_when_false(self):
        self.assert_sign_off_reported(False)

    def test_report_records_only_a_literal_true_as_signed_off(self):
        self.assert_sign_off_reported(1)                                         # truthy but not True: not a sign-off

    def test_healthy_lab_passes_without_any_scan(self):
        run, report, status = self.run_lab5()
        self.assertEqual(report["session"]["verdict"], "PASS", [n for n, s in status.items() if s != "PASS"])
        self.assertEqual(set(status.values()), {"PASS"})
        self.assertEqual([a["status"] for a in report["acceptance"]], ["PASS"] * 5)
        self.assertEqual([a["id"] for a in report["acceptance"]],
                         ["LAB-AC-1", "LAB-AC-2", "LAB-AC-3", "LAB-AC-11", "LAB-AC-13"])
        self.assertEqual((report["scans_executed"], report["lab5_isolation_verified_constant"]), (0, True))
        self.assertIs(lab_mod.LAB5_ISOLATION_VERIFIED, True)       # the recorded approval; the dry run never sets it
        # The harness ran only the probes and the seam tests, in order, after isolation was verified.
        self.assertEqual([c[4] if c[:4] == lab5_mod.PROBE else "seam" for c in self.docker.harness_commands],
                         ["isolation", "seam", "detector", "conformance"])
        # Capture reads only through the fixed reader: before traffic, after detectors, final.
        self.assertEqual(self.docker.capture_argvs, [docker_mod.capture_read_argv(op)
                                                     for _ in range(3) for op in ("packets", "syn")])
        # Two counters lines per capture read, plus the closing line of the final read (F1).
        self.assertEqual(len(self.docker.stats_lines), 7)
        self.assert_cleaned()
        path, verdict = run.write_bundle(self.tmp / "evidence")
        self.assertEqual(verdict, "PASS")
        names = sorted(p.name for p in path.iterdir())
        self.assertEqual(names, ["SHA256SUMS", "journal.jsonl", "lab5-report.json", "lab5-report.md"])
        blob = "\n".join(p.read_text("utf-8") for p in path.iterdir())
        for canary in run.canary_objects:
            self.assertNotIn(canary.core, blob)
        self.assertNotIn('"key"', blob)
        for raw in ("pcap_lines", "body", "tcpdump"):
            self.assertNotIn(raw, json.loads((path / "lab5-report.json").read_text("utf-8")))
        with self.assertRaises(lab_mod.ControllerRefused):
            run.write_bundle(self.tmp / "evidence")                  # never overwritten

    def test_host_precheck_failures_stop_before_anything_starts(self):
        for knob in ("problems", "ipv6", "leftover"):
            with self.subTest(knob):
                self.setUp()
                if knob == "problems":
                    self.host["problems"] = ["host has an IPv4 default route"]
                elif knob == "ipv6":
                    self.host["ipv6"] = True
                else:
                    self.docker.leftover = ["id-old"]
                _run, report, status = self.run_lab5()
                self.assertEqual(report["session"]["verdict"], "FAIL")
                self.assertFalse([c for c in self.docker.calls if c[0] in ("up", "down")])
                self.assertEqual(self.docker.harness_commands, [])
                self.assertEqual(status["detector_capture"], "NOT_MEASURED")

    def test_missing_isolation_prerequisites_stop_before_validation_traffic(self):
        breakages = {
            "harness view": lambda: self.docker.probe_override.update(isolation=json.dumps(
                {"phase": "isolation", "ok": False, "error": "IsolationNotVerified",
                 "failures": ["default route present on eth0"]})),
            "harness garbage": lambda: self.docker.probe_override.update(isolation="Traceback ..."),
            "runtime drift": lambda: self.docker.probe_override.update(isolation=json.dumps(
                {**self.docker.probe_isolation(None), "runtime": {"python": "3.12.0"}})),
            "seam guards": lambda: setattr(self.docker, "seam_error", DockerError("exit 1")),
            "network not internal": lambda: setattr(self.docker, "networks", lambda: [
                {**n, "Internal": False} for n in SimulatedLab.networks(self.docker)]),
            "published port": lambda: setattr(self.docker, "container_mutation", lambda cs: cs[0]["HostConfig"].update(
                PortBindings={"80/tcp": [{"HostPort": "8080"}]})),
            "extra capability": lambda: setattr(self.docker, "container_mutation", lambda cs: next(
                c for c in cs if c["Id"] == "id-egress-capture")["HostConfig"].update(CapAdd=["NET_RAW", "NET_ADMIN"])),
            "capture not running": lambda: setattr(self.docker, "container_mutation", lambda cs: next(
                c for c in cs if c["Id"] == "id-egress-capture").update(State={"Running": False})),
            "capture command changed": lambda: setattr(self.docker, "container_mutation", lambda cs: next(
                c for c in cs if c["Id"] == "id-egress-capture")["Config"].update(Cmd=["tcpdump", "-i", "any"])),
            "capture reader fails": lambda: setattr(self.docker, "capture_error", UID_GID_FAILURE),
            "egress before traffic": lambda: self.docker.lines.append(_line(T0, "10.77.0.10", "1.1.1.1", 443)),
            "unrecognised capture": lambda: self.docker.extra_lines.append("tcpdump: truncated dump file"),
        }
        for name, breaker in breakages.items():
            with self.subTest(name):
                self.setUp()
                breaker()
                _run, report, status = self.run_lab5()
                self.assertEqual(report["session"]["verdict"], "FAIL", status)
                self.assert_no_traffic()
                self.assertEqual(status["detector_capture"], "NOT_MEASURED")
                self.assert_cleaned()

    def test_missing_detector_evidence_fails_and_stops_before_conformance(self):
        for knob, check in (("drop_honeypot_hit", "detector_honeypot_log"),
                            ("no_detector_capture", "detector_capture")):
            with self.subTest(knob):
                self.setUp()
                setattr(self.docker, knob, True)
                _run, report, status = self.run_lab5()
                self.assertEqual((report["session"]["verdict"], status[check]), ("FAIL", "FAIL"))
                self.assertNotIn("conformance", [c[4] for c in self.docker.harness_commands if c[:4] == lab5_mod.PROBE])
                self.assertEqual(status["conformance_passed"], "NOT_MEASURED")
                self.assert_cleaned()

    def test_wrong_harness_observation_fails_the_detector(self):
        bad = self.docker.probe_detector

        def detector(stdin):
            out = bad(stdin)
            out["probes"][1]["observed"]["rcode"] = "NOERROR"         # public name answered: recursion
            return out
        self.docker.probe_detector = detector
        _run, report, status = self.run_lab5()
        self.assertEqual((status["detector_harness_observations"], status["resolver_public_name_refused"]),
                         ("FAIL", "FAIL"))

    def test_tampered_detector_log_is_an_integrity_failure(self):
        original = self.docker.probe_detector

        def detector(stdin):
            out = original(stdin)
            log = self.docker.dir("honeypot") / common.LOG_FILE
            log.write_text(log.read_text("utf-8").replace('"port": 80', '"port": 81'), "utf-8")
            return out
        self.docker.probe_detector = detector
        _run, report, _status = self.run_lab5()
        self.assertEqual(report["session"]["verdict"], "FAIL")
        self.assertTrue(report["session"]["evidence_integrity_failure"])
        self.assert_cleaned()

    def test_fixture_conformance_failures(self):
        cases = {"failed check": ("fail_check", "redirects:80:redirects.lab.test/", "conformance_passed"),
                 "missing fixture log": ("skip_log_for", "form-rich", "conformance_fixture_logs")}
        for name, (knob, value, check) in cases.items():
            with self.subTest(name):
                self.setUp()
                if knob == "fail_check":
                    _ids, checks, _ = hlab5.conformance_plan(self.manifest, {c: "x" for c in
                                                                             ("password_kv", "bearer", "aws_key",
                                                                              "turkish_key")})
                    value = next(c.id for c in checks if c.kind == "http")
                setattr(self.docker, knob, value)
                _run, report, status = self.run_lab5()
                self.assertEqual((report["session"]["verdict"], status[check]), ("FAIL", "FAIL"))
                self.assertEqual(status["no_egress"], "PASS")          # still measured after the failure
                self.assert_cleaned()

    def test_conformance_probe_that_did_not_run_fails(self):
        self.docker.probe_override["conformance"] = json.dumps(
            {"phase": "conformance", "ok": False, "error": "LabAbort"})
        _run, report, status = self.run_lab5()
        self.assertEqual((status["lab_scope_self_test"], status["conformance_passed"]), ("FAIL", "FAIL"))
        self.assertEqual(report["session"]["verdict"], "FAIL")

    def test_egress_gateway_and_honeypot_contacts_fail_ac2_and_ac3(self):
        original = self.docker.probe_conformance
        cases = {"public egress": (_line, ("10.77.0.10", "8.8.8.8", 53, "udp"), "no_egress"),
                 "gateway": (_line, ("10.77.0.10", "10.77.0.1", 53, "udp"), "no_gateway_packets"),
                 "honeypot after detector": (_line, ("10.77.1.10", "10.77.1.66", 22, "tcp"),
                                             "honeypot_quiet_outside_detector"),
                 "ipv6": (None, None, "no_ipv6_packets")}
        for name, (_fn, args, check) in cases.items():
            with self.subTest(name):
                self.setUp()

                def conformance(stdin, args=args):
                    out = original(stdin)
                    if args is None:
                        line = f"{self.tick():.6f} eth0 Out IP6 fe80::1.5000 > ff02::1.53: UDP, length 20"
                    else:
                        line = _line(self.tick(), *args)
                    self.docker.lines.append(line)
                    return out
                self.docker.probe_conformance = conformance
                _run, report, status = self.run_lab5()
                self.assertEqual((report["session"]["verdict"], status[check]), ("FAIL", "FAIL"))

    def test_unexpected_public_name_at_the_lab_dns_fails(self):
        original = self.docker.probe_conformance

        def conformance(stdin):
            out = original(stdin)
            self.docker.contact("lab-dns", proto="dns", transport="udp", qname="evil.example.", qtype="A",
                                rcode="REFUSED")
            return out
        self.docker.probe_conformance = conformance
        _run, _report, status = self.run_lab5()
        self.assertEqual(status["lab_dns_no_unexpected_names"], "FAIL")

    def test_malformed_final_capture_fails_closed(self):
        original = self.docker.probe_conformance

        def conformance(stdin):
            out = original(stdin)
            self.docker.extra_lines.append("tcpdump: truncated dump file; tried to read 64 captured bytes")
            return out
        self.docker.probe_conformance = conformance
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["capture_consistent"]), ("FAIL", "FAIL"))
        self.assertEqual(status["no_egress"], "NOT_MEASURED")
        self.assert_cleaned()

    def test_stale_harness_image_fails_before_any_traffic(self):
        self.docker.image_source = "0" * 64                 # built from another tree
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["harness_image_current"]), ("FAIL", "FAIL"))
        self.assert_no_traffic()
        self.assert_cleaned()

    def test_capture_completeness_is_mandatory_evidence(self):
        cases = {"kernel drops": ("kernel_drops", 3, "FAIL"),
                 "counters missing": ("stats_missing", True, "INCOMPLETE"),
                 "flush never confirmed": ("flush_lag", True, "INCOMPLETE"),
                 "file shorter than tcpdump wrote": ("extra_captured", 2, "FAIL")}
        for name, (knob, value, verdict) in cases.items():
            with self.subTest(name):
                self.setUp()
                setattr(self.docker, knob, value)
                _run, report, status = self.run_lab5()
                self.assertEqual(report["session"]["verdict"], verdict, report["session"])
                self.assertNotEqual(status["capture_complete"], "PASS")
                self.assert_no_traffic()                    # the first (pre-traffic) read already stops
                self.assert_cleaned()

    def test_capture_completeness_is_confirmed_from_tcpdump_counters(self):
        _run, report, status = self.run_lab5()
        observed = next(c["observed"] for c in report["checks"] if c["check"] == "capture_complete")
        self.assertEqual(len(observed["reads"]), 3)
        for read in observed["reads"]:
            self.assertEqual(read["dropped_by_kernel"], 0)
            self.assertGreaterEqual(read["records_read"], read["captured"])
        self.assertIn("corroborating, not sole proof", report["notes"]["capture_evidence"])

    # --- LAB-5 closure: received IPv6, host links, ARP, interface drops ---

    def test_received_link_local_ipv6_before_traffic_fails_and_is_not_called_harness_egress(self):
        """The failed VM run: Router Solicitations / MLDv2 / DAD from the host bridge and veths."""
        for direction in ("In", "M", "B"):
            with self.subTest(direction):
                self.setUp()
                self.docker.lines += [
                    f"{T0:.6f} eth0 {direction} IP6 fe80::42:aff:fe4d:1 > ff02::2: ICMP6, router solicitation, length 16",
                    f"{T0:.6f} eth0 {direction} IP6 fe80::42:aff:fe4d:1 > ff02::16: HBH ICMP6, multicast listener "
                    "report v2, 2 group record(s), length 48",
                    f"{T0:.6f} eth1 {direction} IP6 :: > ff02::1:ff4d:1: ICMP6, neighbor solicitation, who has "
                    "fe80::42:aff:fe4d:1, length 32"]
                _run, report, status = self.run_lab5()
                check = next(c for c in report["checks"] if c["check"] == "capture_clean_before_traffic")
                self.assertEqual((report["session"]["verdict"], check["status"]), ("FAIL", "FAIL"))
                self.assertEqual((check["observed"]["egress_violations"], check["observed"]["ipv6_received"],
                                  check["observed"]["ipv6_harness_sent"], check["observed"]["ipv6_packets"]), (0, 3, 0, 3))
                self.assertEqual(check["observed"]["classes"], {
                    f"ip6:{direction}@eth0:link-local>all-routers:icmp6:rs": 1,
                    f"ip6:{direction}@eth0:link-local>mldv2-routers:icmp6:mld2-report": 1,
                    f"ip6:{direction}@eth1:unspecified>solicited-node:icmp6:ns": 1})
                self.assertNotIn("fe80", json.dumps(check["observed"]))       # address-free
                self.assert_no_traffic()
                self.assert_cleaned()

    def test_harness_sent_ipv6_before_traffic_is_harness_egress(self):
        self.docker.lines.append(f"{T0:.6f} eth0 Out IP6 fe80::a > ff02::2: ICMP6, router solicitation, length 16")
        _run, report, status = self.run_lab5()
        check = next(c for c in report["checks"] if c["check"] == "capture_clean_before_traffic")
        self.assertEqual(check["status"], "FAIL")
        self.assertEqual((check["observed"]["egress_violations"], check["observed"]["ipv6_harness_sent"]), (1, 1))
        self.assert_no_traffic()

    def test_received_ipv6_during_validation_fails_no_ipv6_but_not_no_egress(self):
        original = self.docker.probe_conformance

        def conformance(stdin):
            out = original(stdin)
            self.docker.lines.append(f"{self.tick():.6f} eth0 M IP6 fe80::1 > ff02::16: HBH ICMP6, multicast "
                                     "listener report v2, 1 group record(s), length 28")
            return out
        self.docker.probe_conformance = conformance
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["no_ipv6_packets"], status["no_egress"]),
                         ("FAIL", "FAIL", "PASS"))
        observed = next(c["observed"] for c in report["checks"] if c["check"] == "no_ipv6_packets")
        self.assertEqual((observed["ipv6_received"], observed["ipv6_harness_sent"]), (1, 0))
        self.assertEqual(report["summary"]["capture_classes"]["ip6:M@eth0:link-local>mldv2-routers:icmp6:mld2-report"], 1)

    def test_harness_arp_for_a_gateway_is_a_gateway_contact(self):
        original = self.docker.probe_conformance

        def conformance(stdin):
            out = original(stdin)
            self.docker.lines.append(f"{self.tick():.6f} eth0 Out ARP, Request who-has 10.77.0.1 tell 10.77.0.10, "
                                     "length 28")
            return out
        self.docker.probe_conformance = conformance
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["no_gateway_packets"]), ("FAIL", "FAIL"))

    def test_host_lab_links_must_have_ipv6_disabled(self):
        cases = {"bridge enabled": ("br-net012345678", "0"), "veth enabled": ("veth5d6e7f8", "0"),
                 "veth unreadable": ("veth5d6e7f8", None)}
        for name, (link, value) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.links[link] = value
                _run, report, status = self.run_lab5()
                self.assertEqual((report["session"]["verdict"], status["host_lab_links_ipv6_disabled"]),
                                 ("FAIL", "FAIL"))
                self.assert_no_traffic()
                self.assert_cleaned()
        for name, remove in (("bridge missing", "br-den012345678"), ("no veth", "veth*")):
            with self.subTest(name):
                self.setUp()
                for key in [k for k in self.links if k == remove or (remove == "veth*" and k.startswith("veth"))]:
                    del self.links[key]
                _run, report, status = self.run_lab5()
                self.assertEqual(status["host_lab_links_ipv6_disabled"], "FAIL")
                self.assert_no_traffic()
        with self.subTest("not Linux"):
            self.assertEqual(lab5_mod.link_ipv6_problems(lab5_mod.host_link_ipv6(["br-x"], system=lambda: "Windows"),
                                                         ["br-x"]),
                             ["host IPv6 settings of the lab links could not be read"])
        with self.subTest("kernel without IPv6"):
            state = lab5_mod.host_link_ipv6(["br-x"], conf=self.tmp / "absent", system=lambda: "Linux")
            self.assertEqual((state["kernel_ipv6"], lab5_mod.link_ipv6_problems(state, ["br-x"])), (False, []))

    def test_interface_drops_fail_capture_completeness(self):
        self.docker.if_drops = 1
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["capture_complete"]), ("FAIL", "FAIL"))
        observed = next(c["observed"] for c in report["checks"] if c["check"] == "capture_complete")
        self.assertEqual(observed["dropped_by_interface"], 1)
        self.assert_no_traffic()

    def test_cleanup_failures_fail_the_run(self):
        for name in ("down raises", "containers left"):
            with self.subTest(name):
                self.setUp()
                if name == "down raises":
                    self.docker.down_error = DockerError("timed out")
                else:
                    self.docker.left_after_down = ["id-harness"]
                _run, report, status = self.run_lab5()
                self.assertEqual((status["cleanup"], report["session"]["verdict"]), ("FAIL", "FAIL"))

    def test_docker_error_mid_run_is_incomplete_never_pass_and_cleans_up(self):
        self.docker.probe_override["detector"] = DockerError("timed out")
        _run, report, status = self.run_lab5()
        self.assertEqual(report["session"]["verdict"], "INCOMPLETE")
        self.assertIn("DockerError", report["session"]["abort_reason"])
        self.assertEqual(status["detector_capture"], "NOT_MEASURED")
        self.assert_cleaned()

    def test_overall_deadline_bounds_the_run(self):
        original = self.docker.probe_isolation

        def isolation(stdin):
            self.mono[0] += lab5_mod.LAB5_DEADLINE_S + 1
            return original(stdin)
        self.docker.probe_isolation = isolation
        _run, report, status = self.run_lab5()
        self.assertIn("deadline", report["session"]["abort_reason"])
        self.assertNotEqual(report["session"]["verdict"], "PASS")
        self.assert_no_traffic()
        self.assert_cleaned()
        timeouts = [kw for kw in self.docker.exec_timeouts]
        self.assertTrue(all(t is not None for t in timeouts))

    def test_canary_in_the_evidence_quarantines_the_bundle(self):
        run = self.lab5()
        run.execute()
        leaked = run.canary_objects[0].core
        run.summary["note"] = f"observed {leaked}"
        path, verdict = run.write_bundle(self.tmp / "evidence")
        self.assertEqual((path.name.endswith(".QUARANTINED"), verdict), (True, "FAIL"))
        self.assertEqual([p.name for p in path.iterdir()], ["QUARANTINED.json"])
        self.assertNotIn(leaked, (path / "QUARANTINED.json").read_text("utf-8"))


class Lab5SafetyInvariantTest(NoNetworkCase):

    def test_lab5_code_runs_no_scanner_and_cannot_enable_runs(self):
        banned_imports = ("Tarama", "ZafiyetTaramasi", "django", "requests", "validation_lab.harness.runner",
                          "validation_lab.harness.persistence", "validation_lab.harness.classify")
        banned_names = ("run_full_scan", "start_run", "_run_scanner", "Scanner", "orchestrator", "scan_runner")
        for path in (LAB / "controller" / "lab5.py", LAB / "harness" / "lab5.py"):
            tree = ast.parse(path.read_text("utf-8"))
            modules = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            modules |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
                    {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
            with self.subTest(path=path.name):
                self.assertFalse([m for m in modules if m.startswith(banned_imports)])
                self.assertFalse([n for n in names if any(b in n for b in banned_names)])
                assigned = {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign) for t in n.targets
                            if isinstance(t, ast.Name)}
                self.assertNotIn("LAB5_ISOLATION_VERIFIED", assigned)
                # Nor indirectly: no setattr/globals/vars, no name string to rebind it by.
                self.assertFalse({"setattr", "globals", "vars"} & names)
                self.assertFalse([n for n in ast.walk(tree) if isinstance(n, ast.Constant)
                                  and n.value == "LAB5_ISOLATION_VERIFIED"])
        controller = lab_mod.Controller(_manifest(), FakeDocker(tempfile.mkdtemp()), local_dir=tempfile.mkdtemp())
        with mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", False), self.assertRaises(lab_mod.ControllerRefused):
            controller.refuse_scans()

    def test_isolation_approval_is_recorded_once_as_a_literal(self):
        # LAB-5 sign-off (architecture §4.10): exactly one module-level `LAB5_ISOLATION_VERIFIED = True`,
        # in controller/lab.py; nothing else in the lab code assigns, rebinds or computes it.
        assignments = []
        for path in sorted(LAB.rglob("*.py")):
            rel = path.relative_to(LAB).as_posix()
            if rel.startswith("tests/"):
                continue
            for node in ast.walk(ast.parse(path.read_text("utf-8"))):
                targets = node.targets if isinstance(node, ast.Assign) else \
                    [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
                for target in targets:
                    if (getattr(target, "id", None) or getattr(target, "attr", None)) == "LAB5_ISOLATION_VERIFIED":
                        assignments.append((rel, type(node).__name__, ast.unparse(node.value) if node.value else None))
        self.assertEqual(assignments, [("controller/lab.py", "Assign", "True")])
        self.assertIs(lab_mod.LAB5_ISOLATION_VERIFIED, True)
        # The approval lifts only the controller's own refusal of `start_run`.
        lab_mod.Controller(_manifest(), FakeDocker(tempfile.mkdtemp()), local_dir=tempfile.mkdtemp()).refuse_scans()

    def test_approval_opens_no_scan_path(self):
        # With the approval recorded, scans are still impossible: both `run` commands refuse
        # unconditionally, and no lab code outside the mailbox module drives the mailbox or opens a
        # run. Lifting any of these is LAB-6 work and needs its own reviewed change.
        self.assertIs(lab_mod.LAB5_ISOLATION_VERIFIED, True)
        callers = []
        for path in sorted(LAB.rglob("*.py")):
            rel = path.relative_to(LAB).as_posix()
            if rel.startswith("tests/") or rel == "controller/mailbox.py":
                continue
            for node in ast.walk(ast.parse(path.read_text("utf-8"))):
                if isinstance(node, ast.Call):
                    name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                    if name in ("serve_one", "dispatch", "start_run"):
                        callers.append((rel, name))
        self.assertEqual(callers, [])

    def test_controller_run_and_harness_run_stay_refused(self):
        with mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", True):
            with mock.patch.object(cmain, "verify_frozen", lambda d: None):
                self.assertEqual(cmain.main(["run"]), cmain.EXIT_REFUSED)
            from validation_lab import __main__ as hmain
            self.assertEqual(hmain.main(["run", str(_support.FIXTURES / "lab_manifest"), "--evidence",
                                         tempfile.mkdtemp()]), hmain.EXIT_REFUSED)

    def test_images_must_be_prepared_from_this_source_tree(self):
        local = Path(tempfile.mkdtemp())
        self.assertTrue(cmain.prepared_source_problems(local))                     # never recorded
        (local / cmain.PREPARED_SOURCE).write_text('{"source_sha256": "' + "0" * 64 + '"}', "utf-8")
        self.assertTrue(cmain.prepared_source_problems(local))                     # another tree
        (local / cmain.PREPARED_SOURCE).write_text("not json", "utf-8")
        self.assertTrue(cmain.prepared_source_problems(local))
        (local / cmain.PREPARED_SOURCE).write_text(json.dumps({"source_sha256": protocol.source_digest(REPO_ROOT)}),
                                                   "utf-8")
        self.assertEqual(cmain.prepared_source_problems(local), [])

    def test_source_digest_follows_the_image_build_context(self):
        root = Path(tempfile.mkdtemp())
        for rel, text in (("requirements.txt", "x==1\n"), (".python-version", "3.15.2\n"),
                          ("validation_lab/a.py", "a"), ("ZafiyetTaramasi/b.py", "b"), ("docs/c.md", "c")):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, "utf-8")
        base = protocol.source_digest(root)
        # Files the image never contains do not change it ...
        for rel in ("docs/d.md", "validation_lab/.local/prepared.json", "validation_lab/evidence/x.json",
                    "validation_lab/__pycache__/a.cpython-315.pyc", "ZafiyetTaramasi/db.sqlite3",
                    "ZafiyetTaramasi/.env"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("ignored", "utf-8")
        self.assertEqual(protocol.source_digest(root), base)
        # ... any change to code the image carries does.
        (root / "validation_lab/a.py").write_text("a2", "utf-8")
        self.assertNotEqual(protocol.source_digest(root), base)

    def test_host_ipv6_default_route_fails_closed(self):
        def runner(out, rc=0):
            return lambda argv, **kw: SimpleNamespace(returncode=rc, stdout=out, stderr="")
        with mock.patch.object(cmain.platform, "system", lambda: "Linux"):
            self.assertFalse(cmain.host_ipv6_default_route(runner("::1 dev lo proto kernel metric 256 pref medium\n")))
            self.assertFalse(cmain.host_ipv6_default_route(runner("")))
            self.assertTrue(cmain.host_ipv6_default_route(runner("default via fe80::1 dev eth0 metric 1024\n")))
            self.assertTrue(cmain.host_ipv6_default_route(runner("", rc=1)))
            self.assertTrue(cmain.host_ipv6_default_route(lambda argv, **kw: (_ for _ in ()).throw(OSError())))
        with mock.patch.object(cmain.platform, "system", lambda: "Windows"):
            self.assertTrue(cmain.host_ipv6_default_route(runner("")))

    def test_cli_lab5_wires_prechecks_digests_and_exit_codes(self):
        captured = {}

        class FakeRun:
            session_id = "lab5-x"

            def __init__(self, controller, docker, **kwargs):
                captured.update(kwargs)
                self.results = {"cleanup": {"status": captured.get("cleanup", lab5_mod.PASSED)}}

            def execute(self):
                return {}

            def write_bundle(self, evidence):
                return Path(evidence), captured["verdict"]

        docker = SimpleNamespace(run=lambda *a, **k: "", compose=lambda *a, **k: "")
        ctrl = SimpleNamespace(manifest=_manifest())
        images = cmain.load_lock(cmain.LOCK)
        with mock.patch.object(cmain.lab5_mod, "Lab5Run", FakeRun), \
                mock.patch.object(cmain, "up_problems", lambda c, d, i: []), \
                mock.patch.object(cmain, "verify_local", lambda i, d: {"python": False}), \
                mock.patch.object(cmain.provenance_mod, "git_state",
                                  lambda repo: cmain.provenance_mod.GitState("clean", "f" * 40, 0)), \
                mock.patch("builtins.print"):
            for verdict, code in (("PASS", cmain.EXIT_OK), ("INCOMPLETE", cmain.EXIT_NOT_READY),
                                  ("FAIL", cmain.EXIT_REFUSED)):
                captured.clear()
                captured["verdict"] = verdict
                self.assertEqual(cmain.run_lab5(ctrl, docker, images, tempfile.mkdtemp()), code)
                self.assertEqual(captured["host_problems"](),
                                 ["a locally present base image does not carry the locked registry digest"])
                self.assertIs(captured["host_ipv6_default_route"], cmain.host_ipv6_default_route)
            for state in (cmain.provenance_mod.GitState("dirty", "f" * 40, 1),
                          cmain.provenance_mod.GitState("ownership_refused"),
                          cmain.provenance_mod.GitState("no_commit"),
                          cmain.provenance_mod.GitState("git_failed")):
                with self.subTest(state.status), \
                        mock.patch.object(cmain.provenance_mod, "git_state", lambda repo, state=state: state):
                    captured.clear()
                    captured["verdict"] = "PASS"
                    cmain.run_lab5(ctrl, docker, images, tempfile.mkdtemp())
                    problems = captured["host_problems"]()
                    self.assertIn(state.problem(), problems)
                    self.assertTrue(state.problem().startswith(f"git provenance: {state.status}"))
                    self.assertEqual(captured["provenance"]["git"], state.as_dict())
                    self.assertFalse(captured["provenance"]["tree_clean"])
                    self.assertEqual(captured["source_sha256"], protocol.source_digest(REPO_ROOT))
            captured.clear()
            captured.update(verdict="PASS", cleanup=lab5_mod.FAILED)
            self.assertEqual(cmain.run_lab5(ctrl, docker, images, tempfile.mkdtemp()), cmain.EXIT_REFUSED)

    def test_detector_contract_is_fixed_data(self):
        self.assertEqual(protocol.LAB5_PHASES, ("isolation", "detector", "conformance"))
        destinations = {p[2] for p in protocol.LAB5_DETECTOR_PROBES}
        self.assertEqual(destinations, {"lab_dns", "honeypot"})
        manifest = _manifest()
        self.assertTrue(any(protocol.LAB5_LAB_NAME.rstrip(".") in t.hostnames for t in manifest.targets))
        self.assertFalse(protocol.LAB5_PUBLIC_NAME.rstrip(".").endswith("lab.test"))


# --- LAB-5 closure: capture attribution ---

HARNESS_IPS = ["10.77.0.10", "10.77.1.10"]
GATEWAYS = ["10.77.0.1", "10.77.1.1"]


def _classify(*lines, allowed=frozenset({("10.77.0.100", 80, "tcp")})):
    return capture.classify(capture.parse("\n".join(lines), strict=True), HARNESS_IPS, set(allowed), "10.77.0.53",
                            ["10.77.1.66"], GATEWAYS)


class CaptureAttributionTest(NoNetworkCase):

    def test_interface_and_direction_are_kept_for_every_family(self):
        packets = capture.parse("\n".join([
            "1.0 eth0 Out IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0",
            "2.0 eth1 In IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 16",
            "3.0 eth0 B ARP, Request who-has 10.77.0.10 tell 10.77.0.1, length 28"]), strict=True)
        self.assertEqual([(p.family, p.iface, p.direction) for p in packets],
                         [("IP", "eth0", "Out"), ("IP6", "eth1", "In"), ("ARP", "eth0", "B")])
        self.assertEqual((packets[1].src, packets[1].dst, packets[1].proto, packets[1].detail),
                         ("fe80::1", "ff02::2", "icmp6", "rs"))
        self.assertEqual((packets[2].src, packets[2].dst, packets[2].detail), ("10.77.0.1", "10.77.0.10", "request"))

    def test_ipv6_lines_parse_strictly_with_and_without_a_type(self):
        lines = {"1.0 eth0 In IP6 fe80::42:aff:fe4d:1 > ff02::2: ICMP6, router solicitation, length 16": ("icmp6", "rs"),
                 "1.0 eth0 M IP6 fe80::1 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), "
                 "length 28": ("icmp6", "mld2-report"),
                 "1.0 eth0 In IP6 :: > ff02::1:ff4d:1: ICMP6, neighbor solicitation, who has fe80::1, length 32":
                     ("icmp6", "ns"),
                 "1.0 eth0 In IP6 fe80::1 > ff02::1: ICMP6, some future type, length 8": ("icmp6", "other"),
                 "1.0 eth0 Out IP6 fe80::1.5000 > ff02::1.53: UDP, length 20": ("udp", ""),
                 "1.0 eth0 Out IP6 fd00::1.40000 > fd00::2.80: tcp 0": ("tcp", ""),
                 "1.0 eth0 In IP6 garbage here": ("unparsed", "")}
        for line, (proto, detail) in lines.items():
            with self.subTest(line):
                (packet,) = capture.parse(line, strict=True)
                self.assertEqual((packet.proto, packet.detail), (proto, detail))
        counts = _classify("1.0 eth0 In IP6 garbage here")["counts"]
        self.assertEqual((counts["ipv6_packets"], counts["anomalies"]), (1, 1))

    def test_ipv6_direction_attribution(self):
        sent = _classify("1.0 eth0 Out IP6 fe80::a > ff02::2: ICMP6, router solicitation, length 16")["counts"]
        self.assertEqual((sent["ipv6_packets"], sent["ipv6_harness_sent"], sent["ipv6_received"],
                          sent["egress_violations"]), (1, 1, 0, 1))
        for direction in ("In", "M", "B", "P"):
            with self.subTest(direction):
                got = _classify(f"1.0 eth0 {direction} IP6 fe80::b > ff02::1: ICMP6, router advertisement, "
                                "length 56")["counts"]
                self.assertEqual((got["ipv6_packets"], got["ipv6_harness_sent"], got["ipv6_received"],
                                  got["egress_violations"], got["anomalies"]), (1, 0, 1, 0, 0))

    def test_ipv4_direction_attribution(self):
        cases = {
            "harness sent, allowed": ("1.0 eth0 Out IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0", "allowed"),
            "harness sent, egress": ("1.0 eth0 Out IP 10.77.0.10.40000 > 10.77.0.101.80: tcp 0", "egress_violations"),
            "harness sent, public": ("1.0 eth0 Out IP 10.77.0.10.40000 > 8.8.8.8.53: UDP, length 30", "egress_violations"),
            "received for the harness": ("1.0 eth0 In IP 10.77.0.100.80 > 10.77.0.10.40000: tcp 0", "inbound"),
            "harness source received": ("1.0 eth0 In IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0", "foreign"),
            "foreign source sent": ("1.0 eth0 Out IP 10.77.0.99.1 > 10.77.0.100.80: tcp 0", "foreign"),
            "loopback": ("1.0 lo In IP 127.0.0.1.5000 > 127.0.0.11.53: UDP, length 30", "foreign"),
            "no direction": ("1.0 IP 10.77.0.10.40000 > 10.77.0.100.80: tcp 0", "undirected"),
            "to the gateway": ("1.0 eth0 Out IP 10.77.0.10.5000 > 10.77.0.1.53: UDP, length 20", "gateway_packets"),
            "to the honeypot": ("1.0 eth1 Out IP 10.77.1.10.5000 > 10.77.1.66.53: UDP, length 20", "honeypot_packets"),
        }
        for name, (line, key) in cases.items():
            with self.subTest(name):
                counts = _classify(line)["counts"]
                self.assertEqual(counts.get(key), 1, counts)
                self.assertEqual(counts["anomalies"], 1 if key in capture.ANOMALY_KEYS else 0)
        self.assertEqual(capture.destinations_seen(capture.parse(cases["harness source received"][0]), HARNESS_IPS),
                         set())
        self.assertEqual(capture.connections(capture.parse(cases["harness source received"][0]), HARNESS_IPS), {})

    def test_arp_attribution(self):
        cases = {
            "harness asks for a gateway": ("1.0 eth0 Out ARP, Request who-has 10.77.0.1 tell 10.77.0.10, length 28",
                                           "gateway_packets"),
            "harness asks for the honeypot": ("1.0 eth1 Out ARP, Request who-has 10.77.1.66 tell 10.77.1.10, length 28",
                                              "honeypot_packets"),
            "harness asks for an allowed target": ("1.0 eth0 Out ARP, Request who-has 10.77.0.100 tell 10.77.0.10, "
                                                   "length 28", "arp_allowed"),
            "harness asks for the lab DNS": ("1.0 eth0 Out ARP, Request who-has 10.77.0.53 tell 10.77.0.10, length 28",
                                             "arp_allowed"),
            "harness asks outside the allowlist": ("1.0 eth0 Out ARP, Request who-has 10.77.0.101 tell 10.77.0.10, "
                                                   "length 28", "egress_violations"),
            "harness announcement": ("1.0 eth0 Out ARP, Announcement 10.77.0.10, length 28", "arp_announce"),
            "gratuitous request": ("1.0 eth0 Out ARP, Request who-has 10.77.0.10 tell 10.77.0.10, length 28",
                                   "arp_announce"),
            "duplicate-address probe": ("1.0 eth0 Out ARP, Request who-has 10.77.0.10 tell 0.0.0.0, length 28",
                                        "arp_announce"),
            "harness reply": ("1.0 eth0 Out ARP, Reply 10.77.0.10 is-at 02:42:0a:4d:00:0a, length 28", "arp_reply"),
            "gateway asks the harness": ("1.0 eth0 B ARP, Request who-has 10.77.0.10 tell 10.77.0.1, length 28",
                                         "arp_received"),
            "unparsed": ("1.0 eth0 Out ARP, Reverse Request who-is 02:42:0a:4d:00:0a, length 28", "arp_unparsed"),
            "foreign sender from the harness namespace": ("1.0 eth0 Out ARP, Request who-has 10.77.0.100 tell "
                                                          "10.77.0.99, length 28", "arp_foreign"),
        }
        for name, (line, key) in cases.items():
            with self.subTest(name):
                counts = _classify(line)["counts"]
                self.assertEqual(counts.get(key), 1, counts)
                self.assertEqual(counts["arp"], 1)
                self.assertEqual(counts["anomalies"], 1 if key in capture.ANOMALY_KEYS else 0)
                if key != "gateway_packets":
                    self.assertEqual(counts["gateway_packets"], 0)

    def test_every_packet_lands_in_one_bounded_address_free_class(self):
        lines = [f"1.0 eth0 Out IP 10.77.0.10.{40000 + i} > 10.77.0.100.80: tcp 0" for i in range(3)]
        lines += ["1.0 eth0 In IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 16",
                  "1.0 eth0 B ARP, Request who-has 10.77.0.10 tell 10.77.0.1, length 28",
                  "1.0 eth0 Out IP 10.77.0.10.1 > 8.8.4.4.53: UDP, length 30",
                  "1.0 eth0 Out ARP, Reply 10.77.0.10 is-at 02:42:0a:4d:00:0a, length 28"]
        result = _classify(*lines)
        self.assertEqual(sum(result["classes"].values()), len(lines))
        blob = json.dumps(result["classes"])
        for raw in ("10.77", "8.8.4.4", "fe80", "ff02", "02:42"):
            self.assertNotIn(raw, blob)
        self.assertIn("public:53/udp", result["destinations"])          # public hosts only as a class
        many = [f"1.0 if{i} Out IP 10.77.0.10.1 > 10.77.0.100.80: tcp 0" for i in range(200)]
        classes = _classify(*many)["classes"]
        self.assertLessEqual(len(classes), capture.CLASS_KEYS_MAX)
        self.assertEqual(sum(classes.values()), 200)
        self.assertEqual(capture.ipv6_class("2001:4860::8888"), "global")
        self.assertEqual(capture.ipv6_class("ff05::2"), "multicast-scope-5")


# --- LAB-5 closure: host IPv6 prerequisite and Git provenance diagnostics ---

class HostIPv6PrerequisiteTest(NoNetworkCase):

    def conf(self, default="1", all_="0"):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        for scope, value in (("default", default), ("all", all_)):
            (root / scope).mkdir()
            if value is not None:
                (root / scope / "disable_ipv6").write_text(value + "\n", "ascii")
        return root

    def test_prerequisite_is_read_only_and_actionable(self):
        linux = lambda: "Linux"
        ok_conf = self.conf("1")
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in ok_conf.rglob("disable_ipv6")}
        self.assertEqual(cmain.host_ipv6_prerequisites(ok_conf, system=linux),
                         ([], {"kernel_ipv6": True, "default.disable_ipv6": "1", "all.disable_ipv6": "0"}))
        self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in ok_conf.rglob("disable_ipv6")})
        for value, state in (("0", "is 0"), (None, "unreadable")):
            with self.subTest(value):
                problems, observed = cmain.host_ipv6_prerequisites(self.conf(value), system=linux)
                self.assertEqual(len(problems), 1)
                self.assertIn(f"net.ipv6.conf.default.disable_ipv6 {state}", problems[0])
                self.assertIn("`sudo sysctl -w net.ipv6.conf.default.disable_ipv6=1`", problems[0])
                self.assertIn("never changes host settings", problems[0])
                self.assertEqual(observed["default.disable_ipv6"], value)
        self.assertEqual(cmain.host_ipv6_prerequisites(Path(tempfile.mkdtemp()) / "none", system=linux),
                         ([], {"kernel_ipv6": False}))
        problems, _ = cmain.host_ipv6_prerequisites(ok_conf, system=lambda: "Windows")
        self.assertTrue(problems)

    def test_up_and_lab5_refuse_without_the_prerequisite_and_record_it(self):
        manifest = _manifest()
        ctrl = lab_mod.Controller(manifest, FakeDocker(tempfile.mkdtemp()), local_dir=tempfile.mkdtemp())
        seen = {}
        with mock.patch.object(cmain, "host_ipv6_prerequisites", lambda: (["host IPv6 prerequisite missing: x"], {})), \
                mock.patch.object(cmain, "static_problems", lambda: []), \
                mock.patch.object(cmain, "prepared_source_problems", lambda: []), \
                mock.patch.object(cmain, "host_routes", lambda: []), \
                mock.patch.object(ctrl, "precheck", lambda **kw: seen.update(kw) or kw["static_problems"]):
            self.assertIn("host IPv6 prerequisite missing: x", cmain.up_problems(ctrl, ctrl.docker, []))
        self.assertIn("host IPv6 prerequisite missing: x", seen["static_problems"])

    def test_controller_never_writes_host_settings(self):
        for path in (LAB / "controller" / "__main__.py", LAB / "controller" / "lab5.py", LAB / "controller" / "lab.py"):
            tree = ast.parse(path.read_text("utf-8"))
            strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
            with self.subTest(path.name):
                self.assertFalse([s for s in strings if s.strip() in ("sysctl", "-w")])
                if path.name != "lab5.py":                          # lab5 writes only its evidence bundle
                    self.assertNotIn("write_bytes", calls)
                self.assertFalse([s for s in strings if s.startswith("/proc") and "write" in s])


_GIT_ENV = None


def _git_env(home):
    import os
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(home / "gitconfig"), HOME=str(home),
               GIT_CEILING_DIRECTORIES=str(home), GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_NAME="lab",
               GIT_AUTHOR_EMAIL="lab@example.invalid", GIT_COMMITTER_NAME="lab",
               GIT_COMMITTER_EMAIL="lab@example.invalid")
    (home / "gitconfig").write_text("", "utf-8")
    return env


class GitProvenanceTest(NoNetworkCase):
    """Real, local, throw-away repositories (no remote, isolated from user/system git config)."""

    def setUp(self):
        super().setUp()
        import subprocess
        self.subprocess = subprocess
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        self.env = _git_env(self.home)

    def runner(self, argv, **kwargs):
        self.assertEqual(argv[0], "git")
        self.assertNotIn("safe.directory", " ".join(argv))
        self.assertNotIn("config", argv)
        return self.subprocess.run(argv, env=self.env, **kwargs)

    def git(self, repo, *args):
        self.subprocess.run(["git", "-C", str(repo), *args], env=self.env, check=True, capture_output=True)

    def repo(self, commit=True):
        repo = self.home / "repo"
        repo.mkdir()
        self.git(repo, "init", "-q")
        if commit:
            (repo / "a.txt").write_text("a\n", "utf-8")
            self.git(repo, "add", "a.txt")
            self.git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init")
        return repo

    def test_clean_detached_head(self):
        repo = self.repo()
        self.git(repo, "checkout", "-q", "--detach", "HEAD")
        state = provenance.git_state(repo, runner=self.runner)
        self.assertEqual((state.status, state.changed_entries, state.problem()), ("clean", 0, None))
        self.assertRegex(state.head, r"^[0-9a-f]{40}$")

    def test_dirty_tree_modified_or_untracked(self):
        repo = self.repo()
        (repo / "a.txt").write_text("changed\n", "utf-8")
        (repo / "new.txt").write_text("n\n", "utf-8")
        state = provenance.git_state(repo, runner=self.runner)
        self.assertEqual((state.status, state.changed_entries), ("dirty", 2))
        self.assertIn("git provenance: dirty (2 changed entries)", state.problem())
        self.assertFalse(state.clean)

    def test_missing_commit_and_not_a_repository(self):
        state = provenance.git_state(self.repo(commit=False), runner=self.runner)
        self.assertEqual((state.status, state.head), ("no_commit", None))
        empty = self.home / "empty"
        empty.mkdir()
        self.assertEqual(provenance.git_state(empty, runner=self.runner).status, "not_a_repository")

    def test_ownership_refusal_and_command_failures_are_distinct(self):
        def fake(rc, stderr="", exc=None):
            def run(argv, **kw):
                if exc:
                    raise exc
                return SimpleNamespace(returncode=rc, stdout="", stderr=stderr)
            return run
        dubious = ("fatal: detected dubious ownership in repository at '/home/ladmin/Lilith'\n"
                   "To add an exception for this directory, call:\n\n\tgit config --global --add safe.directory "
                   "/home/ladmin/Lilith\n")
        cases = {"ownership_refused": fake(128, dubious), "git_failed": fake(128, "fatal: index file corrupt"),
                 "git_unavailable": fake(0, exc=FileNotFoundError("git")),
                 "no_commit": fake(1)}
        problems = set()
        for status, runner in cases.items():
            with self.subTest(status):
                state = provenance.git_state(self.home, runner=runner)
                self.assertEqual(state.status, status)
                self.assertTrue(state.problem().startswith(f"git provenance: {status}"))
                problems.add(state.problem())
        self.assertEqual(len(problems), len(cases))
        hint = provenance.git_state(self.home, runner=cases["ownership_refused"]).problem()
        self.assertIn("SUDO_UID", hint)
        self.assertIn("Do not add safe.directory", hint)
        self.assertNotIn("/home/ladmin", hint)                          # git's stderr is never echoed
        with self.assertRaises(provenance.GitError) as ctx:
            provenance.git(self.home, "status", runner=cases["ownership_refused"])
        self.assertEqual(ctx.exception.kind, "ownership_refused")
        timeout = fake(0, exc=self.subprocess.TimeoutExpired(["git"], 30))
        self.assertEqual(provenance.git_state(self.home, runner=timeout).status, "git_unavailable")

    def test_status_failure_after_a_valid_head_is_reported(self):
        calls = []

        def runner(argv, **kw):
            calls.append(argv)
            if "rev-parse" in argv:
                return SimpleNamespace(returncode=0, stdout="f" * 40 + "\n", stderr="")
            return SimpleNamespace(returncode=128, stdout="", stderr="fatal: detected dubious ownership in x")
        state = provenance.git_state(self.home, runner=runner)
        self.assertEqual((state.status, state.head), ("ownership_refused", "f" * 40))
        self.assertFalse(state.clean)

    def test_provenance_code_keeps_git_safety_checks(self):
        for path in (LAB / "controller" / "provenance.py", LAB / "controller" / "__main__.py"):
            tree = ast.parse(path.read_text("utf-8"))
            strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            with self.subTest(path.name):
                self.assertFalse([s for s in strings if s in ("config", "-c", "--global", "safe.directory")])
                self.assertFalse([s for s in strings if "chown" in s])

    def test_prepared_source_mismatch_is_a_distinct_provenance_error(self):
        local = Path(tempfile.mkdtemp())
        self.assertIn("no record of `controller prepare`", cmain.prepared_source_problems(local)[0])
        (local / cmain.PREPARED_SOURCE).write_text(json.dumps({"source_sha256": "0" * 64, "git_sha": "e" * 40}),
                                                   "utf-8")
        problem = cmain.prepared_source_problems(local)[0]
        self.assertTrue(problem.startswith("provenance mismatch:"))
        self.assertIn("e" * 40, problem)


if __name__ == "__main__":
    unittest.main()
