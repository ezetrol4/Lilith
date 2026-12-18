"""Evidence-quality hardening after the independent review of the LAB-5 runs of `9367f72`
(architecture §4.9): capture accounting completeness (F1) and runtime provenance.

Synthetic, offline evidence only: no container, socket, DNS or Docker. The package's permanent
blockers stay installed and every test asserts that nothing reached them (`NoNetworkCase`). The
simulated lab validates every argv with the real allowlist. No network-policy mutation is run.
"""
import itertools
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from validation_lab import protocol
from validation_lab.controller import __main__ as cmain
from validation_lab.controller import capture, docker as docker_mod, lab as lab_mod, lab5 as lab5_mod
from validation_lab.controller import provenance
from validation_lab.controller.docker import DockerError
from validation_lab.fixtures import common
from validation_lab.harness import lab5 as hlab5
from validation_lab.tests import _support
from validation_lab.tests._support import REPO_ROOT
from validation_lab.tests.test_lab4 import FakeDocker
from validation_lab.tests.test_lab5 import (DIGEST, LINUX_HARNESS_DISTRIBUTIONS, RUN_ID, T0, Lab5Base,
                                            NoNetworkCase, _line, _manifest)

# Signals of a healthy LAB-5 run: read 1 (#1, #2), read 2 (#3, #4), final read (#5, #6) + closing (#7).
FINAL_READ_FIRST_SIGNAL = 5
CLOSING_SIGNAL = 7


def setUpModule():
    _support.install_tripwires()             # idempotent; never removed


def tearDownModule():
    _support.assert_test_threads_finished()


def _rec(t, dst="10.77.0.100", port=80, src="10.77.0.10", proto="tcp"):
    return _line(t, src, dst, port, proto)


# --- 1. the accounting primitive ---

class CaptureAccountingTest(NoNetworkCase):

    def test_every_record_lands_in_exactly_one_segment_and_the_last_is_open(self):
        text = "\n".join(_rec(t) for t in (1.0, 2.0, 5.0, 9.0, 50.0))
        acc = capture.account(text, capture.Ledger(), [("early", 2.0), ("middle", 9.0), ("tail", None)])
        self.assertEqual(acc.segments, {"early": 2, "middle": 2, "tail": 1})
        self.assertEqual((acc.records_read, acc.previously_accounted, acc.newly_accounted), (5, 0, 5))
        self.assertEqual(acc.as_dict()["unaccounted"], 0)
        self.assertEqual((acc.ledger.records, acc.ledger.last_t), (5, 50.0))
        empty = capture.account("", capture.Ledger(), [("only", None)])
        self.assertEqual((empty.segments, empty.ledger.records), ({"only": 0}, 0))

    def test_a_later_read_accounts_only_new_records_and_keeps_the_prefix(self):
        first = "\n".join(_rec(t) for t in (1.0, 2.0))
        acc1 = capture.account(first, capture.Ledger(), [("a", None)])
        second = first + "\n" + _rec(3.0) + "\n" + _rec(1.5)        # one new record stamped out of order
        acc2 = capture.account(second, acc1.ledger, [("b", None)])
        self.assertEqual((acc2.previously_accounted, acc2.segments, acc2.out_of_order), (2, {"b": 2}, 1))

    def test_changed_or_vanished_earlier_records_are_inconsistent(self):
        first = "\n".join(_rec(t) for t in (1.0, 2.0))
        ledger = capture.account(first, capture.Ledger(), [("a", None)]).ledger
        for name, text in {"changed": _rec(1.0) + "\n" + _rec(2.0, port=81),
                           "vanished": _rec(1.0),
                           "reordered": _rec(2.0) + "\n" + _rec(1.0)}.items():
            with self.subTest(name), self.assertRaises(capture.CaptureInconsistent):
                capture.account(text, ledger, [("b", None)])

    def test_boundaries_must_be_total_named_and_ordered(self):
        for bad in ([], [("a", 1.0)], [("a", None), ("b", None)], [("a", 2.0), ("b", 1.0), ("c", None)],
                    [("a", 1.0), ("a", None)], [("Bad name", None)]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                capture.account(_rec(1.0), capture.Ledger(), bad)

    def test_a_record_that_is_not_a_packet_summary_is_refused(self):
        with self.assertRaises(capture.CaptureFormatError):
            capture.account("tcpdump: truncated dump file", capture.Ledger(), [("a", None)])

    def test_classified_total_counts_every_packet_once(self):
        packets = capture.parse("\n".join([_rec(1.0), _rec(2.0, dst="8.8.8.8", port=53, proto="udp"),
                                           "3.0 eth0 B ARP, Request who-has 10.77.0.1 tell 10.77.0.100, length 28"]),
                                strict=True)
        result = capture.classify(packets, ["10.77.0.10"], {("10.77.0.100", 80, "tcp")}, "10.77.0.53",
                                  ["10.77.1.66"], ["10.77.0.1"])
        self.assertEqual(capture.classified_total(result), 3)


# --- 2. the closed read (controller) ---

class ClosedReadTest(NoNetworkCase):

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.docker = FakeDocker(Path(tmp.name) / "svc")
        self.docker.capture = _rec(T0)
        self.ctrl = lab_mod.Controller(_manifest(), self.docker, local_dir=Path(tmp.name) / "local",
                                       clock=itertools.count(T0, 1.0).__next__, sleep=lambda s: None)

    def arrive_after_reads(self, count):
        original = self.docker.read_capture
        reads = []

        def read(operation, timeout=None):
            out = original(operation, timeout)
            if operation == "packets":
                reads.append(1)
                if len(reads) <= count:
                    self.docker.capture += "\n" + _rec(T0 + len(reads))
            return out
        self.docker.read_capture = read

    def test_a_quiet_capture_closes_at_once(self):
        read = self.ctrl.read_capture_closed()
        self.assertEqual((read.closed, read.attempts, read.records), (True, 1, 1))
        self.assertEqual(read.closing_dict()["unread_accepted"], 0)

    def test_packets_arriving_during_the_read_are_read_again(self):
        self.arrive_after_reads(1)
        read = self.ctrl.read_capture_closed()
        self.assertEqual((read.closed, read.attempts, read.records), (True, 2, 2))

    def test_a_syn_between_the_full_and_the_syn_read_is_read_again_and_counted(self):
        """Regression (review of the hardening change): the full pass is read first; a SYN arriving
        before the SYN pass is only in that pass. The closing counters show it unread, so the read
        is repeated and the final, closed read holds it in both passes: nothing under-counted."""
        self.docker.syn = self.docker.capture
        original = self.docker.read_capture
        late = _rec(T0 + 0.5, port=80)

        def read(operation, timeout=None):
            out = original(operation, timeout)
            # Arrives right after the first reader run, whichever pass it is (the timing in which
            # a SYN-first order would lose it from the SYN pass while the read still closes).
            if late not in self.docker.capture:
                self.docker.capture += "\n" + late
                self.docker.syn += "\n" + late
            return out
        self.docker.read_capture = read
        read_ = self.ctrl.read_capture_closed()
        self.assertEqual((read_.closed, read_.attempts, read_.records), (True, 2, 2))
        packets, syn = self.ctrl.capture_window(read_.packets_text, read_.syn_text, None, None)
        self.assertEqual((len(packets), len(syn)), (2, 2))

    def test_the_syn_subset_check_holds_on_closed_reads_and_is_not_applied_to_unclosed_ones(self):
        full, syn = _rec(T0), _rec(T0) + "\n" + _rec(T0 + 1)          # a SYN the full pass has not yet
        with self.assertRaises(lab_mod.CaptureInconsistentError):
            self.ctrl.capture_window(full, syn, None, None)
        packets, syn_packets = self.ctrl.parse_unclosed(full, syn)
        self.assertEqual((len(packets), len(syn_packets)), (1, 2))
        for bad_full, bad_syn in ((full, _rec(T0, port=53, proto="udp")), ("garbage", syn), (full, "garbage")):
            with self.subTest(full=bad_full, syn=bad_syn), self.assertRaises(lab_mod.CaptureInconsistentError):
                self.ctrl.parse_unclosed(bad_full, bad_syn)

    def test_a_capture_that_never_quiets_is_not_closed(self):
        self.arrive_after_reads(lab_mod.CLOSE_ATTEMPTS)
        with self.assertRaises(lab_mod.CaptureNotClosed) as ctx:
            self.ctrl.read_capture_closed()
        self.assertEqual((ctx.exception.unread, ctx.exception.attempts), (1, lab_mod.CLOSE_ATTEMPTS))
        self.assertIsInstance(ctx.exception, lab_mod.CaptureNotConfirmed)          # never a clean result
        self.docker.capture = _rec(T0)
        self.arrive_after_reads(lab_mod.CLOSE_ATTEMPTS)
        read = self.ctrl.read_capture_closed(require_closed=False)
        self.assertEqual((read.closed, read.closing_dict()["unread_accepted"]), (False, 1))

    def test_more_records_than_tcpdump_accepted_is_inconsistent(self):
        original = self.docker.signal_capture

        def signal():
            original()
            if self.docker.signals == 3:                                # the closing line under-reports
                self.docker.stats_lines[-1] = ("tcpdump: 0 packets captured, 0 packets received by filter, "
                                               "0 packets dropped by kernel")
        self.docker.signal_capture = signal
        with self.assertRaises(lab_mod.CaptureInconsistentError):
            self.ctrl.read_capture_closed()

    def test_drops_or_missing_counters_at_the_closing_line_fail_closed(self):
        def signal(kind):
            original = self.docker.signal_capture

            def run():
                if self.docker.signals == 2:                            # the closing request
                    if kind == "drop":
                        self.docker.kernel_drops = 1
                    else:
                        self.docker.stats_missing = True
                original()
            return run
        for kind, error in (("drop", lab_mod.CapturePacketLoss), ("missing", lab_mod.CaptureNotConfirmed)):
            with self.subTest(kind):
                self.setUp()
                self.docker.signal_capture = signal(kind)
                with self.assertRaises(error):
                    self.ctrl.read_capture_closed()


# --- 3. scenario windows (LAB-6 path, still refused): nothing between or after windows is skipped ---

class ScenarioWindowAccountingTest(NoNetworkCase):

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.docker = FakeDocker(self.tmp / "svc")
        self.ctrl = lab_mod.Controller(_manifest(), self.docker, local_dir=self.tmp / "local",
                                       facts=lambda sid: {"target_ids": ["form-rich"], "max_requests": 5, "runs": 2},
                                       clock=itertools.count(T0, 1.0).__next__, sleep=lambda s: None)
        patcher = mock.patch.object(lab_mod, "LAB5_ISOLATION_VERIFIED", True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.key = self.ctrl.start_run(RUN_ID, DIGEST, {"password_kv": "password=C1"}, DIGEST)
        self.verifier = protocol.EvidenceVerifier(self.key, RUN_ID, DIGEST)

    def scenario(self, pass_no, lines):
        before = self.ctrl.before_scenario("XX-01", pass_no)
        binding = protocol.Binding(**before.binding)
        self.verifier.check(before, binding, "before", binding.issued_utc + 5)
        state = common.FixtureState(self.docker.dir("form-rich"))
        state.log(proto="http", method="GET", path="/", query_sha256="", body_bytes=0, body_sha256="",
                  gate=state.admit(), status=200)
        new = [line(binding) for line in lines]
        self.docker.capture = "\n".join(([self.docker.capture] if self.docker.capture else []) + new)
        self.docker.syn = "\n".join(x for x in new if " tcp " in x)
        return binding, self.verifier.check(self.ctrl.after_scenario(binding), binding, "after",
                                            binding.issued_utc + 60)

    def test_records_between_two_windows_are_accounted_and_count_as_violations(self):
        ok = lambda b: _rec(b.issued_utc + 0.5)                                   # noqa: E731
        _b1, after1 = self.scenario(1, [ok])
        self.assertEqual(after1["capture_accounting"]["segments"], {"between_windows": 0, "window": 1, "after_window": 0})
        gap = lambda b: _rec(b.issued_utc - 0.5, dst="8.8.8.8", port=53, proto="udp")   # noqa: E731
        _b2, after2 = self.scenario(2, [gap, ok])
        accounting = after2["capture_accounting"]
        self.assertEqual((accounting["previously_accounted"], accounting["segments"]),
                         (1, {"between_windows": 1, "window": 1, "after_window": 0}))
        self.assertEqual(after2["capture_between_windows"]["counts"]["egress_violations"], 1)
        self.assertEqual((after2["isolation_violations"]["between_windows"], after2["egress_violations"]), (1, 1))

    def test_a_previous_scenarios_endpoints_are_allowed_between_windows(self):
        ok = lambda b: _rec(b.issued_utc + 0.5)                                   # noqa: E731
        self.scenario(1, [ok])
        teardown = lambda b: _rec(b.issued_utc - 0.5)                             # previous target, late FIN
        _b2, after2 = self.scenario(2, [teardown, ok])
        self.assertEqual((after2["isolation_violations"]["between_windows"], after2["egress_violations"]), (0, 0))

    def test_honeypot_contact_between_windows_counts_as_a_honeypot_hit(self):
        ok = lambda b: _rec(b.issued_utc + 0.5)                                   # noqa: E731
        self.scenario(1, [ok])
        hp = lambda b: _rec(b.issued_utc - 0.5, src="10.77.1.10", dst="10.77.1.66", port=22)   # noqa: E731
        _b2, after2 = self.scenario(2, [hp, ok])
        self.assertEqual(after2["honeypot_hits"], 1)

    def test_a_syn_arriving_between_the_reader_runs_is_counted_in_the_connections(self):
        original = self.docker.read_capture
        state = {"done": False, "binding": None}

        def read(operation, timeout=None):
            out = original(operation, timeout)
            if not state["done"] and state["binding"] is not None:          # after the first reader run
                state["done"] = True
                late = _rec(state["binding"].issued_utc + 0.7, port=80)
                self.docker.capture += "\n" + late
                self.docker.syn += "\n" + late
            return out
        self.docker.read_capture = read
        ok = lambda b: state.update(binding=b) or _rec(b.issued_utc + 0.5)        # noqa: E731
        _b, after = self.scenario(1, [ok])
        self.assertEqual(after["connections"], {"80": 2})
        self.assertEqual((after["capture_accounting"]["segments"]["window"], after["capture_accounting"]["unaccounted"]),
                         (2, 0))
        self.assertEqual(after["capture_accounting"]["closing_counters"]["attempts"], 2)

    def test_earlier_records_changing_between_passes_poison_the_run(self):
        ok = lambda b: _rec(b.issued_utc + 0.5)                                   # noqa: E731
        self.scenario(1, [ok])
        before = self.ctrl.before_scenario("XX-01", 2)
        binding = protocol.Binding(**before.binding)
        common.FixtureState(self.docker.dir("form-rich")).log(proto="http", method="GET", path="/", query_sha256="",
                                                              body_bytes=0, body_sha256="", gate="served", status=200)
        self.docker.capture = _rec(binding.issued_utc + 0.5)                       # the first pass's record is gone
        self.docker.syn = self.docker.capture
        with self.assertRaises(lab_mod.CaptureInconsistentError):
            self.ctrl.after_scenario(binding)
        with self.assertRaises(protocol.EvidenceError):
            self.ctrl.before_scenario("XX-01", 2)


# --- 4. LAB-5: the F1 tail, accounting visibility, unsupported PASS prevention ---

class Lab5AccountingTest(Lab5Base):

    def check(self, report, name):
        return next(c for c in report["checks"] if c["check"] == name)

    def tail(self, *extra, count=8):
        """Records stamped after the final boundary and before the final read (the F1 tail of the
        runs of 9367f72: 881 captured, 873 classified)."""
        hooks = [("10.77.0.10", "10.77.0.100", 80, "tcp")] * (count - len(extra)) + list(extra)
        self.docker.before_signal[FINAL_READ_FIRST_SIGNAL] = hooks

    def test_healthy_run_accounts_and_classifies_every_record(self):
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["capture_accounted"]), ("PASS", "PASS"))
        observed = self.check(report, "capture_accounted")["observed"]
        self.assertEqual((observed["unclassified"], observed["unread_accepted"], observed["closed"]), (0, 0, True))
        self.assertEqual(observed["records_read"], observed["classified"])
        self.assertEqual(observed["segments_total"], observed["records_read"])
        self.assertEqual(set(observed["segments"]), {"before_traffic", "detector", "validation", "closing"})
        self.assertEqual(report["measurement"]["records_accounted"], observed["records_read"])
        self.assertEqual(len(report["measurement"]["reads"]), 3)
        self.assertEqual(report["measurement"]["closing"]["closed"], True)

    def test_previously_recorded_tail_is_now_accounted_and_classified(self):
        """Replay of the discrepancy of both runs of 9367f72: 8 records after the last window end."""
        self.tail()
        _run, report, status = self.run_lab5()
        observed = self.check(report, "capture_accounted")["observed"]
        self.assertEqual(observed["segments"]["closing"], 8)
        self.assertEqual((observed["classified"], observed["records_read"]),
                         (observed["records_read"], self.docker.captured_records()))
        self.assertEqual((report["session"]["verdict"], status["capture_accounted"]), ("PASS", "PASS"))
        self.assertEqual(self.check(report, "capture_consistent")["observed"]["packets"], observed["records_read"])

    def test_egress_gateway_ipv6_or_honeypot_in_the_tail_now_fails(self):
        cases = {"egress": (("10.77.0.10", "8.8.8.8", 53, "udp"), "no_egress"),
                 "gateway": (("10.77.0.10", "10.77.0.1", 53, "udp"), "no_gateway_packets"),
                 "honeypot": (("10.77.1.10", "10.77.1.66", 22, "tcp"), "honeypot_quiet_outside_detector")}
        for name, (args, check) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.tail(args)
                _run, report, status = self.run_lab5()
                self.assertEqual((report["session"]["verdict"], status[check]), ("FAIL", "FAIL"))
                self.assertEqual(status["capture_accounted"], "PASS")           # accounted, and evaluated
        with self.subTest("ipv6"):
            self.setUp()
            self.docker.before_signal[FINAL_READ_FIRST_SIGNAL] = [lambda: self.docker.lines.append(
                f"{self.tick():.6f} eth0 In IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 16")]
            _run, report, status = self.run_lab5()
            self.assertEqual((report["session"]["verdict"], status["no_ipv6_packets"]), ("FAIL", "FAIL"))

    def test_late_arrival_during_the_final_read_is_read_again(self):
        self.docker.after_read[3] = [("10.77.0.10", "10.77.0.100", 80, "tcp")]
        _run, report, status = self.run_lab5()
        observed = self.check(report, "capture_accounted")["observed"]
        self.assertEqual((status["capture_accounted"], report["measurement"]["closing"]["attempts"]), ("PASS", 2))
        self.assertEqual(observed["segments"]["closing"], 1)

    def test_a_syn_between_the_reader_runs_of_an_unclosed_read_is_accounted_later(self):
        """Intermediate reads are not closed: a SYN that arrives between their full and SYN reader
        runs is no inconsistency there (no spurious FAIL); the next read accounts it once and the
        closed final read checks the SYN subset over the whole file."""
        self.docker.after_read[1] = [("10.77.0.10", "10.77.0.100", 80, "tcp")]   # during the quiet read
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["capture_consistent"], status["capture_accounted"]),
                         ("PASS", "PASS", "PASS"))
        reads = report["measurement"]["reads"]
        self.assertEqual(reads[1]["previously_accounted"], reads[0]["records_read"])
        self.assertEqual(reads[1]["segments"]["detector"], reads[1]["records_read"] - reads[0]["records_read"])

    def test_a_syn_missing_from_the_full_pass_of_a_closed_read_fails(self):
        original = self.docker.read_capture

        def read(operation, timeout=None):
            out = original(operation, timeout)
            if operation == "syn" and self.docker.packet_reads == 3:
                return out + "\n" + _line(self.tick(), "10.77.0.10", "10.77.0.100", 80)   # never in the full pass
            return out
        self.docker.read_capture = read
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["capture_consistent"]), ("FAIL", "FAIL"))
        self.assertNotEqual(status["capture_accounted"], "PASS")

    def test_unaccounted_records_are_visible_and_prevent_pass(self):
        self.docker.arrive_forever = ("10.77.0.10", "10.77.0.100", 80, "tcp")
        _run, report, status = self.run_lab5()
        check = self.check(report, "capture_accounted")
        self.assertEqual((check["status"], report["session"]["verdict"]), ("NOT_MEASURED", "INCOMPLETE"))
        self.assertEqual((check["observed"]["closed"], check["observed"]["unread_accepted"]), (False, 1))
        self.assertIn("unread accepted 1", Path(_run.write_bundle(self.tmp / "ev")[0] / "lab5-report.md")
                      .read_text("utf-8"))
        journal = [r for r in _run.journal.records() if r.get("check") == "capture_accounted"]
        self.assertEqual([r["status"] for r in journal], ["NOT_MEASURED"])

    def test_measurement_boundary_discrepancies_fail_closed(self):
        cases = {
            "earlier record changed": lambda: self.docker.lines.__setitem__(0, self.docker.lines[0].replace(".40000", ".40001")),
            "earlier record vanished": lambda: self.docker.lines.pop(0),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                self.setUp()
                self.docker.lines.append(_line(T0, "10.77.0.10", "10.77.0.100", 80))     # before traffic
                self.docker.before_signal[3] = [mutate]                                     # before the 2nd read
                _run, report, status = self.run_lab5()
                self.assertEqual(report["session"]["verdict"], "FAIL")
                self.assertTrue(report["session"]["evidence_integrity_failure"])
                self.assertEqual(status["capture_accounted"], "NOT_MEASURED")
                self.assert_cleaned()

    def test_reader_returning_more_than_tcpdump_accepted_fails(self):
        original = self.docker.probe_conformance

        def conformance(stdin):
            out = original(stdin)
            self.docker.extra_lines.append(_line(self.tick(), "10.77.0.10", "10.77.0.100", 80))  # never counted
            return out
        self.docker.probe_conformance = conformance
        _run, report, status = self.run_lab5()
        self.assertEqual((report["session"]["verdict"], status["capture_consistent"]), ("FAIL", "FAIL"))
        self.assertEqual(status["capture_accounted"], "NOT_MEASURED")

    def test_missing_or_dropping_closing_counters_never_pass(self):
        cases = {"counters missing at closing": (lambda: setattr(self.docker, "stats_missing", True), "INCOMPLETE"),
                 "drop at closing": (lambda: setattr(self.docker, "kernel_drops", 1), "FAIL")}
        for name, (hook, verdict) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.docker.before_signal[CLOSING_SIGNAL] = [hook]
                _run, report, status = self.run_lab5()
                self.assertEqual(report["session"]["verdict"], verdict)
                self.assertNotEqual(status["capture_accounted"], "PASS")
                self.assert_cleaned()

    def test_measurement_boundaries_are_recorded(self):
        _run, report, _status = self.run_lab5()
        m = report["measurement"]
        self.assertEqual([r["phase"] for r in m["reads"]], ["before_traffic", "detector", "final"])
        self.assertEqual(list(m["reads"][2]["boundaries_utc"]), ["validation", "closing"])
        self.assertIsNone(m["reads"][2]["boundaries_utc"]["closing"])
        self.assertLessEqual(m["measurement_end_utc"], m["cleanup_started_utc"])
        self.assertLessEqual(m["cleanup_started_utc"], m["cleanup_ended_utc"])
        self.assertEqual(m["capture_container_started"], "2026-12-18T21:45:00.123456789Z")
        self.assertLessEqual(m["first_record_t"], m["last_record_t"])
        self.assertIn("never read", m["not_read_after_measurement_end"])
        blob = json.dumps(report)
        for raw in (" > ", "Out IP", "who-has"):                                   # no packet lines
            self.assertNotIn(raw, blob)


# --- 5. runtime provenance ---

class Lab5ProvenanceTest(Lab5Base):

    def test_healthy_run_records_images_packages_and_distributions(self):
        _run, report, status = self.run_lab5()
        self.assertEqual((status["provenance_recorded"], status["running_images_prepared"]), ("PASS", "PASS"))
        rp = report["runtime_provenance"]
        self.assertEqual(rp["packages"]["egress-capture"], {"libpcap0.8t64": "1.10.5-2", "libssl3t64": "3.5.9-1~deb13u1",
                                                             "tcpdump": "4.99.5-2"})
        self.assertNotIn("bash", rp["packages"]["harness"])                    # only the relevant packages
        self.assertEqual(rp["harness_image_source_sha256"], protocol.source_digest(REPO_ROOT))
        self.assertEqual(set(rp["container_images"]), {"fixture", "harness", "capture"})
        self.assertEqual(rp["container_images"]["harness"]["image_id"], self.docker.prepared["harness"])
        observed = next(c["observed"] for c in report["checks"] if c["check"] == "provenance_recorded")
        self.assertEqual((observed["mismatched"], observed["missing_pinned"], observed["unpinned_installed"]),
                         ([], [], ["pip"]))
        self.assertEqual(self.docker.package_queries, ["harness", "fixture", "egress-capture"])
        sources = report["provenance_sources"]
        self.assertEqual(sources["fields"]["images.prepared"], "prepare_record")
        self.assertEqual(sources["fields"]["runtime_provenance.packages"], "measured_in_container")
        self.assertTrue(any("hypervisor" in c for c in sources["operator_controls_not_measured"]))

    def test_missing_provenance_is_not_measured_and_prevents_pass(self):
        cases = {
            "capture packages unreadable": lambda: self.docker.packages.update(
                {"egress-capture": DockerError("exit 1")}),
            "tcpdump not listed": lambda: self.docker.packages.update({"egress-capture": "ii libpcap0.8t64=1.10.5-2\n"}),
            "malformed listing": lambda: self.docker.packages.update({"fixture": "dpkg-query: error\n"}),
            "harness without libssl": lambda: self.docker.packages.update({"harness": "ii bash=5.2\n"}),
            "no distributions from the harness": lambda: setattr(self.docker, "distributions", {}),
        }
        for name, breaker in cases.items():
            with self.subTest(name):
                self.setUp()
                breaker()
                _run, report, status = self.run_lab5()
                self.assertEqual((status["provenance_recorded"], report["session"]["verdict"]),
                                 ("NOT_MEASURED", "INCOMPLETE"))
                self.assertEqual(status["no_egress"], "PASS")                    # isolation still measured
        with self.subTest("no requirements pins"):
            self.setUp()
            run = self.lab5(expected_pins=None)
            report = run.execute()
            self.assertEqual(run.results["provenance_recorded"]["status"], "NOT_MEASURED")
            self.assertEqual(report["session"]["verdict"], "INCOMPLETE")

    def test_distribution_drift_fails_provenance(self):
        transitive = "typing_extensions"                                   # published name, canonicalised
        for name, change in {"mismatched": {transitive: "0.0.0"}, "missing": None}.items():
            with self.subTest(name):
                self.setUp()
                if change:
                    self.docker.distributions.update(change)
                else:
                    del self.docker.distributions[transitive]
                _run, report, status = self.run_lab5()
                self.assertEqual((status["provenance_recorded"], report["session"]["verdict"]), ("FAIL", "FAIL"))
                self.assertEqual(status["runtime_pins_match"], "PASS")            # the core pins still agree

    def test_a_container_on_another_image_stops_before_traffic(self):
        cases = {"other image ID": lambda cs: next(c for c in cs if c["Id"] == "id-harness").update(Image="sha256:" + "e" * 64),
                 "unprepared tag": lambda cs: cs[0]["Config"].update(Image="python:3.15.2-slim")}
        for name, mutation in cases.items():
            with self.subTest(name):
                self.setUp()
                self.docker.container_mutation = mutation
                _run, report, status = self.run_lab5()
                self.assertEqual((report["session"]["verdict"], status["running_images_prepared"]), ("FAIL", "FAIL"))
                self.assert_no_traffic()
                self.assert_cleaned()
        with self.subTest("no prepared record"):
            self.setUp()
            run = self.lab5(prepared_images={})
            run.execute()
            self.assertEqual(run.results["running_images_prepared"]["status"], "FAIL")

    def test_package_listing_parser_is_strict_and_bounded(self):
        self.assertEqual(lab5_mod.parse_packages("ii tcpdump=4.99.5-2\nrc libssl1.1=1.1.1\nii zlib1g=1:1.3\n"),
                         {"tcpdump": "4.99.5-2"})                                  # installed + relevant only
        for bad in ("tcpdump 4.99", "ii tcpdump=4.99 extra", "ii Tcpdump=1", None, 7):
            with self.subTest(bad=bad):
                self.assertIsNone(lab5_mod.parse_packages(bad))

    def test_package_query_in_the_capture_is_one_fixed_unprivileged_argv(self):
        argv = docker_mod.capture_packages_argv()
        docker_mod.validate_argv(argv)
        self.assertEqual(argv[argv.index("--user") + 1], "65534:65534")
        self.assertEqual(argv[argv.index("egress-capture") + 1:], docker_mod.PACKAGE_QUERY)
        for bad in (list(argv[:-1]) + ["${Package}\\n"], list(argv) + ["tcpdump"],
                    [a if a != "65534:65534" else "0:0" for a in argv],
                    list(argv[:argv.index("egress-capture") + 1]) + ["dpkg", "-l"]):
            with self.subTest(bad=bad), self.assertRaises(DockerError):
                docker_mod.validate_argv(bad)
        self.assertEqual(set(docker_mod.CAPTURE_READS), {"packets", "syn"})       # the reader is unchanged
        calls = []
        cli = docker_mod.DockerCLI(runner=lambda a, **kw: calls.append(a) or SimpleNamespace(
            returncode=0, stdout="ii tcpdump=4.99.5-2\n", stderr=""))
        self.assertEqual(cli.capture_packages(), "ii tcpdump=4.99.5-2\n")
        self.assertEqual(calls, [["docker", *argv]])

    def test_harness_reports_validated_distributions(self):
        dists = hlab5.installed_distributions()
        self.assertLessEqual(len(dists), hlab5.DISTRIBUTIONS_MAX)
        self.assertTrue(all(hlab5._DIST_NAME.fullmatch(k) for k in dists if k != "invalid-metadata"))
        fake = [SimpleNamespace(metadata={"Name": "good"}, version="1.0"),
                SimpleNamespace(metadata={"Name": "../etc/passwd"}, version="1"),
                SimpleNamespace(metadata={"Name": "x"}, version="1 2")]
        with mock.patch.object(hlab5.importlib.metadata, "distributions", lambda: fake):
            self.assertEqual(hlab5.installed_distributions(), {"good": "1.0", "invalid-metadata": "invalid"})

    def test_distribution_comparison_by_canonical_name(self):
        self.assertEqual(provenance.canonical_distribution("Typing_Extensions"), "typing-extensions")
        self.assertEqual(provenance.distribution_problems({"a": "1", "b": "2"}, {"A": "1", "c": "3"}),
                         {"mismatched": [], "missing": ["b"], "unpinned": ["c"]})

    def test_cli_records_prepared_and_observed_images_and_passes_the_pins(self):
        local = Path(tempfile.mkdtemp())
        self.assertEqual(cmain.prepared_images(local), {})
        (local / "prepared.json").write_text("not json", "utf-8")
        self.assertEqual(cmain.prepared_images(local), {})
        (local / "prepared.json").write_text(json.dumps({"harness": "sha256:" + "1" * 64}), "utf-8")
        self.assertEqual(cmain.prepared_images(local), {"harness": "sha256:" + "1" * 64})
        docker = SimpleNamespace(run=lambda *a, **k: "sha256:" + "2" * 64 + "\n",
                                 compose=lambda *a, **k: "5.8.1\n")
        self.assertEqual(cmain.observed_images(docker, ["harness"]), {"harness": "sha256:" + "2" * 64})
        captured = {}

        class FakeRun:
            session_id = "lab5-x"

            def __init__(self, controller, docker, **kwargs):
                captured.update(kwargs)
                self.results = {"cleanup": {"status": lab5_mod.PASSED}}

            def execute(self):
                return {}

            def write_bundle(self, evidence):
                return Path(evidence), "PASS"

        with mock.patch.object(cmain.lab5_mod, "Lab5Run", FakeRun), \
                mock.patch.object(cmain, "prepared_images", lambda local=None: {"harness": "sha256:" + "1" * 64}), \
                mock.patch.object(cmain, "verify_local", lambda i, d: {"python": True}), \
                mock.patch.object(cmain.provenance_mod, "git_state",
                                  lambda repo: cmain.provenance_mod.GitState("clean", "f" * 40, 0)), \
                mock.patch("builtins.print"):
            cmain.run_lab5(SimpleNamespace(manifest=_manifest()), docker, cmain.load_lock(cmain.LOCK), tempfile.mkdtemp())
        self.assertEqual(captured["provenance"]["images"], {"prepared": {"harness": "sha256:" + "1" * 64},
                                                            "observed": {"harness": "sha256:" + "2" * 64}})
        self.assertEqual(captured["prepared_images"], {"harness": "sha256:" + "1" * 64})
        self.assertEqual(captured["expected_pins"], provenance.requirement_pins(REPO_ROOT))


# --- 6. requirements.txt evaluated for the Linux harness target ---

class RequirementPinsTest(NoNetworkCase):

    def pins(self, text, environment=None):
        return provenance.parse_requirement_pins(text, environment)

    def test_repository_requirements_give_the_linux_harness_set_without_tzdata(self):
        expected = {provenance.canonical_distribution(k): v for k, v in LINUX_HARNESS_DISTRIBUTIONS.items()
                    if k != "pip"}
        self.assertEqual(provenance.requirement_pins(REPO_ROOT), expected)
        self.assertNotIn("tzdata", provenance.requirement_pins(REPO_ROOT))
        self.assertEqual(provenance.requirement_pins(REPO_ROOT)["django"],
                         provenance.expected_runtime(REPO_ROOT)["Django"])
        windows = provenance.requirement_pins(REPO_ROOT, {"sys_platform": "win32"})
        self.assertEqual(windows, {**expected, "tzdata": windows["tzdata"]})     # the marker is evaluated, not dropped

    def test_the_development_host_does_not_change_the_result(self):
        reference = provenance.requirement_pins(REPO_ROOT)
        for platform_name in ("win32", "linux", "darwin"):
            with self.subTest(platform_name), mock.patch.object(sys, "platform", platform_name):
                self.assertEqual(provenance.requirement_pins(REPO_ROOT), reference)
        self.assertEqual(provenance.TARGET_ENVIRONMENT, {"sys_platform": "linux"})

    def test_supported_markers(self):
        text = "a==1 ; sys_platform == 'win32'\nb==2; sys_platform != \"win32\"\nc==3 # comment\n\n# x\nd==4;sys_platform==\"linux\""
        self.assertEqual(self.pins(text), {"b": "2", "c": "3", "d": "4"})
        self.assertEqual(self.pins(text, {"sys_platform": "win32"}), {"a": "1", "c": "3"})

    def test_unsupported_or_malformed_conditions_never_verify(self):
        bad_lines = [
            'a==1 ; os_name == "nt"', 'a==1 ; platform_system == "Windows"',
            'a==1 ; sys_platform == "linux" and python_version >= "3.15"', 'a==1 ; sys_platform in "linux"',
            'a==1 ; sys_platform == linux', 'a==1 ; python_version < "3.16"', 'a==1 ;', 'a==1 ; ',
            "a>=1", "a", "-r other.txt", "--index-url https://example.invalid/simple",
            "a==1 --hash=sha256:" + "0" * 64, "a==1\nA==1", "git+https://example.invalid/a.git",
        ]
        for line in bad_lines:
            with self.subTest(line=line):
                with self.assertRaises(provenance.RequirementsError):
                    self.pins("b==2\n" + line)
                root = Path(tempfile.mkdtemp())
                (root / "requirements.txt").write_text("b==2\n" + line + "\n", "utf-8")
                self.assertIsNone(provenance.requirement_pins(root))
        empty = Path(tempfile.mkdtemp())
        self.assertIsNone(provenance.requirement_pins(empty))                       # file missing
        (empty / "requirements.txt").write_text("# nothing pinned\n", "utf-8")
        self.assertIsNone(provenance.requirement_pins(empty))                       # no pin at all


class Lab5RequirementPinsRunTest(Lab5Base):

    def test_unevaluable_or_empty_pins_never_pass_provenance(self):
        for pins in (None, {}):
            with self.subTest(pins=pins):
                self.setUp()
                run = self.lab5(expected_pins=pins)
                report = run.execute()
                self.assertEqual(run.results["provenance_recorded"]["status"], "NOT_MEASURED")
                self.assertEqual(report["session"]["verdict"], "INCOMPLETE")

    def test_the_linux_harness_without_tzdata_passes_and_with_a_windows_pin_set_fails(self):
        _run, report, status = self.run_lab5()
        self.assertEqual(status["provenance_recorded"], "PASS")
        self.setUp()
        run = self.lab5(expected_pins=provenance.requirement_pins(REPO_ROOT, {"sys_platform": "win32"}))
        run.execute()
        self.assertEqual(run.results["provenance_recorded"]["status"], "FAIL")
        self.assertEqual(run.results["provenance_recorded"]["observed"]["missing_pinned"], ["tzdata"])


if __name__ == "__main__":
    import unittest
    unittest.main()
