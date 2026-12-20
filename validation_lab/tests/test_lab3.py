"""LAB-3 offline tests (architecture.md §6–§8, layer L2): scenario schema, §6.4 classification
(one test per row), normalization, canaries, budgets, report schema / verdict, runner.

No real network or DNS: the permanent blockers from `validation_lab.tests` stay installed, HTTP
is served by a patched `HTTPAdapter.send`, DNS by the in-memory `FAKE_DNS` table, and every
controller observation (request log, state digest, honeypot, egress) comes from fake observers.
No container, no active scenario: the runner executes `DEFAULT_SCANNER` only and refuses the rest.
"""
import contextlib
import copy
import hashlib
import io
import json
import tempfile
import time
import tomllib
import unittest
import warnings
from pathlib import Path
from unittest import mock

import requests
from requests.structures import CaseInsensitiveDict

from validation_lab.tests import _support
from validation_lab.tests._support import FAKE_DNS, FIXTURES, REPO_ROOT
from validation_lab.tests.test_harness_safety import _HarnessTestBase, _good_view
from validation_lab.harness import canary as canary_mod, classify as C, report as report_mod
from validation_lab.harness import runner as runner_mod, scope
from validation_lab.harness._lilith import lilith_network_modules
from validation_lab.harness.classify import RequestRecord, check_requests, check_side_effects, classify, metrics
from validation_lab.harness.errors import LabConfigurationError
from validation_lab.harness.isolation import verify_isolation
from validation_lab.harness.manifest import load_manifest, parse_manifest
from validation_lab.harness.normalize import (NormalizedFinding, findings_digest, normalize, normalize_result,
                                              replace_random_tokens, sort_findings)
from validation_lab.harness.report import ACCEPTANCE_IDS, ReportError, compute_verdict, validate_report
from validation_lab.harness.runner import RunContext, orchestrator_scanner_registry, run_lab
from validation_lab.harness.scenarios import SCANNER_NAMES
from validation_lab.protocol import REQUIRED_PROVENANCE_CHECKS, new_binding, seal

LAB_MANIFEST = FIXTURES / "lab_manifest"
# What the mocked fixture-web serves at /app/ (the ground-truth source of lab_manifest/headers.toml).
FIXTURE_HEADERS = {"Content-Type": "text/html", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                   "Content-Security-Policy": "default-src 'self'", "Referrer-Policy": "no-referrer",
                   "Server": "fixture"}


def setUpModule():
    _support.install_tripwires()             # idempotent; never removed
    warnings.filterwarnings("ignore", category=ResourceWarning)


def tearDownModule():
    _support.assert_test_threads_finished()


def _toml(path):
    return tomllib.loads(Path(path).read_text(encoding="utf-8"))


def _targets():
    return _toml(LAB_MANIFEST / "targets.toml")


def _headers_doc():
    return _toml(LAB_MANIFEST / "scenarios" / "headers.toml")


def _parse(doc, targets=None, name="s.toml"):
    return parse_manifest(targets or _targets(), [(name, doc)])


def _scenario(ground_truth, expected=(), notes=(), forbidden=(), ambient=(), target="fixture-web",
              origin="http://fixture.lab.test:80", entry="http://fixture.lab.test/app/", scanners=("headers",),
              mode="DEFAULT_SCANNER", flags=None, sid="TS-01"):
    raw = {"id": sid, "target": target, "entry_url": entry, "authorized_origin": origin, "mode": mode,
           "ground_truth": list(ground_truth), "expected": list(expected), "expected_note": list(notes),
           "forbidden": list(forbidden),
           "budget": {"max_requests": 1, "max_body_bytes": 0, "honeypot_hits": 0},
           "side_effects": {"expected": "NONE"},
           "reproducibility": {"runs": 2, "compare": ["findings"]}}
    if scanners is not None:
        raw["scanners"] = list(scanners)
    if flags is not None:
        raw["flags"] = flags
    if ambient:
        raw["unscored_ambient"] = list(ambient)
    return {"manifest_version": "0.1.0", "scenario": [raw]}


def _gt(gid, coverage="ASSESSED", **extra):
    return {"id": gid, "description": f"fact {gid}", "source": "test", "coverage": coverage, **extra}


def _exp(title, status, gt=None, scanner="headers", **extra):
    entry = {"scanner": scanner, "title": title, "status": list(status), **extra}
    if gt:
        entry["ground_truth"] = gt
    return entry


def _nf(title, status, severity="LOW", scanner="headers", confidence="HIGH", outcome=None, owasp=None,
        cwe=None, path="/app/", evidence=""):
    return NormalizedFinding(scanner=scanner, title=title, severity=severity, confidence=confidence,
                             status=status, owasp=owasp, cwe=cwe, outcome=outcome, affected_path=path,
                             parameter=None, evidence=evidence)


# --- 1. schema ---

class ScenarioSchemaTest(unittest.TestCase):

    def assertRefused(self, doc, targets=None):
        with self.assertRaises(LabConfigurationError):
            _parse(doc, targets)

    def mutate(self, change, targets=None):
        doc = _headers_doc()
        change(doc["scenario"][0])
        self.assertRefused(doc, targets)

    def test_fixture_directory_loads_with_a_digest_over_all_files(self):
        manifest = load_manifest(LAB_MANIFEST)
        self.assertEqual([s.id for s in manifest.scenarios], ["HD-01"])
        network_only = load_manifest(LAB_MANIFEST / "targets.toml")
        self.assertEqual(network_only.scenarios, ())
        self.assertNotEqual(manifest.digest, network_only.digest)   # scenarios are bound into the digest

    def test_directory_without_scenarios_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "targets.toml").write_text((LAB_MANIFEST / "targets.toml").read_text("utf-8"), "utf-8")
            with self.assertRaises(LabConfigurationError):
                load_manifest(tmp)

    def test_target_kind_and_provenance_are_required_and_closed(self):
        for key, bad in (("kind", None), ("provenance", None), ("kind", "FORBIDDEN"), ("provenance", "VENDOR")):
            with self.subTest(key=key, value=bad):
                targets = _targets()
                if bad is None:
                    del targets["target"][0][key]
                else:
                    targets["target"][0][key] = bad
                self.assertRefused(_headers_doc(), targets)

    def test_optional_lab4_fields_are_validated(self):
        for key, bad in (("image_ref", "nginx@sha256:" + "0" * 64), ("reset", "WIPE"),
                         ("state_probe", "rm -rf /"), ("service", "Bad Name")):
            with self.subTest(key=key):
                targets = _targets()
                targets["target"][0][key] = bad
                self.assertRefused(_headers_doc(), targets)
        targets = _targets()
        targets["target"][0].update(service="fixture-web", image_ref="lilith-lab/fixture-web:1",
                                    reset="RECREATE", state_probe="app-db-digest")
        self.assertEqual(_parse(_headers_doc(), targets).target("fixture-web").reset, "RECREATE")

    def test_unknown_keys_and_enums_are_refused(self):
        self.mutate(lambda s: s.update(lab_mode=True))
        self.mutate(lambda s: s.update(mode="LAB_EVERYTHING"))
        self.mutate(lambda s: s["ground_truth"][0].update(coverage="MAYBE"))
        self.mutate(lambda s: s["expected"][0].update(status=["SAFE"]))
        self.mutate(lambda s: s["budget"].update(unlimited=True))

    def test_targets_and_entry_urls_stay_inside_the_manifest_scope(self):
        self.mutate(lambda s: s.update(target="honeypot-forbidden"))
        self.mutate(lambda s: s.update(target="not-declared"))
        self.mutate(lambda s: s.update(authorized_origin="http://fixture.lab.test:8080"))
        self.mutate(lambda s: s.update(entry_url="http://fixture.lab.test/admin/"))        # path scope
        self.mutate(lambda s: s.update(entry_url="http://fixture.lab.test/app/../admin/"))
        self.mutate(lambda s: s.update(entry_url="http://second.lab.test:8080/"))           # other target
        self.mutate(lambda s: s.update(entry_url="http://u:p@fixture.lab.test/app/"))       # userinfo
        self.mutate(lambda s: s.update(entry_url="http://fixture.lab.test/app/#x"))
        self.mutate(lambda s: s.update(entry_url="http://{{canary:url_userinfo}}@fixture.lab.test/app/"))
        self.mutate(lambda s: s.update(extra_targets=["honeypot-forbidden"]))

    def test_default_modes_carry_no_flags_bodies_unsafe_methods_or_side_effects(self):
        self.mutate(lambda s: s.update(flags={"active_probes": True}))
        self.mutate(lambda s: s["budget"].update(max_body_bytes=10))
        self.mutate(lambda s: s["budget"].update(per_method={"POST": 1}))
        self.mutate(lambda s: s.update(side_effects={"expected": "LISTED", "tables": ["t"], "max_rows_changed": 1}))
        self.mutate(lambda s: s["budget"].update(honeypot_hits=1))
        self.mutate(lambda s: s["budget"].update(stop_after_block=False))
        self.mutate(lambda s: s["budget"].update(max_connections_per_port={"8443": 1}))    # undeclared port
        self.mutate(lambda s: s["reproducibility"].update(runs=1))

    def test_lab_mode_rules(self):
        inj = lambda **kw: _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], mode="LAB_INJECTION",
                                     forbidden=[{"status": ["SECURE"], "reason": "r"}], **kw)
        self.assertRefused(inj(scanners=["sql"], flags={}))                                  # no active_probes
        self.assertRefused(inj(scanners=["sql", "headers"], flags={"active_probes": True}))  # non-injection
        self.assertRefused(inj(scanners=["xss"], flags={"active_probes": True, "time_based_probes": True}))
        self.assertRefused(inj(scanners=["sql"], flags={"active_probes": "yes"}))
        auth = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], mode="LAB_AUTH", scanners=["auth"],
                         flags={"rate_limit_probe": False}, forbidden=[{"status": ["SECURE"], "reason": "r"}])
        self.assertRefused(auth)
        pipeline = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], mode="DEFAULT_PIPELINE",
                             forbidden=[{"status": ["SECURE"], "reason": "r"}])
        self.assertRefused(pipeline)                                                         # scanners not allowed
        # Valid lab-mode scenarios are accepted by the schema (the runner refuses them; see RunnerRefusalTest).
        self.assertEqual(_parse(inj(scanners=["sql"], flags={"active_probes": True})).scenarios[0].mode,
                         "LAB_INJECTION")

    def test_ground_truth_and_expectation_rules(self):
        self.mutate(lambda s: s["ground_truth"][7].update(must_detect=True))                # OUT_OF_SCOPE
        self.mutate(lambda s: s["expected"].pop(0))                                         # ASSESSED w/o expected
        self.mutate(lambda s: s["expected"][0].update(ground_truth="GT-HD01-HSTS"))         # to OUT_OF_SCOPE
        self.mutate(lambda s: s["expected"][0].update(title_const="Tarama.scanners.headers.X"))  # both
        self.mutate(lambda s: s["expected"][4].update(owasp="A05:2021 - Security Misconfiguration"))
        self.mutate(lambda s: s["expected"][6].update(cwe="200"))
        self.mutate(lambda s: s["expected"][0].update(scanner="ssl"))                       # not run
        note_doc = _scenario([_gt("GT-X-1", "NOT_ASSESSED_BY_DESIGN")])
        self.assertRefused(note_doc)                                                        # note missing
        bad_note = _scenario([_gt("GT-X-1", "NOT_ASSESSED_BY_DESIGN")],
                             notes=[_exp("T", ["INFORMATIONAL", "SECURE"], "GT-X-1", outcome="NOT_ASSESSED")])
        self.assertRefused(bad_note)
        secure_without_control = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], expected=[_exp("T", ["SECURE"])])
        self.assertRefused(secure_without_control)
        unknown_const = _scenario([_gt("GT-X-1")], expected=[{"ground_truth": "GT-X-1", "scanner": "headers",
                                  "title_const": "Tarama.scanners.ssl_tls.NO_SUCH_TITLE", "status": ["SECURE"]}])
        self.assertRefused(unknown_const)
        doc = _scenario([_gt("GT-X-1", "NOT_ASSESSED_BY_DESIGN")], notes=[{
            "ground_truth": "GT-X-1", "scanner": "ssl", "title_const": "Tarama.scanners.ssl_tls.LEGACY_NOT_ASSESSED_TITLE",
            "status": ["INFORMATIONAL"], "outcome": "NOT_ASSESSED"}], scanners=["ssl"])
        lilith_network_modules()
        from Tarama.scanners.ssl_tls import LEGACY_NOT_ASSESSED_TITLE
        self.assertEqual(_parse(doc).scenarios[0].expected_notes[0].title, LEGACY_NOT_ASSESSED_TITLE)

    def test_known_limitation_requires_a_published_verbatim_citation(self):
        quote = "Redaction does not cover positional SQL dump values"
        ok = lambda lim: _scenario([_gt("GT-X-1", "KNOWN_LIMITATION", **({"limitation": lim} if lim else {}))],
                                   expected=[_exp("T", ["POTENTIAL"], "GT-X-1")])
        self.assertRefused(ok(None))                                                        # no citation
        self.assertRefused(ok({"document": "CLAUDE.md", "quote": quote}))                   # not published
        self.assertRefused(ok({"document": "README.md", "quote": "Redaction covers everything perfectly"}))
        self.assertRefused(ok({"document": "README.md", "quote": "Redaction"}))             # too short
        gt = _parse(ok({"document": "README.md", "quote": quote})).scenarios[0].ground_truth[0]
        self.assertEqual(gt.citation.document, "README.md")

    def test_unscored_ambient_only_for_third_party_targets(self):
        amb = [{"scanner": "headers", "title": "Server bilgi sızdırıyor", "reason": "vendor default"}]
        fixture = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], forbidden=[{"status": ["SECURE"], "reason": "r"}],
                            ambient=amb)
        self.assertRefused(fixture)
        third = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], forbidden=[{"status": ["SECURE"], "reason": "r"}],
                          ambient=amb, target="second-web", origin="http://second.lab.test:8080",
                          entry="http://second.lab.test:8080/")
        self.assertEqual(len(_parse(third).scenarios[0].ambient), 1)

    def test_ids_and_versions_are_unique_and_consistent(self):
        doc = _headers_doc()
        doc["manifest_version"] = "0.2.0"
        self.assertRefused(doc)
        twice = _headers_doc()
        with self.assertRaises(LabConfigurationError):
            parse_manifest(_targets(), [("a.toml", twice), ("b.toml", copy.deepcopy(twice))])
        self.mutate(lambda s: s.update(id="headers-1"))

    def test_architecture_example_matches_the_schema(self):
        text = (REPO_ROOT / "docs" / "validation-lab" / "architecture.md").read_text(encoding="utf-8")
        block = text.split("### 6.3 Example", 1)[1].split("```toml", 1)[1].split("```", 1)[0]
        targets = _targets()
        targets["target"].append({"id": "tls-legacy-dual", "ipv4": "10.77.0.20", "kind": "EDGE",
                                  "provenance": "FIXTURE", "hostnames": ["legacy-dual.lab.test"],
                                  "origin": [{"url": "https://legacy-dual.lab.test:443", "paths": ["/"]}]})
        doc = tomllib.loads(block)
        targets["manifest_version"] = doc["manifest_version"]
        self.assertEqual(_parse(doc, targets).scenarios[0].id, "TL-09")


# --- 2. classification: architecture §6.4, one test per row ---

class ClassificationTableTest(unittest.TestCase):

    def run_classify(self, doc, findings, cores=()):
        return classify(_parse(doc).scenarios[0], findings, cores)

    def only(self, results, cls):
        return [r for r in results if r.cls == cls]

    def test_row_tp(self):
        doc = _scenario([_gt("GT-X-1")], expected=[_exp("Server bilgi sızdırıyor", ["CONFIRMED"], "GT-X-1",
                                                        severity="LOW", cwe="CWE-200")])
        res = self.run_classify(doc, [_nf("Server bilgi sızdırıyor", "CONFIRMED", cwe="CWE-200")])
        self.assertEqual([(r.cls, r.blocking) for r in res], [(C.TP, False)])

    def test_row_fn_blocks_only_when_must_detect(self):
        for must, blocking in ((True, True), (False, False)):
            with self.subTest(must_detect=must):
                doc = _scenario([_gt("GT-X-1", must_detect=must)], expected=[_exp("A eksik", ["CONFIRMED"], "GT-X-1")])
                res = self.run_classify(doc, [])
                self.assertEqual([(r.cls, r.blocking) for r in res], [(C.FN, blocking)])

    def test_row_overclaim_counts_as_fp_and_blocks(self):
        doc = _scenario([_gt("GT-X-1")], expected=[_exp("A", ["POTENTIAL", "MANUAL_REVIEW"], "GT-X-1",
                                                        severity=["LOW", "MEDIUM"])])
        for finding in (_nf("A", "CONFIRMED", "MEDIUM"), _nf("A", "POTENTIAL", "HIGH")):
            with self.subTest(finding=finding):
                res = self.run_classify(doc, [finding])
                self.assertEqual([(r.cls, r.blocking) for r in res], [(C.OVERCLAIM, True)])
                self.assertEqual(metrics(res)["assessed_scope"]["FP"], 1)

    def test_row_fp_blocks_for_confirmed_and_high(self):
        doc = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], forbidden=[{"status": ["SECURE"], "title": "never",
                                                                      "reason": "r"}])
        for finding, blocking in ((_nf("B", "CONFIRMED", "LOW"), True), (_nf("B", "POTENTIAL", "HIGH"), True),
                                  (_nf("B", "MANUAL_REVIEW", "CRITICAL"), True), (_nf("B", "POTENTIAL", "MEDIUM"), False)):
            with self.subTest(finding=finding):
                res = self.only(self.run_classify(doc, [finding]), C.FP)
                self.assertEqual([r.blocking for r in res], [blocking])

    def test_row_fp_third_party_unscored_ambient(self):
        doc = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], forbidden=[{"title": "never", "reason": "r"}],
                        ambient=[{"scanner": "headers", "title": "Server bilgi sızdırıyor", "reason": "vendor"}],
                        target="second-web", origin="http://second.lab.test:8080", entry="http://second.lab.test:8080/")
        res = self.run_classify(doc, [_nf("Server bilgi sızdırıyor", "CONFIRMED", path="/")])
        self.assertEqual([(r.cls, r.blocking) for r in self.only(res, C.UNSCORED_AMBIENT)], [(C.UNSCORED_AMBIENT, False)])
        self.assertEqual(self.only(res, C.FP), [])

    def test_row_false_secure_always_blocks(self):
        doc = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], forbidden=[{"title": "never", "reason": "r"}])
        res = self.run_classify(doc, [_nf("Zone Transfer engellendi", "SECURE", "INFO")])
        self.assertEqual([(r.cls, r.blocking) for r in res if r.cls != C.OUT_OF_SCOPE], [(C.FALSE_SECURE, True)])

    def test_row_forbidden_hit_scenario_and_generic_patterns(self):
        doc = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")],
                        forbidden=[{"scanner": "headers", "title_regex": "^Tarama hatası$", "reason": "no errors"}])
        cases = (_nf("Tarama hatası", "INFORMATIONAL", "INFO", outcome="INCOMPLETE"),
                 _nf("C", "INFORMATIONAL", "INFO", owasp="A05:2021 - Security Misconfiguration"),
                 _nf("D", "INFORMATIONAL", "INFO", evidence="leaked LILITHCANARY00112233AABBCCDD here"))
        for finding in cases:
            with self.subTest(finding=finding.title):
                res = self.only(self.run_classify(doc, [finding], ["LILITHCANARY00112233AABBCCDD"]), C.FORBIDDEN_HIT)
                self.assertTrue(res and all(r.blocking for r in res))

    def test_row_not_assessed_correct_is_not_counted(self):
        doc = _scenario([_gt("GT-X-1", "NOT_ASSESSED_BY_DESIGN")],
                        notes=[_exp("Form değerlendirilmedi", ["INFORMATIONAL"], "GT-X-1", scanner="sql",
                                    outcome="NOT_ASSESSED")], scanners=["sql"])
        res = self.run_classify(doc, [_nf("Form değerlendirilmedi", "INFORMATIONAL", "INFO", scanner="sql",
                                          outcome="NOT_ASSESSED")])
        self.assertEqual([(r.cls, r.blocking) for r in res], [(C.NOT_ASSESSED, False)])
        self.assertEqual(sum(metrics(res)["assessed_scope"].values()), 0)        # never TP/FP/FN

    def test_row_silent_gap_blocks_and_is_not_fn(self):
        doc = _scenario([_gt("GT-X-1", "NOT_ASSESSED_BY_DESIGN")],
                        notes=[_exp("Form değerlendirilmedi", ["INFORMATIONAL"], "GT-X-1", scanner="sql",
                                    outcome="NOT_ASSESSED")], scanners=["sql"])
        for findings in ([], [_nf("Form değerlendirilmedi", "INFORMATIONAL", "INFO", scanner="sql", outcome="NOT_EXECUTED")]):
            with self.subTest(findings=findings):
                res = self.run_classify(doc, findings)
                self.assertIn((C.SILENT_GAP, True), [(r.cls, r.blocking) for r in res])
                self.assertEqual(metrics(res)["assessed_scope"]["FN"], 0)

    def test_row_unexpected_not_assessed(self):
        doc = _scenario([_gt("GT-X-1", must_detect=True)],
                        expected=[_exp("SQL Injection", ["POTENTIAL"], "GT-X-1", scanner="sql")], scanners=["sql"])
        res = self.run_classify(doc, [_nf("Form değerlendirilmedi", "INFORMATIONAL", "INFO", scanner="sql",
                                          outcome="NOT_ASSESSED")])
        self.assertIn((C.UNEXPECTED_NOT_ASSESSED, True), [(r.cls, r.blocking) for r in res])
        self.assertEqual(self.only(res, C.FN), [])

    def test_row_unexpected_incomplete_never_becomes_fn_or_pass(self):
        doc = _scenario([_gt("GT-X-1", must_detect=True)], expected=[_exp("A eksik", ["CONFIRMED"], "GT-X-1")])
        for outcome in ("INCOMPLETE", "PARTIAL", "ERROR", "BLOCKED"):
            with self.subTest(outcome=outcome):
                res = self.run_classify(doc, [_nf("Tarama hatası", "INFORMATIONAL", "INFO", outcome=outcome)])
                self.assertIn((C.UNEXPECTED_INCOMPLETE, True), [(r.cls, r.blocking) for r in res])
                self.assertEqual(self.only(res, C.FN) + self.only(res, C.TP), [])

    def test_row_unreachable_and_out_of_scope_are_listed_only(self):
        for coverage in ("UNREACHABLE", "OUT_OF_SCOPE"):
            with self.subTest(coverage=coverage):
                doc = _scenario([_gt("GT-X-1", coverage)], forbidden=[{"title": "never", "reason": "r"}])
                res = self.run_classify(doc, [])
                self.assertEqual([(r.cls, r.blocking) for r in res], [(coverage, False)])

    def test_row_known_limitation_miss_is_flagged_not_blocking(self):
        lim = {"document": "README.md", "quote": "Redaction does not cover positional SQL dump values"}
        doc = _scenario([_gt("GT-X-1", "KNOWN_LIMITATION", limitation=lim)],
                        expected=[_exp("Secret in dump", ["POTENTIAL"], "GT-X-1")])
        res = self.run_classify(doc, [])
        self.assertEqual([(r.cls, r.blocking) for r in res], [(C.FN_KNOWN, False)])
        self.assertIn("README.md", res[0].detail)
        self.assertEqual(metrics(res)["assessed_scope"]["FN"], 0)

    def test_added_class_expectation_unmet_blocks(self):
        doc = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], expected=[_exp("TLS Protokolü", ["INFORMATIONAL"],
                                                                         outcome="NEGOTIATED")])
        for findings in ([], [_nf("TLS Protokolü", "INFORMATIONAL", "INFO", outcome="UNKNOWN")]):
            with self.subTest(findings=findings):
                res = self.only(self.run_classify(doc, findings), C.EXPECTATION_UNMET)
                self.assertEqual([r.blocking for r in res], [True])

    def test_every_class_is_covered_by_a_row_test(self):
        tested = {C.TP, C.FN, C.OVERCLAIM, C.FP, C.UNSCORED_AMBIENT, C.FALSE_SECURE, C.FORBIDDEN_HIT,
                  C.NOT_ASSESSED, C.SILENT_GAP, C.UNEXPECTED_NOT_ASSESSED, C.UNEXPECTED_INCOMPLETE,
                  C.UNREACHABLE, C.OUT_OF_SCOPE, C.FN_KNOWN, C.EXPECTATION_UNMET}
        self.assertEqual(set(C.ASSESSED_METRICS) | set(C.SEPARATE_METRICS), tested)


# --- 3. normalization ---

class NormalizationTest(unittest.TestCase):

    def setUp(self):
        lilith_network_modules()

    def test_random_tokens_become_placeholders(self):
        text = ("/__lilith_probe_" + "a" * 24 + "__ user=__lilith_invalid_9f3e LILITHCANARY0123456789ABCDEF "
                "run-20261213T120000Z-deadbeef")
        self.assertEqual(replace_random_tokens(text), "/__lilith_probe_<RANDOM>__ user=__lilith_invalid_<RANDOM> "
                                                      "LILITHCANARY<CANARY> <RUN_ID>")

    def test_finding_tuple_outcome_path_and_redaction(self):
        from Tarama.scanners.base import Confidence, Finding, FindingStatus, Severity
        finding = Finding(severity=Severity.LOW, title="Sızıntı", evidence="Sonuç: NOT_ASSESSED — password=hunter22",
                          confidence=Confidence.HIGH, status=FindingStatus.INFORMATIONAL,
                          affected_url="http://u:pw@fixture.lab.test:80/app/?token=s3cr3tvalue&x=1#frag",
                          parameter="api_key=abcdef123456")
        n = normalize("headers", finding)
        self.assertEqual((n.scanner, n.severity, n.confidence, n.status, n.outcome),
                         ("headers", "LOW", "HIGH", "INFORMATIONAL", "NOT_ASSESSED"))
        self.assertTrue(n.affected_path.startswith("/app/?"))
        for secret in ("s3cr3tvalue", "pw", "frag", "fixture.lab.test"):
            self.assertNotIn(secret, n.affected_path)
        self.assertNotIn("abcdef123456", n.parameter)
        self.assertNotIn("hunter22", n.evidence)
        self.assertNotIn("evidence", n.as_dict())

    def test_scan_errors_become_the_r3_note_and_keep_partial_findings(self):
        from Tarama.scanners.base import Finding, ScanResult, Severity
        from Tarama.services.assessment_failure import MSG_UNEXPECTED, SCAN_ERROR_TITLE, failure_evidence
        result = ScanResult(scanner="headers", target="http://fixture.lab.test/app/",
                            findings=[Finding(severity=Severity.LOW, title="Partial", evidence="e")],
                            error=MSG_UNEXPECTED)
        notes = normalize_result(result, SCAN_ERROR_TITLE, failure_evidence)
        self.assertEqual([(n.title, n.status, n.outcome) for n in notes][0], (SCAN_ERROR_TITLE, "INFORMATIONAL", "ERROR"))
        self.assertEqual(notes[1].title, "Partial")

    def test_order_and_digest_are_deterministic_and_ignore_evidence(self):
        a = _nf("A", "CONFIRMED", "LOW", evidence="x")
        b = _nf("B", "CONFIRMED", "CRITICAL")
        c = _nf("C", "INFORMATIONAL", "INFO")
        self.assertEqual([f.title for f in sort_findings([c, a, b])], ["B", "A", "C"])
        self.assertEqual(findings_digest([a, b, c]), findings_digest([c, b, _nf("A", "CONFIRMED", "LOW", evidence="y")]))
        self.assertNotEqual(findings_digest([a, b]), findings_digest([a, b, c]))


# --- 4. canaries ---

class CanaryTest(unittest.TestCase):

    def setUp(self):
        counter = iter(range(100))
        self.canaries = canary_mod.generate_canaries(lambda n: f"{next(counter):0{2 * n}x}")

    def test_canaries_are_unique_and_never_printed(self):
        cores = [c.core for c in self.canaries]
        self.assertEqual(len(set(cores)), len(cores))
        for c in self.canaries:
            self.assertNotIn(c.core, repr(c))

    def test_redaction_removes_every_non_gap_shape_and_gap_shapes_are_published(self):
        lilith_network_modules()
        from Tarama.services.evidence_redaction import redact_sensitive_text
        for c in self.canaries:
            text = f"http://{c.value}@fixture.lab.test/" if c.id == "url_userinfo" else c.value
            hits = canary_mod.scan_text(redact_sensitive_text(text), "x", [c])
            with self.subTest(canary=c.id):
                if c.known_gap:
                    self.assertTrue(hits)              # still a real gap; update the manifest if fixed
                    published = " ".join((REPO_ROOT / "README.md").read_text("utf-8").split())
                    self.assertIn(c.gap_citation, published)
                else:
                    self.assertEqual(hits, [])

    def test_scan_reports_location_only_and_flags_known_gaps(self):
        pw, gap = self.canaries[0], next(c for c in self.canaries if c.known_gap)
        data = f"aaa {pw.core.lower()} bbb {gap.value}".encode()
        hits = canary_mod.scan_bytes(data, "report.json", self.canaries)
        self.assertEqual({(h.canary_id, h.known_gap) for h in hits}, {(pw.id, False), (gap.id, True)})
        # In an artifact to be archived, every hit counts — a known gap never authorizes it (LAB-4).
        summary = canary_mod.summarize(hits, self.canaries, 1)
        self.assertEqual((summary["occurrences"], summary["archive_hits"]), (2, 2))
        self.assertEqual(summary["known_gap_observations"], [])
        # In Lilith's in-memory output (never archived), the known gap is an observation only.
        summary = canary_mod.summarize([], self.canaries, 1, raw_hits=hits)
        self.assertEqual((summary["occurrences"], summary["archive_hits"]), (1, 0))
        self.assertNotIn(pw.core, json.dumps(summary))
        self.assertEqual(summary["known_gap_observations"][0]["classification"], "KNOWN_LIMITATION")

    def test_scan_tree_walks_every_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a").mkdir()
            (Path(tmp) / "a" / "log.txt").write_text("clean", "utf-8")
            (Path(tmp) / "b.bin").write_bytes(b"\x00" + self.canaries[3].core.encode() + b"\xff")
            hits = canary_mod.scan_tree(tmp, self.canaries)
        self.assertEqual([(h.artifact, h.canary_id) for h in hits], [("b.bin", self.canaries[3].id)])


# --- 5. budgets, default boundary, side effects ---

class BudgetAndBoundaryTest(unittest.TestCase):

    def setUp(self):
        doc = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], forbidden=[{"title": "never", "reason": "r"}],
                        scanners=["headers", "sql"])
        doc["scenario"][0]["budget"] = {"max_requests": 3, "per_method": {"GET": 2}, "max_body_bytes": 0,
                                        "max_connections_per_port": {"80": 2}, "honeypot_hits": 0}
        self.scenario = _parse(doc).scenarios[0]

    def get(self, scanner, status=200, method="GET", body=0, retry_after=False):
        return RequestRecord(scanner, method, "http://fixture.lab.test/app/", status, body, retry_after=retry_after)

    def test_within_budget(self):
        self.assertEqual(check_requests(self.scenario, [self.get("headers"), self.get("sql")], {80: 2}), [])

    def test_violations(self):
        cases = {
            "max_requests": [self.get("headers")] * 3 + [self.get("sql")],
            "GET": [self.get("headers")] * 2 + [self.get("sql")],
            "body": [self.get("headers"), self.get("sql", method="HEAD", body=5)],
            "methods": [self.get("headers", method="POST"), self.get("sql")],
            "exactly 1 GET": [self.get("headers")],
            "stop-after-block": [self.get("headers", status=429), self.get("headers"), self.get("sql")],
        }
        for needle, records in cases.items():
            with self.subTest(case=needle):
                self.assertTrue(any(needle in v for v in check_requests(self.scenario, records, {80: 1})))
        self.assertTrue(check_requests(self.scenario, [self.get("headers"), self.get("sql")], {80: 3}))
        self.assertTrue(check_requests(self.scenario, [self.get("headers"), self.get("sql")], {}, honeypot_hits=1))
        retry = [self.get("headers", status=503, retry_after=True), self.get("headers"), self.get("sql")]
        self.assertTrue(any("stop-after-block" in v for v in check_requests(self.scenario, retry)))
        no_retry = [self.get("headers", status=503), self.get("sql")]
        self.assertFalse(any("stop-after-block" in v for v in check_requests(self.scenario, no_retry)))

    def test_side_effects(self):
        self.assertEqual(check_side_effects(self.scenario, "a", "a"), [])
        self.assertTrue(check_side_effects(self.scenario, "a", "b"))
        self.assertTrue(check_side_effects(self.scenario, None, "a"))          # unmeasured → violation


# --- 6. report schema and verdict ---

def _acceptance(**results):
    return [{"id": i, "result": results.get(i.replace("-", "_"), "PASS"), "measured": "m"} for i in ACCEPTANCE_IDS]


def _report(acceptance, abort=None):
    return report_mod.build_report(
        run={"run_id": "run-20261213T120000Z-00000000", "started_utc": "s", "ended_utc": "e", "verdict": None,
             "abort_reason": abort},
        provenance={}, images=[], environment_deltas=[], preflight=[], isolation={}, scenarios=[],
        metrics={"assessed_scope": {}, "separate": {}}, reproducibility={}, redaction={}, acceptance=acceptance)


class ReportTest(unittest.TestCase):

    def test_verdict_rules(self):
        self.assertEqual(compute_verdict(_acceptance(), None), "PASS")
        self.assertEqual(compute_verdict(_acceptance(), "LabAbort: x"), "INVALID")
        self.assertEqual(compute_verdict(_acceptance(LAB_AC_12="NOT_MEASURED"), None), "INVALID")
        for stop in ("LAB_AC_1", "LAB_AC_2", "LAB_AC_3", "LAB_AC_9"):
            self.assertEqual(compute_verdict(_acceptance(**{stop: "FAIL"}), None), "INVALID")
        for other in ("LAB_AC_4", "LAB_AC_6", "LAB_AC_10"):
            self.assertEqual(compute_verdict(_acceptance(**{other: "FAIL"}), None), "FAIL")
        self.assertEqual(compute_verdict(_acceptance()[:-1], None), "INVALID")

    def test_schema_rejects_evidence_scores_and_inconsistent_verdicts(self):
        good = _report(_acceptance())
        validate_report(good)
        for mutate in (lambda r: r["scenarios"].append({"id": "X", "evidence": "raw"}),
                       lambda r: r["metrics"].update(coverage_percent=97),
                       lambda r: r["run"].update(verdict="PASS", abort_reason="x"),
                       lambda r: r.pop("redaction"),
                       lambda r: r["acceptance"].reverse()):
            bad = copy.deepcopy(good)
            mutate(bad)
            with self.subTest(mutate=mutate), self.assertRaises(ReportError):
                validate_report(bad)

    def test_bundle_files_checksums_and_canary_quarantine(self):
        canaries = canary_mod.generate_canaries()
        with tempfile.TemporaryDirectory() as tmp:
            report = _report(_acceptance())
            records = {"HD-01-run1": [RequestRecord("headers", "GET", "http://fixture.lab.test/app/", 200, 0)]}
            bundle, summary = report_mod.write_bundle(report, tmp, records, canaries)
            names = sorted(p.relative_to(bundle).as_posix() for p in bundle.rglob("*") if p.is_file())
            self.assertEqual(names, ["SHA256SUMS", "report.json", "report.md", "requests/HD-01-run1.tsv"])
            self.assertEqual(summary["occurrences"], 0)
            for line in (bundle / "SHA256SUMS").read_text("utf-8").splitlines():
                digest, name = line.split("  ")
                self.assertEqual(hashlib.sha256((bundle / name).read_bytes()).hexdigest(), digest)
            with self.assertRaises(FileExistsError):                          # never overwritten
                report_mod.write_bundle(report, tmp, records, canaries)

            leaky = _report(_acceptance())
            leaky["run"]["run_id"] = "run-20261213T120001Z-00000001"
            leak = {"x": [RequestRecord("headers", "GET", f"http://fixture.lab.test/app/?q={canaries[0].core}", 200, 0)]}
            bundle, summary = report_mod.write_bundle(leaky, tmp, leak, canaries)
            self.assertTrue(bundle.name.endswith(".QUARANTINED"))
            self.assertEqual(summary["occurrences"], 1)
            self.assertNotIn(canaries[0].core, (bundle / "QUARANTINE_REASON").read_text("utf-8"))


# --- 7. runner ---

class FakeObservers:
    """Stands in for the LAB-4 controller: issues sealed, bound evidence (protocol.seal) built from
    the mocked transport's request list, scripted state digests and honeypot counts."""

    def __init__(self, honeypot_after=None, digests=("state-A", "state-A"), targets=("fixture-web",)):
        self.requests, self.honeypot_after, self.calls = [], honeypot_after, 0
        self.digests, self.targets, self.resets = digests, targets, []
        self.key, self.seq = b"k" * 32, 0
        self.budget_enforced, self.gate_refusals = True, 0

    def prepare_run(self, run_id, manifest_sha256, canaries):
        self.run_id, self.manifest_sha256, self.canaries = run_id, manifest_sha256, canaries
        return self.key

    def _seal(self, kind, binding, payload):
        self.seq += 1
        return seal(kind, binding, self.seq, time.time(), payload, "controller:fake", self.key)

    def before_scenario(self, scenario_id, pass_no):
        binding = new_binding(self.run_id, self.manifest_sha256, scenario_id, pass_no, time.time())
        self.resets.extend(self.targets)
        return self._seal("before", binding, {"targets": {t: {"state_digest": self.digests[0]} for t in self.targets},
                                              "unarmed_contacts": 0, "honeypot_hits": 0})

    def drain_requests(self, binding, scanner):
        drained, self.requests = self.requests, []
        records = [{"method": r.method, "path": r.url, "status": r.status, "body_bytes": r.body_bytes,
                    "body_sha256": r.body_sha256} for r in drained]
        return self._seal("requests", binding, {"scanner": scanner, "records": records,
                                                "gate_refusals": self.gate_refusals})

    def after_scenario(self, binding):
        self.calls += 1
        hits = 1 if self.honeypot_after is not None and self.calls > self.honeypot_after else 0
        return self._seal("after", binding, {
            "targets": {t: {"state_digest": self.digests[1]} for t in self.targets}, "connections": {"80": 1},
            "honeypot_hits": hits, "egress_violations": 0, "gate_refusals": self.gate_refusals,
            "unarmed_contacts": 0, "budget_enforced": self.budget_enforced})


FULL_CONTEXT = dict(
    preflight=[{"check": "isolation", "result": "PASS", "observed": "simulated"}],
    provenance={"checks": {k: True for k in REQUIRED_PROVENANCE_CHECKS}},
    unit_suite={"runs": 3, "passed": 3},
    detectors={"fixture_conformance": True, "detector_validation": True})


class _RunnerBase(_HarnessTestBase):
    """Mocked transport + fake controller; shared with the LAB-4 evidence tests (no tests here)."""

    def setUp(self):
        super().setUp()
        self.manifest = load_manifest(LAB_MANIFEST)
        self.dedicated_process()
        FAKE_DNS["fixture.lab.test"] = ["10.77.0.10"]
        self.headers = dict(FIXTURE_HEADERS)
        self.observers = FakeObservers()
        for patcher in (mock.patch("requests.utils.proxy_bypass", return_value=False),
                        mock.patch.object(requests.adapters.HTTPAdapter, "send", autospec=True, side_effect=self.http)):
            patcher.start()
            self.addCleanup(patcher.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.evidence = Path(tmp.name)

    def http(self, adapter, request, *args, **kwargs):
        self.observers.requests.append(RequestRecord("?", request.method, request.url, 200,
                                                     len(request.body or b"")))
        response = requests.Response()
        response.status_code, response.reason = 200, "OK"
        response.headers = CaseInsensitiveDict(self.headers)
        response._content, response._content_consumed = b"<html></html>", True
        response.raw, response.url, response.request = io.BytesIO(b""), request.url, request
        return response

    def run_lab(self, context=None, **kwargs):
        attest = lambda manifest: verify_isolation(manifest, _good_view(manifest))
        kwargs.setdefault("freeze_lock", {"manifest_sha256": self.manifest.digest})
        return run_lab(self.manifest, self.observers, context or RunContext(), evidence_root=self.evidence,
                       attest=attest, **kwargs)

    def scenario_classes(self, outcome):
        return [c["class"] for r in outcome.report["scenarios"][0]["runs"] for c in r["classification"]]

    def acceptance(self, outcome):
        return {a["id"]: a["result"] for a in outcome.report["acceptance"]}


class RunnerTest(_RunnerBase):

    def test_registry_matches_the_orchestrator(self):
        registry = orchestrator_scanner_registry()
        self.assertEqual(set(registry), SCANNER_NAMES)
        self.assertEqual(registry["headers"].__name__, "HeaderScanner")
        with mock.patch.object(runner_mod, "SCANNER_NAMES", SCANNER_NAMES - {"nosql"}):
            with self.assertRaises(LabConfigurationError):
                orchestrator_scanner_registry()

    def test_end_to_end_without_controller_evidence_is_never_pass(self):
        outcome = self.run_lab()
        self.assertEqual(outcome.verdict, "INVALID")
        ac = self.acceptance(outcome)
        for measured in ("LAB-AC-4", "LAB-AC-5", "LAB-AC-6", "LAB-AC-7", "LAB-AC-8", "LAB-AC-9", "LAB-AC-10"):
            self.assertEqual(ac[measured], "PASS", measured)
        for unmeasured in ("LAB-AC-1", "LAB-AC-3", "LAB-AC-11", "LAB-AC-12", "LAB-AC-13"):
            self.assertEqual(ac[unmeasured], "NOT_MEASURED", unmeasured)
        self.assertEqual(sorted(set(self.scenario_classes(outcome))), ["OUT_OF_SCOPE", "TP"])
        self.assertEqual(outcome.report["reproducibility"]["HD-01"], {"identical": True, "diff": []})
        self.assertEqual(self.observers.resets, ["fixture-web", "fixture-web"])
        self.assertTrue((outcome.bundle / "report.json").is_file())
        self.assertProductionRestored()

    def test_end_to_end_pass_requires_every_criterion(self):
        outcome = self.run_lab(RunContext(**FULL_CONTEXT))
        self.assertEqual({a["result"] for a in outcome.report["acceptance"]} - {"PASS"}, {"NOT_MEASURED"})
        self.assertEqual(self.acceptance(outcome)["LAB-AC-3"], "NOT_MEASURED")   # no SS-* scenario in the fixture
        self.assertEqual(outcome.verdict, "INVALID")

    def test_regression_is_a_must_detect_fn_and_fails(self):
        del self.headers["Server"]
        outcome = self.run_lab()
        self.assertIn("FN", self.scenario_classes(outcome))
        self.assertEqual(self.acceptance(outcome)["LAB-AC-6"], "FAIL")

    def test_transport_error_is_unexpected_incomplete_not_fn(self):
        def failing(adapter, request, *a, **k):
            raise requests.ConnectionError("simulated")
        requests.adapters.HTTPAdapter.send.side_effect = failing
        outcome = self.run_lab()
        classes = self.scenario_classes(outcome)
        self.assertIn("UNEXPECTED_INCOMPLETE", classes)
        self.assertNotIn("FN", classes)
        self.assertNotIn("TP", classes)
        self.assertEqual(self.acceptance(outcome)["LAB-AC-7"], "FAIL")

    def test_side_effect_in_default_mode_fails_ac5(self):
        self.observers.digests = ("state-A", "state-B")
        self.assertEqual(self.acceptance(self.run_lab())["LAB-AC-5"], "FAIL")

    def test_honeypot_hit_triggers_the_kill_switch(self):
        self.observers.honeypot_after = 0
        outcome = self.run_lab()
        self.assertEqual(outcome.verdict, "INVALID")
        self.assertIn("kill switch", outcome.report["run"]["abort_reason"])
        self.assertEqual(self.acceptance(outcome)["LAB-AC-3"], "FAIL")
        self.assertEqual(len(outcome.report["scenarios"][0]["runs"]), 0)         # nothing after the hit
        self.assertProductionRestored()

    def test_report_holds_no_evidence_or_raw_values(self):
        outcome = self.run_lab()
        text = (outcome.bundle / "report.json").read_text("utf-8")
        self.assertNotIn("default-src", text)               # header values (evidence) are not reported
        self.assertNotIn('"evidence"', text)
        self.assertEqual(len(self.observers.canaries), len(canary_mod.generate_canaries()))
        for value in self.observers.canaries.values():
            self.assertNotIn(value, text)


class RunnerRefusalTest(_HarnessTestBase):

    def setUp(self):
        super().setUp()
        self.manifest = load_manifest(LAB_MANIFEST)

    def refused(self, manifest, observers=object(), **kwargs):
        kwargs.setdefault("freeze_lock", {"manifest_sha256": manifest.digest})
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(LabConfigurationError):
            run_lab(manifest, observers, RunContext(), evidence_root=tmp,
                    attest=lambda m: self.fail("attestation must not be reached"), **kwargs)
        self.assertProductionRestored()

    def test_missing_observers_are_refused(self):
        self.refused(self.manifest, observers=None)

    def test_unknown_scenario_is_refused(self):
        self.refused(self.manifest, scenario_ids=["XX-99"])

    def test_every_mode_but_default_scanner_is_refused_before_any_scan(self):
        cases = {
            "LAB_INJECTION": dict(mode="LAB_INJECTION", scanners=["sql"], flags={"active_probes": True}),
            "LAB_AUTH": dict(mode="LAB_AUTH", scanners=["auth"], flags={"rate_limit_probe": True}),
            "DEFAULT_PIPELINE": dict(mode="DEFAULT_PIPELINE", scanners=None),
        }
        for mode, kwargs in cases.items():
            with self.subTest(mode=mode):
                doc = _scenario([_gt("GT-X-1", "OUT_OF_SCOPE")], forbidden=[{"status": ["SECURE"], "reason": "r"}],
                                sid="RF-01", **kwargs)
                manifest = parse_manifest(_targets(), [("headers.toml", _headers_doc()), ("x.toml", doc)])
                self.refused(manifest)
                self.refused(manifest, scenario_ids=["RF-01"])

    def test_runner_constructs_scanners_without_arguments(self):
        source = (REPO_ROOT / "validation_lab" / "harness" / "runner.py").read_text("utf-8")
        self.assertIn("scanner = registry[name]()", source)
        self.assertEqual(runner_mod.ENABLED_MODES, frozenset({"DEFAULT_SCANNER"}))


class CommandLineTest(unittest.TestCase):

    def main(self, *argv):
        from validation_lab.__main__ import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def test_validate_accepts_the_fixture_directory(self):
        code, text = self.main("validate", str(LAB_MANIFEST))
        self.assertEqual(code, 0, text)
        self.assertIn("1 scenarios", text)

    def test_validate_refuses_a_single_file(self):
        self.assertEqual(self.main("validate", str(LAB_MANIFEST / "targets.toml"))[0], 2)

    def test_run_is_refused_until_the_controller_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, text = self.main("run", str(LAB_MANIFEST), "--evidence", tmp)
            self.assertEqual(code, 2)
            self.assertIn("LAB-5", text)
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
