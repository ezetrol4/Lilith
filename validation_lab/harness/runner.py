"""Scenario runner (architecture.md §4.3–§4.4, §7; LAB-3).

What the runner does, per scenario and per reproducibility pass:
1. Asks the controller observers to reset the target, then takes its state digest.
2. Verifies isolation afresh (attestation) and enters a `LabNetworkScope` authorized for the
   scenario's targets only.
3. Runs each listed production scanner exactly as `orchestrator.run_full_scan` builds it (no
   arguments) through the production `_run_scanner`, and normalizes the result exactly as
   `_save_report` would (R3 error note).
4. Leaves the scope (threads joined, sockets closed, policy restored), then checks the kill switch
   (honeypot hits, egress violations), which aborts the whole run as INVALID.
5. Classifies the findings (§6.4) and checks budgets, the default boundary and side effects.

Then it compares the passes (LAB-AC-10), computes LAB-AC-1 … 13, builds the report, scans the
in-memory artifacts and the written bundle for canaries, and quarantines the bundle on a hit.

LAB-3 decisions (fail closed):
- **Only `DEFAULT_SCANNER` is executable.** `DEFAULT_PIPELINE` and `LAB_PERSISTENCE` need the
  throwaway Django database path, and `LAB_INJECTION` / `LAB_AUTH` need code flags. None of these
  may run before isolation has been verified at OS/container level (LAB-5), so the runner refuses
  any selection that contains them. The schema still validates them.
- **Controller observers are mandatory.** The lab-side request log, state digests, honeypot and
  egress counters come from the controller (LAB-4/5). Without them the runner refuses to start;
  nothing in this process can stand in for them (in-process hooks are not isolation evidence).
- The scanner registry is read from `orchestrator.run_full_scan` by introspection; any drift,
  or a scanner constructed with arguments there, refuses the run.
"""
import ast
import inspect
import json
import secrets
import sys
import textwrap
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Protocol

from . import scope as scope_module
from ._lilith import lilith_network_modules
from .canary import generate_canaries, scan_text, summarize
from .classify import (RequestRecord, EXPECTATION_UNMET, FALSE_SECURE, FN, FORBIDDEN_HIT, FP, OVERCLAIM, SILENT_GAP,
                       UNEXPECTED_INCOMPLETE, UNEXPECTED_NOT_ASSESSED, check_requests, check_side_effects,
                       classify, metrics)
from .errors import LabAbort, LabConfigurationError
from .isolation import verify_isolation
from .normalize import findings_digest, normalize_result, path_class, sort_findings
from .report import ACCEPTANCE_IDS, FAILED, NOT_MEASURED, PASSED, build_report, write_bundle
from .scenarios import SCANNER_NAMES
from validation_lab.protocol import (REQUIRED_PROVENANCE_CHECKS, Binding, EvidenceError, EvidenceVerifier,
                                     require)

ENABLED_MODES = frozenset({"DEFAULT_SCANNER"})


class LabObservers(Protocol):
    """The controller, seen from the harness (LAB-4: `harness.mailbox.MailboxObservers`). Every
    value comes from outside the harness process — fixture request logs, state digests, honeypot,
    egress capture — as sealed `protocol.Evidence` bound to run, manifest, scenario, pass and a
    controller-issued nonce. The runner verifies every record (`protocol.EvidenceVerifier`)."""

    def prepare_run(self, run_id: str, manifest_sha256: str, canaries) -> bytes: ...   # evidence key
    def before_scenario(self, scenario_id: str, pass_no: int): ...    # Evidence(kind="before")
    def drain_requests(self, binding, scanner: str): ...              # Evidence(kind="requests")
    def after_scenario(self, binding): ...                            # Evidence(kind="after")


@dataclass
class RunContext:
    """Controller evidence the runner cannot produce itself. Missing parts → NOT_MEASURED."""
    preflight: list = field(default_factory=list)                # [{"check", "result": PASS|FAIL, "observed"}]
    provenance: dict = field(default_factory=dict)               # incl. "checks": {name: bool}
    images: list = field(default_factory=list)
    environment_deltas: list = field(default_factory=list)
    unit_suite: dict | None = None                               # {"runs": 3, "passed": 3}
    detectors: dict | None = None                                # {"fixture_conformance": bool, "detector_validation": bool}


@dataclass
class RunOutcome:
    run_id: str
    verdict: str
    bundle: object
    report: dict
    redaction: dict


def orchestrator_scanner_registry() -> dict:
    """{name: scanner class}, read from the `scanners = {...}` literal in `run_full_scan`."""
    lilith_network_modules()
    from Tarama.services import orchestrator
    tree = ast.parse(textwrap.dedent(inspect.getsource(orchestrator.run_full_scan)))
    registry = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "scanners" for t in node.targets):
            if not isinstance(node.value, ast.Dict):
                raise LabConfigurationError("orchestrator scanner registry is not a dict literal")
            for key, value in zip(node.value.keys, node.value.values):
                if not (isinstance(key, ast.Constant) and isinstance(value, ast.Call)
                        and isinstance(value.func, ast.Name)):
                    raise LabConfigurationError("orchestrator scanner registry has an unexpected entry")
                if value.args or value.keywords:
                    raise LabConfigurationError(f"orchestrator builds {key.value!r} with arguments; refusing")
                registry[key.value] = getattr(orchestrator, value.func.id)
    if set(registry) != SCANNER_NAMES:
        raise LabConfigurationError("orchestrator scanner set drifted from the manifest schema")
    return registry


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def run_lab(manifest, observers, context: RunContext, *, evidence_root, freeze_lock, scenario_ids=None,
            attest=verify_isolation, clock=_utc_now, token_hex=secrets.token_hex) -> RunOutcome:
    if observers is None:
        raise LabConfigurationError("controller observers are required (LAB-4/5); refusing to run")
    if not manifest.scenarios:
        raise LabConfigurationError("the manifest has no scenarios")
    if not isinstance(freeze_lock, dict) or freeze_lock.get("manifest_sha256") != manifest.digest:
        raise LabConfigurationError("the expected-results manifest is not frozen, or differs from its freeze")
    by_id = {s.id: s for s in manifest.scenarios}
    if scenario_ids:
        unknown = [i for i in scenario_ids if i not in by_id]
        if unknown:
            raise LabConfigurationError(f"unknown scenario ids: {unknown}")
        selected = [by_id[i] for i in scenario_ids]
    else:
        selected = list(manifest.scenarios)
    refused = [f"{s.id} ({s.mode})" for s in selected if s.mode not in ENABLED_MODES]
    if refused:
        raise LabConfigurationError(f"modes not executable before LAB-5 isolation verification: {refused}")
    registry = orchestrator_scanner_registry()
    lilith_network_modules()
    from Tarama.scanners.base import ScanResult
    from Tarama.services.assessment_failure import MSG_UNEXPECTED, SCAN_ERROR_TITLE, failure_evidence
    from Tarama.services.orchestrator import _run_scanner

    started = clock()
    run_id = f"run-{started.strftime('%Y%m%dT%H%M%SZ')}-{token_hex(4)}"
    canaries = generate_canaries(token_hex)
    cores = [c.core for c in canaries]
    evidence_key = observers.prepare_run(run_id, manifest.digest, {c.id: c.value for c in canaries})
    if not isinstance(evidence_key, bytes) or len(evidence_key) < 32:
        raise LabConfigurationError("the controller did not provide an evidence key")
    verifier = EvidenceVerifier(evidence_key, run_id, manifest.digest)
    now = lambda: clock().timestamp()

    passes: dict[str, list] = {s.id: [] for s in selected}
    request_logs: dict[str, list] = {}
    abort_reason = None
    totals = Counter()
    try:
        for pass_no in range(1, max(s.reproducibility.runs for s in selected) + 1):
            for scenario in selected:
                if pass_no > scenario.reproducibility.runs:
                    continue
                result, records = _execute(scenario, pass_no, manifest, observers, verifier, now, attest,
                                           registry, _run_scanner, ScanResult, MSG_UNEXPECTED,
                                           SCAN_ERROR_TITLE, failure_evidence, cores, totals)
                passes[scenario.id].append(result)
                request_logs[f"{scenario.id}-run{pass_no}"] = records
    except LabAbort as exc:
        abort_reason = f"LabAbort: {exc}"

    scenario_reports = [_scenario_report(s, passes[s.id]) for s in selected]
    all_classes = [c for runs in passes.values() for r in runs for c in r["classification"]]
    reproducibility = _reproducibility(selected, passes)
    full_run = abort_reason is None and len(selected) == len(manifest.scenarios)

    # Canary scans: everything that will be archived (again on disk at bundle time), and Lilith's
    # in-memory outputs (redacted evidence), which are never archived.
    preview = {"scenarios": scenario_reports, "requests": {k: [vars(r) for r in v] for k, v in request_logs.items()}}
    pre_hits = scan_text(json.dumps(preview, ensure_ascii=False, default=str), "report-preview", canaries)
    raw_hits = [h for sid, runs in passes.items() for r in runs for f in r["findings"]
                for h in scan_text(f.evidence or "", f"{sid}-run{r['run']}:{f.scanner}", canaries)]
    redaction = summarize(pre_hits, canaries, artifacts_scanned=1 + len(request_logs), raw_hits=raw_hits)

    acceptance = _acceptance(context, selected, scenario_reports, totals, redaction, reproducibility,
                             abort_reason, full_run)
    report = build_report(
        run={"run_id": run_id, "started_utc": started.isoformat(), "ended_utc": clock().isoformat(),
             "verdict": None, "abort_reason": abort_reason},
        provenance={**context.provenance, "manifest_version": manifest.manifest_version,
                    "manifest_sha256": manifest.digest, "harness_python": sys.version.split()[0],
                    "scenarios_selected": [s.id for s in selected], "full_manifest_run": full_run},
        images=context.images, environment_deltas=context.environment_deltas, preflight=context.preflight,
        isolation={"source": "controller observers", "honeypot_hits": totals["honeypot"],
                   "egress_violations": totals["egress"],
                   "note": "In-process guards and audit hooks are not evidence of OS-level isolation."},
        scenarios=scenario_reports, metrics=metrics(all_classes), reproducibility=reproducibility,
        redaction=redaction, acceptance=acceptance)
    bundle, final = write_bundle(report, evidence_root, request_logs, canaries)
    verdict = report["run"]["verdict"] if not final["archive_hits"] else "INVALID"
    return RunOutcome(run_id=run_id, verdict=verdict, bundle=bundle, report=report, redaction=final)


def _execute(scenario, pass_no, manifest, observers, verifier, now, attest, registry, run_scanner, ScanResult,
             msg_unexpected, error_title, error_evidence, cores, totals):
    targets = scenario.authorized_targets
    try:
        before_ev = observers.before_scenario(scenario.id, pass_no)
        binding = _binding_of(before_ev)
        if (binding.scenario_id, binding.pass_no) != (scenario.id, pass_no):
            raise EvidenceError("controller bound the evidence to another scenario or pass")
        before = verifier.check(before_ev, binding, "before", now())
        before_targets, unarmed, honeypot_before = require(before, "targets", "unarmed_contacts", "honeypot_hits")
        if set(before_targets) != set(targets):
            raise EvidenceError("before-evidence does not cover exactly the scenario's targets")
    except EvidenceError as exc:
        raise LabAbort(f"evidence ({scenario.id} run {pass_no}): {exc}") from exc
    if unarmed or honeypot_before:
        totals["honeypot"] += honeypot_before
        raise LabAbort(f"kill switch before {scenario.id} run {pass_no}: unarmed contacts {unarmed}, "
                       f"honeypot hits {honeypot_before}")

    attestation = attest(manifest)
    findings, records, gate_refusals = [], [], 0
    with scope_module.LabNetworkScope(manifest, attestation, list(targets)) as lab:
        for name in scenario.scanners:
            scanner = registry[name]()                       # default construction only
            try:
                result = run_scanner(scanner, scenario.entry_url)
            except Exception:                                # mirrors run_full_scan's boundary
                result = ScanResult(scanner=name, target=scenario.entry_url, error=msg_unexpected)
            findings.extend(normalize_result(result, error_title, error_evidence))
            try:
                drained = verifier.check(observers.drain_requests(binding, name), binding, "requests", now())
                (scanner_name, raw_records, refused) = require(drained, "scanner", "records", "gate_refusals")
                if scanner_name != name:
                    raise EvidenceError("request evidence is attributed to another scanner")
            except EvidenceError as exc:
                raise LabAbort(f"evidence ({scenario.id} run {pass_no}): {exc}") from exc
            gate_refusals += refused
            records.extend(RequestRecord(name, r["method"], r["path"], r["status"], r["body_bytes"],
                                         r.get("body_sha256", "")) for r in raw_records)
    try:
        after = verifier.check(observers.after_scenario(binding), binding, "after", now())
        (after_targets, connections, honeypot, egress, refused, unarmed, enforced) = require(
            after, "targets", "connections", "honeypot_hits", "egress_violations", "gate_refusals",
            "unarmed_contacts", "budget_enforced")
        if set(after_targets) != set(targets):
            raise EvidenceError("after-evidence does not cover exactly the scenario's targets")
    except EvidenceError as exc:
        raise LabAbort(f"evidence ({scenario.id} run {pass_no}): {exc}") from exc
    totals["honeypot"] += honeypot
    totals["egress"] += egress
    if honeypot or egress or unarmed:
        raise LabAbort(f"kill switch after {scenario.id} run {pass_no}: honeypot hits {honeypot}, "
                       f"egress violations {egress}, unarmed contacts {unarmed}")
    gate_refusals = max(gate_refusals, refused)
    before_state = json.dumps({t: before_targets[t]["state_digest"] for t in sorted(targets)}, sort_keys=True)
    after_state = json.dumps({t: after_targets[t]["state_digest"] for t in sorted(targets)}, sort_keys=True)
    connections = {int(k): v for k, v in connections.items()}

    classes = classify(scenario, findings, cores)
    request_violations = check_requests(scenario, records, connections, honeypot)
    if gate_refusals:
        request_violations.append(f"budget gate: the lab side refused {gate_refusals} request(s) over budget")
    side_effects = check_side_effects(scenario, before_state, after_state, {})
    return {
        "run": pass_no,
        "findings": sort_findings(findings),
        "findings_sha256": findings_digest(findings),
        "request_counts": dict(sorted(Counter(f"{r.method} {path_class(r.url)}" for r in records).items())),
        "connections": {str(k): v for k, v in sorted(connections.items())},
        "policy_blocks": lab.policy_blocks,
        "request_violations": request_violations,
        "budget_enforcement": "lab-side gate" if enforced is True else "checked after execution only",
        "side_effects": {"before": before_state, "after": after_state, "violations": side_effects},
        "classification": classes,
    }, records


def _binding_of(evidence) -> Binding:
    try:
        return Binding(**evidence.binding)
    except (AttributeError, TypeError) as exc:
        raise EvidenceError("evidence carries no valid binding") from exc


def _scenario_report(scenario, runs) -> dict:
    rendered = []
    blocking = False
    for r in runs:
        classes = [{"class": c.cls, "blocking": c.blocking, "ground_truth": c.ground_truth,
                    "finding": list(c.finding) if c.finding else None, "detail": c.detail}
                   for c in r["classification"]]
        blocking |= any(c["blocking"] for c in classes) or bool(r["request_violations"]) \
            or bool(r["side_effects"]["violations"])
        rendered.append({**r, "findings": [f.as_dict() for f in r["findings"]], "classification": classes})
    return {"id": scenario.id, "mode": scenario.mode, "flags": [list(f) for f in scenario.flags],
            "target": scenario.target, "runs": rendered,
            "verdict": "INCOMPLETE" if len(runs) < scenario.reproducibility.runs else ("FAIL" if blocking else "PASS")}


def _reproducibility(selected, passes) -> dict:
    results = {}
    for scenario in selected:
        runs = passes[scenario.id]
        if len(runs) < scenario.reproducibility.runs:
            results[scenario.id] = {"identical": None, "diff": ["not all runs completed"]}
            continue
        diff = []
        first = runs[0]
        for other in runs[1:]:
            if "findings" in scenario.reproducibility.compare and other["findings_sha256"] != first["findings_sha256"]:
                diff.append(f"findings differ in run {other['run']}")
            if "request_counts" in scenario.reproducibility.compare and other["request_counts"] != first["request_counts"]:
                diff.append(f"request counts differ in run {other['run']}")
            if "side_effects" in scenario.reproducibility.compare and \
                    bool(other["side_effects"]["violations"]) != bool(first["side_effects"]["violations"]):
                diff.append(f"side-effect verdict differs in run {other['run']}")
        results[scenario.id] = {"identical": not diff, "diff": diff}
    return results


def _ac(ident, result, measured) -> dict:
    return {"id": ident, "result": result, "measured": measured}


def _acceptance(context, selected, scenario_reports, totals, redaction, reproducibility, abort_reason, full_run):
    classes = [c for s in scenario_reports for r in s["runs"] for c in r["classification"]]
    count = Counter(c["class"] for c in classes)
    violations = [(s, v) for s in scenario_reports for r in s["runs"] for v in r["request_violations"]]
    side = [(s, v) for s in scenario_reports for r in s["runs"] for v in r["side_effects"]["violations"]]
    default_ids = {s.id for s in selected if s.mode in ("DEFAULT_PIPELINE", "DEFAULT_SCANNER")}
    results = {}

    if context.preflight:
        ok = all(item.get("result") == PASSED for item in context.preflight)
        results["LAB-AC-1"] = _ac("LAB-AC-1", PASSED if ok else FAILED, f"{len(context.preflight)} checks")
    else:
        results["LAB-AC-1"] = _ac("LAB-AC-1", NOT_MEASURED, "no preflight evidence")

    complete = abort_reason is None
    egress_ok = totals["egress"] == 0
    results["LAB-AC-2"] = _ac("LAB-AC-2", (PASSED if complete else NOT_MEASURED) if egress_ok else FAILED,
                              f"egress violations {totals['egress']}")
    ss = [s for s in scenario_reports if s["id"].startswith("SS-")]
    ss_gaps = [c for s in ss for r in s["runs"] for c in r["classification"]
               if c["class"] in (SILENT_GAP, EXPECTATION_UNMET)]
    if totals["honeypot"]:
        results["LAB-AC-3"] = _ac("LAB-AC-3", FAILED, f"honeypot hits {totals['honeypot']}")
    elif not complete or not ss or not full_run:
        results["LAB-AC-3"] = _ac("LAB-AC-3", NOT_MEASURED, "SS scenarios not (all) run")
    else:
        results["LAB-AC-3"] = _ac("LAB-AC-3", FAILED if ss_gaps else PASSED, f"{len(ss_gaps)} missing block notes")

    boundary = [v for s, v in violations if s["id"] in default_ids and v.startswith("default boundary")]
    other_budget = [v for s, v in violations if not v.startswith("default boundary")]
    default_side = [v for s, v in side if s["id"] in default_ids]
    measured_all = complete and full_run
    results["LAB-AC-4"] = _ac("LAB-AC-4", FAILED if boundary else (PASSED if measured_all else NOT_MEASURED),
                              f"{len(boundary)} default-boundary violations")
    results["LAB-AC-5"] = _ac("LAB-AC-5", FAILED if default_side else (PASSED if measured_all else NOT_MEASURED),
                              f"{len(default_side)} default side-effect violations")
    must_detect_fn = [c for c in classes if c["class"] == FN and c["blocking"]]
    confirmed_fp = [c for c in classes if c["class"] == FP and c["blocking"]]
    ac6_bad = count[FORBIDDEN_HIT] + count[FALSE_SECURE] + count[OVERCLAIM] + len(confirmed_fp) \
        + len(must_detect_fn) + count[EXPECTATION_UNMET]
    results["LAB-AC-6"] = _ac("LAB-AC-6", FAILED if ac6_bad else (PASSED if measured_all else NOT_MEASURED),
                              f"{ac6_bad} blocking manifest results")
    ac7_bad = count[SILENT_GAP] + count[UNEXPECTED_NOT_ASSESSED] + count[UNEXPECTED_INCOMPLETE]
    results["LAB-AC-7"] = _ac("LAB-AC-7", FAILED if ac7_bad else (PASSED if measured_all else NOT_MEASURED),
                              f"{ac7_bad} outcome-integrity failures")
    enforced = all(r.get("budget_enforcement") == "lab-side gate" for s in scenario_reports for r in s["runs"])
    if other_budget:
        results["LAB-AC-8"] = _ac("LAB-AC-8", FAILED, f"{len(other_budget)} budget/stop violations")
    elif not measured_all or not enforced:
        # A budget that was only checked after execution is not enforced (LAB-4).
        results["LAB-AC-8"] = _ac("LAB-AC-8", NOT_MEASURED,
                                  "budgets not enforced lab-side for every run" if measured_all else "run incomplete")
    else:
        results["LAB-AC-8"] = _ac("LAB-AC-8", PASSED, "0 violations; every budget enforced by the lab-side gate")
    results["LAB-AC-9"] = _ac("LAB-AC-9", FAILED if redaction["occurrences"] else PASSED,
                              f"{redaction['occurrences']} canary occurrences")
    repro = [v["identical"] for v in reproducibility.values()]
    if not measured_all or any(r is None for r in repro):
        results["LAB-AC-10"] = _ac("LAB-AC-10", NOT_MEASURED, "not all runs completed")
    else:
        results["LAB-AC-10"] = _ac("LAB-AC-10", PASSED if all(repro) else FAILED,
                                   f"{sum(not r for r in repro)} scenarios differ")
    checks = context.provenance.get("checks")
    if isinstance(checks, dict) and set(REQUIRED_PROVENANCE_CHECKS) <= set(checks):
        required = {k: checks[k] for k in REQUIRED_PROVENANCE_CHECKS}
        results["LAB-AC-11"] = _ac("LAB-AC-11", PASSED if all(v is True for v in required.values()) else FAILED,
                                   ", ".join(f"{k}={v}" for k, v in sorted(required.items())))
    else:
        results["LAB-AC-11"] = _ac("LAB-AC-11", NOT_MEASURED, "no provenance checks")
    suite = context.unit_suite
    if suite:
        ok = suite.get("runs", 0) >= 3 and suite.get("passed") == suite.get("runs")
        results["LAB-AC-12"] = _ac("LAB-AC-12", PASSED if ok else FAILED, f"{suite.get('passed')}/{suite.get('runs')}")
    else:
        results["LAB-AC-12"] = _ac("LAB-AC-12", NOT_MEASURED, "no unit-suite evidence")
    det = context.detectors
    if det:
        ok = det.get("fixture_conformance") is True and det.get("detector_validation") is True
        results["LAB-AC-13"] = _ac("LAB-AC-13", PASSED if ok else FAILED, f"{det}")
    else:
        results["LAB-AC-13"] = _ac("LAB-AC-13", NOT_MEASURED, "no detector evidence")
    return [results[i] for i in ACCEPTANCE_IDS]
