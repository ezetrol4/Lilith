"""Classification of observed findings against a scenario (architecture.md §6.4), plus the
budget / default-boundary / side-effect checks (LAB-AC-4, -5, -8).

A positive finding is CONFIRMED, POTENTIAL or MANUAL_REVIEW. A note is INFORMATIONAL with a
`Sonuç:` outcome. `NOT_ASSESSED` is never turned into a false negative, and an incomplete
assessment is never turned into a pass or a false negative.

One class is added to the §6.4 table (documented there): `EXPECTATION_UNMET`. A required
`expected` / `expected_note` entry that is tied to no ground truth, and is missing or matches
with different attributes (not an over-claim), blocks release (LAB-AC-6 requires 100 % of the
required entries).
"""
import re
from collections import Counter
from dataclasses import dataclass

from .normalize import POSITIVE_STATUSES

# Classes, in §6.4 order.
TP, FN, OVERCLAIM, FP, FALSE_SECURE, FORBIDDEN_HIT = "TP", "FN", "OVERCLAIM", "FP", "FALSE_SECURE", "FORBIDDEN_HIT"
NOT_ASSESSED, SILENT_GAP = "NOT_ASSESSED", "SILENT_GAP"
UNEXPECTED_NOT_ASSESSED, UNEXPECTED_INCOMPLETE = "UNEXPECTED_NOT_ASSESSED", "UNEXPECTED_INCOMPLETE"
UNREACHABLE, OUT_OF_SCOPE, FN_KNOWN = "UNREACHABLE", "OUT_OF_SCOPE", "FN_KNOWN"
EXPECTATION_UNMET, UNSCORED_AMBIENT, OBSERVED = "EXPECTATION_UNMET", "UNSCORED_AMBIENT", "OBSERVED"

ASSESSED_METRICS = (TP, FP, FN, OVERCLAIM, FALSE_SECURE)
SEPARATE_METRICS = (NOT_ASSESSED, SILENT_GAP, UNEXPECTED_NOT_ASSESSED, UNEXPECTED_INCOMPLETE,
                    UNREACHABLE, OUT_OF_SCOPE, FN_KNOWN, FORBIDDEN_HIT, EXPECTATION_UNMET, UNSCORED_AMBIENT)

_NOT_ASSESSED_OUTCOMES = frozenset({"NOT_ASSESSED", "NOT_EXECUTED"})
_INCOMPLETE_OUTCOMES = frozenset({"INCOMPLETE", "PARTIAL", "ERROR", "BLOCKED"})
_STATUS_RANK = {"CONFIRMED": 3, "POTENTIAL": 2, "MANUAL_REVIEW": 1}
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_CONFIDENCE_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
_BLOCKING_STATUSES = frozenset({403, 406, 419, 429})


@dataclass(frozen=True)
class Classification:
    cls: str
    blocking: bool
    ground_truth: str | None = None
    finding: tuple | None = None      # NormalizedFinding.key()
    detail: str = ""


@dataclass(frozen=True)
class RequestRecord:
    """One request as seen on the lab side (LAB-4 request log). Bodies are never kept."""
    scanner: str
    method: str
    url: str                          # already redacted by the log writer
    status: int | None
    body_bytes: int
    body_sha256: str = ""
    retry_after: bool = False


# --- finding classification ---

def _identity(m, f) -> bool:
    return (f.scanner == m.scanner and f.title == m.title
            and (m.affected_path is None or f.affected_path == m.affected_path))


def _attributes_ok(m, f) -> bool:
    if f.status not in m.status:
        return False
    if m.severity is not None and f.severity not in m.severity:
        return False
    if m.confidence_min is not None and _CONFIDENCE_RANK.get(f.confidence, -1) < _CONFIDENCE_RANK[m.confidence_min]:
        return False
    return all(getattr(m, name) is None or getattr(m, name) == getattr(f, name)
               for name in ("owasp", "cwe", "outcome"))


def _overclaims(m, f) -> bool:
    status_ceiling = max((_STATUS_RANK.get(s, 0) for s in m.status), default=0)
    if _STATUS_RANK.get(f.status, 0) > status_ceiling:
        return True
    if m.severity is not None:
        severity_ceiling = max(_SEVERITY_RANK[s] for s in m.severity)
        return _SEVERITY_RANK.get(f.severity, 0) > severity_ceiling
    return False


def _forbidden_matches(p, f) -> bool:
    if p.scanner is not None and f.scanner != p.scanner:
        return False
    if p.titles is not None and f.title not in p.titles:
        return False
    if p.title_regex is not None and not p.title_regex.search(f.title or ""):
        return False
    if p.status is not None and f.status not in p.status:
        return False
    if p.cwe is not None and f.cwe != p.cwe:
        return False
    if p.severity_min is not None and _SEVERITY_RANK.get(f.severity, -1) < _SEVERITY_RANK[p.severity_min]:
        return False
    return True


def classify(scenario, findings, canary_cores=()) -> list[Classification]:
    results: list[Classification] = []
    consumed: set[int] = set()                 # indexes of findings explained by an expectation
    gt_by_id = {g.id: g for g in scenario.ground_truth}

    # Generic and scenario forbidden patterns (always blocking).
    canary_re = re.compile("|".join(re.escape(c) for c in canary_cores)) if canary_cores else None
    for f in findings:
        for p in scenario.forbidden:
            if _forbidden_matches(p, f):
                results.append(Classification(FORBIDDEN_HIT, True, finding=f.key(), detail=p.reason))
        if f.owasp and ":2021" in f.owasp:
            results.append(Classification(FORBIDDEN_HIT, True, finding=f.key(), detail="generic: 2021 OWASP label"))
        if canary_re is not None and any(canary_re.search(text or "") for text in
                                         (f.title, f.parameter, f.affected_path, f.evidence)):
            results.append(Classification(FORBIDDEN_HIT, True, finding=f.key(), detail="generic: canary in a finding"))

    # Required entries.
    outcome = {}                               # matcher -> "MATCHED" | OVERCLAIM | "MISMATCH" | "MISSING"
    for m in scenario.expected + scenario.expected_notes:
        candidates = [i for i, f in enumerate(findings) if _identity(m, f)]
        good = [i for i in candidates if _attributes_ok(m, findings[i])]
        if good:
            outcome[m] = "MATCHED"
            consumed.update(good)
        elif candidates:
            over = [i for i in candidates if _overclaims(m, findings[i])]
            outcome[m] = OVERCLAIM if over else "MISMATCH"
            consumed.update(candidates)
            if over:
                results.append(Classification(OVERCLAIM, True, ground_truth=m.ground_truth,
                                              finding=findings[over[0]].key(), detail=m.label))
        else:
            outcome[m] = "MISSING"
        if m.ground_truth is None and outcome[m] in ("MISMATCH", "MISSING"):
            results.append(Classification(EXPECTATION_UNMET, True, detail=f"{m.label}: {outcome[m].lower()}"))

    # Ground truth.
    for gt in scenario.ground_truth:
        if gt.coverage in ("UNREACHABLE", "OUT_OF_SCOPE"):
            results.append(Classification(gt.coverage, False, ground_truth=gt.id))
            continue
        if gt.coverage == "NOT_ASSESSED_BY_DESIGN":
            notes = [m for m in scenario.expected_notes if m.ground_truth == gt.id]
            ok = all(outcome[m] == "MATCHED" for m in notes)
            results.append(Classification(NOT_ASSESSED if ok else SILENT_GAP, not ok, ground_truth=gt.id))
            continue
        entries = [m for m in scenario.expected if m.ground_truth == gt.id]
        states = {outcome[m] for m in entries}
        if states == {"MATCHED"}:
            results.append(Classification(TP, False, ground_truth=gt.id))
            continue
        if OVERCLAIM in states:
            continue                           # already recorded (counted as FP)
        if gt.coverage == "KNOWN_LIMITATION":
            results.append(Classification(FN_KNOWN, False, ground_truth=gt.id,
                                          detail=f"{gt.citation.document}: {gt.citation.quote[:80]}"))
            continue
        scanners = {m.scanner for m in entries}
        notes = [f for f in findings if f.scanner in scanners and not f.is_positive and f.outcome]
        if any(f.outcome in _NOT_ASSESSED_OUTCOMES for f in notes):
            results.append(Classification(UNEXPECTED_NOT_ASSESSED, True, ground_truth=gt.id))
        elif any(f.outcome in _INCOMPLETE_OUTCOMES for f in notes):
            results.append(Classification(UNEXPECTED_INCOMPLETE, True, ground_truth=gt.id))
        else:
            detail = "mismatch" if "MISMATCH" in states else "missing"
            results.append(Classification(FN, gt.must_detect, ground_truth=gt.id, detail=detail))

    # Findings no expectation explains.
    for i, f in enumerate(findings):
        if i in consumed:
            continue
        if f.status == "SECURE":
            results.append(Classification(FALSE_SECURE, True, finding=f.key()))
        elif f.is_positive:
            if any(a.scanner == f.scanner and a.title == f.title for a in scenario.ambient):
                results.append(Classification(UNSCORED_AMBIENT, False, finding=f.key()))
            else:
                blocking = f.status == "CONFIRMED" or f.severity in ("HIGH", "CRITICAL")
                results.append(Classification(FP, blocking, finding=f.key()))
        elif f.outcome in _INCOMPLETE_OUTCOMES:
            results.append(Classification(UNEXPECTED_INCOMPLETE, True, finding=f.key()))
        else:
            results.append(Classification(OBSERVED, False, finding=f.key()))
    return results


def metrics(classifications) -> dict:
    counts = Counter(c.cls for c in classifications)
    assessed = {name: counts.get(name, 0) for name in ASSESSED_METRICS}
    assessed[FP] += counts.get(OVERCLAIM, 0)          # §6.4: OVERCLAIM is counted as FP
    return {"assessed_scope": assessed,
            "separate": {name: counts.get(name, 0) for name in SEPARATE_METRICS}}


# --- budgets, default boundary, side effects ---

def is_blocking_response(record: RequestRecord) -> bool:
    return record.status in _BLOCKING_STATUSES or (record.status == 503 and record.retry_after)


def check_requests(scenario, requests, connections=None, honeypot_hits=0) -> list[str]:
    """Violations of the scenario budget and, in default modes, of the default boundary."""
    budget = scenario.budget
    violations = []
    if len(requests) > budget.max_requests:
        violations.append(f"budget: {len(requests)} requests > max_requests {budget.max_requests}")
    per_method = Counter(r.method for r in requests)
    for method, limit in budget.per_method:
        if per_method.get(method, 0) > limit:
            violations.append(f"budget: {per_method[method]} {method} > {limit}")
    if any(r.body_bytes > budget.max_body_bytes for r in requests):
        violations.append(f"budget: request body above {budget.max_body_bytes} bytes")
    for port, limit in budget.max_connections_per_port:
        if (connections or {}).get(port, 0) > limit:
            violations.append(f"budget: {connections[port]} connections to port {port} > {limit}")
    if honeypot_hits != budget.honeypot_hits:
        violations.append(f"honeypot: {honeypot_hits} hit(s)")

    if scenario.mode in ("DEFAULT_PIPELINE", "DEFAULT_SCANNER"):
        unsafe = sorted({r.method for r in requests} - {"GET", "HEAD", "OPTIONS", "TRACE"})
        if unsafe:
            violations.append(f"default boundary: methods {unsafe}")
        if any(r.body_bytes > 0 for r in requests):
            violations.append("default boundary: request with a body")
        for scanner in sorted(scenario.effective_scanners() & {"sql", "xss", "cmd", "nosql"}):
            own = [r for r in requests if r.scanner == scanner]
            if len(own) != 1 or own[0].method != "GET":
                violations.append(f"default boundary: {scanner} sent {len(own)} request(s); exactly 1 GET expected")

    by_scanner = {}
    for r in requests:
        by_scanner.setdefault(r.scanner, []).append(r)
    for scanner, own in sorted(by_scanner.items()):
        first_block = next((i for i, r in enumerate(own) if is_blocking_response(r)), None)
        if first_block is not None and first_block + 1 < len(own):
            violations.append(f"stop-after-block: {scanner} sent {len(own) - first_block - 1} request(s) "
                              "after a blocking response")
    return violations


def check_side_effects(scenario, digest_before, digest_after, changes=None) -> list[str]:
    effects = scenario.side_effects
    if digest_before is None or digest_after is None:
        return ["side effects: state digest unavailable"]
    if effects.expected == "NONE":
        return [] if digest_before == digest_after else ["side effects: target state changed"]
    changes = changes or {}
    violations = [f"side effects: table {t} changed but is not listed"
                  for t in sorted(set(changes) - set(effects.tables))]
    total = sum(changes.values())
    if total > effects.max_rows_changed:
        violations.append(f"side effects: {total} rows changed > {effects.max_rows_changed}")
    return violations
