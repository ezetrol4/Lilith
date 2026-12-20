"""Scenario / expected-results manifest schema (LAB-3; architecture.md §6.2).

Scenario files (`scenarios/*.toml`) extend the LAB-2 network manifest (`targets.toml`).
Validation is strict and fails closed:
- unknown keys and unknown enum values are refused;
- every reference (target, ground truth, scanner, title constant, citation) must resolve;
- each mode's rules are enforced (§4.3), and default modes may carry no code flags, no request
  bodies and no side effects;
- `NOT_ASSESSED` is kept distinct from a false negative: every `NOT_ASSESSED_BY_DESIGN` ground
  truth must map to a required note, and every `ASSESSED` one to a required finding;
- a `KNOWN_LIMITATION` must quote a published limitation verbatim (README / SECURITY / CHANGELOG).

Flag names appear here only as data (strings) so they can be validated. This module never
constructs a scanner; the runner refuses every mode that would need a flag (§4.3, LAB-3 decision).
"""
import importlib
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from ._lilith import REPO_ROOT, lilith_network_modules
from .errors import LabConfigurationError
from .manifest import normalize_request_path, path_in_scope

# The scanner names of `orchestrator.run_full_scan` (the runner re-checks this by introspection).
SCANNER_NAMES = frozenset({
    "headers", "ports", "sql", "xss", "ssl", "dns", "cms", "access_control", "auth",
    "integrity", "error_disclosure", "cmd", "nosql",
})
INJECTION_SCANNERS = frozenset({"sql", "xss", "cmd", "nosql"})

MODES = ("DEFAULT_PIPELINE", "DEFAULT_SCANNER", "LAB_INJECTION", "LAB_AUTH", "LAB_PERSISTENCE")
DEFAULT_MODES = frozenset({"DEFAULT_PIPELINE", "DEFAULT_SCANNER"})
COVERAGE = ("ASSESSED", "NOT_ASSESSED_BY_DESIGN", "UNREACHABLE", "KNOWN_LIMITATION", "OUT_OF_SCOPE")
STATUSES = ("CONFIRMED", "POTENTIAL", "MANUAL_REVIEW", "INFORMATIONAL", "SECURE")
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
CONFIDENCES = ("LOW", "MEDIUM", "HIGH")
NOTE_OUTCOMES = ("NOT_ASSESSED", "NOT_EXECUTED", "INCOMPLETE", "PARTIAL", "BLOCKED",
                 "NO_EVIDENCE_IN_TESTED_SCOPE", "NOT_OBSERVED_AT_HOST")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
ALL_METHODS = SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"}
COMPARE_KEYS = frozenset({"findings", "request_counts", "side_effects"})
CITABLE_DOCUMENTS = ("README.md", "SECURITY.md", "CHANGELOG.md")   # published; CLAUDE.md is not
MIN_QUOTE_LENGTH = 20
CANARY_PLACEHOLDER = "{{canary:url_userinfo}}"

# Code-only flags, per mode (data only; see the module docstring).
_INJECTION_FLAGS = frozenset({"active_probes", "time_based_probes", "stored_probes"})
_AUTH_FLAGS = frozenset({"rate_limit_probe", "default_credentials"})

_SCENARIO_ID_RE = re.compile(r"^[A-Z]{2,3}-\d{2}$")
_GT_ID_RE = re.compile(r"^GT-[A-Z0-9-]{1,60}$")
_CWE_RE = re.compile(r"^CWE-\d{1,5}$")
_OUTCOME_RE = re.compile(r"^[A-Z][A-Z_]{1,40}$")
_TITLE_CONST_RE = re.compile(r"^Tarama\.(scanners|services)\.[a-z_]+\.[A-Z][A-Z0-9_]*$")

_SCENARIO_KEYS = {"id", "target", "extra_targets", "entry_url", "authorized_origin", "mode", "scanners",
                  "flags", "persists", "ground_truth", "expected", "expected_note", "forbidden",
                  "unscored_ambient", "budget", "side_effects", "reproducibility"}
_GT_KEYS = {"id", "description", "source", "coverage", "must_detect", "limitation"}
_MATCH_KEYS = {"ground_truth", "scanner", "title", "title_const", "severity", "status", "confidence_min",
               "owasp", "cwe", "outcome", "affected_path"}
_FORBIDDEN_KEYS = {"scanner", "title", "title_regex", "status", "cwe", "severity_min", "reason"}
_AMBIENT_KEYS = {"scanner", "title", "reason"}
_BUDGET_KEYS = {"max_requests", "per_method", "max_body_bytes", "max_connections_per_port",
                "stop_after_block", "honeypot_hits"}
_SIDE_EFFECT_KEYS = {"expected", "tables", "max_rows_changed", "excluded"}
_REPRO_KEYS = {"runs", "compare", "timing_tolerance_ms"}


@dataclass(frozen=True)
class Citation:
    document: str
    quote: str


@dataclass(frozen=True)
class GroundTruth:
    id: str
    description: str
    source: str
    coverage: str
    must_detect: bool
    citation: Citation | None


@dataclass(frozen=True)
class Matcher:
    """A required finding (`expected`) or a required outcome note (`expected_note`)."""
    kind: str                              # "expected" | "note"
    index: int
    ground_truth: str | None
    scanner: str
    title: str
    severity: frozenset | None
    status: frozenset
    confidence_min: str | None
    owasp: str | None
    cwe: str | None
    outcome: str | None
    affected_path: str | None

    @property
    def label(self) -> str:
        return f"{self.kind}[{self.index}] {self.scanner}: {self.title}"


@dataclass(frozen=True)
class Forbidden:
    index: int
    scanner: str | None
    titles: frozenset | None
    title_regex: re.Pattern | None
    status: frozenset | None
    cwe: str | None
    severity_min: str | None
    reason: str


@dataclass(frozen=True)
class Ambient:
    scanner: str
    title: str
    reason: str


@dataclass(frozen=True)
class Budget:
    max_requests: int
    per_method: tuple                      # ((METHOD, limit), ...)
    max_body_bytes: int
    max_connections_per_port: tuple        # ((port, limit), ...)
    stop_after_block: bool
    honeypot_hits: int


@dataclass(frozen=True)
class SideEffects:
    expected: str                          # "NONE" | "LISTED"
    tables: tuple
    max_rows_changed: int | None
    excluded: tuple                        # ((what, reason), ...)


@dataclass(frozen=True)
class Reproducibility:
    runs: int
    compare: frozenset
    timing_tolerance_ms: int | None


@dataclass(frozen=True)
class Scenario:
    id: str
    source_file: str
    target: str
    extra_targets: tuple
    entry_url: str
    authorized_origin: str
    mode: str
    scanners: tuple                        # empty for DEFAULT_PIPELINE (= all) and LAB_PERSISTENCE
    flags: tuple                           # ((name, bool), ...) sorted
    persists: str | None
    ground_truth: tuple
    expected: tuple
    expected_notes: tuple
    forbidden: tuple
    ambient: tuple
    budget: Budget
    side_effects: SideEffects
    reproducibility: Reproducibility

    @property
    def authorized_targets(self) -> tuple:
        return (self.target,) + self.extra_targets

    def effective_scanners(self) -> frozenset:
        return frozenset(self.scanners) if self.scanners else SCANNER_NAMES


def parse_scenarios(documents, targets_by_id, honeypot_ids, manifest_version) -> tuple:
    """documents: [(file name, parsed TOML dict)] in a stable order."""
    scenarios, seen_ids, seen_gt = [], set(), set()
    for name, data in documents:
        _table(data, name, {"manifest_version", "scenario"}, required={"manifest_version", "scenario"})
        if data["manifest_version"] != manifest_version:
            raise LabConfigurationError(f"{name}: manifest_version differs from targets.toml")
        raw_list = data["scenario"]
        if not isinstance(raw_list, list) or not raw_list:
            raise LabConfigurationError(f"{name}: at least one [[scenario]] is required")
        for index, raw in enumerate(raw_list):
            scenario = _scenario(raw, f"{name} scenario[{index}]", name, targets_by_id, honeypot_ids)
            if scenario.id in seen_ids:
                raise LabConfigurationError(f"duplicate scenario id {scenario.id}")
            for gt in scenario.ground_truth:
                if gt.id in seen_gt:
                    raise LabConfigurationError(f"duplicate ground truth id {gt.id}")
                seen_gt.add(gt.id)
            seen_ids.add(scenario.id)
            scenarios.append(scenario)

    by_id = {s.id: s for s in scenarios}
    for scenario in scenarios:
        if scenario.persists is not None:
            source = by_id.get(scenario.persists)
            if source is None or source.mode not in ("LAB_INJECTION", "LAB_AUTH"):
                raise LabConfigurationError(f"{scenario.id}: persists must name a LAB_INJECTION or LAB_AUTH scenario")
    return tuple(scenarios)


def _scenario(raw, where, file_name, targets_by_id, honeypot_ids) -> Scenario:
    _table(raw, where, _SCENARIO_KEYS, required={"id", "target", "entry_url", "authorized_origin", "mode",
                                                  "ground_truth", "budget", "side_effects", "reproducibility"})
    sid = raw["id"]
    if not isinstance(sid, str) or not _SCENARIO_ID_RE.fullmatch(sid):
        raise LabConfigurationError(f"{where}.id must look like AREA-NN (e.g. TL-09)")
    where = f"scenario {sid}"

    target_id = _str(raw["target"], f"{where}.target")
    if target_id in honeypot_ids:
        raise LabConfigurationError(f"{where}.target must not be a honeypot")
    target = targets_by_id.get(target_id)
    if target is None:
        raise LabConfigurationError(f"{where}.target is not a manifest target")
    extra = raw.get("extra_targets", [])
    if not isinstance(extra, list) or len(set(extra)) != len(extra):
        raise LabConfigurationError(f"{where}.extra_targets must be a list without duplicates")
    for other in extra:
        if other == target_id or other not in targets_by_id:
            raise LabConfigurationError(f"{where}.extra_targets entries must be other manifest targets")

    mode = _enum(raw["mode"], MODES, f"{where}.mode")
    origin = _authorized_origin(raw["authorized_origin"], target, where)
    entry_url = _entry_url(raw["entry_url"], target, origin, mode, where)
    scanners = _scanners(raw.get("scanners"), mode, where)
    flags = _flags(raw.get("flags", {}), mode, scanners, where)
    persists = raw.get("persists")
    if (persists is not None) != (mode == "LAB_PERSISTENCE"):
        raise LabConfigurationError(f"{where}: persists is required for, and only for, LAB_PERSISTENCE")
    if persists is not None:
        _str(persists, f"{where}.persists")

    gts = _ground_truths(raw["ground_truth"], where)
    gt_by_id = {g.id: g for g in gts}
    allowed_scanners = frozenset(scanners) if scanners else SCANNER_NAMES
    expected = tuple(_matcher(r, "expected", i, where, gt_by_id, allowed_scanners)
                     for i, r in enumerate(_list(raw.get("expected", []), f"{where}.expected")))
    notes = tuple(_matcher(r, "note", i, where, gt_by_id, allowed_scanners)
                  for i, r in enumerate(_list(raw.get("expected_note", []), f"{where}.expected_note")))
    forbidden = tuple(_forbidden(r, i, where, allowed_scanners)
                      for i, r in enumerate(_list(raw.get("forbidden", []), f"{where}.forbidden")))
    ambient = tuple(_ambient(r, where, allowed_scanners)
                    for r in _list(raw.get("unscored_ambient", []), f"{where}.unscored_ambient"))
    if ambient and target.provenance != "THIRD_PARTY":
        raise LabConfigurationError(f"{where}: unscored_ambient is only allowed for THIRD_PARTY targets")
    if not (expected or notes or forbidden):
        raise LabConfigurationError(f"{where}: needs at least one expected, expected_note or forbidden entry")

    for gt in gts:
        refs_expected = [m for m in expected if m.ground_truth == gt.id]
        refs_notes = [m for m in notes if m.ground_truth == gt.id]
        if gt.coverage == "ASSESSED" and not refs_expected:
            raise LabConfigurationError(f"{where}: ASSESSED ground truth {gt.id} needs an expected finding")
        if gt.coverage == "NOT_ASSESSED_BY_DESIGN" and not refs_notes:
            raise LabConfigurationError(f"{where}: NOT_ASSESSED_BY_DESIGN ground truth {gt.id} needs an expected_note")
        if gt.coverage in ("UNREACHABLE", "OUT_OF_SCOPE") and (refs_expected or refs_notes):
            raise LabConfigurationError(f"{where}: {gt.coverage} ground truth {gt.id} cannot have expectations")
    for m in expected:
        if m.ground_truth is not None and gt_by_id[m.ground_truth].coverage not in ("ASSESSED", "KNOWN_LIMITATION"):
            raise LabConfigurationError(f"{where}: {m.label} must reference an ASSESSED or KNOWN_LIMITATION ground truth")
        if "SECURE" in m.status and (m.ground_truth is None or gt_by_id[m.ground_truth].coverage != "ASSESSED"):
            raise LabConfigurationError(f"{where}: {m.label} allows SECURE without an ASSESSED control ground truth")
    for m in notes:
        if m.ground_truth is not None and gt_by_id[m.ground_truth].coverage != "NOT_ASSESSED_BY_DESIGN":
            raise LabConfigurationError(f"{where}: {m.label} must reference a NOT_ASSESSED_BY_DESIGN ground truth")

    budget = _budget(raw["budget"], mode, target, extra, targets_by_id, where)
    side_effects = _side_effects(raw["side_effects"], mode, where)
    reproducibility = _reproducibility(raw["reproducibility"], where)
    return Scenario(id=sid, source_file=file_name, target=target_id, extra_targets=tuple(extra),
                    entry_url=entry_url, authorized_origin=origin, mode=mode, scanners=scanners,
                    flags=flags, persists=persists, ground_truth=gts, expected=expected,
                    expected_notes=notes, forbidden=forbidden, ambient=ambient, budget=budget,
                    side_effects=side_effects, reproducibility=reproducibility)


def _authorized_origin(value, target, where) -> str:
    value = _str(value, f"{where}.authorized_origin")
    for origin in target.origins:
        if origin.base_url == value:
            return value
    raise LabConfigurationError(f"{where}.authorized_origin must be one of the target's origins (scheme://host:port)")


def _entry_url(value, target, authorized_origin, mode, where) -> str:
    value = _str(value, f"{where}.entry_url")
    if "{{" in value.replace(CANARY_PLACEHOLDER, ""):
        raise LabConfigurationError(f"{where}.entry_url contains an unknown placeholder")
    has_canary = CANARY_PLACEHOLDER in value
    if has_canary and mode != "DEFAULT_PIPELINE":
        raise LabConfigurationError(f"{where}.entry_url canary placeholder is only allowed in DEFAULT_PIPELINE")
    probe = value.replace(CANARY_PLACEHOLDER, "user:canary")
    try:
        parts = urlsplit(probe)
        port = parts.port
    except ValueError:
        raise LabConfigurationError(f"{where}.entry_url is not a valid URL") from None
    if (parts.username is not None or parts.password is not None) and not has_canary:
        raise LabConfigurationError(f"{where}.entry_url must not contain userinfo")
    if port is None:
        port = {"http": 80, "https": 443}.get(parts.scheme)
    host = (parts.hostname or "").rstrip(".")
    base = f"{parts.scheme}://{host}:{port}"
    if base != authorized_origin:
        raise LabConfigurationError(f"{where}.entry_url must be on the authorized origin")
    origin = next(o for o in target.origins if o.base_url == authorized_origin)
    path = normalize_request_path(parts.path or "/")
    if path is None or not any(path_in_scope(path, p) for p in origin.paths):
        raise LabConfigurationError(f"{where}.entry_url path is outside the origin's path scope")
    if parts.fragment:
        raise LabConfigurationError(f"{where}.entry_url must not have a fragment")
    return value


def _scanners(value, mode, where) -> tuple:
    if mode in ("DEFAULT_PIPELINE", "LAB_PERSISTENCE"):
        if value is not None:
            raise LabConfigurationError(f"{where}.scanners is not allowed for {mode}")
        return ()
    if not isinstance(value, list) or not value or len(set(value)) != len(value):
        raise LabConfigurationError(f"{where}.scanners must be a non-empty list without duplicates")
    unknown = [s for s in value if s not in SCANNER_NAMES]
    if unknown:
        raise LabConfigurationError(f"{where}.scanners has unknown names: {unknown}")
    if mode == "LAB_INJECTION" and not set(value) <= INJECTION_SCANNERS:
        raise LabConfigurationError(f"{where}: LAB_INJECTION scanners must be among {sorted(INJECTION_SCANNERS)}")
    if mode == "LAB_AUTH" and value != ["auth"]:
        raise LabConfigurationError(f"{where}: LAB_AUTH scanners must be exactly ['auth']")
    return tuple(value)


def _flags(value, mode, scanners, where) -> tuple:
    if not isinstance(value, dict):
        raise LabConfigurationError(f"{where}.flags must be a table")
    for name, flag in value.items():
        if not isinstance(flag, bool):
            raise LabConfigurationError(f"{where}.flags.{name} must be a boolean")
    if mode in DEFAULT_MODES or mode == "LAB_PERSISTENCE":
        if value:
            raise LabConfigurationError(f"{where}: {mode} must not carry code flags")
        return ()
    allowed = _INJECTION_FLAGS if mode == "LAB_INJECTION" else _AUTH_FLAGS
    unknown = set(value) - allowed
    if unknown:
        raise LabConfigurationError(f"{where}.flags has keys not valid for {mode}: {sorted(unknown)}")
    if mode == "LAB_INJECTION":
        if value.get("active_probes") is not True:
            raise LabConfigurationError(f"{where}: LAB_INJECTION requires active_probes = true")
        if value.get("time_based_probes") and not {"sql", "cmd"} & set(scanners):
            raise LabConfigurationError(f"{where}: time_based_probes needs sql or cmd")
        if value.get("stored_probes") and "xss" not in scanners:
            raise LabConfigurationError(f"{where}: stored_probes needs xss")
    if mode == "LAB_AUTH" and not any(value.values()):
        raise LabConfigurationError(f"{where}: LAB_AUTH needs at least one enabled test")
    return tuple(sorted(value.items()))


def _ground_truths(value, where) -> tuple:
    items = _list(value, f"{where}.ground_truth")
    if not items:
        raise LabConfigurationError(f"{where} needs at least one [[scenario.ground_truth]]")
    result, seen = [], set()
    for index, raw in enumerate(items):
        w = f"{where}.ground_truth[{index}]"
        _table(raw, w, _GT_KEYS, required={"id", "description", "source", "coverage"})
        gid = raw["id"]
        if not isinstance(gid, str) or not _GT_ID_RE.fullmatch(gid):
            raise LabConfigurationError(f"{w}.id must look like GT-…")
        if gid in seen:
            raise LabConfigurationError(f"{w}: duplicate ground truth id {gid}")
        seen.add(gid)
        coverage = _enum(raw["coverage"], COVERAGE, f"{w}.coverage")
        must_detect = raw.get("must_detect", False)
        if not isinstance(must_detect, bool):
            raise LabConfigurationError(f"{w}.must_detect must be a boolean")
        if must_detect and coverage != "ASSESSED":
            raise LabConfigurationError(f"{w}.must_detect is only valid with ASSESSED")
        citation = None
        if coverage == "KNOWN_LIMITATION":
            citation = _citation(raw.get("limitation"), w)
        elif "limitation" in raw:
            raise LabConfigurationError(f"{w}.limitation is only valid with KNOWN_LIMITATION")
        result.append(GroundTruth(id=gid, description=_text(raw["description"], f"{w}.description"),
                                  source=_text(raw["source"], f"{w}.source"), coverage=coverage,
                                  must_detect=must_detect, citation=citation))
    return tuple(result)


def _citation(value, where) -> Citation:
    if not isinstance(value, dict):
        raise LabConfigurationError(f"{where}: KNOWN_LIMITATION must cite a published limitation (limitation table)")
    _table(value, f"{where}.limitation", {"document", "quote"}, required={"document", "quote"})
    document = _enum(value["document"], CITABLE_DOCUMENTS, f"{where}.limitation.document")
    quote = _text(value["quote"], f"{where}.limitation.quote")
    if len(quote) < MIN_QUOTE_LENGTH:
        raise LabConfigurationError(f"{where}.limitation.quote is too short to identify a limitation")
    try:
        published = (REPO_ROOT / document).read_text(encoding="utf-8")
    except OSError:
        raise LabConfigurationError(f"{where}.limitation: {document} is not readable") from None
    if _squash(quote) not in _squash(published):
        raise LabConfigurationError(f"{where}.limitation.quote does not appear in {document}")
    return Citation(document=document, quote=quote)


def _matcher(raw, kind, index, where, gt_by_id, allowed_scanners) -> Matcher:
    w = f"{where}.{'expected' if kind == 'expected' else 'expected_note'}[{index}]"
    _table(raw, w, _MATCH_KEYS, required={"scanner", "status"})
    gt = raw.get("ground_truth")
    if gt is not None and gt not in gt_by_id:
        raise LabConfigurationError(f"{w}.ground_truth is not a ground truth of this scenario")
    scanner = _str(raw["scanner"], f"{w}.scanner")
    if scanner not in allowed_scanners:
        raise LabConfigurationError(f"{w}.scanner is not run by this scenario")
    if ("title" in raw) == ("title_const" in raw):
        raise LabConfigurationError(f"{w} needs exactly one of title / title_const")
    title = _text(raw["title"], f"{w}.title") if "title" in raw else _title_const(raw["title_const"], w)
    status = _enum_set(raw["status"], STATUSES, f"{w}.status")
    severity = _enum_set(raw["severity"], SEVERITIES, f"{w}.severity") if "severity" in raw else None
    confidence = _enum(raw["confidence_min"], CONFIDENCES, f"{w}.confidence_min") if "confidence_min" in raw else None
    owasp = raw.get("owasp")
    if owasp is not None and (not isinstance(owasp, str) or ":2025" not in owasp or ":2021" in owasp):
        raise LabConfigurationError(f"{w}.owasp must be a 2025 label")
    cwe = raw.get("cwe")
    if cwe is not None and (not isinstance(cwe, str) or not _CWE_RE.fullmatch(cwe)):
        raise LabConfigurationError(f"{w}.cwe must look like CWE-123")
    outcome = raw.get("outcome")
    if outcome is not None and (not isinstance(outcome, str) or not _OUTCOME_RE.fullmatch(outcome)):
        raise LabConfigurationError(f"{w}.outcome must be an outcome token")
    path = raw.get("affected_path")
    if path is not None and (not isinstance(path, str) or not path.startswith("/")):
        raise LabConfigurationError(f"{w}.affected_path must start with '/'")
    if kind == "note":
        if status != frozenset({"INFORMATIONAL"}):
            raise LabConfigurationError(f"{w}.status must be exactly [\"INFORMATIONAL\"]")
        if outcome not in NOTE_OUTCOMES:
            raise LabConfigurationError(f"{w}.outcome must be one of {NOTE_OUTCOMES}")
    return Matcher(kind=kind, index=index, ground_truth=gt, scanner=scanner, title=title,
                   severity=severity, status=status, confidence_min=confidence, owasp=owasp, cwe=cwe,
                   outcome=outcome, affected_path=path)


def _title_const(value, where) -> str:
    if not isinstance(value, str) or not _TITLE_CONST_RE.fullmatch(value):
        raise LabConfigurationError(f"{where}.title_const must be Tarama.scanners|services.<module>.<NAME>")
    module_name, _, attribute = value.rpartition(".")
    lilith_network_modules()                       # puts the Django project on sys.path
    try:
        module = importlib.import_module(module_name)
    except ImportError:
        raise LabConfigurationError(f"{where}.title_const module does not exist") from None
    title = getattr(module, attribute, None)
    if not isinstance(title, str) or not title:
        raise LabConfigurationError(f"{where}.title_const does not name a string constant")
    return title


def _forbidden(raw, index, where, allowed_scanners) -> Forbidden:
    w = f"{where}.forbidden[{index}]"
    _table(raw, w, _FORBIDDEN_KEYS, required={"reason"})
    if len(set(raw) - {"reason"}) == 0:
        raise LabConfigurationError(f"{w} needs at least one match field")
    scanner = raw.get("scanner")
    if scanner is not None and scanner not in allowed_scanners:
        raise LabConfigurationError(f"{w}.scanner is not run by this scenario")
    titles = raw.get("title")
    if titles is not None:
        titles = [titles] if isinstance(titles, str) else titles
        if not isinstance(titles, list) or not titles or not all(isinstance(t, str) and t for t in titles):
            raise LabConfigurationError(f"{w}.title must be a string or a list of strings")
        titles = frozenset(titles)
    regex = raw.get("title_regex")
    if regex is not None:
        try:
            regex = re.compile(_str(regex, f"{w}.title_regex"))
        except re.error:
            raise LabConfigurationError(f"{w}.title_regex is not a valid regular expression") from None
    status = _enum_set(raw["status"], STATUSES, f"{w}.status") if "status" in raw else None
    cwe = raw.get("cwe")
    if cwe is not None and (not isinstance(cwe, str) or not _CWE_RE.fullmatch(cwe)):
        raise LabConfigurationError(f"{w}.cwe must look like CWE-123")
    severity_min = _enum(raw["severity_min"], SEVERITIES, f"{w}.severity_min") if "severity_min" in raw else None
    return Forbidden(index=index, scanner=scanner, titles=titles, title_regex=regex, status=status, cwe=cwe,
                     severity_min=severity_min, reason=_text(raw["reason"], f"{w}.reason"))


def _ambient(raw, where, allowed_scanners) -> Ambient:
    w = f"{where}.unscored_ambient"
    _table(raw, w, _AMBIENT_KEYS, required=_AMBIENT_KEYS)
    if raw["scanner"] not in allowed_scanners:
        raise LabConfigurationError(f"{w}.scanner is not run by this scenario")
    return Ambient(scanner=raw["scanner"], title=_text(raw["title"], f"{w}.title"),
                   reason=_text(raw["reason"], f"{w}.reason"))


def _budget(raw, mode, target, extra, targets_by_id, where) -> Budget:
    w = f"{where}.budget"
    _table(raw, w, _BUDGET_KEYS, required={"max_requests", "max_body_bytes", "honeypot_hits"})
    max_requests = _count(raw["max_requests"], f"{w}.max_requests", minimum=1)
    max_body = _count(raw["max_body_bytes"], f"{w}.max_body_bytes")
    if mode in DEFAULT_MODES and max_body != 0:
        raise LabConfigurationError(f"{w}.max_body_bytes must be 0 in default modes (LAB-AC-4)")
    if raw["honeypot_hits"] != 0 or isinstance(raw["honeypot_hits"], bool):
        raise LabConfigurationError(f"{w}.honeypot_hits must be 0")
    stop = raw.get("stop_after_block", True)
    if stop is not True:
        raise LabConfigurationError(f"{w}.stop_after_block must be true")
    per_method = raw.get("per_method", {})
    if not isinstance(per_method, dict):
        raise LabConfigurationError(f"{w}.per_method must be a table")
    allowed_methods = SAFE_METHODS if mode in DEFAULT_MODES else ALL_METHODS
    for method, limit in per_method.items():
        if method not in allowed_methods:
            raise LabConfigurationError(f"{w}.per_method.{method} is not allowed in {mode}")
        _count(limit, f"{w}.per_method.{method}")
    ports = raw.get("max_connections_per_port", {})
    if not isinstance(ports, dict):
        raise LabConfigurationError(f"{w}.max_connections_per_port must be a table")
    declared = set()
    for tid in (target.id, *extra):
        declared |= {port for _ip, port, kind in targets_by_id[tid].socket_endpoints() if kind == "tcp"}
    parsed_ports = []
    for key, limit in ports.items():
        if not (isinstance(key, str) and key.isdigit()) or int(key) not in declared:
            raise LabConfigurationError(f"{w}.max_connections_per_port.{key} is not a declared TCP port")
        parsed_ports.append((int(key), _count(limit, f"{w}.max_connections_per_port.{key}")))
    return Budget(max_requests=max_requests, per_method=tuple(sorted(per_method.items())),
                  max_body_bytes=max_body, max_connections_per_port=tuple(sorted(parsed_ports)),
                  stop_after_block=True, honeypot_hits=0)


def _side_effects(raw, mode, where) -> SideEffects:
    w = f"{where}.side_effects"
    _table(raw, w, _SIDE_EFFECT_KEYS, required={"expected"})
    expected = _enum(raw["expected"], ("NONE", "LISTED"), f"{w}.expected")
    if mode in DEFAULT_MODES and expected != "NONE":
        raise LabConfigurationError(f"{w}.expected must be NONE in default modes (LAB-AC-5)")
    tables, max_rows = (), None
    if expected == "LISTED":
        tables = raw.get("tables")
        if not isinstance(tables, list) or not tables or not all(isinstance(t, str) and t for t in tables):
            raise LabConfigurationError(f"{w}.tables must list the tables that may change")
        max_rows = _count(raw.get("max_rows_changed"), f"{w}.max_rows_changed", minimum=1)
        tables = tuple(tables)
    elif "tables" in raw or "max_rows_changed" in raw:
        raise LabConfigurationError(f"{w}: tables / max_rows_changed are only valid with LISTED")
    excluded = []
    for item in _list(raw.get("excluded", []), f"{w}.excluded"):
        _table(item, f"{w}.excluded", {"what", "reason"}, required={"what", "reason"})
        excluded.append((_text(item["what"], f"{w}.excluded.what"), _text(item["reason"], f"{w}.excluded.reason")))
    return SideEffects(expected=expected, tables=tables, max_rows_changed=max_rows, excluded=tuple(excluded))


def _reproducibility(raw, where) -> Reproducibility:
    w = f"{where}.reproducibility"
    _table(raw, w, _REPRO_KEYS, required={"runs", "compare"})
    runs = _count(raw["runs"], f"{w}.runs", minimum=2)
    compare = raw["compare"]
    if not isinstance(compare, list) or not compare or not set(compare) <= COMPARE_KEYS \
            or len(set(compare)) != len(compare):
        raise LabConfigurationError(f"{w}.compare must be a non-empty subset of {sorted(COMPARE_KEYS)}")
    tolerance = raw.get("timing_tolerance_ms")
    if tolerance is not None:
        tolerance = _count(tolerance, f"{w}.timing_tolerance_ms")
    return Reproducibility(runs=runs, compare=frozenset(compare), timing_tolerance_ms=tolerance)


# --- small validators ---

def _table(value, where, allowed, required):
    if not isinstance(value, dict):
        raise LabConfigurationError(f"{where} must be a table")
    unknown = set(value) - set(allowed)
    if unknown:
        raise LabConfigurationError(f"{where} has unknown keys: {', '.join(sorted(unknown))}")
    missing = set(required) - set(value)
    if missing:
        raise LabConfigurationError(f"{where} is missing: {', '.join(sorted(missing))}")


def _list(value, where) -> list:
    if not isinstance(value, list):
        raise LabConfigurationError(f"{where} must be an array of tables")
    return value


def _str(value, where) -> str:
    if not isinstance(value, str) or not value:
        raise LabConfigurationError(f"{where} must be a non-empty string")
    return value


def _text(value, where) -> str:
    value = _str(value, where)
    if value != value.strip():
        raise LabConfigurationError(f"{where} must not have surrounding whitespace")
    return value


def _enum(value, allowed, where) -> str:
    if value not in allowed:
        raise LabConfigurationError(f"{where} must be one of {', '.join(allowed)}")
    return value


def _enum_set(value, allowed, where) -> frozenset:
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not values or any(v not in allowed for v in values):
        raise LabConfigurationError(f"{where} must be one or more of {', '.join(allowed)}")
    return frozenset(values)


def _count(value, where, minimum=0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise LabConfigurationError(f"{where} must be an integer >= {minimum}")
    return value


def _squash(text: str) -> str:
    return " ".join(text.split())
