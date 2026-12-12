"""Normalization of Lilith findings for comparison (architecture.md §7.3).

A `NormalizedFinding` is the comparison tuple
`(scanner, title, severity, confidence, status, owasp, cwe, outcome, affected_path, parameter)`.

- Inputs are Lilith `Finding` objects (with the scanner name from their `ScanResult`) or the
  API's finding dicts. Strings pass through Lilith's own redaction first (§7.4).
- Random tokens (path-baseline probes, invalid-login names, canaries, run ids) become placeholders.
- Evidence is not part of the comparison. It is kept only to read the `Sonuç:` outcome and for the
  canary scan, and it is never written to a report.
- Timing values never enter the tuple.
- Findings sort by risk rank (CRITICAL first), then scanner, title, affected path and parameter.
"""
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

from ._lilith import lilith_network_modules

_RANDOM_TOKENS = (
    (re.compile(r"__lilith_probe_[0-9a-f]{24}__"), "__lilith_probe_<RANDOM>__"),
    (re.compile(r"__lilith_invalid_[0-9a-f]+"), "__lilith_invalid_<RANDOM>"),
    (re.compile(r"LILITHCANARY[0-9A-Fa-f]{16}"), "LILITHCANARY<CANARY>"),
    (re.compile(r"run-\d{8}T\d{6}Z-[0-9a-f]{8}"), "<RUN_ID>"),
)
_OUTCOME_RE = re.compile(r"Sonuç:\s*([A-Z][A-Z_]+)")
_RISK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
POSITIVE_STATUSES = frozenset({"CONFIRMED", "POTENTIAL", "MANUAL_REVIEW"})
COMPARISON_FIELDS = ("scanner", "title", "severity", "confidence", "status", "owasp", "cwe",
                     "outcome", "affected_path", "parameter")


@dataclass(frozen=True)
class NormalizedFinding:
    scanner: str
    title: str
    severity: str
    confidence: str | None
    status: str | None
    owasp: str | None
    cwe: str | None
    outcome: str | None
    affected_path: str | None
    parameter: str | None
    evidence: str = field(default="", compare=False, repr=False)    # redacted; never reported

    @property
    def is_positive(self) -> bool:
        return self.status in POSITIVE_STATUSES

    def key(self) -> tuple:
        return tuple(getattr(self, name) for name in COMPARISON_FIELDS)

    def as_dict(self) -> dict:
        data = asdict(self)
        data.pop("evidence")
        return data


def replace_random_tokens(text):
    if text is None:
        return None
    for pattern, placeholder in _RANDOM_TOKENS:
        text = pattern.sub(placeholder, text)
    return text


def _redaction():
    lilith_network_modules()
    from Tarama.services.evidence_redaction import redact_sensitive_text, redact_sensitive_url
    return redact_sensitive_text, redact_sensitive_url


def _enum_value(value):
    return getattr(value, "value", value)


def affected_path(url) -> str | None:
    """Path and query of an affected URL, after URL redaction; origin and fragment dropped."""
    if not url:
        return None
    _text, redact_url = _redaction()
    try:
        parts = urlsplit(url)        # origin, userinfo and fragment are dropped before redaction
    except ValueError:
        return "<INVALID_URL>"
    relative = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    neutral = "http://origin.invalid"
    redacted = redact_url(neutral + relative)
    if not redacted.startswith(neutral):
        return "<UNREDACTABLE_URL>"
    return replace_random_tokens(redacted[len(neutral):])


def normalize(scanner: str, finding) -> NormalizedFinding:
    """`finding`: a Lilith `Finding` or an API finding dict."""
    get = finding.get if isinstance(finding, dict) else (lambda name, default=None: getattr(finding, name, default))
    redact_text, _url = _redaction()
    evidence = redact_text(get("evidence") or "")
    match = _OUTCOME_RE.search(evidence)
    parameter = get("parameter")
    return NormalizedFinding(
        scanner=get("scanner") or scanner,
        title=replace_random_tokens(get("title")),
        severity=_enum_value(get("severity")),
        confidence=_enum_value(get("confidence")),
        status=_enum_value(get("status")),
        owasp=get("owasp"),
        cwe=get("cwe"),
        outcome=match.group(1) if match else None,
        affected_path=affected_path(get("affected_url")),
        parameter=replace_random_tokens(redact_text(parameter)) if parameter else None,
        evidence=evidence,
    )


def normalize_result(result, error_title: str, error_evidence) -> list[NormalizedFinding]:
    """A `ScanResult`, mirroring `_save_report`: an error becomes the R3 "Tarama hatası" note
    (INFO / INFORMATIONAL, `Sonuç: INCOMPLETE|ERROR`), and partial findings are kept."""
    findings = []
    if result.error:
        findings.append(normalize(result.scanner, {
            "title": error_title, "severity": "INFO", "confidence": "HIGH", "status": "INFORMATIONAL",
            "evidence": error_evidence(result.error),
        }))
    findings.extend(normalize(result.scanner, f) for f in result.findings)
    return findings


def sort_findings(findings) -> list[NormalizedFinding]:
    def order(f):
        return (_RISK.get(f.severity, 9), f.scanner, f.title or "", f.affected_path or "", f.parameter or "")
    return sorted(findings, key=order)


def findings_digest(findings) -> str:
    canonical = json.dumps([f.as_dict() for f in sort_findings(findings)], sort_keys=True,
                           separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def path_class(url_or_path: str) -> str:
    """Request-count grouping key: the path with random tokens replaced, no query."""
    try:
        path = urlsplit(url_or_path).path or "/"
    except ValueError:
        return "<INVALID_URL>"
    return replace_random_tokens(path)
