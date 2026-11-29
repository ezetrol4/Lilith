"""Aktif enjeksiyon yoklamalarının varsayılan yürütme sınırı (V1.1 R1/R2).

Yalnızca yardımcılar: global durum / merkezi denetleyici YOKTUR. Her enjeksiyon scanner'ı
(sql, xss, cmd, nosql) kendi kod-only `active_probes` bool bayrağını taşır; varsayılan
False. Varsayılan taramada hiçbir payload gönderilmez — form (GET dahil: HTTP yöntemi
güvenlik kanıtı değildir), URL parametresi, JSON gövdesi, HTTP başlığı. Atlanan her yüzey
INFO / INFORMATIONAL olarak raporlanır (`Sonuç: NOT_ASSESSED` / `NOT_EXECUTED`), ASLA SECURE.
Bayraklar API alanı, ayar veya ortam değişkeniyle açılamaz (CLAUDE.md §5); yalnızca
kontrollü lab / test kodu açar.
"""
from urllib.parse import parse_qs, urljoin, urlparse

from .base import Confidence, Finding, FindingStatus, Severity
from .credential_guard import credential_endpoint_reason, credential_form_reason, not_assessed_finding

FORM_NOT_ASSESSED_TITLE = "Form değerlendirilmedi: durum değiştirebilir"
URL_PARAMS_NOT_ASSESSED_TITLE = "URL parametreleri değerlendirilmedi: aktif yoklama kapalı"
JSON_NOT_ASSESSED_TITLE = "JSON uç noktası değerlendirilmedi: aktif yoklama kapalı"
HEADERS_NOT_ASSESSED_TITLE = "HTTP başlık yansıması değerlendirilmedi: aktif yoklama kapalı"

_NOT_ASSESSED_DESCRIPTION = (
    "Active injection probes are disabled in default scans because submitting test values can "
    "change application state (records, messages, orders, logs) — and an HTTP GET is not proof that "
    "a request is side-effect free. This surface was not assessed; this is not a SECURE result. "
    "Active probing is available only in a controlled, explicitly authorized lab configuration."
)


def require_flags(active_probes, **dependent_flags) -> None:
    """Bayraklar bool olmalı (str/int/dict → TypeError); bağımlı bayrak active_probes ister."""
    for name, value in {"active_probes": active_probes, **dependent_flags}.items():
        if not isinstance(value, bool):
            raise TypeError(f"{name} bool olmalıdır")
    for name, value in dependent_flags.items():
        if value and not active_probes:
            raise ValueError(f"{name} yalnızca active_probes=True ile kullanılabilir")


def require_positive_int(name: str, value) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} pozitif bir tam sayı olmalıdır")


def _not_assessed(title: str, url: str, evidence: str, parameter: str | None = None) -> Finding:
    return Finding(
        severity=Severity.INFO,
        title=title,
        evidence=f"Sonuç: NOT_ASSESSED — {evidence}",
        confidence=Confidence.HIGH,
        status=FindingStatus.INFORMATIONAL,
        description=_NOT_ASSESSED_DESCRIPTION,
        affected_url=url,
        parameter=parameter,
    )


def not_executed_finding(title: str, url: str, evidence: str, description: str) -> Finding:
    return Finding(
        severity=Severity.INFO,
        title=title,
        evidence=f"Sonuç: NOT_EXECUTED — {evidence}",
        confidence=Confidence.HIGH,
        status=FindingStatus.INFORMATIONAL,
        description=description,
        affected_url=url,
    )


def _field_count(form) -> int:
    return len([f for f in form.find_all(["input", "textarea", "select"])
                if f.get("name") and (f.get("type") or "").lower() not in ("submit", "button", "image", "reset")])


def default_skip_findings(*, target: str, forms: list, max_forms: int, technique: str,
                          json_endpoint: bool = False, headers: bool = False) -> tuple[list[Finding], int]:
    """Varsayılan (aktif yoklama kapalı) taramada atlanan yüzeyler için bulgular.

    Döner: (bulgular, kapsamdaki kimlik-bilgisi-dışı form sayısı). Kimlik bilgisi işleyen
    formlar/uçlar mevcut P0-4.1 notunu (nedenle) korur.
    """
    findings: list[Finding] = []
    params = parse_qs(urlparse(target).query, keep_blank_values=True)
    if params:
        findings.append(_not_assessed(
            URL_PARAMS_NOT_ASSESSED_TITLE, target,
            f"{technique} yoklamaları varsayılan taramada URL parametresi değiştirmez | "
            f"Parametre sayısı: {len(params)}",
        ))
    if json_endpoint:
        reason = credential_endpoint_reason(target)
        if reason:
            findings.append(not_assessed_finding(target, reason, endpoint=True))
        else:
            findings.append(_not_assessed(
                JSON_NOT_ASSESSED_TITLE, target,
                f"{technique} yoklamaları varsayılan taramada JSON gövdesi göndermez",
            ))
    if headers:
        findings.append(_not_assessed(
            HEADERS_NOT_ASSESSED_TITLE, target,
            f"{technique} yoklamaları varsayılan taramada istek başlığına payload koymaz",
        ))
    in_scope = 0
    for form in forms[:max_forms]:
        action_url = urljoin(target, form.get("action") or target)
        reason = credential_form_reason(form, action_url)
        if reason:
            findings.append(not_assessed_finding(action_url, reason))
            continue
        in_scope += 1
        method = (form.get("method") or "get").strip().upper() or "GET"
        findings.append(_not_assessed(
            FORM_NOT_ASSESSED_TITLE, action_url,
            f"{technique} yoklamaları varsayılan taramada form göndermez (yöntem: {method}; "
            f"GET de durum değiştirebilir) | Alan sayısı: {_field_count(form)}",
        ))
    return findings, in_scope
