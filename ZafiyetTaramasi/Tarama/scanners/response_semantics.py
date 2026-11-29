"""Enjeksiyon yoklaması yanıt semantiği (V1.1 R9) — sql, nosql, xss.

`requests.Response` truthiness'i (`response.ok`) varlık testi için KULLANILMAZ (CLAUDE.md §9).
Her yanıt açıkça sınıflandırılır:

    NO_RESPONSE   yanıt yok (zaman aşımı / ağ hatası) — kanıt değil
    ORDINARY      2xx / 3xx — sıradan uygulama yanıtı
    CLIENT_ERROR  diğer 4xx — gerçek yanıt; yalnızca DB'ye özgü / yansıma kanıtı için incelenir
    SERVER_ERROR  5xx (rate-limit dışı) — gerçek yanıt; generic 500 tek başına kanıt DEĞİL
    BLOCKED       403 / 406 / 419 — WAF / challenge / erişim engeli, kanıt değil
    RATE_LIMITED  429, Retry-After'lı 503 — kanıt değil

BLOCKED / RATE_LIMITED görülünce scanner'ın TÜM sonraki yoklamaları durur (yeniden deneme,
atlatma yok; CMD P0-6 ile aynı ilke) ve `Sonuç: BLOCKED` INFORMATIONAL notu üretilir. Fark
(boolean / UNION / davranış) karşılaştırmaları yalnızca iki ORDINARY yanıt arasında yapılır:
durum kodu farkı tek başına bulgu kuramaz. Gerçek Response'ta durum kodu int'tir; durum kodu
int olmayan eski test MagicMock'ları ORDINARY sayılır (davranış korunur).
"""
from enum import Enum

from .base import Confidence, Finding, FindingStatus, Severity

_BLOCK_STATUSES = frozenset({403, 406, 419})


class ResponseKind(str, Enum):
    NO_RESPONSE = "NO_RESPONSE"
    ORDINARY = "ORDINARY"
    CLIENT_ERROR = "CLIENT_ERROR"
    SERVER_ERROR = "SERVER_ERROR"
    BLOCKED = "BLOCKED"
    RATE_LIMITED = "RATE_LIMITED"


def classify_response(response) -> ResponseKind:
    if response is None:
        return ResponseKind.NO_RESPONSE
    status = getattr(response, "status_code", None)
    if not isinstance(status, int) or isinstance(status, bool):
        return ResponseKind.ORDINARY
    if status == 429:
        return ResponseKind.RATE_LIMITED
    if status == 503 and (getattr(response, "headers", None) or {}).get("Retry-After"):
        return ResponseKind.RATE_LIMITED
    if status in _BLOCK_STATUSES:
        return ResponseKind.BLOCKED
    if status >= 500:
        return ResponseKind.SERVER_ERROR
    if status >= 400:
        return ResponseKind.CLIENT_ERROR
    return ResponseKind.ORDINARY


def is_ordinary(response) -> bool:
    return classify_response(response) is ResponseKind.ORDINARY


def both_ordinary(*responses) -> bool:
    """Fark karşılaştırması yalnızca sıradan (2xx/3xx) yanıtlar arasında anlamlıdır."""
    return all(is_ordinary(r) for r in responses)


class ProbeBlocked(Exception):
    """WAF / challenge / rate-limit yanıtı — scanner'ın sonraki tüm yoklamaları durur."""

    def __init__(self, kind: ResponseKind, status):
        super().__init__(f"HTTP {status} ({kind.value})")
        self.kind = kind
        self.status = status


def raise_if_blocked(response):
    """Yanıt engelleme / hız sınırı ise ProbeBlocked; aksi halde yanıtı aynen döner."""
    kind = classify_response(response)
    if kind in (ResponseKind.BLOCKED, ResponseKind.RATE_LIMITED):
        raise ProbeBlocked(kind, response.status_code)
    return response


def blocked_finding(title: str, technique: str, target: str, exc: ProbeBlocked) -> Finding:
    return Finding(
        severity=Severity.INFO,
        title=title,
        evidence=f"Sonuç: BLOCKED — {exc} | sonraki {technique} yoklamaları durduruldu",
        confidence=Confidence.HIGH,
        status=FindingStatus.INFORMATIONAL,
        description="A WAF, challenge or rate-limit response was received. It is not evidence of "
                    "injection, and all further probes of this kind were stopped (no retries or "
                    "evasion). The remaining surface was not assessed — this is not a SECURE result.",
        affected_url=target,
    )
