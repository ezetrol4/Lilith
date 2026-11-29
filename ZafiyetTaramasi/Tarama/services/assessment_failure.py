"""Değerlendirme hatası semantiği (V1.1 R3).

Bir scanner'ın çalışamaması (istisna, ağ hatası, zaman aşımı, TLS doğrulama/el sıkışma
hatası, SSRF engeli) hedefe ait bir zafiyet DEĞİLDİR. Hata:
  * yalnızca bu modüldeki SABİT mesajlardan biriyle temsil edilir — istisna metni, URL,
    kimlik bilgisi, iç IP, sertifika ayrıntısı ASLA dışarı çıkmaz (tanı sunucu logunda);
  * `_save_report`'ta INFO / INFORMATIONAL "Tarama hatası" olarak saklanır, kanıt
    `Sonuç: INCOMPLETE` (değerlendirme tamamlanamadı) veya `Sonuç: ERROR` (beklenmeyen
    scanner hatası) ile başlar; zafiyet severity sayısına girmez.
TLS doğrulama hatası `verify=False` ile yeniden DENENMEZ (CLAUDE.md §14).
"""
import socket
import ssl

import requests

from .safe_http import OUTBOUND_BLOCKED_MESSAGE, OutboundRequestBlocked
from .safe_socket import OutboundConnectionBlocked

# Frontend `moduleFailed()` bu başlığa bakar (API sözleşmesi) — değiştirilmez.
SCAN_ERROR_TITLE = "Tarama hatası"

OUTCOME_INCOMPLETE = "INCOMPLETE"
OUTCOME_ERROR = "ERROR"

MSG_TLS_VERIFY = "TLS sertifika doğrulaması başarısız; bağlantı kurulmadı (doğrulama gevşetilmez)."
MSG_TLS_HANDSHAKE = "TLS el sıkışması başarısız; değerlendirme tamamlanamadı."
# R8: el sıkışma hatasının nedeni ayırt edilir — hiçbiri güvensiz seçeneklerin kapalı olduğunu kanıtlamaz
MSG_TLS_SERVER_REJECTED = ("TLS el sıkışması sunucu tarafından reddedildi (teklif edilen TLS 1.2+ "
                           "parametreleri); değerlendirme tamamlanamadı.")
MSG_TLS_LOCAL_RESTRICTION = ("TLS parametreleri yerel istemcinin izin verdiği aralıkta anlaşılamadı "
                             "(yerel OpenSSL kısıtı); değerlendirme tamamlanamadı.")
MSG_TIMEOUT = "Hedef zaman aşımına uğradı; değerlendirme tamamlanamadı."
MSG_CONNECTION = "Hedefe bağlanılamadı; değerlendirme tamamlanamadı."
MSG_RESOLUTION = "Hedef host çözümlenemedi; değerlendirme tamamlanamadı."
MSG_UNEXPECTED = "Tarayıcı beklenmeyen bir hatayla karşılaştı."
MSG_GENERIC = "Değerlendirme tamamlanamadı."
# Scanner'ların zaten kullandığı sabit mesajlar (değişmeden korunur)
MSG_PAGE_UNAVAILABLE = "Ana sayfa alınamadı"
MSG_TLS_NOT_APPLICABLE = "SSL ayrıntıları için https:// ile tarayın"

PUBLIC_FAILURE_MESSAGES = frozenset({
    MSG_TLS_VERIFY, MSG_TLS_HANDSHAKE, MSG_TLS_SERVER_REJECTED, MSG_TLS_LOCAL_RESTRICTION, MSG_TIMEOUT, MSG_CONNECTION, MSG_RESOLUTION,
    MSG_UNEXPECTED, MSG_GENERIC, MSG_PAGE_UNAVAILABLE, MSG_TLS_NOT_APPLICABLE,
    OUTBOUND_BLOCKED_MESSAGE,
})

_FAILURE_DESCRIPTION = (
    "This module could not complete its assessment (connection, timeout, TLS, policy or internal "
    "error). It is not a vulnerability and it is not a SECURE result: the module's results are "
    "incomplete. Diagnostic details are kept in the server log only."
)


def _exception_chain(exc: BaseException, limit: int = 8):
    """exc + __cause__/__context__ + args içindeki istisnalar (urllib3 MaxRetryError.reason)."""
    seen, queue = [], [exc]
    while queue and len(seen) < limit:
        current = queue.pop(0)
        if current is None or any(current is s for s in seen):
            continue
        seen.append(current)
        queue.extend([current.__cause__, current.__context__,
                      *[a for a in getattr(current, "args", ()) if isinstance(a, BaseException)],
                      getattr(current, "reason", None) if isinstance(getattr(current, "reason", None),
                                                                      BaseException) else None])
    return seen


def _chain_has(exc: BaseException, types) -> bool:
    return any(isinstance(e, types) for e in _exception_chain(exc))


def public_failure_message(exc: BaseException) -> str:
    """İstisna → sabit, güvenli mesaj. İstisna metni dışarı taşınmaz."""
    if isinstance(exc, (OutboundRequestBlocked, OutboundConnectionBlocked)):
        return OUTBOUND_BLOCKED_MESSAGE
    if isinstance(exc, ssl.SSLCertVerificationError) or (
            isinstance(exc, (requests.exceptions.SSLError, ssl.SSLError))
            and _chain_has(exc, ssl.SSLCertVerificationError)):
        return MSG_TLS_VERIFY
    if isinstance(exc, (requests.exceptions.SSLError, ssl.SSLError)):
        return MSG_TLS_HANDSHAKE
    if isinstance(exc, (requests.exceptions.Timeout, TimeoutError, socket.timeout)):
        return MSG_TIMEOUT
    if isinstance(exc, socket.gaierror) or _chain_has(exc, socket.gaierror):
        return MSG_RESOLUTION
    if isinstance(exc, requests.exceptions.ConnectionError):
        try:
            from urllib3.exceptions import NameResolutionError
        except ImportError:                      # pragma: no cover - urllib3 sabitlenmiş (§14)
            NameResolutionError = ()
        return MSG_RESOLUTION if NameResolutionError and _chain_has(exc, NameResolutionError) else MSG_CONNECTION
    if isinstance(exc, OSError):
        return MSG_CONNECTION
    return MSG_GENERIC


def sanitize_failure_message(message: str | None) -> str | None:
    """Beyaz liste: bilinen sabit mesaj aynen; diğer her metin (eski `str(e)` kayıtları dahil) → genel mesaj."""
    if not message:
        return None
    message = message.strip()
    return message if message in PUBLIC_FAILURE_MESSAGES else MSG_GENERIC


def failure_outcome(message: str | None) -> str:
    return OUTCOME_ERROR if message == MSG_UNEXPECTED else OUTCOME_INCOMPLETE


def failure_evidence(message: str | None) -> str:
    safe = sanitize_failure_message(message) or MSG_GENERIC
    return f"Sonuç: {failure_outcome(safe)} — {safe}"


def failure_description() -> str:
    return _FAILURE_DESCRIPTION
