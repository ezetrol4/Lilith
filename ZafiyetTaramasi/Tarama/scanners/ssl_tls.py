import ssl
import socket
import time
from urllib.parse import urlparse

from .base import Scanner, ScanResult, Finding, Severity, Confidence, FindingStatus
from . import owasp as owasp_2025
from ..services.safe_http import OUTBOUND_BLOCKED_MESSAGE
from ..services.safe_socket import OutboundConnectionBlocked, connect_validated
from ..services.assessment_failure import (
    MSG_TLS_LOCAL_RESTRICTION, MSG_TLS_NOT_APPLICABLE, MSG_TLS_SERVER_REJECTED, public_failure_message,
)


# A04 açıklaması: zayıf protokol/algoritma, TLS zorlanmaması ve "Is the received server
# certificate and the trust chain properly validated?" (sertifika bulguları da A04'tür;
# CWE-295 resmi listede A07'dedir — açık kategori metni önceliklidir)
_OWASP_CRYPTO = owasp_2025.A04_CRYPTOGRAPHIC_FAILURES
_CWE_CLEARTEXT = "CWE-319"                  # Cleartext Transmission of Sensitive Information
_CWE_WEAK_CRYPTO_ALGO = "CWE-327"           # Use of a Broken or Risky Cryptographic Algorithm
_CWE_INADEQUATE_KEY_STRENGTH = "CWE-326"    # Inadequate Encryption Strength
_CWE_CERT_VALIDATION = "CWE-295"            # Improper Certificate Validation
_CWE_KEY_PAST_EXPIRATION = "CWE-324"        # Use of a Key Past its Expiration Date (A04:2025)

# Protokol adi -> zayifligina gore severity. Listede olmayan protokoller (TLS 1.2/1.3) guncel kabul edilir.
_PROTOCOL_SEVERITY: dict[str, Severity] = {
    "SSLv2":   Severity.HIGH,
    "SSLv3":   Severity.HIGH,
    "TLSv1":   Severity.MEDIUM,
    "TLSv1.1": Severity.MEDIUM,
}
_WEAK_CIPHERS = frozenset({"RC4", "MD5", "DES", "3DES", "NULL", "EXPORT", "ANON", "ADH", "AECDH"})

_CERT_EXPIRY_WARNING_DAYS = 30

# --- V1.1 R8: el sıkışma hatası sınıflandırması (ssl.SSLError.reason) ----------------------
# Gerçek OpenSSL 3.5 ile çevrimdışı (MemoryBIO) doğrulandı: yalnızca TLS 1.0 konuşan sunucu →
# istemci TLSV1_ALERT_PROTOCOL_VERSION; ortak cipher yok → SSLV3_ALERT_HANDSHAKE_FAILURE.
_SERVER_REJECTED_PROTOCOL = frozenset({"TLSV1_ALERT_PROTOCOL_VERSION"})
_SERVER_REJECTED_PARAMS = frozenset({"SSLV3_ALERT_HANDSHAKE_FAILURE", "TLSV1_ALERT_INSUFFICIENT_SECURITY"})
_LOCAL_RESTRICTION = frozenset({"UNSUPPORTED_PROTOCOL", "NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE",
                                "VERSION_TOO_LOW", "UNSAFE_LEGACY_RENEGOTIATION_DISABLED"})

# --- V1.1 R8: sertifika doğrulama hatası sınıflandırması (SSLCertVerificationError.verify_code,
# OpenSSL X509_V_ERR_*). 18, 20, 62, 85, 89 gerçek OpenSSL 3.5 ile çevrimdışı doğrulandı.
_V_NOT_YET_VALID = 9
_V_EXPIRED = 10
_V_REVOKED = 23
_V_HOSTNAME = frozenset({62, 64})               # HOSTNAME_MISMATCH, IP_ADDRESS_MISMATCH
_V_SELF_SIGNED = frozenset({18, 19})            # DEPTH_ZERO_SELF_SIGNED_CERT, SELF_SIGNED_CERT_IN_CHAIN
_V_UNKNOWN_ISSUER = frozenset({2, 20, 21})      # UNABLE_TO_GET_ISSUER_CERT(_LOCALLY), ..._VERIFY_LEAF_SIGNATURE
_V_STRICT_PROFILE = frozenset(range(80, 95))    # X509_V_FLAG_X509_STRICT profil denetimleri (OpenSSL 3)

# Yerel istemcinin teklif ettiği en düşük sürüm (salt okunur; ayar DEĞİŞTİRİLMEZ)
_LOCAL_MIN_TLS = {ssl.TLSVersion.TLSv1_2: "TLS 1.2", ssl.TLSVersion.TLSv1_3: "TLS 1.3"}.get(
    ssl.create_default_context().minimum_version, "yerel varsayılan")

LEGACY_NOT_ASSESSED_TITLE = "Eski TLS protokolü / zayıf cipher kabulü değerlendirilmedi"
CERT_INCOMPLETE_TITLE = "Sertifika değerlendirmesi tamamlanamadı"
HTTPS_INCOMPLETE_TITLE = "HTTPS erişilebilirliği doğrulanamadı"
_FIRST_ERROR_NOTE = (" Certificate verification stops at the first error, so other certificate "
                     "properties were not evaluated.")


class SslScanner(Scanner):
    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout

    def scan(self, target: str) -> ScanResult:
        result = ScanResult(scanner="ssl", target=target)
        parsed = urlparse(target)
        host   = parsed.hostname or target.split("//")[-1].split("/")[0]
        port   = parsed.port or 443

        # HTTP hedefinde 443'ü dene
        if parsed.scheme == "http":
            try:
                connect_validated(host, 443, timeout=self.timeout).close()
                result.findings.append(Finding(
                    severity=Severity.LOW,
                    title="HTTPS mevcut ama kullanılmıyor",
                    evidence="Port 443 açık — tarama için https:// kullanın",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    description="An HTTPS listener is reachable on port 443, but the scanned URL uses "
                                "plain HTTP, so this session was not evaluated over an encrypted channel.",
                    affected_url=target,
                    owasp=_OWASP_CRYPTO,
                    cwe=_CWE_CLEARTEXT,
                    recommendation="Serve the site over HTTPS by default and redirect HTTP requests to HTTPS.",
                ))
            except OutboundConnectionBlocked:
                # Engellenen hedef "HTTPS desteklenmiyor" bulgusuna dönüşmemeli
                result.error = OUTBOUND_BLOCKED_MESSAGE
                return result
            except ConnectionRefusedError:
                # Sunucu 443'ü etkin olarak reddetti (TCP RST) — gözlenen kanıt
                result.findings.append(Finding(
                    severity=Severity.HIGH,
                    title="HTTPS desteklenmiyor",
                    evidence="Port 443 kapalı — tüm trafik şifresiz HTTP üzerinden akıyor",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    description="Port 443 is not reachable, so this host does not appear to offer an "
                                "HTTPS endpoint at all; all traffic to it travels unencrypted.",
                    affected_url=target,
                    owasp=_OWASP_CRYPTO,
                    cwe=_CWE_CLEARTEXT,
                    recommendation="Deploy and enforce HTTPS for this host.",
                ))
            except OSError as e:
                # R8: zaman aşımı / çözümleme / diğer ağ hatası HTTPS yokluğunu KANITLAMAZ
                result.findings.append(self._incomplete(HTTPS_INCOMPLETE_TITLE, target, public_failure_message(e)))
            result.error = MSG_TLS_NOT_APPLICABLE
            return result

        # --- Aşama 1: anlaşılan protokol + cipher (doğrulamasız, yalnızca bu yerel bağlamda) ---
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            # TCP doğrulanmış IP'ye açılır; SNI orijinal hostname ile gönderilir
            with connect_validated(host, port, timeout=self.timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as ssl_sock:
                    protocol          = ssl_sock.version() or "Bilinmiyor"
                    cipher_name, _, cipher_bits = ssl_sock.cipher()
        except OutboundConnectionBlocked:
            result.error = OUTBOUND_BLOCKED_MESSAGE
            return result
        except ssl.SSLError as e:                 # OSError alt sınıfı — önce yakalanır
            self._handshake_failure(e, target, result)
            return result
        except OSError as e:
            result.error = public_failure_message(e)   # R3: INCOMPLETE, istisna metni çıkmaz
            return result

        # Anlaşılan protokol: GÖZLEM (SECURE değil) — modern el sıkışması eski sürümlerin
        # kapalı olduğunu kanıtlamaz (R8)
        weak_protocol_severity = _PROTOCOL_SEVERITY.get(protocol)
        result.findings.append(Finding(
            severity=Severity.INFO,
            title="TLS Protokolü",
            evidence=f"Sonuç: NEGOTIATED — {protocol} (yerel istemci en az {_LOCAL_MIN_TLS} teklif etti)",
            confidence=Confidence.HIGH,
            status=FindingStatus.INFORMATIONAL,
            description="The protocol version negotiated in one handshake. It does not show which other "
                        "versions the server would also accept.",
            affected_url=target,
        ))
        if weak_protocol_severity:
            result.findings.append(Finding(
                severity=weak_protocol_severity,
                title=f"Zayıf protokol — {protocol}",
                evidence="TLS 1.0/1.1 ve SSLv2/v3 güvensiz kabul edilir — POODLE/BEAST gibi saldırılara "
                         "açık olabilir. TLS 1.2+ kullanın",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description=f"The server negotiated {protocol}, a deprecated TLS/SSL version with known "
                            "cryptographic weaknesses.",
                affected_url=target,
                owasp=_OWASP_CRYPTO,
                cwe=_CWE_WEAK_CRYPTO_ALGO,
                recommendation="Disable SSLv2/SSLv3/TLS 1.0/1.1 on the server and require TLS 1.2 or newer.",
            ))

        # Anlaşılan cipher: GÖZLEM (SECURE değil)
        is_weak_key = bool(cipher_bits and cipher_bits < 128)
        weak_cipher_match = next((w for w in _WEAK_CIPHERS if w in cipher_name.upper()), None)
        result.findings.append(Finding(
            severity=Severity.INFO,
            title="Cipher Suite",
            evidence=f"Sonuç: NEGOTIATED — {cipher_name} ({cipher_bits} bit)",
            confidence=Confidence.HIGH,
            status=FindingStatus.INFORMATIONAL,
            description="The cipher suite negotiated in one handshake. It does not show which other "
                        "cipher suites the server would also accept.",
            affected_url=target,
        ))
        if is_weak_key:
            result.findings.append(Finding(
                severity=Severity.HIGH,
                title="Yetersiz anahtar uzunluğu",
                evidence=f"{cipher_bits} bit — en az 128 bit gerekli",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description="The negotiated cipher uses fewer than 128 bits of key strength, which is "
                            "considered insufficient by current standards.",
                affected_url=target,
                owasp=_OWASP_CRYPTO,
                cwe=_CWE_INADEQUATE_KEY_STRENGTH,
                recommendation="Disable ciphers with key lengths under 128 bits on the server.",
            ))
        if weak_cipher_match:
            result.findings.append(Finding(
                severity=Severity.HIGH,
                title=f"Zayıf cipher: {cipher_name}",
                evidence=f"{weak_cipher_match} içeren cipher suite kırılmış/güvensiz olarak kabul ediliyor",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description=f"The negotiated cipher suite includes {weak_cipher_match}, which is "
                            "considered broken or unsafe for modern use.",
                affected_url=target,
                owasp=_OWASP_CRYPTO,
                cwe=_CWE_WEAK_CRYPTO_ALGO,
                recommendation="Remove weak ciphers (RC4/MD5/DES/3DES/NULL/export/anonymous) from the "
                               "server's TLS configuration.",
            ))

        # Eski protokol / zayıf cipher KABULÜ test edilmez (yerel OpenSSL bunları teklif etmez;
        # güvenlik ayarları gevşetilmez) → NOT_ASSESSED, asla SECURE
        result.findings.append(Finding(
            severity=Severity.INFO,
            title=LEGACY_NOT_ASSESSED_TITLE,
            evidence=f"Sonuç: NOT_ASSESSED — yerel istemci en az {_LOCAL_MIN_TLS} ve yalnızca güçlü "
                     f"cipher'lar teklif eder; TLS 1.0/1.1, SSLv3 ve zayıf cipher kabulü test edilmedi",
            confidence=Confidence.HIGH,
            status=FindingStatus.INFORMATIONAL,
            description="Only the negotiated parameters were observed. Whether the server also accepts "
                        "deprecated protocol versions or weak cipher suites was not tested, because the local "
                        "client does not offer them and its OpenSSL security settings are not relaxed. "
                        "This is not a SECURE result.",
            affected_url=target,
        ))

        # --- Aşama 2: sertifika doğrulama (VERIFY_X509_STRICT dahil varsayılanlar; gevşetilmez) ---
        try:
            ctx2 = ssl.create_default_context()
            # Sertifika/hostname doğrulaması orijinal hostname ile yapılır (zayıflatılmadı)
            with connect_validated(host, port, timeout=self.timeout) as raw_sock:
                with ctx2.wrap_socket(raw_sock, server_hostname=host) as ssl_sock:
                    cert = ssl_sock.getpeercert()
        except ssl.SSLCertVerificationError as e:
            result.findings.append(self._certificate_failure(e, target))
            return result
        except OutboundConnectionBlocked:
            # Aşamalar arasında iç adrese yeniden çözümleme (rebinding) — sertifika değerlendirilmedi
            result.error = OUTBOUND_BLOCKED_MESSAGE
            return result
        except OSError as e:                      # ssl.SSLError dahil (el sıkışma / ağ / zaman aşımı)
            result.findings.append(self._incomplete(CERT_INCOMPLETE_TITLE, target, public_failure_message(e)))
            return result
        try:
            self._analyze_cert(cert, result)
        except Exception:
            # Beklenmeyen sertifika yapısı — sessizce yutulmaz, değerlendirme tamamlanamadı
            result.findings.append(self._incomplete(CERT_INCOMPLETE_TITLE, target, public_failure_message(ValueError())))
        return result

    # --- R8 yardımcıları -------------------------------------------------------------------

    @staticmethod
    def _incomplete(title: str, target: str, message: str) -> Finding:
        return Finding(
            severity=Severity.INFO,
            title=title,
            evidence=f"Sonuç: INCOMPLETE — {message}",
            confidence=Confidence.HIGH,
            status=FindingStatus.INFORMATIONAL,
            description="This check could not be completed (network, timeout, TLS or policy). It is not a "
                        "vulnerability and not a SECURE result.",
            affected_url=target,
        )

    def _handshake_failure(self, exc: ssl.SSLError, target: str, result: ScanResult) -> None:
        """Başarısız el sıkışma: sunucu reddi / yerel kısıt / bilinmeyen — hiçbiri güvensiz
        seçeneklerin kapalı olduğunu kanıtlamaz; değerlendirme INCOMPLETE kalır (R3)."""
        reason = getattr(exc, "reason", None)
        if reason in _SERVER_REJECTED_PROTOCOL:
            result.findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Sunucu TLS 1.2+ sürümlerini reddetti",
                evidence=f"Sonuç: SERVER_REJECTED — protocol_version uyarısı | Teklif edilen: {_LOCAL_MIN_TLS} "
                         f"ve üstü | Sunucunun hangi eski sürümü kabul ettiği yerel OpenSSL kısıtı nedeniyle "
                         f"doğrulanmadı",
                confidence=Confidence.MEDIUM,
                status=FindingStatus.MANUAL_REVIEW,
                description="The server answered the local client's TLS 1.2+ offer with a protocol_version "
                            "alert, so it did not negotiate any modern TLS version. It may only support "
                            "deprecated versions; which ones could not be verified locally.",
                affected_url=target,
                owasp=_OWASP_CRYPTO,
                cwe=_CWE_WEAK_CRYPTO_ALGO,
                recommendation="Enable TLS 1.2 and TLS 1.3 on the server and disable older versions.",
            ))
            result.error = MSG_TLS_SERVER_REJECTED
        elif reason in _SERVER_REJECTED_PARAMS:
            result.findings.append(Finding(
                severity=Severity.LOW,
                title="Sunucu teklif edilen TLS parametrelerini reddetti",
                evidence=f"Sonuç: SERVER_REJECTED — handshake_failure uyarısı ({reason}) | ortak cipher/"
                         f"parametre bulunamamış olabilir; zayıf cipher kabulü test edilmedi",
                confidence=Confidence.LOW,
                status=FindingStatus.MANUAL_REVIEW,
                description="The server aborted the handshake for the modern parameters offered by the local "
                            "client. This alert has several causes (no shared cipher suite, curve or signature "
                            "algorithm, or a server-side configuration issue), so it needs manual review.",
                affected_url=target,
                owasp=_OWASP_CRYPTO,
                cwe=_CWE_WEAK_CRYPTO_ALGO,
                recommendation="Verify that the server supports modern TLS 1.2/1.3 cipher suites.",
            ))
            result.error = MSG_TLS_SERVER_REJECTED
        elif reason in _LOCAL_RESTRICTION:
            result.error = MSG_TLS_LOCAL_RESTRICTION
        else:
            result.error = public_failure_message(exc)

    @staticmethod
    def _certificate_failure(exc: ssl.SSLCertVerificationError, target: str) -> Finding:
        """Yapılandırılmış doğrulama kodu (verify_code) ile sınıflandırma; kod yoksa / bilinmiyorsa
        muhafazakâr (MANUAL_REVIEW). Doğrulama gevşetilerek yeniden DENENMEZ."""
        code = getattr(exc, "verify_code", None)
        message = (getattr(exc, "verify_message", None) or "").strip()[:200]
        evidence = f"Doğrulama kodu: {code if code is not None else 'yok'}" + (f" | {message}" if message else "")

        def finding(severity, title, status, confidence, description, cwe=_CWE_CERT_VALIDATION, rec=None):
            return Finding(
                severity=severity, title=title, evidence=evidence, confidence=confidence, status=status,
                description=description + _FIRST_ERROR_NOTE, affected_url=target,
                owasp=_OWASP_CRYPTO, cwe=cwe,
                recommendation=rec or "Issue/renew a certificate that matches the scanned hostname, is "
                                      "within its validity period and chains to a trusted CA.",
            )

        if code == _V_EXPIRED:
            return finding(Severity.HIGH, "Sertifika süresi dolmuş", FindingStatus.CONFIRMED, Confidence.HIGH,
                           "The certificate's validity period has ended; verification failed with "
                           "'certificate has expired'.", cwe=_CWE_KEY_PAST_EXPIRATION,
                           rec="Renew the certificate immediately.")
        if code == _V_NOT_YET_VALID:
            return finding(Severity.HIGH, "Sertifika henüz geçerli değil", FindingStatus.CONFIRMED, Confidence.HIGH,
                           "The certificate's validity period has not started yet (or the server clock is "
                           "wrong); clients reject it.")
        if code in _V_HOSTNAME:
            return finding(Severity.HIGH, "Sertifika hostname uyuşmazlığı", FindingStatus.CONFIRMED, Confidence.HIGH,
                           "The certificate's subject/SAN does not match the hostname being scanned.")
        if code == _V_REVOKED:
            return finding(Severity.HIGH, "Sertifika iptal edilmiş", FindingStatus.CONFIRMED, Confidence.HIGH,
                           "The certificate was reported as revoked during verification.")
        if code in _V_SELF_SIGNED:
            return finding(Severity.HIGH, "Güvenilmeyen sertifika zinciri (self-signed)", FindingStatus.CONFIRMED,
                           Confidence.HIGH,
                           "The certificate (or a certificate in its chain) is self-signed and not anchored in "
                           "a trusted certificate authority.")
        if code in _V_UNKNOWN_ISSUER:
            return finding(Severity.MEDIUM, "Sertifika zinciri doğrulanamadı (veren bilinmiyor)",
                           FindingStatus.POTENTIAL, Confidence.MEDIUM,
                           "The issuer of the certificate could not be found in the local trust store. The "
                           "server may be missing an intermediate certificate, or the chain may lead to a CA "
                           "the local store does not trust — confirm with another client.")
        if code in _V_STRICT_PROFILE:
            return finding(Severity.LOW, "Sertifika katı X.509 (RFC 5280) profiline uymuyor",
                           FindingStatus.CONFIRMED, Confidence.HIGH,
                           "The certificate violates the strict X.509 profile (RFC 5280) that strict clients "
                           "enforce (VERIFY_X509_STRICT, the default since Python 3.13). Many browsers still "
                           "accept such certificates; strict clients reject them.",
                           rec="Reissue the certificate with an RFC 5280-conformant profile.")
        return finding(Severity.MEDIUM, "Sertifika doğrulanamadı (sınıflandırılamayan hata)",
                       FindingStatus.MANUAL_REVIEW, Confidence.LOW,
                       "Certificate verification failed with an error that Lilith does not classify; the "
                       "cause needs manual review.")

    def _analyze_cert(self, cert: dict, result: ScanResult) -> None:
        target = result.target

        # Geçerlilik süresi
        not_after = cert.get("notAfter", "")
        if not_after:
            expire_ts = ssl.cert_time_to_seconds(not_after)
            days_left = int((expire_ts - time.time()) / 86400)
            if days_left < 0:
                result.findings.append(Finding(
                    severity=Severity.HIGH,
                    title="Sertifika süresi dolmuş",
                    evidence=f"{abs(days_left)} gün önce sona erdi ({not_after})",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    description="The TLS certificate's validity period has already ended, so clients may "
                                "reject the connection or display security warnings.",
                    affected_url=target,
                    owasp=_OWASP_CRYPTO,
                    cwe=_CWE_KEY_PAST_EXPIRATION,
                    recommendation="Renew the certificate immediately.",
                ))
            elif days_left < _CERT_EXPIRY_WARNING_DAYS:
                result.findings.append(Finding(
                    severity=Severity.LOW,
                    title="Sertifika yakında sona eriyor",
                    evidence=f"{days_left} gün kaldı ({not_after})",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    description=f"The TLS certificate will expire within {_CERT_EXPIRY_WARNING_DAYS} days.",
                    affected_url=target,
                    recommendation="Renew the certificate before it expires to avoid an unplanned outage "
                                   "or browser warning.",
                ))
            else:
                result.findings.append(Finding(
                    severity=Severity.INFO,
                    title="Sertifika geçerlilik süresi",
                    evidence=f"{days_left} gün kaldı ({not_after})",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.SECURE,
                    affected_url=target,
                ))

        # Self-signed kontrolü
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer  = dict(x[0] for x in cert.get("issuer",  []))
        if subject == issuer:
            result.findings.append(Finding(
                severity=Severity.HIGH,
                title="Self-signed sertifika",
                evidence="Sertifika bir CA tarafından imzalanmamış — tarayıcılar güvenlik uyarısı gösterir",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description="The certificate's subject and issuer are identical, indicating it was not "
                            "signed by a recognized certificate authority.",
                affected_url=target,
                owasp=_OWASP_CRYPTO,
                cwe=_CWE_CERT_VALIDATION,
                recommendation="Replace the self-signed certificate with one issued by a trusted CA "
                               "(e.g. via Let's Encrypt or an organizational CA).",
            ))
        else:
            ca_name = issuer.get("organizationName") or issuer.get("commonName", "Bilinmiyor")
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="Sertifika Yetkilisi (CA)",
                evidence=ca_name,
                confidence=Confidence.HIGH,
                status=FindingStatus.SECURE,
                affected_url=target,
            ))

        # CN
        cn = subject.get("commonName", "")
        if cn:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="Sertifika CN",
                evidence=cn,
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                affected_url=target,
            ))

        # SAN'lar
        sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        if sans:
            preview = ", ".join(sans[:5])
            if len(sans) > 5:
                preview += f" (+{len(sans) - 5} daha)"
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="Subject Alternative Names",
                evidence=preview,
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                affected_url=target,
            ))
