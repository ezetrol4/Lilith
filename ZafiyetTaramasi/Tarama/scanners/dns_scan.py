import ipaddress
import socket
from urllib.parse import urlparse

import dns.resolver
import dns.query
import dns.zone
import dns.exception
import dns.rdatatype
import dns.name
import dns.rcode

from .base import Scanner, ScanResult, Finding, Severity, Confidence, FindingStatus
from ..services.safe_socket import OutboundConnectionBlocked, check_public_address

# --- V1.1 N3/N10: DNS sorgu sonucu semantiği -------------------------------------------------
# OK         yanıt + kayıt(lar)
# NO_ANSWER  alan adı var, bu türde kayıt yok (yetkili yokluk)
# NXDOMAIN   ad DNS'te yok
# FAILED     zaman aşımı / SERVFAIL (NoNameservers) / çözümleyici hatası — sonuç BİLİNMİYOR
_OK, _NO_ANSWER, _NXDOMAIN, _FAILED = "OK", "NO_ANSWER", "NXDOMAIN", "FAILED"

EMAIL_IP_NOT_ASSESSED_TITLE = "Alan adı tabanlı DNS / e-posta güvenliği değerlendirilmedi"
SPF_NOT_ASSESSED_TITLE = "SPF değerlendirilmedi"
DMARC_NOT_ASSESSED_TITLE = "DMARC değerlendirilmedi"
AXFR_INCOMPLETE_TITLE = "Zone transfer değerlendirmesi tamamlanamadı"
AXFR_REFUSED_TITLE = "Zone Transfer engellendi"
SPF_NOT_OBSERVED_TITLE = "SPF kaydı bu host'ta gözlenmedi"
DMARC_NOT_OBSERVED_TITLE = "DMARC kaydı bu host'ta gözlenmedi"
_OUTCOME_NOT_OBSERVED = "NOT_OBSERVED_AT_HOST"
_EXACT_HOST_CAVEAT = (
    "Only the exact target host was queried. Absence here does not establish that the host sends email, "
    "nor that no effective policy applies (for example an organizational-domain DMARC policy covering "
    "subdomains); the organizational domain was not queried. This is an observation, not a vulnerability.")


def _rcode_text(rcode) -> str:
    """rcode → sabit DNS rcode adı (ör. SERVFAIL); bilinmiyorsa sabit metin."""
    try:
        return dns.rcode.to_text(rcode)
    except Exception:
        return "bilinmeyen rcode"


class _Answer(list):
    """Kayıt listesi (list gibi davranır) + sorgu sonucu. Düz liste döndüren mock'lar
    yetkili yanıt sayılır (kayıt varsa OK, yoksa NO_ANSWER)."""

    def __init__(self, records=(), outcome=_OK, reason=""):
        super().__init__(records)
        self.outcome = outcome
        self.reason = reason


def _outcome(records) -> str:
    return getattr(records, "outcome", _OK if records else _NO_ANSWER)


def _reason(records) -> str:
    return getattr(records, "reason", "") or "DNS yanıtı alınamadı"


def _not_assessed(title: str, domain: str, evidence: str, description: str) -> Finding:
    return Finding(
        severity=Severity.INFO,
        title=title,
        evidence=f"Sonuç: NOT_ASSESSED — {evidence}",
        confidence=Confidence.HIGH,
        status=FindingStatus.INFORMATIONAL,
        description=description + " This is not a SECURE result.",
        affected_url=domain,
    )


_CWE_INFO_EXPOSURE = "CWE-200"  # Exposure of Sensitive Information to an Unauthorized Actor

_DKIM_SELECTORS = ["default", "google", "mail", "k1", "selector1", "selector2", "dkim"]


class DnsScanner(Scanner):
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout

    def _query(self, name: str, rdtype: str) -> list[str]:
        """Kayıtlar (list) + `.outcome` (N10): yokluk ile sorgunun tamamlanamaması ayrılır."""
        try:
            answers = self._resolver.resolve(name, rdtype)
            return _Answer([r.to_text() for r in answers], _OK)
        except dns.resolver.NXDOMAIN:
            return _Answer(outcome=_NXDOMAIN)
        except dns.resolver.NoAnswer:
            return _Answer(outcome=_NO_ANSWER)
        except dns.resolver.NoNameservers:
            return _Answer(outcome=_FAILED, reason="SERVFAIL / yanıt veren ad sunucusu yok")
        except dns.exception.Timeout:
            return _Answer(outcome=_FAILED, reason="zaman aşımı")
        except dns.resolver.NoResolverConfiguration:
            return _Answer(outcome=_FAILED, reason="çözümleyici yapılandırması yok")
        except dns.exception.DNSException:
            return _Answer(outcome=_FAILED, reason="DNS yanıtı kullanılamadı")

    def scan(self, target: str) -> ScanResult:
        result = ScanResult(scanner="dns", target=target)
        parsed = urlparse(target)
        domain = parsed.hostname or target.split("//")[-1].split("/")[0]

        # N10: IP adresi hedefinde alan adı tabanlı kontroller anlamsızdır — bulgu üretilmez
        try:
            ipaddress.ip_address(domain.strip("[]"))
            is_ip_target = True
        except ValueError:
            is_ip_target = False
        if is_ip_target:
            result.findings.append(_not_assessed(
                EMAIL_IP_NOT_ASSESSED_TITLE, domain,
                "hedef bir IP adresi; SPF / DMARC / DKIM / MX / NS / zone transfer kontrolleri alan adı gerektirir",
                "Domain-based DNS and email-security checks need a domain name; they were not run for an IP "
                "address target and no conclusion is drawn about them."))
            return result

        self._check_a_records(domain, result)
        self._check_ns_records(domain, result)
        self._check_mx_records(domain, result)
        domain_confirmed = self._check_spf(domain, result)
        self._check_dmarc(domain, result, domain_confirmed=domain_confirmed)
        self._check_dkim(domain, result)
        self._check_zone_transfer(domain, result)

        return result

    # --- A / AAAA ---

    def _check_a_records(self, domain: str, result: ScanResult) -> None:
        a_records = self._query(domain, "A")
        if a_records:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="A Kaydı (IPv4)",
                evidence=", ".join(a_records),
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                affected_url=domain,
            ))
        aaaa = self._query(domain, "AAAA")
        if aaaa:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="AAAA Kaydı (IPv6)",
                evidence=", ".join(aaaa),
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                affected_url=domain,
            ))
        if not a_records and not aaaa:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="Alan adı çözümlenemedi",
                evidence=f"{domain} için A/AAAA kaydı bulunamadı",
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                description="No A or AAAA record was found for this domain. This is an availability/"
                            "configuration observation, not a security condition on its own.",
                affected_url=domain,
            ))

    # --- NS ---

    def _check_ns_records(self, domain: str, result: ScanResult) -> None:
        ns = self._query(domain, "NS")
        if ns:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="NS (İsim Sunucuları)",
                evidence=", ".join(ns),
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                affected_url=domain,
            ))

    # --- MX ---

    def _check_mx_records(self, domain: str, result: ScanResult) -> None:
        mx = self._query(domain, "MX")
        if mx:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="MX (Posta Sunucuları)",
                evidence=", ".join(mx),
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                affected_url=domain,
            ))
        else:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="MX kaydı yok",
                evidence="Alan adına ait posta sunucusu tanımlanmamış",
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                affected_url=domain,
            ))

    # --- SPF ---

    def _check_spf(self, domain: str, result: ScanResult) -> bool:
        """SPF; döner: alan adının varlığı yetkili yanıtla doğrulandı mı (DMARC için)."""
        txt_records = self._query(domain, "TXT")
        outcome = _outcome(txt_records)
        if outcome == _FAILED:
            result.findings.append(_not_assessed(
                SPF_NOT_ASSESSED_TITLE, domain, f"DNS sorgusu tamamlanamadı ({_reason(txt_records)})",
                "The TXT lookup could not be completed, so the presence of an SPF record is unknown."))
            return False
        if outcome == _NXDOMAIN:
            result.findings.append(_not_assessed(
                SPF_NOT_ASSESSED_TITLE, domain, "alan adı DNS'te bulunamadı (NXDOMAIN)",
                "The name does not exist in DNS, so no email policy can be evaluated for it."))
            return False
        spf = next((r for r in txt_records if "v=spf1" in r.lower()), None)

        if not spf:
            # N10: tam host'ta yokluk ≠ etkin politika yokluğu; her web host'u e-posta göndermez
            result.findings.append(Finding(
                severity=Severity.INFO,
                title=SPF_NOT_OBSERVED_TITLE,
                evidence=f"Sonuç: {_OUTCOME_NOT_OBSERVED} — {domain} TXT yanıtında v=spf1 kaydı yok "
                         f"(yalnızca bu host sorgulandı; host'un e-posta gönderip göndermediği ve kuruluş "
                         f"alan adı değerlendirilmedi)",
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                description="No SPF (v=spf1) TXT record was observed at this exact host. " + _EXACT_HOST_CAVEAT,
                affected_url=domain,
                recommendation="If this host sends mail, publish an SPF record listing its authorized senders; "
                               "if it never sends mail, 'v=spf1 -all' states that explicitly. Verify against "
                               "the organization's mail architecture.",
            ))
            return True

        result.findings.append(Finding(
            severity=Severity.INFO,
            title="SPF Kaydı",
            evidence=spf,
            confidence=Confidence.HIGH,
            status=FindingStatus.INFORMATIONAL,
            affected_url=domain,
        ))

        spf_lower = spf.lower()
        if "+all" in spf_lower:
            result.findings.append(Finding(
                severity=Severity.HIGH,
                title="SPF '+all' — Herkese izin veriliyor",
                evidence="Herhangi bir sunucu bu alan adı adına e-posta gönderebilir",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description="This SPF record ends in +all, which explicitly authorizes any host on the "
                            "internet to send mail as this domain.",
                affected_url=domain,
                recommendation="Replace +all with -all (or at minimum ~all) to prevent arbitrary senders "
                               "from spoofing this domain.",
            ))
        elif "?all" in spf_lower:
            result.findings.append(Finding(
                severity=Severity.LOW,
                title="SPF '?all' — Nötr politika",
                evidence="Doğrulanamayan gönderenler için net bir karar yok",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description="This SPF record ends in ?all (neutral), so receiving servers make no "
                            "determination about unauthorized senders based on SPF alone.",
                affected_url=domain,
                recommendation="Move to ~all or -all once legitimate sending sources are fully identified.",
            ))
        elif "~all" in spf_lower:
            result.findings.append(Finding(
                severity=Severity.LOW,
                title="SPF '~all' — Softfail",
                evidence="Yetkisiz gönderenler reddedilmek yerine işaretlenir — '-all' daha güçlü",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description="This SPF record ends in ~all (SoftFail), so unauthorized senders are marked "
                            "as suspicious rather than rejected outright.",
                affected_url=domain,
                recommendation="Consider migrating to -all once all legitimate sending sources are "
                               "confirmed, for a stronger fail policy.",
            ))
        elif "-all" in spf_lower:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="SPF '-all' — Strict Fail",
                evidence="Yetkisiz gönderenler reddedilir",
                confidence=Confidence.HIGH,
                status=FindingStatus.SECURE,
                affected_url=domain,
            ))

        return True

    # --- DMARC ---

    def _check_dmarc(self, domain: str, result: ScanResult, domain_confirmed: bool = True) -> None:
        records = self._query(f"_dmarc.{domain}", "TXT")
        if _outcome(records) == _FAILED:
            result.findings.append(_not_assessed(
                DMARC_NOT_ASSESSED_TITLE, domain, f"DNS sorgusu tamamlanamadı ({_reason(records)})",
                "The _dmarc TXT lookup could not be completed, so the presence of a DMARC record is unknown."))
            return
        if not domain_confirmed:
            # _dmarc NXDOMAIN, alan adı yoksa da döner — yokluk yalnızca var olduğu doğrulanan alan için
            result.findings.append(_not_assessed(
                DMARC_NOT_ASSESSED_TITLE, domain, "alan adının varlığı DNS ile doğrulanamadı",
                "Without a confirmed domain, a missing _dmarc record cannot be told apart from a "
                "nonexistent or unreachable domain."))
            return
        dmarc = next((r for r in records if "v=dmarc1" in r.lower()), None)

        if not dmarc:
            # N10: alt alan adları kuruluş alanının DMARC politikasını (sp=/p=) devralabilir —
            # kuruluş alanı keşfi bilinçli olarak yapılmaz, sonuç yalnızca gözlemdir
            result.findings.append(Finding(
                severity=Severity.INFO,
                title=DMARC_NOT_OBSERVED_TITLE,
                evidence=f"Sonuç: {_OUTCOME_NOT_OBSERVED} — _dmarc.{domain} TXT yanıtında v=DMARC1 kaydı yok "
                         f"(kuruluş alan adı politikası sorgulanmadı)",
                confidence=Confidence.HIGH,
                status=FindingStatus.INFORMATIONAL,
                description=f"No DMARC (v=DMARC1) TXT record was observed at _dmarc.{domain}. " + _EXACT_HOST_CAVEAT,
                affected_url=domain,
                recommendation="Check whether an organizational-domain DMARC policy covers this host; if this "
                               "is the organizational domain and it is used for mail, publish a DMARC record "
                               "and move toward p=quarantine or p=reject.",
            ))
            return

        result.findings.append(Finding(
            severity=Severity.INFO,
            title="DMARC Kaydı",
            evidence=dmarc,
            confidence=Confidence.HIGH,
            status=FindingStatus.INFORMATIONAL,
            affected_url=domain,
        ))

        dmarc_lower = dmarc.lower()
        if "p=none" in dmarc_lower:
            result.findings.append(Finding(
                severity=Severity.LOW,
                title="DMARC politikası: none (izleme modu)",
                evidence="Sahte e-postalar engellenmez, yalnızca raporlanır — 'p=quarantine' veya "
                         "'p=reject' kullanın",
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                description="DMARC is configured in monitoring-only mode (p=none). This is not the same "
                            "as having no DMARC record — reports are collected but spoofed mail is not "
                            "yet blocked.",
                affected_url=domain,
                recommendation="Monitor authentication results before moving toward quarantine/reject, "
                               "according to the organization's mail architecture.",
            ))
        elif "p=quarantine" in dmarc_lower:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="DMARC politikası: quarantine",
                evidence="Şüpheli e-postalar karantinaya alınır",
                confidence=Confidence.HIGH,
                status=FindingStatus.SECURE,
                affected_url=domain,
            ))
        elif "p=reject" in dmarc_lower:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="DMARC politikası: reject (en güçlü)",
                evidence="Sahte e-postalar reddedilir",
                confidence=Confidence.HIGH,
                status=FindingStatus.SECURE,
                affected_url=domain,
            ))

    # --- DKIM ---

    def _check_dkim(self, domain: str, result: ScanResult) -> None:
        found_selectors = []
        for selector in _DKIM_SELECTORS:
            records = self._query(f"{selector}._domainkey.{domain}", "TXT")
            if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in records):
                found_selectors.append(selector)

        if found_selectors:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="DKIM Kaydı",
                evidence=f"Bulunan selector'lar: {', '.join(found_selectors)}",
                confidence=Confidence.HIGH,
                status=FindingStatus.SECURE,
                affected_url=domain,
            ))
        else:
            result.findings.append(Finding(
                severity=Severity.INFO,
                title="Yaygın DKIM selector'ları tespit edilemedi",
                evidence=f"Test edilen selector'lar: {', '.join(_DKIM_SELECTORS)}",
                confidence=Confidence.LOW,
                status=FindingStatus.INFORMATIONAL,
                description="DKIM configuration could not be confirmed using the tested common selectors. "
                            "This does not conclusively indicate that DKIM is not configured — the domain "
                            "may use a custom selector name that was not tested.",
                affected_url=domain,
                recommendation="Verify the domain's actual DKIM selector with the mail provider and check "
                               "the corresponding TXT record directly.",
            ))

    # --- Zone Transfer ---

    def _check_zone_transfer(self, domain: str, result: ScanResult) -> None:
        """N3: "engellendi" (SECURE) YALNIZCA ad sunucusunun AXFR isteğine açık REFUSED rcode'u
        ile döndüğü gözlendiğinde ve yalnızca O ad sunucusu için (NS başına ayrı bulgu) üretilir.
        NOTAUTH (sunucu bölge için yetkili değil / yetkisiz) bir erişim denetimi kanıtı DEĞİLDİR;
        diğer rcode'lar, boş/geçersiz AXFR yanıtı (FormError), boş bölge, çözümleme hatası, zaman
        aşımı, bağlantı hatası ve SSRF engeli INCOMPLETE'tir."""
        ns_records = self._query(domain, "NS")
        if _outcome(ns_records) == _FAILED:
            result.findings.append(self._axfr_incomplete(domain, [f"NS sorgusu: {_reason(ns_records)}"]))
            return
        if not ns_records:
            return                                   # yetkili yanıt: NS yok → değerlendirilecek sunucu yok

        refused: list[str] = []                      # REFUSED gözlenen NS adları
        incomplete: list[str] = []
        for ns_raw in ns_records[:3]:  # İlk 3 NS'i dene
            ns_host = ns_raw.rstrip(".")
            try:
                ns_ip = socket.gethostbyname(ns_host)
                # NS adresi hedefin DNS yanıtından gelir — güvenilmez girdidir. AXFR
                # yalnızca doğrulanmış IP literal'ine yapılır (yeniden çözümleme yok).
                ns_ip = check_public_address(ns_ip)
            except OutboundConnectionBlocked:
                incomplete.append(f"{ns_host}: güvenlik politikasınca engellendi")
                continue
            except OSError:
                incomplete.append(f"{ns_host}: çözümlenemedi")
                continue

            try:
                zone  = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=3))
            except dns.query.TransferError as exc:
                rcode = getattr(exc, "rcode", None)
                if rcode == dns.rcode.REFUSED:
                    refused.append(ns_host)                          # gözlenen açık ret
                elif rcode == dns.rcode.NOTAUTH:
                    incomplete.append(f"{ns_host}: NOTAUTH yanıtı (sunucu bölge için yetkili değil — "
                                      "erişim denetimi kanıtı değil)")
                else:
                    incomplete.append(f"{ns_host}: AXFR hata yanıtı ({_rcode_text(rcode)})")
                continue
            except dns.exception.FormError:
                # Yanıt var ama bölge yok / bozuk — ret GÖZLENMEDİ
                incomplete.append(f"{ns_host}: boş/geçersiz AXFR yanıtı")
                continue
            except dns.exception.Timeout:
                incomplete.append(f"{ns_host}: zaman aşımı")
                continue
            except Exception:
                # Kasıtlı geniş sınır: bağlantı reddi/kesilmesi (ConnectionError, EOFError),
                # ağ hatası vb. — AXFR'ın REDDEDİLDİĞİ gözlenmedi, yalnızca tamamlanamadı.
                incomplete.append(f"{ns_host}: bağlantı/yanıt hatası")
                continue
            if zone:
                names = [str(n) for n in zone.nodes.keys()][:10]
                result.findings.append(Finding(
                    severity=Severity.HIGH,
                    title="Zone Transfer izin veriliyor (AXFR)",
                    evidence=f"NS: {ns_host} — Bulunan kayıtlar: {', '.join(names)}",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.CONFIRMED,
                    description=f"Name server {ns_host} allowed a full AXFR zone transfer, exposing "
                                "the domain's internal DNS record layout to anyone who asks.",
                    affected_url=domain,
                    cwe=_CWE_INFO_EXPOSURE,
                    recommendation="Restrict AXFR zone transfers to authorized secondary name servers only.",
                ))
                return
            incomplete.append(f"{ns_host}: boş bölge")

        not_tried = max(0, len(ns_records) - 3)
        for ns_host in refused:                      # kapsam: NS başına ayrı bulgu
            result.findings.append(Finding(
                severity=Severity.INFO,
                title=AXFR_REFUSED_TITLE,
                evidence=f"Sonuç: REFUSED — NS: {ns_host} AXFR isteğini REFUSED rcode ile reddetti | "
                         f"Kapsam: yalnızca bu ad sunucusu ({len(ns_records)} NS'ten biri)",
                confidence=Confidence.HIGH,
                status=FindingStatus.SECURE,
                description=f"Name server {ns_host} explicitly refused an AXFR request (REFUSED). This "
                            "conclusion covers only this name server; it says nothing about the zone's other "
                            "name servers.",
                affected_url=domain,
            ))
        if incomplete or not_tried:
            reasons = incomplete + ([f"{not_tried} NS denenmedi (ilk 3 ile sınırlı)"] if not_tried else [])
            result.findings.append(self._axfr_incomplete(domain, reasons))

    @staticmethod
    def _axfr_incomplete(domain: str, reasons: list[str]) -> Finding:
        return Finding(
            severity=Severity.INFO,
            title=AXFR_INCOMPLETE_TITLE,
            evidence=f"Sonuç: INCOMPLETE — {'; '.join(reasons)}",
            confidence=Confidence.HIGH,
            status=FindingStatus.INFORMATIONAL,
            description="Zone transfer could not be assessed for these name servers (resolution failure, "
                        "timeout, connection error, security policy, NOTAUTH or other error response, or an "
                        "empty/malformed transfer). No explicit REFUSED was observed for them — this is not "
                        "a SECURE result.",
            affected_url=domain,
        )
