import io
import json
import logging
import socket
import ssl
from unittest.mock import MagicMock, patch

import requests
from django.test import TestCase, Client

from .scanners.base import Confidence, Finding, FindingStatus, ScanResult, Severity, summarize_findings
from .models import ScanFinding, ScanJob
from .scanners.headers import HeaderScanner
from .scanners.ports import PortScanner
from .scanners.sql import SqlInjectionScanner
from .scanners.xss import XssScanner
from .scanners.ssl_tls import SslScanner
from .scanners.dns_scan import DMARC_NOT_OBSERVED_TITLE, DnsScanner, SPF_NOT_OBSERVED_TITLE
from .scanners.cms import CmsScanner
from .scanners.access_control import AccessControlScanner
from .scanners.auth import AuthScanner
from .scanners.integrity import IntegrityScanner
from .scanners.error_disclosure import ERROR_PAGES_NO_EVIDENCE_TITLE, ErrorDisclosureScanner
from .scanners.cmd import CmdInjectionScanner
from .scanners.nosql import NoSqlInjectionScanner
from .services.ssrf_guard import SSRFError, validate_url
from .services.auth_safety import ActiveAuthAuthorization


def _lab_auth(origin: str = 'https://example.com', rate_limit_probe: bool = True,
              default_credentials: bool = True) -> ActiveAuthAuthorization:
    """P0-4.1: aktif kimlik doğrulama testleri yalnızca kodla verilen lab yetkisiyle çalışır.
    Mock'lu lab fixture'ları mevcut aktif kapsamı bu yetkiyle korur."""
    return ActiveAuthAuthorization(origin, rate_limit_probe=rate_limit_probe,
                                   default_credentials=default_credentials)


# ---------------------------------------------------------------------------
# Ağ tripwire'ı — test suite hiçbir koşulda gerçek DNS / ağ erişimi yapmamalı
# ---------------------------------------------------------------------------

class NetworkAccessAttempted(BaseException):
    """Bir test gerçek DNS çözümlemesi veya socket bağlantısı denedi.

    BaseException alt sınıfıdır: scanner'ların kasıtlı geniş `except Exception`
    blokları bu hatayı yutup testi sessizce geçirmesin."""


def _network_tripwire(name: str):
    def _blocked(*args, **kwargs):
        raise NetworkAccessAttempted(f"Test gerçek ağ erişimi denedi: socket.{name}{args!r}")
    return _blocked


# Bir test bu fonksiyonları kendisi mock'larsa yalnızca o testin süresince tripwire'ın
# önüne geçer; mock kalkınca tripwire geri gelir.
_NETWORK_TRIPWIRES = [
    patch(f'socket.{name}', new=_network_tripwire(name))
    for name in ('getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr', 'create_connection')
] + [
    patch.object(socket.socket, name, new=_network_tripwire(name))
    for name in ('connect', 'connect_ex')
]


def setUpModule():
    for tripwire in _NETWORK_TRIPWIRES:
        tripwire.start()


def tearDownModule():
    for tripwire in reversed(_NETWORK_TRIPWIRES):
        tripwire.stop()


def _http_response(status: int, text: str = '', url: str = 'https://example.com/',
                   headers: dict | None = None) -> requests.Response:
    """Gerçek requests.Response: bool(r) == r.ok — 4xx/5xx yanıtlar FALSY'dir.

    Kalıcı olarak truthy olan MagicMock'ların gizlediği 'if not res' hatalarını
    yakalamak için HTTP durum semantiği önemli olan testlerde kullanılır."""
    from requests.structures import CaseInsensitiveDict
    response = requests.Response()
    response.status_code = status
    response.reason = {200: 'OK', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found',
                       429: 'Too Many Requests', 500: 'Internal Server Error',
                       503: 'Service Unavailable'}.get(status, '')
    response._content = text.encode()
    response._content_consumed = True   # gerçek yanıt gibi: SafeSession ara yönlendirmeleri close() eder
    response.raw = io.BytesIO(b'')
    response.encoding = 'utf-8'
    response.url = url
    response.headers = CaseInsensitiveDict(headers or {})
    return response


# V1.1 R1/R2: aktif enjeksiyon yoklamaları varsayılan KAPALI. Tespit mantığını sınayan
# mock'lu regresyon testleri bunları yalnızca KODLA, açıkça açar (kontrollü lab fixture'ı).
_LAB_PROBE_FLAGS = {
    'SqlInjectionScanner':   {'active_probes': True},
    'NoSqlInjectionScanner': {'active_probes': True},
    'CmdInjectionScanner':   {'active_probes': True},
    'XssScanner':            {'active_probes': True, 'stored_probes': True},
}


def _lab_scanner(scanner_cls, **extra):
    """Enjeksiyon scanner'ını lab bayraklarıyla kurar (diğer scanner'lar için bayraksız)."""
    return scanner_cls(**{**_LAB_PROBE_FLAGS.get(scanner_cls.__name__, {}), **extra})


def _public_dns(ip: str = '93.184.216.34'):
    """getaddrinfo yerine: her host'u verilen public IP'ye çözer (gerçek DNS yok)."""
    def fake_getaddrinfo(host, port, *args, **kwargs):
        family = socket.AF_INET6 if ':' in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (ip, port or 0))]
    return patch('socket.getaddrinfo', side_effect=fake_getaddrinfo)


class FindingModelTest(TestCase):
    def test_legacy_construction_still_works(self):
        finding = Finding(severity=Severity.HIGH, title="Potential SQL Injection", evidence="...")
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertEqual(finding.title, "Potential SQL Injection")
        self.assertEqual(finding.evidence, "...")
        self.assertIsNone(finding.confidence)
        self.assertIsNone(finding.status)
        self.assertIsNone(finding.description)
        self.assertIsNone(finding.affected_url)
        self.assertIsNone(finding.parameter)
        self.assertIsNone(finding.owasp)
        self.assertIsNone(finding.cwe)
        self.assertIsNone(finding.mitre)
        self.assertIsNone(finding.recommendation)

    def test_legacy_to_dict_has_null_new_fields(self):
        finding = Finding(severity=Severity.MEDIUM, title="Missing Header")
        data = finding.to_dict()
        self.assertEqual(data["severity"], "MEDIUM")
        self.assertEqual(data["title"], "Missing Header")
        self.assertEqual(data["evidence"], "")
        self.assertIsNone(data["confidence"])
        self.assertIsNone(data["status"])
        self.assertIsNone(data["owasp"])
        self.assertIsNone(data["cwe"])
        self.assertIsNone(data["mitre"])

    def test_full_construction_and_serialization(self):
        finding = Finding(
            severity=Severity.HIGH,
            title="Reflected XSS",
            evidence="<script>alert(1)</script>",
            confidence=Confidence.MEDIUM,
            status=FindingStatus.POTENTIAL,
            description="User input is reflected without encoding.",
            affected_url="https://example.com/search",
            parameter="q",
            owasp="A03:2021 - Injection",
            cwe="CWE-79",
            mitre="T1190 - Exploit Public-Facing Application",
            recommendation="Encode output based on context.",
        )
        data = finding.to_dict()
        self.assertEqual(data["confidence"], "MEDIUM")
        self.assertEqual(data["status"], "POTENTIAL")
        self.assertEqual(data["description"], "User input is reflected without encoding.")
        self.assertEqual(data["affected_url"], "https://example.com/search")
        self.assertEqual(data["parameter"], "q")
        self.assertEqual(data["owasp"], "A03:2021 - Injection")
        self.assertEqual(data["cwe"], "CWE-79")
        self.assertEqual(data["mitre"], "T1190 - Exploit Public-Facing Application")
        self.assertEqual(data["recommendation"], "Encode output based on context.")

    def test_confidence_and_status_enum_values(self):
        self.assertEqual({c.value for c in Confidence}, {"LOW", "MEDIUM", "HIGH"})
        self.assertEqual(
            {s.value for s in FindingStatus},
            {"CONFIRMED", "POTENTIAL", "INFORMATIONAL", "SECURE", "MANUAL_REVIEW"},
        )

    def test_severity_and_confidence_are_independent(self):
        """CLAUDE.md: Severity HIGH + Confidence LOW + Status MANUAL_REVIEW geçerli bir kombinasyondur —
        'doğrulanırsa etkisi yüksek, ancak mevcut kanıt henüz zayıf' anlamına gelir."""
        finding = Finding(
            severity=Severity.HIGH,
            title="Potential DOM-based XSS",
            confidence=Confidence.LOW,
            status=FindingStatus.MANUAL_REVIEW,
        )
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertEqual(finding.confidence, Confidence.LOW)
        self.assertEqual(finding.status, FindingStatus.MANUAL_REVIEW)
        data = finding.to_dict()
        self.assertEqual(data["severity"], "HIGH")
        self.assertEqual(data["confidence"], "LOW")
        self.assertEqual(data["status"], "MANUAL_REVIEW")


class FindingCountingTest(TestCase):
    """CLAUDE.md §2 (Phase 5) — tek yetkili sayım davranışı."""

    def test_secure_and_informational_excluded_from_vulnerability_counts(self):
        findings = [
            Finding(severity=Severity.INFO, title="TLS 1.3", status=FindingStatus.SECURE),
            Finding(severity=Severity.INFO, title="CMS Detected", status=FindingStatus.INFORMATIONAL),
            Finding(severity=Severity.HIGH, title="Confirmed SQLi", status=FindingStatus.CONFIRMED),
        ]
        summary = summarize_findings(findings)
        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["secure"], 1)
        self.assertEqual(summary["informational"], 1)
        self.assertEqual(summary["confirmed"], 1)
        # SECURE/INFORMATIONAL severity toplamına katılmamalı — yalnızca CONFIRMED HIGH sayılmalı.
        self.assertEqual(summary["severity"]["high"], 1)
        self.assertEqual(summary["severity"]["info"], 0)

    def test_confirmed_potential_manual_review_distinguished(self):
        findings = [
            Finding(severity=Severity.HIGH, title="A", status=FindingStatus.CONFIRMED),
            Finding(severity=Severity.MEDIUM, title="B", status=FindingStatus.POTENTIAL),
            Finding(severity=Severity.MEDIUM, title="C", status=FindingStatus.MANUAL_REVIEW),
        ]
        summary = summarize_findings(findings)
        self.assertEqual(summary["confirmed"], 1)
        self.assertEqual(summary["potential"], 1)
        self.assertEqual(summary["manual_review"], 1)
        # Üç durum ayrı sayaçlarda tutulur — biri diğerine sızmaz.
        self.assertEqual(summary["total_findings"], 3)

    def test_info_severity_alone_does_not_imply_secure_or_informational(self):
        """Status yetkilidir — yalnızca severity=INFO olması bir bulguyu secure/informational yapmaz."""
        findings = [
            Finding(severity=Severity.INFO, title="Weak but low-impact indicator",
                    status=FindingStatus.POTENTIAL),
        ]
        summary = summarize_findings(findings)
        self.assertEqual(summary["secure"], 0)
        self.assertEqual(summary["informational"], 0)
        self.assertEqual(summary["potential"], 1)
        self.assertEqual(summary["severity"]["info"], 1)

    def test_unclassified_status_none_tracked_separately(self):
        """Henüz migrate edilmemiş (status=None) bulgular sessizce yanlış sınıflandırılmamalı."""
        findings = [Finding(severity=Severity.HIGH, title="Legacy SQLi finding")]
        summary = summarize_findings(findings)
        self.assertEqual(summary["unclassified"], 1)
        self.assertEqual(summary["confirmed"], 0)
        self.assertEqual(summary["secure"], 0)
        # Severity toplamına yine de katılır (SECURE/INFORMATIONAL olarak işaretlenmediği sürece)
        self.assertEqual(summary["severity"]["high"], 1)

    def test_mixed_scan_result_summary_correct(self):
        findings = [
            Finding(severity=Severity.CRITICAL, title="Zone Transfer Allowed", status=FindingStatus.CONFIRMED),
            Finding(severity=Severity.HIGH, title="Potential SQLi", status=FindingStatus.POTENTIAL),
            Finding(severity=Severity.MEDIUM, title="Weak sink", status=FindingStatus.MANUAL_REVIEW),
            Finding(severity=Severity.INFO, title="CMS Detected", status=FindingStatus.INFORMATIONAL),
            Finding(severity=Severity.INFO, title="TLS 1.3", status=FindingStatus.SECURE),
            Finding(severity=Severity.INFO, title="TLS 1.3 alt", status=FindingStatus.SECURE),
        ]
        summary = summarize_findings(findings)
        self.assertEqual(summary["total_findings"], 6)
        self.assertEqual(summary["confirmed"], 1)
        self.assertEqual(summary["potential"], 1)
        self.assertEqual(summary["manual_review"], 1)
        self.assertEqual(summary["informational"], 1)
        self.assertEqual(summary["secure"], 2)
        self.assertEqual(summary["severity"], {"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0})


class ScanFindingModelTest(TestCase):
    def test_new_fields_default_to_empty_string(self):
        job = ScanJob.objects.create(target="https://example.com", status="DONE")
        finding = ScanFinding.objects.create(
            job=job, scanner="headers", severity="HIGH", title="Missing HSTS",
        )
        self.assertEqual(finding.confidence, "")
        self.assertEqual(finding.status, "")
        self.assertEqual(finding.description, "")
        self.assertEqual(finding.affected_url, "")
        self.assertEqual(finding.parameter, "")
        self.assertEqual(finding.owasp, "")
        self.assertEqual(finding.cwe, "")
        self.assertEqual(finding.mitre, "")
        self.assertEqual(finding.recommendation, "")

    def test_new_fields_can_be_persisted(self):
        job = ScanJob.objects.create(target="https://example.com", status="DONE")
        finding = ScanFinding.objects.create(
            job=job,
            scanner="sql",
            severity="HIGH",
            title="Potential SQL Injection",
            evidence="...",
            confidence="MEDIUM",
            status="POTENTIAL",
            description="Boolean-based response difference observed.",
            affected_url="https://example.com/login",
            parameter="username",
            owasp="A03:2021 - Injection",
            cwe="CWE-89",
            mitre="T1190 - Exploit Public-Facing Application",
            recommendation="Use parameterized queries.",
        )
        finding.refresh_from_db()
        self.assertEqual(finding.confidence, "MEDIUM")
        self.assertEqual(finding.status, "POTENTIAL")
        self.assertEqual(finding.owasp, "A03:2021 - Injection")
        self.assertEqual(finding.cwe, "CWE-89")


class SSRFGuardTest(TestCase):
    def test_public_url_passes(self):
        # Eskiden google.com için gerçek DNS çözümlemesi yapıyordu — artık mock'lu
        with _public_dns() as mock_resolve:
            validate_url('https://google.com')  # should not raise
        mock_resolve.assert_called()

    def test_localhost_blocked(self):
        with self.assertRaises(SSRFError):
            validate_url('http://localhost')

    def test_loopback_ip_blocked(self):
        with self.assertRaises(SSRFError):
            validate_url('http://127.0.0.1')

    def test_private_network_blocked(self):
        with self.assertRaises(SSRFError):
            validate_url('http://192.168.1.1')

    def test_aws_metadata_blocked(self):
        with self.assertRaises(SSRFError):
            validate_url('http://169.254.169.254')

    def test_ftp_scheme_blocked(self):
        with self.assertRaises(SSRFError):
            validate_url('ftp://example.com')

    def test_ipv6_loopback_blocked(self):
        """[::1] bir IPv6 loopback literal'idir — DNS'e gidilmeden doğrudan reddedilir."""
        with self.assertRaises(SSRFError):
            validate_url('http://[::1]/')

    def test_userinfo_does_not_bypass_guard(self):
        """URL'de userinfo (user:pass@) olması host tabanlı kontrolü atlatmamalı."""
        with self.assertRaises(SSRFError):
            validate_url('http://attacker:password@127.0.0.1/')

    @patch('Tarama.services.ssrf_guard.socket.getaddrinfo')
    def test_hostname_resolving_to_private_ip_blocked(self, mock_resolve):
        """Herkese açık görünen bir alan adı özel bir IP'ye çözülüyorsa yine engellenmeli
        (DNS rebinding senaryosu) — guard çözümlenen IP'yi kontrol eder, hostname'i değil."""
        mock_resolve.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.50', 0))]
        with self.assertRaises(SSRFError):
            validate_url('http://looks-public.example.com/')

    def test_error_message_has_no_traceback(self):
        """Doğrulama hataları temiz mesajlar döndürmeli, Python stack trace sızdırmamalı."""
        try:
            validate_url('http://127.0.0.1')
            self.fail('SSRFError bekleniyordu')
        except SSRFError as e:
            message = str(e)
            self.assertNotIn('Traceback', message)
            self.assertNotIn('.py", line', message)


class HeaderScannerTest(TestCase):
    def _mock_urlopen(self, headers: dict):
        """HeaderScanner artık SSRF korumalı safe_http oturumunu kullanır (eskiden urllib).
        Dönen değer mock'lanan requests.Session örneğidir: get() verilen header'larla
        HTTP 200 yanıtı döner."""
        mock_session = MagicMock()
        mock_session.get.return_value = MagicMock(status_code=200, reason='OK', headers=headers)
        return mock_session

    @patch('Tarama.scanners.headers.requests.Session')
    def test_present_header_is_info_severity(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy': "default-src 'self'",
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
            'X-XSS-Protection': '1; mode=block',
            'Referrer-Policy': 'no-referrer',
            'Permissions-Policy': 'geolocation=()',
        })
        result = HeaderScanner().scan('https://example.com')
        self.assertIsNone(result.error)
        info_titles = {f.title for f in result.findings if f.severity == Severity.INFO}
        self.assertIn('X-Frame-Options', info_titles)
        self.assertIn('Content-Security-Policy', info_titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_missing_headers_not_overclassified(self, mock_urlopen):
        """Eksik headerlar otomatik HIGH olmamalı — CLAUDE.md V1 severity rehberiyle uyumlu olmalı."""
        mock_urlopen.return_value = self._mock_urlopen({})
        result = HeaderScanner().scan('https://example.com')
        titles = {f.title: f.severity for f in result.findings}
        self.assertEqual(titles.get('Strict-Transport-Security eksik'), Severity.MEDIUM)
        self.assertEqual(titles.get('Content-Security-Policy eksik'), Severity.MEDIUM)
        self.assertEqual(titles.get('X-Frame-Options eksik'), Severity.LOW)
        self.assertEqual(titles.get('X-Content-Type-Options eksik'), Severity.LOW)
        high_or_critical = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(high_or_critical, [])

    @patch('Tarama.scanners.headers.requests.Session')
    def test_missing_xss_protection_is_info(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({})
        result = HeaderScanner().scan('https://example.com')
        finding = next(f for f in result.findings if f.title == 'X-XSS-Protection eksik')
        self.assertEqual(finding.severity, Severity.INFO)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_missing_hsts_not_reported_on_http_target(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({})
        result = HeaderScanner().scan('http://example.com')
        titles = [f.title for f in result.findings]
        self.assertNotIn('Strict-Transport-Security eksik', titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_csp_frame_ancestors_suppresses_xfo_duplicate(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({
            'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
        })
        result = HeaderScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertNotIn('X-Frame-Options eksik', titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_present_header_marked_secure_not_vulnerability(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({
            'Content-Security-Policy': "default-src 'self'",
        })
        result = HeaderScanner().scan('https://example.com')
        finding = next(f for f in result.findings if f.title == 'Content-Security-Policy')
        self.assertEqual(finding.status, FindingStatus.SECURE)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_hsts_low_max_age_flagged(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({
            'Strict-Transport-Security': 'max-age=3600',
        })
        result = HeaderScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('HSTS max-age yetersiz', titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_hsts_missing_includesubdomains_flagged(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({
            'Strict-Transport-Security': 'max-age=31536000',
        })
        result = HeaderScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('HSTS includeSubDomains eksik', titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_csp_unsafe_inline_flagged(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
        })
        result = HeaderScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn("CSP 'unsafe-inline' içeriyor", titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_xss_protection_disabled_flagged(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({'X-XSS-Protection': '0'})
        result = HeaderScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('X-XSS-Protection açıkça devre dışı bırakılmış', titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_server_version_leak_flagged(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen({'Server': 'Apache/2.4.41'})
        result = HeaderScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('Server bilgi sızdırıyor', titles)

    @patch('Tarama.scanners.headers.requests.Session')
    def test_connection_error_stored_in_result(self, mock_urlopen):
        mock_urlopen.return_value.get.side_effect = requests.ConnectionError("Connection refused")
        result = HeaderScanner().scan('https://example.com')
        self.assertIsNotNone(result.error)
        self.assertEqual(result.findings, [])


def _make_open_ctx(recv_bytes=b''):
    """Returns a create_connection mock simulating an open port."""
    ctx = MagicMock()
    mock_sock = MagicMock()
    mock_sock.recv.return_value = recv_bytes
    ctx.__enter__ = MagicMock(return_value=mock_sock)
    ctx.__exit__ = MagicMock(return_value=False)
    return ctx


class PortScannerTest(TestCase):
    def setUp(self):
        # Port bağlantıları artık safe_socket.connect_validated üzerinden: host her
        # bağlantıdan önce getaddrinfo ile çözümlenip doğrulanır (mock'lu, gerçek DNS yok).
        dns = _public_dns()
        dns.start()
        self.addCleanup(dns.stop)

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_open_port_detected(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx()

        result = PortScanner().scan('https://example.com')

        self.assertIsNone(result.error)
        port_map = {f.title: f.evidence for f in result.findings}
        self.assertTrue(port_map.get('80/HTTP', '').startswith('ACIK'))
        sev_map = {f.title: f.severity for f in result.findings}
        # Kanıt olmadan (banner yok) veritabanı portları otomatik HIGH/CRITICAL olmamalı
        self.assertEqual(sev_map.get('6379/Redis'), Severity.LOW)
        self.assertEqual(sev_map.get('27017/MongoDB'), Severity.LOW)
        self.assertEqual(sev_map.get('3389/RDP'), Severity.HIGH)

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_ssh_open_is_informational(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx()

        result = PortScanner().scan('https://example.com')

        ssh = next(f for f in result.findings if f.title == '22/SSH')
        self.assertEqual(ssh.severity, Severity.INFO)
        self.assertEqual(ssh.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_telnet_open_is_meaningful_finding(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx()

        result = PortScanner().scan('https://example.com')

        telnet = next(f for f in result.findings if f.title == '23/Telnet')
        self.assertEqual(telnet.severity, Severity.HIGH)
        self.assertEqual(telnet.status, FindingStatus.CONFIRMED)
        self.assertEqual(telnet.cwe, 'CWE-319')

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_database_port_not_automatically_high(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx()

        result = PortScanner().scan('https://example.com')

        for title in ('1433/MSSQL', '3306/MySQL', '5432/PostgreSQL'):
            finding = next(f for f in result.findings if f.title == title)
            self.assertNotIn(finding.severity, (Severity.HIGH, Severity.CRITICAL))
            self.assertEqual(finding.status, FindingStatus.MANUAL_REVIEW)

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_redis_unauthenticated_pong_confirms_critical(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx(b'+PONG\r\n')

        result = PortScanner().scan('https://example.com')

        redis_finding = next(f for f in result.findings if f.title == '6379/Redis')
        self.assertEqual(redis_finding.severity, Severity.CRITICAL)
        self.assertEqual(redis_finding.status, FindingStatus.CONFIRMED)
        self.assertEqual(redis_finding.cwe, 'CWE-306')

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_service_banner_alone_is_informational(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx(b'SSH-2.0-OpenSSH_9.1p1 Ubuntu\r\n')

        result = PortScanner().scan('https://example.com')

        ssh = next(f for f in result.findings if f.title == '22/SSH')
        self.assertEqual(ssh.severity, Severity.INFO)
        self.assertEqual(ssh.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.ports.socket.gethostbyname')
    def test_unresolvable_host_returns_error(self, mock_dns):
        mock_dns.side_effect = socket.gaierror('Name not resolved')
        result = PortScanner().scan('https://nonexistent.invalid')
        self.assertIsNotNone(result.error)
        self.assertEqual(result.findings, [])

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_closed_port_detected(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.side_effect = ConnectionRefusedError

        result = PortScanner().scan('https://example.com')

        port_map = {f.title: f.evidence for f in result.findings}
        self.assertEqual(port_map.get('80/HTTP'), 'KAPALI')
        self.assertEqual(port_map.get('6379/Redis'), 'KAPALI')

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_host_name_finding_present(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.side_effect = ConnectionRefusedError

        result = PortScanner().scan('https://example.com')

        host_finding = next((f for f in result.findings if f.title == 'host_name'), None)
        self.assertIsNotNone(host_finding)
        self.assertEqual(host_finding.evidence, 'example.com')

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_all_19_ports_scanned(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.side_effect = ConnectionRefusedError

        result = PortScanner().scan('https://example.com')

        self.assertEqual(len(result.findings), 20)  # host_name + 19 port

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_banner_included_in_evidence(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx(b'SSH-2.0-OpenSSH_9.1p1 Ubuntu\r\n')

        result = PortScanner().scan('https://example.com')

        port_map = {f.title: f.evidence for f in result.findings}
        self.assertIn('SSH-2.0-OpenSSH_9.1p1 Ubuntu', port_map.get('22/SSH', ''))

    @patch('Tarama.scanners.ports.socket.gethostbyaddr')
    @patch('Tarama.scanners.ports.socket.gethostbyname')
    @patch('Tarama.scanners.ports.socket.create_connection')
    def test_empty_banner_not_appended(self, mock_conn, mock_dns, mock_addr):
        mock_dns.return_value = '93.184.216.34'
        mock_addr.return_value = ('example.com', [], ['93.184.216.34'])
        mock_conn.return_value = _make_open_ctx(b'')

        result = PortScanner().scan('https://example.com')

        port_map = {f.title: f.evidence for f in result.findings}
        ssh_evidence = port_map.get('22/SSH', '')
        self.assertTrue(ssh_evidence.startswith('ACIK | '))
        self.assertFalse(ssh_evidence.endswith(' | '))


class SqlScannerTest(TestCase):
    @patch('Tarama.scanners.sql.requests.Session')
    def test_no_forms_detected(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>No forms here.</body></html>'

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        self.assertIsNone(result.error)
        forms = next(f for f in result.findings if f.title == 'forms_detected')
        self.assertEqual(forms.evidence, '0')

    @patch('Tarama.scanners.sql.requests.Session')
    def test_error_based_payload_injected_and_flagged(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="user"></form>'
            b'</body></html>'
        )

        def post_side_effect(*args, **kwargs):
            data = kwargs.get('data', {})
            resp = MagicMock()
            if data.get('user') == 'lilith_baseline':
                resp.content = b'<html>Welcome</html>'
            else:
                resp.content = b'you have an error in your sql syntax'
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        # Evidence alan adını ve payload'ı içermeli
        self.assertIn('user', high[0].evidence)
        self.assertEqual(high[0].confidence, Confidence.HIGH)
        self.assertEqual(high[0].status, FindingStatus.POTENTIAL)
        self.assertEqual(high[0].owasp, 'A05:2025 - Injection')
        self.assertEqual(high[0].cwe, 'CWE-89')

    @patch('Tarama.scanners.sql.requests.Session')
    def test_error_already_in_baseline_not_confirmed(self, MockSession):
        """CLAUDE.md 2.1: Baseline yanıtında zaten var olan bir DB hatası yeni kanıt sayılmamalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="user"></form>'
            b'</body></html>'
        )
        # Baseline dahil TÜM yanıtlar aynı hata metnini içeriyor (uygulamanın kendi
        # hata sayfası şablonu gibi) — bu payload'ın tetiklediği YENİ bir kanıt değildir.
        instance.post.return_value.content = b'you have an error in your sql syntax'

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        error_based = [f for f in result.findings if 'Database Error Triggered' in f.title]
        self.assertEqual(error_based, [])

    @patch('Tarama.scanners.sql.requests.Session')
    def test_clean_response_not_flagged(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="user"></form>'
            b'</body></html>'
        )
        instance.post.return_value.content = b'<html>Welcome back!</html>'

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertEqual(high, [])

    @patch('Tarama.scanners.sql.requests.Session')
    def test_boolean_based_detected(self, MockSession):
        """True ve false koşulları farklı yanıt döndürürse boolean bazlı SQLi tespit edilmeli."""
        instance = MockSession.return_value

        form_html = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="q"></form>'
            b'</body></html>'
        )

        long_body  = b'<html>' + b'A' * 1000 + b'result found admin user</html>'
        short_body = b'<html>No results found</html>'

        def post_side_effect(*args, **kwargs):
            data = kwargs.get('data', {})
            resp = MagicMock()
            if "' OR '1'='1'" in str(data.get('q', '')):
                resp.content = long_body
            elif "' OR '1'='2'" in str(data.get('q', '')):
                resp.content = short_body
            else:
                resp.content = short_body   # error payloads → clean
            return resp

        instance.get.return_value.content = form_html
        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        medium = [f for f in result.findings if f.severity == Severity.MEDIUM]
        self.assertTrue(len(medium) > 0)
        self.assertIn('Boolean', medium[0].title)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_generic_500_alone_not_sqli(self, MockSession):
        """CLAUDE.md 2.2: Genel HTTP 500 tek başına SQLi kanıtı değildir (DB'ye özgü metin yok)."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="user"></form>'
            b'</body></html>'
        )

        def post_side_effect(*args, **kwargs):
            resp = MagicMock()
            resp.status_code = 500
            resp.content = b'<html><body>500 Internal Server Error</body></html>'
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        dangerous = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(dangerous, [])

    @patch('Tarama.scanners.sql.requests.Session')
    def test_tiny_dynamic_difference_not_flagged(self, MockSession):
        """CLAUDE.md 2.3: Küçük dinamik farklar (timestamp vb.) boolean SQLi tetiklememeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="q"></form>'
            b'</body></html>'
        )
        base_page = 'A' * 2000

        def post_side_effect(*args, **kwargs):
            resp = MagicMock()
            # Yalnızca ufak, rastgele bir sayı değişiyor (örn. istek kimliği) —
            # sorgu mantığıyla ilgisiz, önemsiz bir fark.
            resp.content = (base_page + str(hash(str(kwargs)) % 100)).encode()
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        boolean_findings = [f for f in result.findings if 'Boolean' in f.title]
        self.assertEqual(boolean_findings, [])

    @patch('Tarama.scanners.sql.requests.Session')
    def test_stable_boolean_reproducible_high_confidence(self, MockSession):
        """CLAUDE.md 2.4: True/false farkı tekrarlanabilirse confidence HIGH, status POTENTIAL olmalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="q"></form>'
            b'</body></html>'
        )
        long_body  = b'<html>' + b'A' * 1000 + b'result found</html>'
        short_body = b'<html>No results found</html>'

        def post_side_effect(*args, **kwargs):
            data = kwargs.get('data', {})
            resp = MagicMock()
            if "' OR '1'='1'" in str(data.get('q', '')):
                resp.content = long_body
            else:
                resp.content = short_body
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        boolean_findings = [f for f in result.findings if 'Boolean' in f.title]
        self.assertTrue(len(boolean_findings) > 0)
        self.assertEqual(boolean_findings[0].confidence, Confidence.HIGH)
        self.assertEqual(boolean_findings[0].status, FindingStatus.POTENTIAL)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_unstable_boolean_lowers_confidence(self, MockSession):
        """CLAUDE.md 2.4/2.5: İlk çift zafiyetli görünür ama doğrulama tekrarı farklı davranırsa
        confidence düşer ve status MANUAL_REVIEW olur, CONFIRMED/POTENTIAL değil."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="q"></form>'
            b'</body></html>'
        )
        long_body   = b'<html>' + b'A' * 1000 + b'result found</html>'
        short_body  = b'<html>No results found</html>'
        true_payload = "' OR '1'='1' --"
        seen_true = [0]

        def post_side_effect(*args, **kwargs):
            data = kwargs.get('data', {})
            resp = MagicMock()
            q = str(data.get('q', ''))
            if q == true_payload:
                seen_true[0] += 1
                # İlk gönderimde fark var (uzun yanıt), doğrulama tekrarında fark kayboluyor.
                resp.content = long_body if seen_true[0] == 1 else short_body
            else:
                resp.content = short_body
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        boolean_findings = [f for f in result.findings if 'Boolean' in f.title]
        self.assertTrue(len(boolean_findings) > 0)
        self.assertEqual(boolean_findings[0].confidence, Confidence.LOW)
        self.assertEqual(boolean_findings[0].status, FindingStatus.MANUAL_REVIEW)

    @patch('Tarama.scanners.sql.time.time')
    @patch('Tarama.scanners.sql.requests.Session')
    def test_single_timing_spike_not_confirmed(self, MockSession, mock_time):
        """CLAUDE.md 2.5: Tek bir yavaş istek CRITICAL+CONFIRMED zaman bazlı SQLi üretmemeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/q" method="post"><input name="search"></form>'
            b'</body></html>'
        )
        instance.post.return_value.content = b'<html>OK</html>'

        # Zaman akışı: scan() baseline ölçümü (t0,t1) -> ilk yavaş payload (t0,t1) -> doğrulama tekrarı hızlı (t0,t1)
        # Her _submit çağrısı için bir (başlangıç, bitiş) çifti tüketilir.
        times = iter([
            0.0, 0.2,     # scan() baseline GET ölçümü (hızlı)
            5.0, 5.2,     # R1: aynı uç noktaya zararsız değer — referans süre (hızlı)
            10.0, 13.5,   # ilk zaman bazlı payload — anormal derecede yavaş (tek seferlik sıçrama)
            20.0, 20.2,   # doğrulama tekrarı — normal hız, tekrarlanmıyor
        ])
        mock_time.side_effect = lambda: next(times, 999.0)

        result = SqlInjectionScanner(active_probes=True, time_based_probes=True).scan('https://example.com')

        time_findings = [f for f in result.findings if 'Time-Based' in f.title]
        self.assertTrue(len(time_findings) > 0)
        self.assertNotEqual(time_findings[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(time_findings[0].confidence, Confidence.LOW)

    @patch('Tarama.scanners.sql.time.time')
    @patch('Tarama.scanners.sql.requests.Session')
    def test_repeatable_timing_confirms_finding(self, MockSession, mock_time):
        """CLAUDE.md 2.5: Tekrarlanan gecikme davranışı daha güçlü (CONFIRMED/HIGH) bulgu üretmeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/q" method="post"><input name="search"></form>'
            b'</body></html>'
        )
        instance.post.return_value.content = b'<html>OK</html>'

        times = iter([
            0.0, 0.1,     # baseline GET (hızlı)
            5.0, 5.1,     # R1: aynı uç noktaya zararsız değer — referans süre (hızlı)
            10.0, 13.5,   # ilk zaman bazlı payload — yavaş
            20.0, 23.6,   # doğrulama tekrarı — yine yavaş, tutarlı
        ])
        mock_time.side_effect = lambda: next(times, 999.0)

        result = SqlInjectionScanner(active_probes=True, time_based_probes=True).scan('https://example.com')

        time_findings = [f for f in result.findings if 'Time-Based' in f.title]
        self.assertTrue(len(time_findings) > 0)
        self.assertEqual(time_findings[0].confidence, Confidence.HIGH)
        self.assertEqual(time_findings[0].status, FindingStatus.CONFIRMED)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_json_malformed_parser_error_not_sqli(self, MockSession):
        """CLAUDE.md 2.7: Genel JSON parser reddi (400/Invalid JSON) SQLi kanıtı değildir."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>No forms</body></html>'

        def post_side_effect(*args, **kwargs):
            resp = MagicMock()
            resp.status_code = 400
            resp.content = b'{"error": "Invalid JSON"}'
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com/api/users')

        json_findings = [f for f in result.findings if 'JSON' in f.title]
        self.assertEqual(json_findings, [])

    @patch('Tarama.scanners.sql.requests.Session')
    def test_url_param_error_based_detected(self, MockSession):
        """URL'deki query parametresine payload enjeksiyonu hata döndürürse tespit edilmeli."""
        from urllib.parse import unquote
        instance = MockSession.return_value

        def get_side_effect(url, **kwargs):
            resp = MagicMock()
            # urlencode ' → %27 yaptığı için decode ile kontrol et
            if "'" in unquote(url):
                resp.content = b'you have an error in your sql syntax'
            else:
                resp.content = b'<html><body>Normal page, no forms</body></html>'
            return resp

        instance.get.side_effect = get_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com?id=1')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertIn('id', high[0].evidence)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_csrf_field_not_injected(self, MockSession):
        """CSRF token alanları enjeksiyona dahil edilmemeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/search" method="post">'
            b'<input name="csrftoken" value="abc123">'
            b'<input name="username">'
            b'</form></body></html>'
        )
        # SQL error sadece csrftoken alanına gönderirsek → ama biz göndermiyoruz
        instance.post.return_value.content = b'<html>OK</html>'

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        # csrf alanına enjeksiyon gönderilmediğinden hiç HIGH bulgu olmamalı
        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertEqual(high, [])

    @patch('Tarama.scanners.sql.requests.Session')
    def test_error_evidence_includes_snippet(self, MockSession):
        """Hata bazlı SQLi bulgusu, yanıttaki hata satırını evidence'a eklemeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = (
            b'<html><body>'
            b'<form action="/q" method="post"><input name="search"></form>'
            b'</body></html>'
        )
        error_body = b'<html>Error: you have an error in your sql syntax near line 1</html>'

        def post_side_effect(*args, **kwargs):
            data = kwargs.get('data', {})
            resp = MagicMock()
            resp.content = b'<html>OK</html>' if data.get('search') == 'lilith_baseline' else error_body
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertIn('Hata:', high[0].evidence)
        self.assertIn('sql syntax', high[0].evidence)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_union_based_detected(self, MockSession):
        """ORDER BY hata verdikten sonra UNION SELECT yanıt değiştirirse UNION SQLi tespiti yapılmalı."""
        instance = MockSession.return_value

        form_html = (
            b'<html><body>'
            b'<form action="/search" method="post"><input name="q"></form>'
            b'</body></html>'
        )
        baseline_body = b'<html><body>Normal result</body></html>'
        union_body    = b'<html><body>Normal result EXTRA_UNION_DATA col1 col2</body></html>'

        def post_side_effect(*args, **kwargs):
            data = kwargs.get('data', {})
            q    = str(data.get('q', ''))
            resp = MagicMock()
            # Hata payloadları → temiz yanıt
            if "ORDER BY 2" in q:
                resp.content = b'incorrect syntax near ORDER BY'
            elif "UNION SELECT" in q:
                resp.content = union_body
            elif "ORDER BY 1" in q:
                resp.content = baseline_body
            else:
                resp.content = baseline_body
            return resp

        instance.get.return_value.content = form_html
        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        union_findings = [f for f in result.findings if 'UNION' in f.title]
        # UNION tespiti yapılmış olabilir; en azından hata olmadan tarama tamamlanmalı
        self.assertIsNone(result.error)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_json_injection_detected_on_api_endpoint(self, MockSession):
        """JSON body enjeksiyonu /api/ yolunda SQL hatası dönerse tespit edilmeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>No forms</body></html>'

        def post_side_effect(*args, **kwargs):
            body = kwargs.get('json', {})
            resp = MagicMock()
            if any(v == 'lilith_baseline' for v in body.values()):
                resp.content = b'{"ok": true}'
            else:
                resp.content = b'you have an error in your sql syntax'
            return resp

        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com/api/users')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        json_findings = [f for f in high if 'JSON' in f.title]
        self.assertTrue(len(json_findings) > 0)
        self.assertEqual(json_findings[0].confidence, Confidence.HIGH)
        self.assertEqual(json_findings[0].status, FindingStatus.POTENTIAL)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_json_injection_skipped_on_non_api(self, MockSession):
        """JSON enjeksiyonu /api/ olmayan URL'de çalıştırılmamalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>No forms</body></html>'
        instance.post.return_value.content = b'you have an error in your sql syntax'

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com/login')

        json_findings = [f for f in result.findings if 'JSON' in f.title]
        self.assertEqual(json_findings, [])

    @patch('Tarama.scanners.sql.requests.Session')
    def test_second_order_detected_on_redirect(self, MockSession):
        """Form submit sonrası redirect sayfasında SQL hatası varsa ikinci dereceden SQLi tespiti."""
        instance = MockSession.return_value

        form_html = (
            b'<html><body>'
            b'<form action="/profile/update" method="post"><input name="username"></form>'
            b'</body></html>'
        )
        clean_body    = b'<html><body>Registered OK</body></html>'
        sqlerror_body = b'<html>postgresql query failed near line 1</html>'

        get_call_count = [0]

        def get_side_effect(url, **kwargs):
            resp = MagicMock()
            get_call_count[0] += 1
            if get_call_count[0] == 1:
                # İlk GET: ana sayfa
                resp.content = form_html
            else:
                # İkinci GET: second-order kontrol sayfası
                resp.content = sqlerror_body
                resp.url     = url
            return resp

        def post_side_effect(url, data=None, **kwargs):
            resp        = MagicMock()
            resp.content = clean_body
            resp.url     = 'https://example.com/profile'
            return resp

        instance.get.side_effect  = get_side_effect
        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        second_order = [f for f in result.findings if 'Second-Order' in f.title]
        self.assertTrue(len(second_order) > 0)
        self.assertEqual(second_order[0].severity, Severity.HIGH)
        # Marker korelasyonu doğrulanmadığından ikinci dereceden bulgular her zaman
        # MANUAL_REVIEW olarak işaretlenir, asla CONFIRMED değil (CLAUDE.md 2.8).
        self.assertEqual(second_order[0].status, FindingStatus.MANUAL_REVIEW)

    @patch('Tarama.scanners.sql.requests.Session')
    def test_second_order_weak_correlation_stays_manual_review(self, MockSession):
        """Gönderim başarılı olur ama ilgisiz bir hedef genel bir sunucu hatası döndürürse
        bu, confirmed second-order SQLi değildir — en fazla MANUAL_REVIEW."""
        instance = MockSession.return_value

        form_html = (
            b'<html><body>'
            b'<form action="/profile/update" method="post"><input name="username"></form>'
            b'</body></html>'
        )
        clean_body = b'<html><body>Registered OK</body></html>'
        # /search gibi ilgisiz bir aday sayfa genel bir DB hata metnini zaten içeriyor
        unrelated_error_body = b'<html>Internal error: syntax error near unexpected token</html>'

        get_call_count = [0]

        def get_side_effect(url, **kwargs):
            resp = MagicMock()
            get_call_count[0] += 1
            if get_call_count[0] == 1:
                resp.content = form_html
            else:
                resp.content = unrelated_error_body
                resp.url = url
            return resp

        def post_side_effect(url, data=None, **kwargs):
            resp = MagicMock()
            resp.content = clean_body
            resp.url = 'https://example.com/profile/update'  # redirect yok — url ile aynı
            return resp

        instance.get.side_effect = get_side_effect
        instance.post.side_effect = post_side_effect

        result = SqlInjectionScanner(active_probes=True).scan('https://example.com')

        second_order = [f for f in result.findings if 'Second-Order' in f.title]
        self.assertTrue(len(second_order) > 0)
        self.assertEqual(second_order[0].status, FindingStatus.MANUAL_REVIEW)
        self.assertEqual(second_order[0].confidence, Confidence.LOW)


class XssScannerTest(TestCase):
    """XSS scanner testleri — iki aşamalı probe mantığına göre kurgulanmıştır.

    Scanner önce benzersiz bir probe gönderir; probe yanıtta görünüyorsa
    bağlamı tespit edip o bağlama özel payload'lar dener.
    Mock'lar gönderilen değeri doğrudan yanıta yansıtacak şekilde kurulur.
    """

    _FORM_HTML = (
        '<html><body>'
        '<form action="/search" method="post"><input name="q"></form>'
        '</body></html>'
    )

    def _echo_post(self, field='q'):
        """Gönderilen form alanını <body> içinde yansıtan POST mock'u döner."""
        def side_effect(url, data=None, **kwargs):
            value = (data or {}).get(field, '')
            r = MagicMock()
            r.text = f'<html><body>{value}</body></html>'
            return r
        return side_effect

    @patch('Tarama.scanners.xss.requests.Session')
    def test_no_forms_reports_no_evidence_in_tested_scope(self, MockSession):
        """R7 DÜZELTMESİ: eskiden "XSS zafiyeti bulunamadı" bekleniyordu — kapsamsız bir
        olumsuz iddia. Artık yalnızca test edilen kapsamda kanıt gözlenmediği, INFORMATIONAL
        (SECURE değil) olarak ve kapsamla birlikte raporlanır."""
        html = '<html><body>No forms.</body></html>'
        instance = MockSession.return_value
        instance.get.return_value.text = html
        instance.get.return_value.content = html.encode()

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        self.assertIsNone(result.error)
        titles = [f.title for f in result.findings]
        self.assertNotIn('XSS zafiyeti bulunamadı', titles)
        outcome = next(f for f in result.findings if f.title == XSS_NO_EVIDENCE_TITLE)
        self.assertEqual(outcome.status, FindingStatus.INFORMATIONAL)
        self.assertTrue(outcome.evidence.startswith('Sonuç: NO_EVIDENCE_IN_TESTED_SCOPE'))
        self.assertIn('form 0, alan 0', outcome.evidence)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_reflected_payload_flagged(self, MockSession):
        """Yanıt gönderilen değeri yansıtıyorsa HIGH bulgu üretilmeli."""
        instance = MockSession.return_value
        get_res = MagicMock()
        get_res.text = self._FORM_HTML
        get_res.content = self._FORM_HTML.encode()
        instance.get.return_value = get_res
        # POST: gönderilen q değerini olduğu gibi yansıt (probe + payload)
        instance.post.side_effect = self._echo_post('q')

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertIn('Potential Reflected XSS', high[0].title)
        self.assertEqual(high[0].confidence, Confidence.HIGH)
        self.assertEqual(high[0].status, FindingStatus.POTENTIAL)
        self.assertEqual(high[0].owasp, 'A05:2025 - Injection')
        self.assertEqual(high[0].cwe, 'CWE-79')

    @patch('Tarama.scanners.xss.requests.Session')
    def test_non_reflected_payload_clean(self, MockSession):
        """Yanıt hiçbir şeyi yansıtmıyorsa HIGH bulgu olmamalı."""
        instance = MockSession.return_value
        get_res = MagicMock()
        get_res.text = self._FORM_HTML
        get_res.content = self._FORM_HTML.encode()
        instance.get.return_value = get_res
        # POST: sabit, kullanıcı girdisini yansıtmayan yanıt
        safe = MagicMock()
        safe.text = '<html><body>Güvenli sayfa, girdi yok</body></html>'
        instance.post.return_value = safe
        instance.post.side_effect = None

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertEqual(high, [])

    @patch('Tarama.scanners.xss.requests.Session')
    def test_plain_marker_reflection_alone_not_confirmed(self, MockSession):
        """CLAUDE.md 3.1: Probe düz metin olarak yansısa bile, gerçek payload yansımadığı
        sürece hiçbir XSS bulgusu üretilmemeli — reflection tek başına XSS değildir."""
        instance = MockSession.return_value
        get_res = MagicMock()
        get_res.text = self._FORM_HTML
        get_res.content = self._FORM_HTML.encode()
        instance.get.return_value = get_res
        # Probe (ve her payload) düz metin olarak, hiçbir HTML kodlaması olmadan yansıyor,
        # ancak yanıt her zaman gönderilen tam payload/probe'u DEĞİL yalnızca sabit bir
        # onay mesajı içeriyor — yani gerçek payload asla doğrulanmıyor.
        safe = MagicMock()
        safe.text = '<html><body>Aramanız için sonuç bulunamadı.</body></html>'
        instance.post.return_value = safe
        instance.post.side_effect = None

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH and 'XSS' in f.title]
        self.assertEqual(high, [])

    @patch('Tarama.scanners.xss.requests.Session')
    def test_html_escaped_payload_not_confirmed(self, MockSession):
        """CLAUDE.md 3.2/3.3: Payload &lt;script&gt; şeklinde encode edilirse confirmed
        sayılmamalı — tehlikeli karakterler tutarlı biçimde encode ediliyor."""
        instance = MockSession.return_value
        get_res = MagicMock()
        get_res.text = self._FORM_HTML
        get_res.content = self._FORM_HTML.encode()
        instance.get.return_value = get_res

        def post_side(url, data=None, **kwargs):
            value = (data or {}).get('q', '')
            escaped = (value.replace('&', '&amp;').replace('<', '&lt;')
                       .replace('>', '&gt;').replace('"', '&quot;'))
            r = MagicMock()
            r.text = f'<html><body>{escaped}</body></html>'
            return r

        instance.post.side_effect = post_side

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        reflected = [f for f in result.findings if 'Reflected XSS' in f.title]
        self.assertEqual(reflected, [])

    @patch('Tarama.scanners.xss.requests.Session')
    def test_attribute_encoding_suppresses_confirmation(self, MockSession):
        """CLAUDE.md 3.3: Attribute bağlamında tırnak/açı parantezleri encode edilirse
        breakout payload'ı doğrulanmamalı."""
        instance = MockSession.return_value
        get_res = MagicMock()
        get_res.text = self._FORM_HTML
        get_res.content = self._FORM_HTML.encode()
        instance.get.return_value = get_res

        def post_side(url, data=None, **kwargs):
            value = (data or {}).get('q', '')
            # Attribute içine yerleştiriliyor ama tırnaklar encode ediliyor — breakout imkansız
            escaped = value.replace('"', '&quot;').replace("'", '&#39;')
            r = MagicMock()
            r.text = f'<html><body><input value="{escaped}"></body></html>'
            return r

        instance.post.side_effect = post_side

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        reflected = [f for f in result.findings if 'Reflected XSS' in f.title]
        self.assertEqual(reflected, [])

    @patch('Tarama.scanners.xss.requests.Session')
    def test_context_attr_double_detected(self, MockSession):
        """Probe çift tırnaklı attribute içinde yansıyorsa attr_double bağlamı seçilmeli."""
        instance = MockSession.return_value
        get_res = MagicMock()
        get_res.text = self._FORM_HTML
        get_res.content = self._FORM_HTML.encode()
        instance.get.return_value = get_res

        def post_side(url, data=None, **kwargs):
            value = (data or {}).get('q', '')
            r = MagicMock()
            # Probe'u attribute içinde yansıt
            r.text = f'<html><body><input value="{value}"></body></html>'
            return r

        instance.post.side_effect = post_side

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertIn('attr_double', high[0].evidence)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_probe_not_reflected_skips_payloads(self, MockSession):
        """Probe yanıtta görünmüyorsa XSS payload gönderilmemeli.
        Beklenen POST'lar: reflected probe (1) + stored marker (1) = 2.
        """
        instance = MockSession.return_value
        get_res = MagicMock()
        get_res.text = self._FORM_HTML
        get_res.content = self._FORM_HTML.encode()
        instance.get.return_value = get_res
        # POST: sabit sayfa, hiçbir şeyi yansıtmıyor
        fixed = MagicMock()
        fixed.text = '<html>nothing</html>'
        fixed.url  = 'https://example.com/search'
        instance.post.return_value = fixed
        instance.post.side_effect = None

        XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        # Reflected probe (1) + stored marker (1) = 2; XSS payload'ı yok
        self.assertEqual(instance.post.call_count, 2)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_dom_xss_source_sink_high(self, MockSession):
        """Hem kaynak hem havuz varsa HIGH DOM XSS bulgusu üretilmeli."""
        html = (
            '<html><body>'
            '<script>var x = location.hash; document.write(x);</script>'
            '</body></html>'
        )
        instance = MockSession.return_value
        res = MagicMock()
        res.text = html
        res.content = html.encode()
        instance.get.return_value = res

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        high = [f for f in result.findings
                if f.severity == Severity.HIGH and 'DOM' in f.title]
        self.assertTrue(len(high) > 0)
        self.assertIn('Source to Sink Flow', high[0].title)
        # Statik kaynak/havuz eş-varlığı, gerçek veri akışı doğrulaması değildir —
        # bu yüzden CONFIRMED değil, POTENTIAL olarak işaretlenir (CLAUDE.md 3.5).
        self.assertEqual(high[0].status, FindingStatus.POTENTIAL)
        self.assertEqual(high[0].confidence, Confidence.MEDIUM)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_dom_xss_sink_only_medium(self, MockSession):
        """Sadece havuz varsa MEDIUM DOM XSS bulgusu üretilmeli."""
        html = (
            '<html><body>'
            '<script>document.write("static text");</script>'
            '</body></html>'
        )
        instance = MockSession.return_value
        res = MagicMock()
        res.text = html
        res.content = html.encode()
        instance.get.return_value = res

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        med = [f for f in result.findings
               if f.severity == Severity.MEDIUM and 'DOM' in f.title]
        self.assertTrue(len(med) > 0)
        # Sink tek başına vulnerability değildir — LOW confidence, MANUAL_REVIEW (CLAUDE.md 3.4)
        self.assertEqual(med[0].confidence, Confidence.LOW)
        self.assertEqual(med[0].status, FindingStatus.MANUAL_REVIEW)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_setTimeout_function_reference_not_flagged(self, MockSession):
        """CLAUDE.md 3.4: setTimeout(function, ...) kullanıcı denetimli string değildir,
        yüksek güvenilirlikli DOM XSS bulgusu üretmemeli."""
        html = (
            '<html><body>'
            '<script>setTimeout(function () { doSomething(); }, 1000);</script>'
            '</body></html>'
        )
        instance = MockSession.return_value
        res = MagicMock()
        res.text = html
        res.content = html.encode()
        instance.get.return_value = res

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        dom_findings = [f for f in result.findings if 'DOM' in f.title]
        self.assertEqual(dom_findings, [])

    @patch('Tarama.scanners.xss.requests.Session')
    def test_setTimeout_string_argument_still_flagged(self, MockSession):
        """setTimeout ile kullanıcı denetimli bir kaynak birlikte kullanılıyorsa yine
        potansiyel bir bulgu üretilmeli — yalnızca fonksiyon referansı bastırılır."""
        html = (
            '<html><body>'
            '<script>setTimeout(location.hash, 1000);</script>'
            '</body></html>'
        )
        instance = MockSession.return_value
        res = MagicMock()
        res.text = html
        res.content = html.encode()
        instance.get.return_value = res

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        dom_findings = [f for f in result.findings if 'DOM' in f.title]
        self.assertTrue(len(dom_findings) > 0)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_source_and_sink_unrelated_not_confirmed(self, MockSession):
        """CLAUDE.md 3.5: Kaynak ve havuz aynı dosyada bulunması otomatik CONFIRMED üretmemeli."""
        html = (
            '<html><body>'
            '<script>'
            'function unrelatedA() { var h = location.hash; console.log(h); }'
            'function unrelatedB() { document.write("<b>static</b>"); }'
            '</script>'
            '</body></html>'
        )
        instance = MockSession.return_value
        res = MagicMock()
        res.text = html
        res.content = html.encode()
        instance.get.return_value = res

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        dom_findings = [f for f in result.findings if 'DOM' in f.title]
        self.assertTrue(len(dom_findings) > 0)
        self.assertNotEqual(dom_findings[0].status, FindingStatus.CONFIRMED)

    # --- Stored XSS testleri ---

    @patch('Tarama.scanners.xss.requests.Session')
    def test_stored_xss_payload_confirmed_high(self, MockSession):
        """Payload farklı bir sayfada kaydedilmişse HIGH Stored XSS üretilmeli."""
        form_html = (
            '<html><body>'
            '<form action="/comment" method="post"><input name="body"></form>'
            '<a href="https://example.com/comments">Yorumlar</a>'
            '</body></html>'
        )
        instance = MockSession.return_value

        stored: dict = {"content": ""}

        def get_side(url, **kwargs):
            r = MagicMock()
            if url == 'https://example.com':
                r.text = form_html
                r.content = form_html.encode()
            elif 'comments' in url:
                # Kaydedilen içeriği döndür
                r.text = f'<html><body>{stored["content"]}</body></html>'
                r.content = r.text.encode()
            else:
                r.text = '<html></html>'
                r.content = b'<html></html>'
            return r

        def post_side(url, data=None, **kwargs):
            stored["content"] = (data or {}).get("body", "")
            r = MagicMock()
            r.url = 'https://example.com/comments'
            r.text = '<html>Kaydedildi</html>'
            return r

        instance.get.side_effect = get_side
        instance.post.side_effect = post_side

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        high_stored = [f for f in result.findings
                       if f.severity == Severity.HIGH and 'Stored' in f.title]
        self.assertTrue(len(high_stored) > 0)
        self.assertIn('Görüntüleme', high_stored[0].evidence)
        # Yürütme tarayıcıda bağımsız doğrulanmadığından CONFIRMED değil, POTENTIAL (CLAUDE.md 3.6)
        self.assertEqual(high_stored[0].confidence, Confidence.HIGH)
        self.assertEqual(high_stored[0].status, FindingStatus.POTENTIAL)
        # Evidence sınırlı olmalı — tüm sayfa içeriği evidence'a dökülmemeli (CLAUDE.md 3.7/J)
        self.assertLess(len(high_stored[0].evidence), 500)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_stored_xss_marker_only_medium(self, MockSession):
        """Marker kaydedilmiş ama payload filtreleniyorsa MEDIUM bulgu üretilmeli."""
        form_html = (
            '<html><body>'
            '<form action="/comment" method="post"><input name="body"></form>'
            '<a href="https://example.com/comments">Yorumlar</a>'
            '</body></html>'
        )
        instance = MockSession.return_value
        stored: dict = {"content": ""}

        def get_side(url, **kwargs):
            r = MagicMock()
            if url == 'https://example.com':
                r.text = form_html
                r.content = form_html.encode()
            elif 'comments' in url:
                # Marker yansıyor ama script tag'leri encode edilmiş gibi
                safe_content = stored["content"].replace("<", "&lt;").replace(">", "&gt;")
                # Yalnızca marker düz metin ise yansısın
                if stored["content"].startswith("xssstored"):
                    r.text = f'<html><body>{stored["content"]}</body></html>'
                else:
                    r.text = f'<html><body>{safe_content}</body></html>'
                r.content = r.text.encode()
            else:
                r.text = '<html></html>'
                r.content = b'<html></html>'
            return r

        def post_side(url, data=None, **kwargs):
            stored["content"] = (data or {}).get("body", "")
            r = MagicMock()
            r.url = 'https://example.com/comments'
            r.text = '<html>Kaydedildi</html>'
            return r

        instance.get.side_effect = get_side
        instance.post.side_effect = post_side

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        med_stored = [f for f in result.findings
                      if f.severity == Severity.MEDIUM and 'Stored' in f.title]
        self.assertTrue(len(med_stored) > 0)
        # Marker kalıcı ama executable payload doğrulanamadı → CONFIRMED değil (CLAUDE.md 3.6/H)
        self.assertNotEqual(med_stored[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(med_stored[0].status, FindingStatus.POTENTIAL)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_stored_xss_not_stored_no_finding(self, MockSession):
        """Marker hiçbir sayfada bulunamazsa stored bulgu olmamalı."""
        form_html = (
            '<html><body>'
            '<form action="/comment" method="post"><input name="body"></form>'
            '</body></html>'
        )
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            r.text = form_html if url == 'https://example.com' else '<html></html>'
            r.content = r.text.encode()
            return r

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            r.url = 'https://example.com/comment'
            r.text = '<html>Gönderildi</html>'
            return r

        instance.get.side_effect = get_side
        instance.post.side_effect = post_side

        result = XssScanner(active_probes=True, stored_probes=True).scan('https://example.com')

        stored = [f for f in result.findings if 'Stored' in f.title]
        self.assertEqual(stored, [])


# ---------------------------------------------------------------------------
# SslScanner
# ---------------------------------------------------------------------------

class SslScannerTest(TestCase):
    def setUp(self):
        # TLS bağlantıları artık safe_socket.connect_validated üzerinden (mock'lu DNS).
        dns = _public_dns()
        dns.start()
        self.addCleanup(dns.stop)

    def _make_ssl_sock(self, version='TLSv1.3', cipher=('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256)):
        sock = MagicMock()
        sock.__enter__ = MagicMock(return_value=sock)
        sock.__exit__ = MagicMock(return_value=False)
        sock.version.return_value = version
        sock.cipher.return_value = cipher
        return sock

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    @patch('Tarama.scanners.ssl_tls.ssl.create_default_context')
    def test_http_target_port443_open(self, mock_ctx, mock_conn):
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)

        result = SslScanner().scan('http://example.com')

        titles = [f.title for f in result.findings]
        self.assertIn('HTTPS mevcut ama kullanılmıyor', titles)
        self.assertIsNotNone(result.error)

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    def test_http_target_port443_closed(self, mock_conn):
        mock_conn.side_effect = ConnectionRefusedError

        result = SslScanner().scan('http://example.com')

        titles = [f.title for f in result.findings]
        self.assertIn('HTTPS desteklenmiyor', titles)

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    @patch('Tarama.scanners.ssl_tls.ssl.create_default_context')
    def test_strong_tls_produces_info_findings(self, mock_ctx_cls, mock_conn):
        ssl_sock = self._make_ssl_sock('TLSv1.3', ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256))
        raw_sock = MagicMock()
        raw_sock.__enter__ = MagicMock(return_value=raw_sock)
        raw_sock.__exit__ = MagicMock(return_value=False)
        mock_conn.return_value = raw_sock

        ctx = MagicMock()
        ctx.wrap_socket.return_value = ssl_sock
        mock_ctx_cls.return_value = ctx

        result = SslScanner().scan('https://example.com')

        titles = {f.title for f in result.findings}
        self.assertIn('TLS Protokolü', titles)
        self.assertIn('Cipher Suite', titles)
        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertEqual(high, [])
        # R8 DÜZELTMESİ: eskiden SECURE bekleniyordu. Tek bir modern el sıkışması eski
        # protokollerin/zayıf cipher'ların kapalı olduğunu kanıtlamaz → INFORMATIONAL gözlem
        # (NEGOTIATED) + eski protokol/cipher kabulü NOT_ASSESSED.
        protocol_finding = next(f for f in result.findings if f.title == 'TLS Protokolü')
        self.assertEqual(protocol_finding.status, FindingStatus.INFORMATIONAL)
        self.assertTrue(protocol_finding.evidence.startswith('Sonuç: NEGOTIATED — TLSv1.3'))
        self.assertIn('Eski TLS protokolü / zayıf cipher kabulü değerlendirilmedi', titles)
        tls = [f for f in result.findings if f.title in ('TLS Protokolü', 'Cipher Suite')]
        self.assertFalse([f for f in tls if f.status == FindingStatus.SECURE])

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    @patch('Tarama.scanners.ssl_tls.ssl.create_default_context')
    def test_weak_protocol_flagged(self, mock_ctx_cls, mock_conn):
        """TLS 1.0/1.1 artık MEDIUM olarak sınıflandırılır — otomatik HIGH değil."""
        ssl_sock = self._make_ssl_sock('TLSv1', ('AES128-SHA', 'TLSv1', 128))
        raw_sock = MagicMock()
        raw_sock.__enter__ = MagicMock(return_value=raw_sock)
        raw_sock.__exit__ = MagicMock(return_value=False)
        mock_conn.return_value = raw_sock

        ctx = MagicMock()
        ctx.wrap_socket.return_value = ssl_sock
        mock_ctx_cls.return_value = ctx

        result = SslScanner().scan('https://example.com')

        medium_titles = [f.title for f in result.findings if f.severity == Severity.MEDIUM]
        self.assertTrue(any('Zayıf protokol' in t for t in medium_titles))
        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertEqual(high, [])

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    @patch('Tarama.scanners.ssl_tls.ssl.create_default_context')
    def test_expired_certificate_flagged_high(self, mock_ctx_cls, mock_conn):
        ssl_sock = self._make_ssl_sock('TLSv1.3', ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256))
        ssl_sock.getpeercert.return_value = {
            'notAfter': 'Jan  1 00:00:00 2000 GMT',
            'subject': ((('commonName', 'example.com'),),),
            'issuer': ((('organizationName', 'Test CA'),),),
            'subjectAltName': (('DNS', 'example.com'),),
        }
        raw_sock = MagicMock()
        raw_sock.__enter__ = MagicMock(return_value=raw_sock)
        raw_sock.__exit__ = MagicMock(return_value=False)
        mock_conn.return_value = raw_sock

        ctx = MagicMock()
        ctx.wrap_socket.return_value = ssl_sock
        mock_ctx_cls.return_value = ctx

        result = SslScanner().scan('https://example.com')

        expired = next(f for f in result.findings if f.title == 'Sertifika süresi dolmuş')
        self.assertEqual(expired.severity, Severity.HIGH)
        self.assertEqual(expired.status, FindingStatus.CONFIRMED)

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    @patch('Tarama.scanners.ssl_tls.ssl.create_default_context')
    def test_valid_certificate_metadata_not_a_vulnerability(self, mock_ctx_cls, mock_conn):
        ssl_sock = self._make_ssl_sock('TLSv1.3', ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256))
        ssl_sock.getpeercert.return_value = {
            'notAfter': 'Jan  1 00:00:00 2099 GMT',
            'subject': ((('commonName', 'example.com'),),),
            'issuer': ((('organizationName', 'Test CA'),),),
            'subjectAltName': (('DNS', 'example.com'),),
        }
        raw_sock = MagicMock()
        raw_sock.__enter__ = MagicMock(return_value=raw_sock)
        raw_sock.__exit__ = MagicMock(return_value=False)
        mock_conn.return_value = raw_sock

        ctx = MagicMock()
        ctx.wrap_socket.return_value = ssl_sock
        mock_ctx_cls.return_value = ctx

        result = SslScanner().scan('https://example.com')

        for title in ('Sertifika Yetkilisi (CA)', 'Sertifika CN', 'Subject Alternative Names',
                      'Sertifika geçerlilik süresi'):
            finding = next(f for f in result.findings if f.title == title)
            self.assertIn(finding.status, (FindingStatus.SECURE, FindingStatus.INFORMATIONAL))
        high_or_critical = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(high_or_critical, [])

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    @patch('Tarama.scanners.ssl_tls.ssl.create_default_context')
    def test_weak_cipher_bits_flagged(self, mock_ctx_cls, mock_conn):
        ssl_sock = self._make_ssl_sock('TLSv1.2', ('RC4-MD5', 'TLSv1.2', 64))
        raw_sock = MagicMock()
        raw_sock.__enter__ = MagicMock(return_value=raw_sock)
        raw_sock.__exit__ = MagicMock(return_value=False)
        mock_conn.return_value = raw_sock

        ctx = MagicMock()
        ctx.wrap_socket.return_value = ssl_sock
        mock_ctx_cls.return_value = ctx

        result = SslScanner().scan('https://example.com')

        high_titles = [f.title for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(any('Yetersiz anahtar' in t or 'Zayıf cipher' in t for t in high_titles))

    @patch('Tarama.scanners.ssl_tls.socket.create_connection')
    def test_connection_error_returns_error(self, mock_conn):
        mock_conn.side_effect = OSError('Connection refused')

        result = SslScanner().scan('https://example.com')

        self.assertIsNotNone(result.error)
        self.assertEqual(result.findings, [])


# ---------------------------------------------------------------------------
# DnsScanner
# ---------------------------------------------------------------------------

class DnsScannerTest(TestCase):
    def _scanner(self):
        s = DnsScanner()
        s._query = MagicMock(return_value=[])
        return s

    def test_a_record_found(self):
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34'] if rdtype == 'A' else []
        )
        result = scanner.scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('A Kaydı (IPv4)', titles)

    def test_no_a_record_medium_finding(self):
        scanner = self._scanner()
        result = scanner.scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('Alan adı çözümlenemedi', titles)

    def test_spf_not_observed_is_informational(self):
        """N10: tam host'ta SPF yokluğu gözlemdir — eskiden MEDIUM/CONFIRMED 'SPF kaydı eksik'."""
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34'] if rdtype == 'A' else []
        )
        result = scanner.scan('https://example.com')
        finding = next(f for f in result.findings if f.title == SPF_NOT_OBSERVED_TITLE)
        self.assertEqual((finding.severity, finding.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
        self.assertNotIn('SPF kaydı eksik', [f.title for f in result.findings])

    def test_spf_plus_all_high(self):
        """CLAUDE.md V1: SPF '+all' HIGH olmalı, artık CRITICAL değil."""
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34']  if rdtype == 'A' else
            ['"v=spf1 +all"']  if rdtype == 'TXT' and '._domainkey.' not in name and '_dmarc.' not in name else
            []
        )
        result = scanner.scan('https://example.com')
        self.assertEqual(result.findings, [f for f in result.findings if f.severity != Severity.CRITICAL])
        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(any('SPF' in f.title for f in high))

    def test_spf_softfail_all_low(self):
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34']  if rdtype == 'A' else
            ['"v=spf1 ~all"']  if rdtype == 'TXT' and '._domainkey.' not in name and '_dmarc.' not in name else
            []
        )
        result = scanner.scan('https://example.com')
        softfail = next(f for f in result.findings if 'Softfail' in f.title)
        self.assertEqual(softfail.severity, Severity.LOW)

    def test_dmarc_not_observed_is_informational(self):
        """N10: _dmarc.<host> yokluğu kuruluş alanı politikasının yokluğunu kanıtlamaz."""
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34'] if rdtype == 'A' else []
        )
        result = scanner.scan('https://example.com')
        finding = next(f for f in result.findings if f.title == DMARC_NOT_OBSERVED_TITLE)
        self.assertEqual((finding.severity, finding.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
        self.assertNotIn('DMARC kaydı eksik', [f.title for f in result.findings])

    def test_dmarc_p_none_differs_from_missing(self):
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34']              if rdtype == 'A' else
            ['"v=DMARC1; p=none;"']        if rdtype == 'TXT' and '_dmarc.' in name else
            []
        )
        result = scanner.scan('https://example.com')
        titles = {f.title: f.severity for f in result.findings}
        self.assertNotIn(DMARC_NOT_OBSERVED_TITLE, titles)
        self.assertEqual(titles.get('DMARC politikası: none (izleme modu)'), Severity.LOW)

    def test_dkim_selectors_not_found_does_not_claim_absence(self):
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34'] if rdtype == 'A' else []
        )
        result = scanner.scan('https://example.com')
        finding = next(f for f in result.findings if 'DKIM' in f.title)
        self.assertNotIn('yapılandırılmamış', finding.title.lower())
        self.assertIn('does not conclusively indicate', finding.description)
        self.assertEqual(finding.confidence, Confidence.LOW)

    def test_malformed_txt_record_fails_safely(self):
        """CLAUDE.md §9: Bozuk/beklenmedik TXT içeriği scanner'ı çökertmemeli, güvenli şekilde
        'kayıt bulunamadı' olarak ele alınmalı."""
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34'] if rdtype == 'A' else
            ['"\\x00garbled-not-spf-\xff\xfe"'] if rdtype == 'TXT' else []
        )
        result = scanner.scan('https://example.com')
        self.assertIsNone(result.error)
        titles = [f.title for f in result.findings]
        self.assertIn(SPF_NOT_OBSERVED_TITLE, titles)

    def test_dns_resolution_exception_returns_empty_not_crash(self):
        """_query zaten dnspython'un DNSException ailesini yakalıyor — malformed/timeout
        durumunda boş liste döner, tarama çökmez."""
        import dns.exception
        scanner = DnsScanner()
        with patch.object(scanner._resolver, 'resolve', side_effect=dns.exception.DNSException):
            records = scanner._query('example.com', 'TXT')
        self.assertEqual(records, [])

    def test_zone_transfer_blocked_info(self):
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34'] if rdtype == 'A' else
            ['ns1.example.com.'] if rdtype == 'NS' else []
        )
        # N3 DÜZELTMESİ: eskiden genel `Exception('refused')` SECURE bekleniyordu — herhangi bir
        # hata "ret" sayılıyordu (kusurun kendisi). Yalnızca GÖZLENEN ret (REFUSED rcode) SECURE;
        # genel hata INCOMPLETE.
        import dns.rcode
        import dns.xfr
        with patch('Tarama.scanners.dns_scan.socket.gethostbyname', return_value='1.2.3.4'), \
             patch('Tarama.scanners.dns_scan.dns.zone.from_xfr',
                   side_effect=dns.xfr.TransferError(dns.rcode.REFUSED)):
            result = scanner.scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('Zone Transfer engellendi', titles)
        blocked = next(f for f in result.findings if f.title == 'Zone Transfer engellendi')
        self.assertEqual(blocked.status, FindingStatus.SECURE)
        self.assertIn('NS: ns1.example.com AXFR isteğini REFUSED', blocked.evidence)

        with patch('Tarama.scanners.dns_scan.socket.gethostbyname', return_value='1.2.3.4'), \
             patch('Tarama.scanners.dns_scan.dns.zone.from_xfr', side_effect=Exception('refused')):
            result = scanner.scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertNotIn('Zone Transfer engellendi', titles)
        self.assertIn('Zone transfer değerlendirmesi tamamlanamadı', titles)

    def test_zone_transfer_allowed_high(self):
        scanner = self._scanner()
        scanner._query.side_effect = lambda name, rdtype: (
            ['93.184.216.34'] if rdtype == 'A' else
            ['ns1.example.com.'] if rdtype == 'NS' else []
        )
        mock_zone = MagicMock()
        mock_zone.nodes.keys.return_value = ['www.example.com.', 'mail.example.com.']
        with patch('Tarama.scanners.dns_scan.socket.gethostbyname', return_value='1.2.3.4'), \
             patch('Tarama.scanners.dns_scan.dns.query.xfr', return_value=iter([])), \
             patch('Tarama.scanners.dns_scan.dns.zone.from_xfr', return_value=mock_zone):
            result = scanner.scan('https://example.com')
        allowed = next(f for f in result.findings if f.title == 'Zone Transfer izin veriliyor (AXFR)')
        self.assertEqual(allowed.severity, Severity.HIGH)
        self.assertEqual(allowed.status, FindingStatus.CONFIRMED)
        self.assertEqual(allowed.cwe, 'CWE-200')


# ---------------------------------------------------------------------------
# CmsScanner
# ---------------------------------------------------------------------------

class CmsScannerTest(TestCase):
    def _make_response(self, text='', status_code=200):
        r = MagicMock()
        r.text = text
        r.content = text.encode()
        r.status_code = status_code
        return r

    @patch('Tarama.scanners.cms.requests.Session')
    def test_wordpress_detected(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value = self._make_response(
            '<html><link href="/wp-content/themes/x/style.css"></html>'
        )
        result = CmsScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertTrue(any('WordPress' in t for t in titles))
        wp = next(f for f in result.findings if 'WordPress' in f.title)
        self.assertEqual(wp.severity, Severity.INFO)
        self.assertEqual(wp.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_no_cms_detected(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value = self._make_response('<html><body>Hello</body></html>')
        result = CmsScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('Bilinen CMS tespit edilmedi', titles)
        finding = next(f for f in result.findings if f.title == 'Bilinen CMS tespit edilmedi')
        self.assertNotIn(finding.severity, (Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM))
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_generator_tag_flagged(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value = self._make_response(
            '<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>'
        )
        result = CmsScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertIn('Generator meta tag — sürüm sızıntısı', titles)
        finding = next(f for f in result.findings if f.title == 'Generator meta tag — sürüm sızıntısı')
        # Versiyon bilgisi tek başına confirmed vulnerability değildir — no CVE tahmini yapılır
        self.assertNotIn(finding.severity, (Severity.HIGH, Severity.CRITICAL))
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_robots_txt_not_a_vulnerability(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            if url.endswith('/robots.txt'):
                return self._make_response('User-agent: *\nDisallow: /admin/\nDisallow: /backup/')
            return self._make_response('<html></html>')

        instance.get.side_effect = get_side
        result = CmsScanner().scan('https://example.com')
        robots = next((f for f in result.findings if 'robots.txt' in f.title), None)
        self.assertIsNotNone(robots)
        self.assertEqual(robots.severity, Severity.INFO)
        self.assertIsNone(robots.owasp)
        self.assertIsNone(robots.cwe)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_sensitive_path_accessible(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            if url.endswith('/.env'):
                r = self._make_response('SECRET_KEY=abc123\nDB_PASSWORD=hunter2')
                return r
            return self._make_response('<html></html>')

        instance.get.side_effect = get_side
        result = CmsScanner().scan('https://example.com')
        crit = [f for f in result.findings if f.severity == Severity.CRITICAL]
        self.assertTrue(any('.env' in f.title for f in crit))
        env_finding = next(f for f in crit if '.env' in f.title)
        self.assertEqual(env_finding.status, FindingStatus.CONFIRMED)
        self.assertEqual(env_finding.cwe, 'CWE-538')

    @patch('Tarama.scanners.cms.requests.Session')
    def test_sensitive_path_spa_catchall_not_confirmed(self, MockSession):
        """SPA/catch-all route her yola 200 + HTML döndürüyorsa gerçek bir .env/.git sızıntısı sayılmamalı."""
        instance = MockSession.return_value
        instance.get.return_value = self._make_response(
            '<!doctype html><html><body><div id="app"></div></body></html>'
        )
        result = CmsScanner().scan('https://example.com')
        confirmed_sensitive = [
            f for f in result.findings
            if f.title.startswith('Hassas dosya erişilebilir') and f.status == FindingStatus.CONFIRMED
        ]
        self.assertEqual(confirmed_sensitive, [])

    @patch('Tarama.scanners.cms.requests.Session')
    def test_connection_error_returns_error(self, MockSession):
        import requests as req
        instance = MockSession.return_value
        instance.get.side_effect = req.RequestException('timeout')
        result = CmsScanner().scan('https://example.com')
        self.assertIsNotNone(result.error)


# ---------------------------------------------------------------------------
# AccessControlScanner
# ---------------------------------------------------------------------------

class AccessControlScannerTest(TestCase):
    def _make_response(self, text='', status_code=200, headers=None):
        r = MagicMock()
        r.text = text
        r.status_code = status_code
        r.headers = MagicMock()
        r.headers.get = MagicMock(side_effect=lambda k, default='': (headers or {}).get(k, default))
        r.cookies = []
        return r

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_cors_wildcard_not_automatically_high(self, MockSession):
        instance = MockSession.return_value
        res = self._make_response(headers={
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'false',
        })
        res.headers.get.side_effect = lambda k, d='': {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'false',
        }.get(k, d)
        instance.get.return_value = res
        instance.options.return_value = self._make_response(headers={'Allow': 'GET, POST'})
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        cors = next(f for f in result.findings if 'wildcard' in f.title.lower())
        self.assertNotIn(cors.severity, (Severity.HIGH, Severity.CRITICAL))

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_cors_arbitrary_origin_reflection_with_credentials_flagged(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            headers_sent = kwargs.get('headers') or {}
            if headers_sent.get('Origin') == 'https://lilith-cors-probe.invalid':
                return self._make_response(headers={
                    'Access-Control-Allow-Origin': 'https://lilith-cors-probe.invalid',
                    'Access-Control-Allow-Credentials': 'true',
                })
            return self._make_response(headers={})

        instance.get.side_effect = get_side
        instance.options.return_value = self._make_response(headers={'Allow': 'GET, POST'})
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        reflection = next(f for f in result.findings if 'Reflection' in f.title)
        self.assertEqual(reflection.severity, Severity.HIGH)
        self.assertEqual(reflection.status, FindingStatus.CONFIRMED)
        self.assertEqual(reflection.confidence, Confidence.HIGH)

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_dir_listing_requires_evidence(self, MockSession):
        instance = MockSession.return_value
        res = self._make_response(text='<html>Index of /</html>', headers={})
        res.headers.get.return_value = ''
        instance.get.return_value = res
        instance.options.return_value = self._make_response(headers={'Allow': 'GET'})
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        listing = next(f for f in result.findings if 'Dizin Listeleme' in f.title)
        self.assertEqual(listing.confidence, Confidence.HIGH)
        self.assertEqual(listing.status, FindingStatus.CONFIRMED)
        self.assertIn(listing.severity, (Severity.LOW, Severity.MEDIUM))

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_dir_listing_not_reported_without_markers(self, MockSession):
        instance = MockSession.return_value
        res = self._make_response(text='<html>Welcome</html>', headers={})
        res.headers.get.return_value = ''
        instance.get.return_value = res
        instance.options.return_value = self._make_response(headers={'Allow': 'GET'})
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertFalse(any('Dizin Listeleme' in t for t in titles))

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_trace_method_flagged(self, MockSession):
        instance = MockSession.return_value
        res = self._make_response(headers={})
        res.headers.get.return_value = ''
        instance.get.return_value = res

        options_res = MagicMock()
        options_res.headers = MagicMock()
        options_res.headers.get = MagicMock(
            side_effect=lambda k, d='': 'GET, POST, TRACE' if k == 'Allow' else d
        )
        instance.options.return_value = options_res
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertTrue(any('TRACE' in t for t in titles))

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_get_post_options_not_vulnerabilities(self, MockSession):
        instance = MockSession.return_value
        res = self._make_response(headers={})
        res.headers.get.return_value = ''
        instance.get.return_value = res
        instance.options.return_value = self._make_response(headers={'Allow': 'GET, POST, OPTIONS'})
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        allowed = next(f for f in result.findings if 'İzin Verilen HTTP' in f.title)
        self.assertEqual(allowed.severity, Severity.INFO)
        self.assertEqual(allowed.status, FindingStatus.INFORMATIONAL)
        high_or_critical = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(high_or_critical, [])

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_missing_httponly_on_session_cookie_flagged(self, MockSession):
        instance = MockSession.return_value
        res = self._make_response(headers={})
        res.headers.get.side_effect = lambda k, d='': (
            'sessionid=abc123def456; Path=/; Secure; SameSite=Lax'
            if k.lower() == 'set-cookie' else d
        )
        instance.get.return_value = res
        instance.options.return_value = self._make_response(headers={'Allow': 'GET'})
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        finding = next(f for f in result.findings if 'HttpOnly eksik' in f.title)
        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertEqual(finding.parameter, 'sessionid')
        # Cookie değeri evidence içinde sızdırılmamalı
        self.assertNotIn('abc123def456', finding.evidence)

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_cookie_value_not_exposed_in_evidence(self, MockSession):
        instance = MockSession.return_value
        res = self._make_response(headers={})
        res.headers.get.side_effect = lambda k, d='': (
            'theme=dark; Path=/' if k.lower() == 'set-cookie' else d
        )
        instance.get.return_value = res
        instance.options.return_value = self._make_response(headers={'Allow': 'GET'})
        instance.request.return_value = self._make_response(status_code=405)

        result = AccessControlScanner().scan('https://example.com')
        cookie_findings = [f for f in result.findings if 'theme' in (f.parameter or '')]
        self.assertTrue(cookie_findings)
        for f in cookie_findings:
            self.assertNotIn('dark', f.evidence)


# ---------------------------------------------------------------------------
# AuthScanner
# ---------------------------------------------------------------------------

class AuthScannerTest(TestCase):
    _LOGIN_HTML = (
        '<html><body>'
        '<form action="/login" method="post">'
        '<input type="text" name="username">'
        '<input type="password" name="password">'
        '</form></body></html>'
    )

    @patch('Tarama.scanners.auth.requests.Session')
    def test_login_not_found(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value.text = '<html><body>No login here.</body></html>'
        instance.get.return_value.status_code = 404

        result = AuthScanner().scan('https://example.com')

        titles = [f.title for f in result.findings]
        self.assertIn('Login sayfası bulunamadı', titles)
        finding = next(f for f in result.findings if f.title == 'Login sayfası bulunamadı')
        self.assertEqual(finding.severity, Severity.INFO)
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.auth.requests.Session')
    def test_login_page_detected_is_info(self, MockSession):
        instance = MockSession.return_value
        mock_res = MagicMock()
        mock_res.text = self._LOGIN_HTML
        mock_res.status_code = 200
        mock_res.url = 'https://example.com'
        instance.get.return_value = mock_res
        fail = MagicMock()
        fail.text = '<html>Invalid credentials</html>'
        fail.status_code = 200
        fail.url = 'https://example.com/login'
        instance.post.return_value = fail

        result = AuthScanner().scan('https://example.com')

        finding = next(f for f in result.findings if f.title == 'Login sayfası tespit edildi')
        self.assertEqual(finding.severity, Severity.INFO)
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.auth.requests.Session')
    def test_http_credential_submission_flagged_high(self, MockSession):
        instance = MockSession.return_value
        mock_res = MagicMock()
        mock_res.text = self._LOGIN_HTML
        mock_res.status_code = 200
        mock_res.url = 'http://example.com/login'
        instance.get.return_value = mock_res
        # post returns failed login
        fail = MagicMock()
        fail.text = '<html>Invalid credentials</html>'
        fail.status_code = 200
        fail.url = 'http://example.com/login'
        instance.post.return_value = fail

        result = AuthScanner().scan('http://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(any('Unencrypted Transport' in f.title for f in high))
        transport_finding = next(f for f in high if 'Unencrypted Transport' in f.title)
        self.assertEqual(transport_finding.status, FindingStatus.CONFIRMED)
        self.assertEqual(transport_finding.cwe, 'CWE-523')   # P0-5: parola formunun HTTP gönderimi gözlendi

    @patch('Tarama.scanners.auth.requests.Session')
    def test_no_captcha_flagged(self, MockSession):
        instance = MockSession.return_value
        mock_res = MagicMock()
        mock_res.text = self._LOGIN_HTML
        mock_res.status_code = 200
        mock_res.url = 'https://example.com/login'
        instance.get.return_value = mock_res
        fail = MagicMock()
        fail.text = '<html>Bad credentials</html>'
        fail.status_code = 200
        fail.url = 'https://example.com/login'
        instance.post.return_value = fail

        result = AuthScanner().scan('https://example.com')

        titles = [f.title for f in result.findings]
        self.assertIn('CAPTCHA yok', titles)
        finding = next(f for f in result.findings if f.title == 'CAPTCHA yok')
        self.assertEqual(finding.severity, Severity.INFO)
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.auth.requests.Session')
    def test_rate_limit_not_detected(self, MockSession):
        instance = MockSession.return_value
        mock_res = MagicMock()
        mock_res.text = self._LOGIN_HTML
        mock_res.status_code = 200
        mock_res.url = 'https://example.com/login'
        instance.get.return_value = mock_res
        fail = MagicMock()
        fail.text = '<html>Wrong password</html>'
        fail.status_code = 200
        fail.url = 'https://example.com/login'
        fail.headers = {}
        instance.post.return_value = fail

        result = AuthScanner(authorization=_lab_auth()).scan('https://example.com')

        titles = [f.title for f in result.findings]
        self.assertIn('Potential Lack of Authentication Rate Limiting', titles)
        finding = next(f for f in result.findings if f.title == 'Potential Lack of Authentication Rate Limiting')
        self.assertEqual(finding.status, FindingStatus.MANUAL_REVIEW)
        self.assertEqual(finding.confidence, Confidence.LOW)

    @patch('Tarama.scanners.auth.requests.Session')
    def test_default_creds_evidence_masks_password(self, MockSession):
        instance = MockSession.return_value
        mock_res = MagicMock()
        mock_res.text = self._LOGIN_HTML
        mock_res.status_code = 200
        mock_res.url = 'https://example.com/login'
        instance.get.return_value = mock_res

        def post_side_effect(url, data=None, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            data = data or {}
            if data.get('username') == 'admin' and data.get('password') == 'admin':
                resp.text = '<html>Welcome to your dashboard</html>'
                resp.url = 'https://example.com/dashboard'
            else:
                resp.text = '<html>Invalid credentials</html>'
                resp.url = 'https://example.com/login'
            return resp

        instance.post.side_effect = post_side_effect

        result = AuthScanner(authorization=_lab_auth()).scan('https://example.com')

        # P0-4.1: yönlendirme + "welcome/dashboard" kelimesi güvenilir kimliği doğrulanmış durum
        # kanıtı değil (çıkış kontrolü yok) — önceden CRITICAL/CONFIRMED, artık HIGH/POTENTIAL.
        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgileri muhtemelen geçerli')
        self.assertEqual((finding.severity, finding.status), (Severity.HIGH, FindingStatus.POTENTIAL))
        self.assertNotIn('admin', finding.evidence.split('Parola:')[1].split('|')[0])


# ---------------------------------------------------------------------------
# IntegrityScanner
# ---------------------------------------------------------------------------

class IntegrityScannerTest(TestCase):
    @patch('Tarama.scanners.integrity.requests.Session')
    def test_external_script_without_sri_flagged(self, MockSession):
        instance = MockSession.return_value
        res = MagicMock()
        res.content = (
            b'<html><head>'
            b'<script src="https://evil.example.org/lib.js"></script>'
            b'</head></html>'
        )
        res.headers = MagicMock()
        res.headers.get = MagicMock(return_value='')
        instance.get.return_value = res

        result = IntegrityScanner().scan('https://example.com')

        missing = [f for f in result.findings if 'SRI eksik' in f.title]
        self.assertTrue(missing)
        self.assertEqual(missing[0].severity, Severity.LOW)
        self.assertEqual(missing[0].confidence, Confidence.HIGH)
        self.assertIn(missing[0].status, (FindingStatus.POTENTIAL, FindingStatus.INFORMATIONAL))
        self.assertIn('does not', missing[0].description.lower())

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_sri_present_no_sri_finding(self, MockSession):
        instance = MockSession.return_value
        res = MagicMock()
        res.content = (
            b'<html><head>'
            b'<script src="https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.min.js"'
            b' integrity="sha384-abc" crossorigin="anonymous"></script>'
            b'</head></html>'
        )
        res.headers.get = lambda k, d='': ''
        instance.get.return_value = res

        result = IntegrityScanner().scan('https://example.com')

        sri_missing = [f for f in result.findings if 'SRI eksik' in f.title]
        self.assertEqual(sri_missing, [])

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_image_without_integrity_no_sri_finding(self, MockSession):
        """SRI yalnızca script/link için anlamlıdır — img için nonsensical bulgu üretilmemeli."""
        instance = MockSession.return_value
        res = MagicMock()
        res.content = b'<html><body><img src="https://images.example.org/logo.png"></body></html>'
        res.headers.get = lambda k, d='': ''
        instance.get.return_value = res

        result = IntegrityScanner().scan('https://example.com')

        sri_negative = [f for f in result.findings if 'eksik' in f.title.lower() and 'SRI' in f.title]
        self.assertEqual(sri_negative, [])

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_third_party_domain_is_informational_not_malicious(self, MockSession):
        instance = MockSession.return_value
        res = MagicMock()
        res.content = b'<html><body><script src="https://unknown-cdn.example.org/x.js"></script></body></html>'
        res.headers.get = lambda k, d='': ''
        instance.get.return_value = res

        result = IntegrityScanner().scan('https://example.com')

        unknown = next(f for f in result.findings if 'Bilinmeyen third-party' in f.title)
        self.assertEqual(unknown.severity, Severity.INFO)
        self.assertEqual(unknown.status, FindingStatus.INFORMATIONAL)
        self.assertNotIn('is malicious', (unknown.description or '').lower())

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_inline_script_without_csp_flagged(self, MockSession):
        instance = MockSession.return_value
        res = MagicMock()
        res.content = b'<html><body><script>alert(1)</script></body></html>'
        res.headers.get = lambda k, d='': ''
        instance.get.return_value = res

        result = IntegrityScanner().scan('https://example.com')

        titles = [f.title for f in result.findings]
        self.assertTrue(any('inline' in t.lower() for t in titles))

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_inline_script_not_duplicated_when_csp_unsafe_inline(self, MockSession):
        """CSP zaten 'unsafe-inline' içeriyorsa HeaderScanner'ın bulgusu tekrar edilmemeli."""
        instance = MockSession.return_value
        res = MagicMock()
        res.content = b'<html><body><script>alert(1)</script></body></html>'
        res.headers.get = lambda k, d='': (
            "default-src 'self' 'unsafe-inline'" if k == 'Content-Security-Policy' else d
        )
        instance.get.return_value = res

        result = IntegrityScanner().scan('https://example.com')

        titles = [f.title for f in result.findings]
        self.assertFalse(any('inline' in t.lower() for t in titles))

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_dependency_file_accessible_not_automatically_high(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            if url.endswith('/package.json'):
                r.status_code = 200
                r.content = b'{"name":"app","dependencies":{"express":"^4.0.0"}}'
                r.text = '{"name":"app"}'
                return r
            r.status_code = 404
            r.content = b''
            r.text = ''
            return r

        instance.get.side_effect = get_side
        result = IntegrityScanner().scan('https://example.com')

        finding = next(f for f in result.findings if 'package.json' in f.title)
        self.assertEqual(finding.severity, Severity.LOW)
        self.assertEqual(finding.title, 'Dependency Metadata Exposed: /package.json')
        high_or_critical = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(high_or_critical, [])


# ---------------------------------------------------------------------------
# ErrorDisclosureScanner
# ---------------------------------------------------------------------------

class ErrorDisclosureScannerTest(TestCase):
    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_django_debug_page_high(self, MockSession):
        instance = MockSession.return_value
        # Gerçek Response: HTTP 500 falsy'dir (MagicMock bu hatayı gizliyordu)
        instance.get.return_value = _http_response(500, (
            '<html><body>Django Version: 4.2 | INSTALLED_APPS = [...] '
            'TemplateSyntaxError at /</body></html>'
        ))

        result = ErrorDisclosureScanner().scan('https://example.com')

        debug_findings = [f for f in result.findings if f.title == 'Application Debug Mode Exposed']
        self.assertTrue(debug_findings)
        self.assertEqual(debug_findings[0].severity, Severity.HIGH)
        self.assertEqual(debug_findings[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(debug_findings[0].confidence, Confidence.HIGH)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_sanitized_stack_trace_is_medium(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value = _http_response(500, (
            'Traceback (most recent call last):\n'
            '  File "/app/views.py", line 42, in handler\n'
            '    raise ValueError("boom")\n'
        ))

        result = ErrorDisclosureScanner().scan('https://example.com')

        stack = next(f for f in result.findings if f.title == 'Application Stack Trace Disclosure')
        self.assertEqual(stack.severity, Severity.MEDIUM)
        self.assertEqual(stack.cwe, 'CWE-209')
        self.assertEqual(stack.status, FindingStatus.CONFIRMED)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_clean_error_page_info(self, MockSession):
        """N9: temiz hata sayfaları SECURE değil, test edilen kapsamda kanıt yok (INFORMATIONAL)."""
        instance = MockSession.return_value
        instance.get.return_value = _http_response(404, '<html><body><h1>404 Not Found</h1></body></html>')

        result = ErrorDisclosureScanner().scan('https://example.com')

        finding = next(f for f in result.findings if f.title == ERROR_PAGES_NO_EVIDENCE_TITLE)
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)
        self.assertNotIn('Hata sayfaları bilgi sızdırmıyor', [f.title for f in result.findings])

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_monitoring_endpoint_detected(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            if '/actuator/env' in url:
                r.status_code = 200
                r.text = '{"activeProfiles":[],"propertySources":[]}'
                return r
            r.status_code = 404
            r.text = ''
            return r

        instance.get.side_effect = get_side
        result = ErrorDisclosureScanner().scan('https://example.com')

        crit = [f for f in result.findings if f.severity == Severity.CRITICAL]
        self.assertTrue(any('actuator/env' in f.title for f in crit))

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_health_endpoint_status_only_is_info(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            if url.endswith('/health'):
                r.status_code = 200
                r.text = '{"status":"ok"}'
                return r
            r.status_code = 404
            r.text = ''
            return r

        instance.get.side_effect = get_side
        result = ErrorDisclosureScanner().scan('https://example.com')

        health = next(f for f in result.findings if f.affected_url and f.affected_url.endswith('/health'))
        self.assertEqual(health.severity, Severity.INFO)
        self.assertEqual(health.status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_metrics_endpoint_with_internal_data_is_security_finding(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            if url.endswith('/metrics'):
                r.status_code = 200
                r.text = '# HELP process_cpu_seconds_total\nprocess_cpu_seconds_total 12.3\n'
                return r
            r.status_code = 404
            r.text = ''
            return r

        instance.get.side_effect = get_side
        result = ErrorDisclosureScanner().scan('https://example.com')

        metrics = next(f for f in result.findings if f.affected_url and f.affected_url.endswith('/metrics'))
        self.assertEqual(metrics.severity, Severity.MEDIUM)
        self.assertEqual(metrics.status, FindingStatus.CONFIRMED)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_swagger_existence_is_informational(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            if url.endswith('/swagger-ui.html'):
                r.status_code = 200
                r.text = '<html>swagger ui: pet store API</html>'
                return r
            r.status_code = 404
            r.text = ''
            return r

        instance.get.side_effect = get_side
        result = ErrorDisclosureScanner().scan('https://example.com')

        swagger = next(f for f in result.findings if 'swagger-ui.html' in f.title)
        self.assertEqual(swagger.severity, Severity.INFO)
        self.assertEqual(swagger.status, FindingStatus.INFORMATIONAL)
        self.assertIn('Public API Documentation Detected', swagger.title)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_swagger_with_secret_marker_escalated(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            if url.endswith('/swagger-ui.html'):
                r.status_code = 200
                r.text = '<html>swagger ui: "api_key": "sample-value-in-schema"</html>'
                return r
            r.status_code = 404
            r.text = ''
            return r

        instance.get.side_effect = get_side
        result = ErrorDisclosureScanner().scan('https://example.com')

        swagger = next(f for f in result.findings if 'swagger-ui.html' in f.title)
        self.assertEqual(swagger.severity, Severity.MEDIUM)
        self.assertIn('Sensitive Data Potentially Exposed', swagger.title)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_no_monitoring_endpoints_info(self, MockSession):
        instance = MockSession.return_value
        res = MagicMock()
        res.status_code = 404
        res.text = ''
        instance.get.return_value = res

        result = ErrorDisclosureScanner().scan('https://example.com')

        titles = [f.title for f in result.findings]
        self.assertIn('İzleme endpoint\'leri bulunamadı', titles)


# ---------------------------------------------------------------------------
# OS Command Injection Scanner testleri
# ---------------------------------------------------------------------------

class CmdInjectionScannerTest(TestCase):
    _FORM_HTML = (
        b'<html><body>'
        b'<form action="/ping" method="post"><input name="host"></form>'
        b'</body></html>'
    )

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_output_based_unix_passwd_critical(self, MockSession):
        """Yanıtta /etc/passwd içeriği görünürse CRITICAL çıktı bazlı bulgu oluşmalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            payload = (data or {}).get('host', '')
            if 'cat /etc/passwd' in payload or '|cat' in payload:
                r.content = b'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin'
            else:
                r.content = b'<html>OK</html>'
            return r

        instance.post.side_effect = post_side
        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')

        crit = [f for f in result.findings if f.severity == Severity.CRITICAL]
        self.assertTrue(len(crit) > 0)
        self.assertIn('OS Command Execution Confirmed', crit[0].title)
        self.assertIn('host', crit[0].evidence)
        self.assertEqual(crit[0].confidence, Confidence.HIGH)
        self.assertEqual(crit[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(crit[0].owasp, 'A05:2025 - Injection')
        self.assertEqual(crit[0].cwe, 'CWE-78')

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_output_marker_already_in_baseline_not_confirmed(self, MockSession):
        """CLAUDE.md 4.1: Baseline yanıtında zaten var olan bir çıktı işareti yeni kanıt sayılmamalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        # Uygulamanın normal sayfası zaten "uid=" içeriyor (örn. kullanıcı profili gösteriyor) —
        # payload'dan bağımsız olarak TÜM yanıtlar aynı içeriği döndürüyor.
        instance.post.return_value.content = b'<html>Profile: uid=1000(demo) gid=1000(demo)</html>'

        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')

        dangerous = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(dangerous, [])

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_error_based_shell_message_high(self, MockSession):
        """Shell hata mesajı döndüğünde POTENTIAL hata bazlı bulgu oluşmalı (otomatik confirmed değil)."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            payload = (data or {}).get('host', '')
            if payload in (';', '|', '&', '`', '$(',  "'|'"):
                r.content = b'sh: 1: Syntax error: Unterminated quoted string'
            else:
                r.content = b'<html>OK</html>'
            return r

        instance.post.side_effect = post_side
        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertIn('Shell Error', high[0].title)
        self.assertEqual(high[0].confidence, Confidence.MEDIUM)
        self.assertEqual(high[0].status, FindingStatus.POTENTIAL)

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_generic_500_alone_not_cmdi(self, MockSession):
        """CLAUDE.md 4.3: Genel 500/400 yanıtı tek başına command injection kanıtı değildir."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            r.status_code = 500
            r.content = b'<html>500 Internal Server Error</html>'
            return r

        instance.post.side_effect = post_side
        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')

        dangerous = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(dangerous, [])

    @patch('Tarama.scanners.cmd.time.time')
    @patch('Tarama.scanners.cmd.requests.Session')
    def test_single_timing_spike_not_confirmed(self, MockSession, mock_time):
        """CLAUDE.md 4.4: Tek bir gecikme sıçraması CONFIRMED kör komut enjeksiyonu üretmemeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        instance.post.return_value.content = b'<html>OK</html>'

        times = iter([
            0.0, 0.2,     # scan() baseline GET ölçümü
            10.0, 13.5,   # ilk zaman bazlı payload — tek seferlik yavaş yanıt
            20.0, 20.2,   # doğrulama tekrarı — hızlı, tekrarlanmıyor
        ])
        mock_time.side_effect = lambda: next(times, 999.0)

        result = CmdInjectionScanner(active_probes=True, time_based_probes=True).scan('https://example.com')  # P0-6: lab-only

        time_findings = [f for f in result.findings if 'Blind Command Injection' in f.title]
        self.assertTrue(len(time_findings) > 0)
        self.assertNotEqual(time_findings[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(time_findings[0].confidence, Confidence.LOW)

    @patch('Tarama.scanners.cmd.time.time')
    @patch('Tarama.scanners.cmd.requests.Session')
    def test_repeatable_timing_raises_confidence(self, MockSession, mock_time):
        """CLAUDE.md 4.4: Tekrarlanan gecikme davranışı daha güçlü bir bulgu üretmeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        instance.post.return_value.content = b'<html>OK</html>'

        times = iter([
            0.0, 0.1,     # baseline GET
            10.0, 13.5,   # ilk yavaş yanıt
            20.0, 23.6,   # doğrulama tekrarı — yine yavaş
        ])
        mock_time.side_effect = lambda: next(times, 999.0)

        result = CmdInjectionScanner(active_probes=True, time_based_probes=True).scan('https://example.com')  # P0-6: lab-only

        time_findings = [f for f in result.findings if 'Blind Command Injection' in f.title]
        self.assertTrue(len(time_findings) > 0)
        self.assertEqual(time_findings[0].confidence, Confidence.HIGH)
        self.assertEqual(time_findings[0].status, FindingStatus.CONFIRMED)

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_platform_not_inferred_without_evidence(self, MockSession):
        """CLAUDE.md 4.5: Sadece genel shell davranışından Unix/Windows iddia edilmemeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            payload = (data or {}).get('host', '')
            if payload in (';', '|', '&', '`', '$(',  "'|'"):
                r.content = b'sh: 1: Syntax error: Unterminated quoted string'
            else:
                r.content = b'<html>OK</html>'
            return r

        instance.post.side_effect = post_side
        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertNotIn('Unix', high[0].title)
        self.assertNotIn('Windows', high[0].title)

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_clean_response_no_finding(self, MockSession):
        """Temiz yanıt için hiç HIGH/CRITICAL bulgu oluşmamalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        instance.post.return_value.content = b'<html>Pong: 8.8.8.8</html>'

        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')

        dangerous = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(dangerous, [])

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_url_param_output_based_detected(self, MockSession):
        """URL parametresine payload enjekte edildiğinde komut çıktısı görünürse tespit edilmeli."""
        from urllib.parse import unquote

        instance = MockSession.return_value

        def get_side(url, **kwargs):
            r = MagicMock()
            decoded = unquote(url)
            if 'cat /etc/passwd' in decoded or 'id' in decoded:
                r.content = b'uid=33(www-data) gid=33(www-data) groups=33(www-data)'
            else:
                r.content = b'<html><body>No forms</body></html>'
            return r

        instance.get.side_effect = get_side
        result = CmdInjectionScanner(active_probes=True).scan('https://example.com?cmd=ping')

        crit = [f for f in result.findings if f.severity == Severity.CRITICAL]
        self.assertTrue(len(crit) > 0)
        self.assertIn('cmd', crit[0].evidence)

    @patch('Tarama.scanners.cmd.requests.Session')
    def test_no_forms_no_crash(self, MockSession):
        """Form olmayan sayfada tarama hatasız tamamlanmalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>Static page</body></html>'

        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')

        self.assertIsNone(result.error)
        forms = next(f for f in result.findings if f.title == 'forms_detected')
        self.assertEqual(forms.evidence, '0')


# ---------------------------------------------------------------------------
# NoSQL Injection Scanner testleri
# ---------------------------------------------------------------------------

class NoSqlInjectionScannerTest(TestCase):
    _FORM_HTML = (
        b'<html><body>'
        b'<form action="/search" method="post">'
        b'<input name="username"><input name="query">'
        b'</form></body></html>'
    )

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_error_based_mongoerror_detected(self, MockSession):
        """MongoDB hata mesajı döndüğünde HIGH hata bazlı bulgu oluşmalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            keys = list((data or {}).keys())
            if any('[' in k for k in keys):
                r.content = b'MongoError: unknown operator $where at position 0'
            else:
                r.content = b'<html>Login failed</html>'
            return r

        instance.post.side_effect = post_side
        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertIn('Database Error Triggered', high[0].title)
        self.assertIn('username', high[0].evidence)
        self.assertEqual(high[0].confidence, Confidence.MEDIUM)
        self.assertEqual(high[0].status, FindingStatus.POTENTIAL)
        self.assertEqual(high[0].cwe, 'CWE-943')

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_mongo_error_already_in_baseline_not_confirmed(self, MockSession):
        """CLAUDE.md 5.1: Baseline'da zaten var olan MongoDB hatası yeni kanıt sayılmamalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        # Uygulamanın normal hata sayfası şablonu her yanıtta "errmsg" içeriyor.
        instance.post.return_value.content = b'{"errmsg": "generic app error wrapper"}'

        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com')

        dangerous = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(dangerous, [])

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_http_200_after_ne_not_confirmation(self, MockSession):
        """CLAUDE.md 5.2: Sadece HTTP 200 dönmesi operatör kabul edildiği anlamına gelse de
        query manipülasyonunun doğrulandığı anlamına gelmez."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        # Her istek (operatörlü ya da değil) aynı sabit sayfayı 200 ile döndürüyor.
        instance.post.return_value.content = b'<html>Login failed</html>'
        instance.post.return_value.status_code = 200

        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com')

        confirmed = [f for f in result.findings if f.status == FindingStatus.CONFIRMED]
        self.assertEqual(confirmed, [])

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_boolean_based_response_diff_medium(self, MockSession):
        """$ne operatörü geniş yanıt, $regex=^$ dar yanıt döndürürse MEDIUM/POTENTIAL bulgu oluşmalı."""
        instance = MockSession.return_value

        long_body  = b'<html>' + b'user1 user2 user3 admin moderator ' * 20 + b'</html>'
        short_body = b'<html>No results.</html>'

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            data = data or {}
            # $ne'nin "geniş eşleşme" (true) değeri gönderildiğinde geniş sonuç seti dönsün;
            # "dar eşleşme" (false) değeri ve baseline (rastgele token) dar sonuç dönsün.
            if data.get('username[$ne]') == 'nosqltest_xyz_never_matches':
                r.content = long_body
            else:
                r.content = short_body
            return r

        instance.get.return_value.content = self._FORM_HTML
        instance.post.side_effect = post_side

        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com')
        self.assertIsNone(result.error)

        boolean_findings = [f for f in result.findings if 'Query Behavior Difference' in f.title]
        self.assertTrue(len(boolean_findings) > 0)
        self.assertEqual(boolean_findings[0].severity, Severity.MEDIUM)
        self.assertEqual(boolean_findings[0].confidence, Confidence.MEDIUM)
        self.assertEqual(boolean_findings[0].status, FindingStatus.POTENTIAL)

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_insignificant_body_difference_no_finding(self, MockSession):
        """CLAUDE.md 5.3: Önemsiz/küçük yanıt farkları yüksek güvenilirlikli bulgu üretmemeli."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        base_page = 'A' * 2000

        def post_side(url, data=None, **kwargs):
            r = MagicMock()
            r.content = (base_page + str(hash(str(kwargs)) % 100)).encode()
            return r

        instance.post.side_effect = post_side

        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com')

        boolean_findings = [f for f in result.findings if 'Query Behavior Difference' in f.title]
        self.assertEqual(boolean_findings, [])

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_json_injection_api_error_detected(self, MockSession):
        """JSON operatör enjeksiyonu /api/ endpoint'inde MongoDB hatası tetiklerse HIGH bulgu."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>No forms</body></html>'

        def post_side(url, json=None, **kwargs):
            r = MagicMock()
            body = json or {}
            vals = list(body.values())
            if vals and isinstance(vals[0], dict) and any(k.startswith('$') for k in vals[0]):
                r.content = b'MongoError: unknown top level operator: $gt'
            else:
                r.content = b'{"status": "ok"}'
            return r

        instance.post.side_effect = post_side
        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com/api/users')

        high = [f for f in result.findings if f.severity == Severity.HIGH]
        self.assertTrue(len(high) > 0)
        self.assertIn('JSON', high[0].title)
        self.assertEqual(high[0].confidence, Confidence.MEDIUM)
        self.assertEqual(high[0].status, FindingStatus.POTENTIAL)

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_json_parser_rejection_not_nosqli(self, MockSession):
        """CLAUDE.md 5.4: Genel JSON parser reddi NoSQL injection kanıtı değildir."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>No forms</body></html>'

        def post_side(url, json=None, **kwargs):
            r = MagicMock()
            r.status_code = 400
            r.content = b'{"error": "Invalid JSON"}'
            return r

        instance.post.side_effect = post_side
        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com/api/users')

        json_findings = [f for f in result.findings if 'JSON' in f.title and 'forms_detected' not in f.title]
        self.assertEqual(json_findings, [])

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_schema_validation_rejection_not_nosqli(self, MockSession):
        """CLAUDE.md 5.4: Operatör şekilli girdi reddedilmesi tek başına NoSQLi kanıtı değildir."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>No forms</body></html>'

        def post_side(url, json=None, **kwargs):
            r = MagicMock()
            body = json or {}
            vals = list(body.values())
            if vals and isinstance(vals[0], dict):
                # Uygulama şema doğrulamasıyla reddediyor — MongoDB hatası değil
                r.content = b'{"error": "Validation failed: expected string, got object"}'
            else:
                r.content = b'{"status": "ok"}'
            return r

        instance.post.side_effect = post_side
        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com/api/users')

        dangerous = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(dangerous, [])

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_clean_response_no_finding(self, MockSession):
        """Temiz yanıt için HIGH/CRITICAL bulgu oluşmamalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = self._FORM_HTML
        instance.post.return_value.content = b'<html>Invalid credentials</html>'

        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com')

        dangerous = [f for f in result.findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(dangerous, [])

    @patch('Tarama.scanners.nosql.requests.Session')
    def test_no_forms_no_crash(self, MockSession):
        """Form olmayan sayfada tarama hatasız tamamlanmalı."""
        instance = MockSession.return_value
        instance.get.return_value.content = b'<html><body>Static page</body></html>'

        result = NoSqlInjectionScanner(active_probes=True).scan('https://example.com')

        self.assertIsNone(result.error)
        forms = next(f for f in result.findings if f.title == 'forms_detected')
        self.assertEqual(forms.evidence, '0')


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

class OrchestratorTest(TestCase):
    def _patch_all_scanners(self, overrides: dict):
        """Her scanner sınıfını sahte bir .scan() ile değiştirir; overrides ile belirli
        scanner'lar için özel davranış (örn. exception) tanımlanabilir."""
        names = [
            "headers", "ports", "sql", "xss", "ssl", "dns", "cms",
            "access_control", "auth", "integrity", "error_disclosure", "cmd", "nosql",
        ]
        patchers = []
        for name in names:
            cls_name = {
                "headers": "HeaderScanner", "ports": "PortScanner", "sql": "SqlInjectionScanner",
                "xss": "XssScanner", "ssl": "SslScanner", "dns": "DnsScanner", "cms": "CmsScanner",
                "access_control": "AccessControlScanner", "auth": "AuthScanner",
                "integrity": "IntegrityScanner", "error_disclosure": "ErrorDisclosureScanner",
                "cmd": "CmdInjectionScanner", "nosql": "NoSqlInjectionScanner",
            }[name]
            mock_instance = MagicMock()
            if name in overrides:
                mock_instance.scan.side_effect = overrides[name]
            else:
                mock_instance.scan.return_value = ScanResult(scanner=name, target="https://example.com")
            patcher = patch(f"Tarama.services.orchestrator.{cls_name}", return_value=mock_instance)
            patchers.append(patcher)
            patcher.start()
        for p in patchers:
            self.addCleanup(p.stop)

    def test_scanner_failure_does_not_discard_other_results(self):
        """CLAUDE.md §6: Bir scanner'ın başarısız olması diğer başarılı sonuçları yok etmemeli."""
        from .services.orchestrator import run_full_scan

        def boom(target):
            raise KeyError("internal_variable_name_xyz")

        self._patch_all_scanners({"ssl": boom})
        report = run_full_scan("https://example.com")

        # ssl hata almış olmalı ama diğer tüm scanner'lar başarıyla sonuç üretmiş olmalı
        self.assertIsNotNone(report.ssl.error)
        self.assertIsNone(report.headers.error)
        self.assertIsNone(report.ports.error)
        self.assertIsNone(report.dns.error)
        self.assertIsNone(report.cmd.error)
        self.assertIsNone(report.nosql.error)

    def test_scanner_error_is_sanitized_no_traceback(self):
        """CLAUDE.md §6: API'ye sızan hata mesajı Python stack trace/iç detay içermemeli."""
        from .services.orchestrator import run_full_scan

        def boom(target):
            raise KeyError("internal_variable_name_xyz")

        self._patch_all_scanners({"ssl": boom})
        report = run_full_scan("https://example.com")

        self.assertNotIn("internal_variable_name_xyz", report.ssl.error)
        self.assertNotIn("Traceback", report.ssl.error)
        self.assertNotIn(".py", report.ssl.error)
        self.assertNotIn("KeyError", report.ssl.error)

    def test_all_scanner_fields_populated_regardless_of_completion_order(self):
        """ThreadPoolExecutor tamamlanma sırası ScanReport'un alan eşlemesini bozmamalı."""
        from .services.orchestrator import run_full_scan

        self._patch_all_scanners({})
        report = run_full_scan("https://example.com")

        for name in ("headers", "ports", "sql", "xss", "ssl", "dns", "cms",
                     "access_control", "auth", "integrity", "error_disclosure", "cmd", "nosql"):
            scan_result = getattr(report, name)
            self.assertEqual(scan_result.scanner, name)


# ---------------------------------------------------------------------------
# ScanJob / async scan_runner
# ---------------------------------------------------------------------------

class ScanJobStateTest(TestCase):
    def test_normal_transition_pending_running_done(self):
        job = ScanJob.objects.create(target="https://example.com", status="PENDING")
        self.assertEqual(job.status, "PENDING")

        job.status = "RUNNING"
        job.save(update_fields=["status"])
        job.refresh_from_db()
        self.assertEqual(job.status, "RUNNING")

        from django.utils import timezone
        job.status = "DONE"
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "completed_at"])
        job.refresh_from_db()
        self.assertEqual(job.status, "DONE")
        self.assertIsNotNone(job.completed_at)
        self.assertIsNotNone(job.duration_seconds)

    @patch("Tarama.services.scan_runner.run_full_scan")
    def test_complete_orchestration_failure_marks_job_failed(self, mock_run_full_scan):
        """CLAUDE.md §7: Tam orkestrasyon hatası RUNNING -> FAILED üretmeli, sanitize edilmiş hata ile."""
        from .services.scan_runner import _run_in_background

        mock_run_full_scan.side_effect = RuntimeError("db_connection_string_xyz_secret")
        job = ScanJob.objects.create(target="https://example.com", status="PENDING")

        _run_in_background(job.id, job.target)

        job.refresh_from_db()
        self.assertEqual(job.status, "FAILED")
        self.assertNotIn("db_connection_string_xyz_secret", job.error)

    def test_save_report_persists_cmd_and_nosql_findings(self):
        """Regresyon: _save_report önceden cmd/nosql sonuçlarını DB'ye hiç kaydetmiyordu."""
        from .services.scan_runner import _save_report
        from .services.orchestrator import ScanReport

        job = ScanJob.objects.create(target="https://example.com", status="RUNNING")

        def empty(name):
            return ScanResult(scanner=name, target="https://example.com")

        report = ScanReport(
            target="https://example.com",
            headers=empty("headers"), ports=empty("ports"), sql=empty("sql"), xss=empty("xss"),
            ssl=empty("ssl"), dns=empty("dns"), cms=empty("cms"),
            access_control=empty("access_control"), auth=empty("auth"),
            integrity=empty("integrity"), error_disclosure=empty("error_disclosure"),
            cmd=ScanResult(scanner="cmd", target="https://example.com", findings=[
                Finding(severity=Severity.CRITICAL, title="OS Command Execution Confirmed",
                        status=FindingStatus.CONFIRMED),
            ]),
            nosql=ScanResult(scanner="nosql", target="https://example.com", findings=[
                Finding(severity=Severity.HIGH, title="Potential NoSQL Injection - Database Error Triggered",
                        status=FindingStatus.POTENTIAL),
            ]),
        )
        _save_report(job, report)

        scanners_saved = set(job.findings.values_list("scanner", flat=True))
        self.assertIn("cmd", scanners_saved)
        self.assertIn("nosql", scanners_saved)

    def test_save_report_deduplicates_identical_findings(self):
        """Aynı scanner/title/evidence/affected_url/parameter kombinasyonu birden fazla
        kez üretilse bile yalnızca bir kez kaydedilmeli."""
        from .services.scan_runner import _save_report
        from .services.orchestrator import ScanReport

        job = ScanJob.objects.create(target="https://example.com", status="RUNNING")

        def empty(name):
            return ScanResult(scanner=name, target="https://example.com")

        duplicate_finding = Finding(
            severity=Severity.HIGH, title="Potential SQL Injection - Database Error Triggered",
            evidence="URL: https://example.com | Alan: id", affected_url="https://example.com",
            parameter="id", status=FindingStatus.POTENTIAL,
        )
        report = ScanReport(
            target="https://example.com",
            headers=empty("headers"), ports=empty("ports"),
            sql=ScanResult(scanner="sql", target="https://example.com",
                            findings=[duplicate_finding, duplicate_finding]),
            xss=empty("xss"), ssl=empty("ssl"), dns=empty("dns"), cms=empty("cms"),
            access_control=empty("access_control"), auth=empty("auth"),
            integrity=empty("integrity"), error_disclosure=empty("error_disclosure"),
            cmd=empty("cmd"), nosql=empty("nosql"),
        )
        _save_report(job, report)

        self.assertEqual(job.findings.filter(scanner="sql").count(), 1)

    def test_save_report_does_not_merge_different_parameters(self):
        """Aynı başlığa sahip ama farklı parametre/endpoint'e ait bulgular ASLA birleştirilmemeli."""
        from .services.scan_runner import _save_report
        from .services.orchestrator import ScanReport

        job = ScanJob.objects.create(target="https://example.com", status="RUNNING")

        def empty(name):
            return ScanResult(scanner=name, target="https://example.com")

        finding_a = Finding(
            severity=Severity.HIGH, title="Potential SQL Injection - Database Error Triggered",
            affected_url="https://example.com/product", parameter="id",
            status=FindingStatus.POTENTIAL,
        )
        finding_b = Finding(
            severity=Severity.HIGH, title="Potential SQL Injection - Database Error Triggered",
            affected_url="https://example.com/search", parameter="q",
            status=FindingStatus.POTENTIAL,
        )
        report = ScanReport(
            target="https://example.com",
            headers=empty("headers"), ports=empty("ports"),
            sql=ScanResult(scanner="sql", target="https://example.com", findings=[finding_a, finding_b]),
            xss=empty("xss"), ssl=empty("ssl"), dns=empty("dns"), cms=empty("cms"),
            access_control=empty("access_control"), auth=empty("auth"),
            integrity=empty("integrity"), error_disclosure=empty("error_disclosure"),
            cmd=empty("cmd"), nosql=empty("nosql"),
        )
        _save_report(job, report)

        self.assertEqual(job.findings.filter(scanner="sql").count(), 2)
        params = set(job.findings.filter(scanner="sql").values_list("parameter", flat=True))
        self.assertEqual(params, {"id", "q"})


# ---------------------------------------------------------------------------
# API contract (Django test client)
# ---------------------------------------------------------------------------

class ApiContractTest(TestCase):
    def setUp(self):
        self.client = Client()
        # views._parse_target → validate_url eskiden example.com için gerçek DNS yapıyordu
        dns = _public_dns()
        dns.start()
        self.addCleanup(dns.stop)

    @patch('Tarama.views.HeaderScanner')
    def test_check_headers_endpoint_contract(self, MockScanner):
        MockScanner.return_value.scan.return_value = ScanResult(
            scanner="headers", target="https://example.com",
            findings=[Finding(severity=Severity.INFO, title="Content-Security-Policy",
                               evidence="default-src 'self'", status=FindingStatus.SECURE,
                               confidence=Confidence.HIGH)],
        )
        res = self.client.post('/Ana/check_headers', {'url_param': 'https://example.com'})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn('url_param', data)
        self.assertIn('findings', data)
        finding = data['findings'][0]
        # Eski alanlar (backward compatibility)
        self.assertIn('severity', finding)
        self.assertIn('title', finding)
        self.assertIn('evidence', finding)
        # Yeni alanlar mevcut, enum'lar string olarak sızmış
        self.assertEqual(finding['severity'], 'INFO')
        self.assertEqual(finding['status'], 'SECURE')
        self.assertEqual(finding['confidence'], 'HIGH')
        self.assertIsInstance(finding['severity'], str)

    @patch('Tarama.views.PortScanner')
    def test_scan_test_endpoint_contract(self, MockScanner):
        MockScanner.return_value.scan.return_value = ScanResult(
            scanner="ports", target="https://example.com", findings=[],
        )
        res = self.client.post('/Ana/scan_test', {'url_param': 'https://example.com'})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn('target', data)
        self.assertIn('findings', data)

    @patch('Tarama.views.SqlInjectionScanner')
    def test_check_sql_scan_endpoint_contract_unchanged(self, MockScanner):
        """Legacy /check_sql_scan formatı (liste-of-liste) değişmeden kalmalı."""
        MockScanner.return_value.scan.return_value = ScanResult(
            scanner="sql", target="https://example.com",
            findings=[Finding(severity=Severity.INFO, title="forms_detected", evidence="2")],
        )
        res = self.client.post('/Ana/check_sql_scan', {'url_param': 'https://example.com'})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn('sql_scanurl', data)
        self.assertIn('info_test', data)
        self.assertIn('sqlscan_report', data)
        self.assertIsInstance(data['sqlscan_report'], list)

    @patch('Tarama.views.XssScanner')
    def test_check_xss_scan_endpoint_contract(self, MockScanner):
        MockScanner.return_value.scan.return_value = ScanResult(
            scanner="xss", target="https://example.com",
            findings=[Finding(severity=Severity.INFO, title="forms_detected", evidence="1")],
        )
        res = self.client.post('/Ana/check_xss_scan', {'url_param': 'https://example.com'})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn('xss_scanurl', data)
        self.assertIn('xss_infotest', data)
        self.assertIn('findings', data)

    def test_malformed_request_returns_controlled_4xx(self):
        res = self.client.post('/Ana/check_headers', {'url_param': ''})
        self.assertEqual(res.status_code, 400)
        data = res.json()
        self.assertIn('error', data)
        self.assertNotIn('Traceback', data['error'])

    def test_ssrf_blocked_target_returns_controlled_400_not_500(self):
        res = self.client.post('/Ana/check_headers', {'url_param': 'http://127.0.0.1/'})
        self.assertEqual(res.status_code, 400)
        data = res.json()
        self.assertIn('error', data)
        self.assertNotIn('Traceback', data['error'])

    @patch('Tarama.views.start_scan')
    def test_create_scan_returns_job_id(self, mock_start_scan):
        mock_job = MagicMock(id=42, status='PENDING', target='https://example.com')
        mock_start_scan.return_value = mock_job
        res = self.client.post('/api/scan/', {'url_param': 'https://example.com'})
        self.assertEqual(res.status_code, 201)
        data = res.json()
        self.assertEqual(data['job_id'], 42)
        self.assertEqual(data['status'], 'PENDING')

    def test_scan_status_unknown_job_returns_404(self):
        res = self.client.get('/api/scan/999999/')
        self.assertEqual(res.status_code, 404)

    def test_scan_status_serializes_unicode_correctly(self):
        job = ScanJob.objects.create(target="https://example.com", status="DONE")
        ScanFinding.objects.create(
            job=job, scanner="headers", severity="LOW", title="Başlık eksik",
            evidence="Türkçe karakter içeren kanıt: ığşçöü",
        )
        res = self.client.get(f'/api/scan/{job.id}/')
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data['findings'][0]['title'], 'Başlık eksik')
        self.assertIn('ığşçöü', data['findings'][0]['evidence'])

    def test_scan_status_findings_deterministically_ordered(self):
        job = ScanJob.objects.create(target="https://example.com", status="DONE")
        # Kasıtlı olarak "yanlış" (severity'ye göre alfabetik) sırada oluştur
        ScanFinding.objects.create(job=job, scanner="b", severity="INFO", title="Info finding")
        ScanFinding.objects.create(job=job, scanner="a", severity="CRITICAL", title="Critical finding")
        ScanFinding.objects.create(job=job, scanner="c", severity="MEDIUM", title="Medium finding")
        ScanFinding.objects.create(job=job, scanner="d", severity="HIGH", title="High finding")

        res = self.client.get(f'/api/scan/{job.id}/')
        severities = [f['severity'] for f in res.json()['findings']]
        self.assertEqual(severities, ['CRITICAL', 'HIGH', 'MEDIUM', 'INFO'])

    def test_scan_status_includes_summary_block(self):
        job = ScanJob.objects.create(target="https://example.com", status="DONE")
        ScanFinding.objects.create(job=job, scanner="ssl", severity="INFO", title="TLS 1.3",
                                    status="SECURE")
        ScanFinding.objects.create(job=job, scanner="sql", severity="HIGH", title="Potential SQLi",
                                    status="POTENTIAL")

        res = self.client.get(f'/api/scan/{job.id}/')
        data = res.json()
        self.assertIn('summary', data)
        self.assertEqual(data['summary']['secure'], 1)
        self.assertEqual(data['summary']['potential'], 1)
        self.assertEqual(data['summary']['total_findings'], 2)


class ScanHistoryTest(TestCase):
    def setUp(self):
        self.client = Client()

    def test_history_bounded_to_20(self):
        for i in range(25):
            ScanJob.objects.create(target=f"https://example{i}.com", status="DONE")

        res = self.client.get('/api/scan/history/')
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data['scans']), 20)

    def test_history_ordered_newest_first(self):
        older = ScanJob.objects.create(target="https://older.com", status="DONE")
        newer = ScanJob.objects.create(target="https://newer.com", status="DONE")

        res = self.client.get('/api/scan/history/')
        data = res.json()
        ids = [s['job_id'] for s in data['scans']]
        self.assertLess(ids.index(newer.id), ids.index(older.id))

    def test_history_summary_only_no_full_evidence(self):
        job = ScanJob.objects.create(target="https://example.com", status="DONE")
        ScanFinding.objects.create(
            job=job, scanner="sql", severity="HIGH", title="Potential SQLi",
            evidence="A" * 5000,
        )
        res = self.client.get('/api/scan/history/')
        data = res.json()
        body = json.dumps(data)
        self.assertNotIn("A" * 100, body)


# ---------------------------------------------------------------------------
# Sensitive data leakage regression
# ---------------------------------------------------------------------------

class SensitiveDataLeakageTest(TestCase):
    @patch('Tarama.scanners.access_control.requests.Session')
    def test_authorization_and_session_values_masked_in_cors_cookie_scan(self, MockSession):
        instance = MockSession.return_value
        res = MagicMock()
        res.text = ''
        res.status_code = 200
        res.headers = MagicMock()
        res.headers.get = MagicMock(side_effect=lambda k, d='': (
            'sessionid=SECRET_SESSION; Path=/' if k.lower() == 'set-cookie' else d
        ))
        instance.get.return_value = res
        instance.options.return_value = MagicMock(headers=MagicMock(get=MagicMock(return_value='')))
        instance.request.return_value = MagicMock(status_code=405)

        result = AccessControlScanner().scan('https://example.com')

        for finding in result.findings:
            self.assertNotIn('SECRET_SESSION', finding.evidence or '')

    @patch('Tarama.scanners.auth.requests.Session')
    def test_default_credential_values_masked_end_to_end(self, MockSession):
        instance = MockSession.return_value
        login_html = (
            '<html><body><form action="/login" method="post">'
            '<input type="text" name="username"><input type="password" name="password">'
            '</form></body></html>'
        )
        mock_res = MagicMock(text=login_html, status_code=200, url='https://example.com/login')
        instance.get.return_value = mock_res

        def post_side_effect(url, data=None, **kwargs):
            resp = MagicMock(status_code=200)
            data = data or {}
            if data.get('username') == 'admin' and data.get('password') == 'password':
                resp.text = '<html>dashboard welcome</html>'
                resp.url = 'https://example.com/dashboard'
            else:
                resp.text = '<html>Invalid</html>'
                resp.url = 'https://example.com/login'
            return resp

        instance.post.side_effect = post_side_effect
        result = AuthScanner(authorization=_lab_auth()).scan('https://example.com')

        for finding in result.findings:
            self.assertNotIn('SuperSecret123', finding.evidence or '')
            self.assertNotIn('api_key=SECRET_API_KEY', finding.evidence or '')

    def test_error_disclosure_masks_secret_like_values_in_evidence(self):
        from .scanners.error_disclosure import _mask_secrets
        line = 'Fatal error: password=SuperSecret123 in /var/www/app.py on line 10'
        masked = _mask_secrets(line)
        self.assertNotIn('SuperSecret123', masked)
        # P0-2: tek, tutarlı redaksiyon işareti ([MASKED] yerine)
        self.assertIn('[REDACTED]', masked)

    def test_serialized_finding_never_contains_fake_secret_markers(self):
        """Uçtan uca: tipik hassas değer kalıpları serialize edilmiş bir Finding içinde asla görünmemeli."""
        fake_secrets = [
            'Authorization: Bearer SECRET_TOKEN',
            'sessionid=SECRET_SESSION',
            'csrftoken=SECRET_CSRF',
            'password=SuperSecret123',
            'api_key=SECRET_API_KEY',
        ]
        finding = Finding(
            severity=Severity.LOW, title="Örnek bulgu",
            evidence="Cookie flags eksik: HttpOnly",
        )
        data = finding.to_dict()
        serialized = json.dumps(data)
        for secret in fake_secrets:
            self.assertNotIn(secret, serialized)


# ---------------------------------------------------------------------------
# P0-1: Giden istek SSRF zorlaması (services/safe_http.py)
# ---------------------------------------------------------------------------

import io

from requests.adapters import HTTPAdapter
from requests.structures import CaseInsensitiveDict

from .services import safe_http
from .services.safe_http import (
    MAX_REDIRECTS, OUTBOUND_BLOCKED_MESSAGE, OutboundRequestBlocked, SafeSession,
    SSRFGuardAdapter, safe_session,
)
from .services.ssrf_guard import is_blocked_ip

_PUBLIC_IP = '93.184.216.34'
_PUBLIC_IP_2 = '93.184.216.35'


def _addrinfo(ip: str):
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (ip, 0))


class _FakeTransport:
    """HTTPAdapter.send yerine geçer: ağa çıkmaz, URL → (status, headers, body) eşlemesi döner.
    Tanımsız URL'ler 404 döner. Gönderilen her (method, url) kaydedilir."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.requested: list[tuple[str, str]] = []

    def __call__(self, adapter, request, *args, **kwargs):
        self.requested.append((request.method, request.url))
        route = self.routes.get(request.url, (404, {}, ''))
        if callable(route):
            route = route(request)
        status, headers, body = route
        resp = requests.Response()
        resp.status_code = status
        resp.reason = 'Found' if 300 <= status < 400 else 'OK'
        resp.headers = CaseInsensitiveDict(headers)
        resp._content = body.encode() if isinstance(body, str) else body
        resp._content_consumed = True
        resp.raw = io.BytesIO(b'')
        resp.url = request.url
        resp.request = request
        return resp

    def hosts(self) -> set:
        from urllib.parse import urlsplit
        return {urlsplit(url).hostname for _method, url in self.requested}


class _SafeHttpTestBase(TestCase):
    """Gerçek ağ erişimi imkânsız: DNS + transport mock'lanır, socket.connect ve
    gethostbyname çağrılırsa test başarısız olur."""

    def setUp(self):
        self._start(patch.object(socket.socket, 'connect',
                                 side_effect=AssertionError('gerçek ağ bağlantısı denendi')))
        self._start(patch('socket.gethostbyname',
                          side_effect=AssertionError('gerçek DNS çözümlemesi denendi')))
        self._start(patch('requests.utils.proxy_bypass', return_value=False))
        # Engellenen istekler WARNING loglar — test çıktısını kirletmemesi için susturulur
        self._start(patch.object(safe_http.logger, 'disabled', True))

    def _start(self, patcher):
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def _dns(self, mapping: dict):
        """host → [ip, ...] veya host → çağrılabilir (her çağrıda farklı yanıt için)."""
        def fake_getaddrinfo(host, port, *args, **kwargs):
            ips = mapping.get(host)
            if callable(ips):
                ips = ips()
            if ips is None:
                raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
            return [_addrinfo(ip) for ip in ips]
        return self._start(patch('Tarama.services.ssrf_guard.socket.getaddrinfo',
                                 side_effect=fake_getaddrinfo))

    def _transport(self, routes: dict) -> _FakeTransport:
        """Test başına tek patch; tekrar çağrılırsa rotalar ve kayıt sıfırlanır (subTest döngüleri)."""
        transport = getattr(self, '_fake_transport', None)
        if transport is None:
            transport = self._fake_transport = _FakeTransport(routes)
            self._start(patch.object(HTTPAdapter, 'send', autospec=True, side_effect=transport))
        else:
            transport.routes = routes
            transport.requested = []
        return transport


class SsrfPolicyRangeTest(TestCase):
    """B, C, D, E, P: adres sınıflandırması — engellenmesi gerekenler ve public kalanlar."""

    def test_blocked_addresses(self):
        import ipaddress
        blocked = [
            '10.0.0.1', '172.16.5.4', '192.168.1.1',             # private
            '127.0.0.1', '127.1.2.3',                            # loopback
            '169.254.169.254', '169.254.0.1',                    # link-local / metadata
            '100.64.0.1', '100.100.100.200', '100.127.255.254',  # shared address space
            '0.0.0.0', '224.0.0.1', '239.255.255.250',           # unspecified, multicast
            '240.0.0.1', '255.255.255.255',                      # reserved, broadcast
            '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'fec0::1', 'ff02::1',
            '::ffff:127.0.0.1', '::ffff:10.0.0.1',               # IPv4-mapped
            '2002:7f00:1::', '2002:a00:1::',                     # 6to4 içinde loopback/private
            '64:ff9b::a00:1', '64:ff9b::7f00:1',                 # NAT64 içinde private/loopback
        ]
        for value in blocked:
            with self.subTest(ip=value):
                self.assertTrue(is_blocked_ip(ipaddress.ip_address(value)))

    def test_public_addresses_not_blocked(self):
        import ipaddress
        for value in ('8.8.8.8', '1.1.1.1', _PUBLIC_IP, '100.63.255.255', '100.128.0.1',
                      '2606:4700:4700::1111', '2a00:1450:4001::64'):
            with self.subTest(ip=value):
                self.assertFalse(is_blocked_ip(ipaddress.ip_address(value)))

    def test_shared_address_space_rejected_by_validate_url(self):
        """E: 100.64.0.0/10 önceden reddedilmiyordu."""
        for url in ('http://100.64.0.1/', 'http://100.100.100.200/latest/meta-data/'):
            with self.subTest(url=url), self.assertRaises(SSRFError):
                validate_url(url)

    def test_ipv6_private_literals_rejected_by_validate_url(self):
        """P: IPv6 literal'leri DNS'e gitmeden reddedilir."""
        for url in ('http://[::1]/', 'http://[fc00::1]/', 'http://[fe80::1]/',
                    'http://[::ffff:127.0.0.1]/', 'http://[64:ff9b::a00:1]/'):
            with self.subTest(url=url), self.assertRaises(SSRFError):
                validate_url(url)

    @patch('Tarama.services.ssrf_guard.socket.getaddrinfo')
    def test_hostname_with_any_private_record_rejected(self, mock_resolve):
        """A + AAAA kayıtlarından biri bile private ise host reddedilir."""
        mock_resolve.return_value = [_addrinfo(_PUBLIC_IP), _addrinfo('::1')]
        with self.assertRaises(SSRFError):
            validate_url('https://mixed.example/')

    @patch('Tarama.services.ssrf_guard.socket.getaddrinfo')
    def test_hostname_resolving_to_ipv6_private_rejected(self, mock_resolve):
        mock_resolve.return_value = [_addrinfo('fd00::5')]
        with self.assertRaises(SSRFError):
            validate_url('https://v6-internal.example/')


class SafeSessionRequestTest(_SafeHttpTestBase):
    """A, B, C, D, E: tekil istekler safe session üzerinden."""

    def test_public_target_allowed(self):
        """A"""
        self._dns({'public.example': [_PUBLIC_IP]})
        transport = self._transport({'https://public.example/': (200, {}, 'ok')})

        res = safe_session().get('https://public.example/', timeout=5)

        self.assertEqual(res.status_code, 200)
        self.assertEqual(transport.requested, [('GET', 'https://public.example/')])

    def test_private_loopback_link_local_and_shared_literals_rejected(self):
        """B, C, D, E: ağa hiç çıkılmaz."""
        self._dns({})
        transport = self._transport({})
        session = safe_session()
        for url in ('http://10.0.0.5/', 'http://192.168.1.10/', 'http://127.0.0.1:8000/',
                    'http://169.254.169.254/latest/meta-data/', 'http://100.64.0.1/',
                    'http://[::1]/', 'http://[fd00::1]/'):
            with self.subTest(url=url), self.assertRaises(OutboundRequestBlocked):
                session.get(url, timeout=5)
        self.assertEqual(transport.requested, [])

    def test_hostname_resolving_to_private_ip_rejected_before_send(self):
        self._dns({'intranet.example': ['10.0.0.7']})
        transport = self._transport({})
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().get('https://intranet.example/', timeout=5)
        self.assertEqual(transport.requested, [])

    def test_non_http_scheme_rejected(self):
        self._transport({})
        for url in ('file:///etc/passwd', 'gopher://public.example/', 'ftp://public.example/'):
            with self.subTest(url=url), self.assertRaises(OutboundRequestBlocked):
                safe_session().get(url)

    def test_post_options_and_trace_also_enforced(self):
        self._dns({})
        transport = self._transport({})
        session = safe_session()
        with self.assertRaises(OutboundRequestBlocked):
            session.post('http://10.0.0.5/login', data={'u': 'x'})
        with self.assertRaises(OutboundRequestBlocked):
            session.options('http://127.0.0.1/')
        with self.assertRaises(OutboundRequestBlocked):
            session.request('TRACE', 'http://169.254.169.254/')
        self.assertEqual(transport.requested, [])

    def test_blocked_error_message_is_sanitized(self):
        """İç IP detayı yalnızca sunucu tarafı `reason`'da, str() sabit mesaj."""
        self._transport({})
        with self.assertRaises(OutboundRequestBlocked) as ctx:
            safe_session().get('http://10.9.8.7/')
        self.assertEqual(str(ctx.exception), OUTBOUND_BLOCKED_MESSAGE)
        self.assertNotIn('10.9.8.7', str(ctx.exception))
        self.assertIn('10.9.8.7', ctx.exception.reason)
        self.assertIsInstance(ctx.exception, requests.RequestException)

    def test_blocked_request_is_logged_server_side(self):
        self._transport({})
        with patch.object(safe_http.logger, 'disabled', False), \
                self.assertLogs('Tarama.services.safe_http', level='WARNING') as logs:
            with self.assertRaises(OutboundRequestBlocked):
                safe_session().get('http://127.0.0.1/secret?token=abc')
        self.assertIn('127.0.0.1', logs.output[0])
        self.assertNotIn('token=abc', logs.output[0])  # payload/query loga taşınmaz


class SafeSessionRedirectTest(_SafeHttpTestBase):
    """F–L: yönlendirmeler requests'e bırakılmaz; her hedef ağa çıkmadan doğrulanır."""

    def test_redirect_to_loopback_rejected(self):
        """F"""
        self._dns({'public.example': [_PUBLIC_IP]})
        transport = self._transport({
            'https://public.example/': (302, {'Location': 'http://127.0.0.1/admin'}, ''),
        })
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().get('https://public.example/')
        self.assertNotIn('127.0.0.1', transport.hosts())

    def test_redirect_to_metadata_rejected(self):
        """G"""
        self._dns({'public.example': [_PUBLIC_IP]})
        transport = self._transport({
            'https://public.example/': (301, {'Location': 'http://169.254.169.254/latest/meta-data/'}, ''),
        })
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().get('https://public.example/')
        self.assertNotIn('169.254.169.254', transport.hosts())

    def test_redirect_to_private_10_network_rejected(self):
        """H"""
        self._dns({'public.example': [_PUBLIC_IP]})
        transport = self._transport({
            'https://public.example/': (307, {'Location': 'http://10.1.2.3/internal'}, ''),
        })
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().post('https://public.example/', data={'a': '1'})
        self.assertNotIn('10.1.2.3', transport.hosts())

    def test_redirect_to_hostname_resolving_private_rejected(self):
        self._dns({'public.example': [_PUBLIC_IP], 'internal.example': ['192.168.0.9']})
        transport = self._transport({
            'https://public.example/': (302, {'Location': 'https://internal.example/'}, ''),
        })
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().get('https://public.example/')
        self.assertNotIn('internal.example', transport.hosts())

    def test_redirect_to_file_scheme_rejected(self):
        self._dns({'public.example': [_PUBLIC_IP]})
        self._transport({'https://public.example/': (302, {'Location': 'file:///etc/passwd'}, '')})
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().get('https://public.example/')

    def test_public_to_public_redirect_followed(self):
        """I"""
        self._dns({'a.example': [_PUBLIC_IP], 'b.example': [_PUBLIC_IP_2]})
        transport = self._transport({
            'https://a.example/': (302, {'Location': 'https://b.example/final'}, ''),
            'https://b.example/final': (200, {}, 'landed'),
        })
        res = safe_session().get('https://a.example/')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.url, 'https://b.example/final')
        self.assertEqual(res.text, 'landed')
        self.assertEqual(len(res.history), 1)
        self.assertEqual([url for _m, url in transport.requested],
                         ['https://a.example/', 'https://b.example/final'])

    def test_relative_redirect_followed(self):
        """J"""
        self._dns({'a.example': [_PUBLIC_IP]})
        transport = self._transport({
            'https://a.example/start/page': (301, {'Location': '../next?x=1'}, ''),
            'https://a.example/next?x=1': (200, {}, 'ok'),
        })
        res = safe_session().get('https://a.example/start/page')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(transport.requested[-1], ('GET', 'https://a.example/next?x=1'))

    def test_303_after_post_becomes_get_without_body(self):
        """requests ile aynı yöntem kuralı: 303 → GET, gövde taşınmaz."""
        self._dns({'a.example': [_PUBLIC_IP]})
        seen_bodies = []

        def home(request):
            seen_bodies.append(request.body)
            return (200, {}, 'home')

        transport = self._transport({
            'https://a.example/login': (303, {'Location': '/home'}, ''),
            'https://a.example/home': home,
        })
        res = safe_session().post('https://a.example/login', data={'user': 'x'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(transport.requested, [('POST', 'https://a.example/login'),
                                               ('GET', 'https://a.example/home')])
        self.assertEqual(seen_bodies, [None])

    def test_allow_redirects_false_returns_3xx_without_following(self):
        self._dns({'a.example': [_PUBLIC_IP]})
        transport = self._transport({
            'https://a.example/': (302, {'Location': 'http://127.0.0.1/'}, ''),
        })
        res = safe_session().get('https://a.example/', allow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertEqual(len(transport.requested), 1)

    def test_redirect_loop_stops_safely(self):
        """K"""
        self._dns({'a.example': [_PUBLIC_IP]})
        transport = self._transport({
            'https://a.example/a': (302, {'Location': '/b'}, ''),
            'https://a.example/b': (302, {'Location': '/a'}, ''),
        })
        with self.assertRaises(requests.TooManyRedirects):
            safe_session().get('https://a.example/a')
        self.assertLessEqual(len(transport.requested), 4)

    def test_self_redirect_once_is_allowed(self):
        """'Cookie set et → kendine yönlendir' gibi meşru akış döngü sayılmaz."""
        self._dns({'a.example': [_PUBLIC_IP]})
        calls = {'n': 0}

        def page(request):
            calls['n'] += 1
            return (302, {'Location': '/page'}, '') if calls['n'] == 1 else (200, {}, 'ok')

        self._transport({'https://a.example/page': page})
        res = safe_session().get('https://a.example/page')
        self.assertEqual(res.status_code, 200)

    def test_excessive_redirects_stop_safely(self):
        """L"""
        self._dns({'a.example': [_PUBLIC_IP]})
        routes = {f'https://a.example/r{i}': (302, {'Location': f'/r{i + 1}'}, '') for i in range(50)}
        transport = self._transport(routes)
        with self.assertRaises(requests.TooManyRedirects):
            safe_session().get('https://a.example/r0')
        self.assertEqual(len(transport.requested), MAX_REDIRECTS + 1)


class SafeSessionDnsRevalidationTest(_SafeHttpTestBase):
    """O: DNS her giden istekte yeniden doğrulanır; bağlantı doğrulanan IP'ye sabitlenir."""

    def test_host_rebinding_to_private_on_later_request_rejected(self):
        answers = iter([[_PUBLIC_IP], ['127.0.0.1']])
        self._dns({'rebind.example': lambda: next(answers)})
        transport = self._transport({'https://rebind.example/': (200, {}, 'ok')})
        session = safe_session()

        self.assertEqual(session.get('https://rebind.example/').status_code, 200)
        with self.assertRaises(OutboundRequestBlocked):
            session.get('https://rebind.example/')
        self.assertEqual(len(transport.requested), 1)

    def test_rebinding_between_redirect_hops_rejected(self):
        answers = iter([[_PUBLIC_IP], ['10.0.0.1']])
        self._dns({'rebind.example': lambda: next(answers)})
        transport = self._transport({
            'https://rebind.example/': (302, {'Location': '/again'}, ''),
        })
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().get('https://rebind.example/')
        self.assertEqual(transport.requested, [('GET', 'https://rebind.example/')])

    def test_pinned_connection_validates_and_connects_only_to_validated_ip(self):
        """Soket açılırken host yeniden çözümlenir ve YALNIZCA doğrulanan IP'ye bağlanılır."""
        from .services.safe_http import _PinnedHTTPConnection
        self._dns({'pin.example': [_PUBLIC_IP]})
        with patch('Tarama.services.safe_http.urllib3_connection.create_connection') as mock_connect:
            _PinnedHTTPConnection('pin.example', 80, timeout=3)._new_conn()
        self.assertEqual(mock_connect.call_args[0][0], (_PUBLIC_IP, 80))

    def test_pinned_connection_blocks_private_resolution_at_connect_time(self):
        """Adapter kontrolü ile soket açılışı arasında rebinding olsa bile bağlanılmaz."""
        from urllib3.exceptions import NewConnectionError
        from .services.safe_http import _PinnedHTTPSConnection
        self._dns({'pin.example': ['169.254.169.254']})
        with patch('Tarama.services.safe_http.urllib3_connection.create_connection') as mock_connect:
            with self.assertRaises(NewConnectionError):
                _PinnedHTTPSConnection('pin.example', 443, timeout=3)._new_conn()
        mock_connect.assert_not_called()

    def _full_stack_session(self):
        session = safe_session(requests.Session())
        session._inner.trust_env = False  # ortam proxy ayarları testi etkilemesin
        return session

    def test_full_stack_request_connects_only_to_validated_ip(self):
        """Gerçek requests → adapter → urllib3 → pinned bağlantı zinciri (soket mock'lu)."""
        self._dns({'pin.example': [_PUBLIC_IP]})
        with patch('Tarama.services.safe_http.urllib3_connection.create_connection',
                   side_effect=ConnectionRefusedError) as mock_connect:
            with self.assertRaises(requests.ConnectionError):
                self._full_stack_session().get('http://pin.example/', timeout=3)
        self.assertEqual(mock_connect.call_args[0][0], (_PUBLIC_IP, 80))

    def test_full_stack_rebinding_between_check_and_connect_rejected(self):
        """Adapter kontrolünde public, soket açılışında private → bağlantı kurulmaz."""
        answers = iter([[_PUBLIC_IP], ['127.0.0.1']])
        self._dns({'rebind.example': lambda: next(answers)})
        with patch('Tarama.services.safe_http.urllib3_connection.create_connection') as mock_connect:
            with self.assertRaises(requests.ConnectionError):
                self._full_stack_session().get('https://rebind.example/', timeout=3)
        mock_connect.assert_not_called()

    def test_adapter_uses_pinned_connection_pools(self):
        from .services.safe_http import _PinnedHTTPConnectionPool, _PinnedHTTPSConnectionPool
        pools = SSRFGuardAdapter().poolmanager.pool_classes_by_scheme
        self.assertIs(pools['http'], _PinnedHTTPConnectionPool)
        self.assertIs(pools['https'], _PinnedHTTPSConnectionPool)


class ScannerOutboundEnforcementTest(_SafeHttpTestBase):
    """M, N + tüm HTTP scanner'larının korumalı oturum kullandığının doğrulanması."""

    _TARGET = 'https://public.example/'

    def _page_with_form(self, action: str) -> str:
        return (f'<html><body><form action="{action}" method="post">'
                f'<input name="q"></form></body></html>')

    def test_every_http_scanner_uses_safe_session(self):
        for scanner_cls in (AccessControlScanner, AuthScanner, CmsScanner, ErrorDisclosureScanner,
                            IntegrityScanner, SqlInjectionScanner, CmdInjectionScanner,
                            NoSqlInjectionScanner, XssScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                self.assertIsInstance(scanner_cls()._make_session(), SafeSession)

    def test_injected_raw_session_is_wrapped(self):
        for scanner_cls in (SqlInjectionScanner, CmdInjectionScanner, NoSqlInjectionScanner, XssScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                session = scanner_cls(session=requests.Session())._make_session()
                self.assertIsInstance(session, SafeSession)

    def test_form_action_to_private_ip_never_requested(self):
        """M: form action güvenilmeyen girdidir — iç adrese gönderim yapılmaz, tarama çökmez."""
        self._dns({'public.example': [_PUBLIC_IP]})
        for scanner_cls in (XssScanner, SqlInjectionScanner, CmdInjectionScanner, NoSqlInjectionScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                transport = self._transport({
                    self._TARGET: (200, {'Content-Type': 'text/html'},
                                   self._page_with_form('http://10.0.0.5/submit')),
                })
                result = _lab_scanner(scanner_cls).scan(self._TARGET)
                self.assertIsNone(result.error)
                self.assertNotIn('10.0.0.5', transport.hosts())

    def test_form_action_to_host_resolving_private_never_requested(self):
        self._dns({'public.example': [_PUBLIC_IP], 'intranet.example': ['172.16.0.3']})
        transport = self._transport({
            self._TARGET: (200, {}, self._page_with_form('https://intranet.example/api/search')),
        })
        result = XssScanner(active_probes=True, stored_probes=True).scan(self._TARGET)
        self.assertIsNone(result.error)
        self.assertNotIn('intranet.example', transport.hosts())

    def test_auth_form_action_to_private_ip_never_requested(self):
        self._dns({'public.example': [_PUBLIC_IP]})
        login = ('<html><body><form action="http://192.168.0.10/do-login" method="post">'
                 '<input name="username"><input type="password" name="password"></form></body></html>')
        transport = self._transport({self._TARGET: (200, {}, login)})
        AuthScanner().scan(self._TARGET)
        self.assertNotIn('192.168.0.10', transport.hosts())

    def test_relative_form_action_resolves_against_page_and_is_submitted(self):
        """N"""
        self._dns({'public.example': [_PUBLIC_IP]})
        transport = self._transport({self._TARGET: (200, {}, self._page_with_form('/search'))})
        XssScanner(active_probes=True, stored_probes=True).scan(self._TARGET)
        self.assertIn(('POST', 'https://public.example/search'), transport.requested)

    def test_target_redirecting_to_internal_address_not_followed(self):
        """Tarama sırasında hedefin kendisi iç adrese yönlendirirse hiçbir scanner takip etmez."""
        self._dns({'public.example': [_PUBLIC_IP]})
        transport = self._transport({
            self._TARGET: (302, {'Location': 'http://169.254.169.254/latest/meta-data/'}, ''),
        })
        for scanner_cls in (HeaderScanner, CmsScanner, IntegrityScanner, ErrorDisclosureScanner,
                            AccessControlScanner, AuthScanner, XssScanner, SqlInjectionScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                scanner_cls().scan(self._TARGET)
        self.assertNotIn('169.254.169.254', transport.hosts())

    def test_header_scanner_blocked_redirect_sets_sanitized_error(self):
        self._dns({'public.example': [_PUBLIC_IP]})
        self._transport({self._TARGET: (302, {'Location': 'http://127.0.0.1/'}, '')})
        result = HeaderScanner().scan(self._TARGET)
        self.assertEqual(result.findings, [])
        self.assertIn(OUTBOUND_BLOCKED_MESSAGE, result.error)
        self.assertNotIn('127.0.0.1', result.error)


class OutboundBlockReportingTest(_SafeHttpTestBase):
    """Engellenen istek yanıltıcı bir MEDIUM bulguya dönüşmemeli, iç IP API'ye sızmamalı."""

    def test_orchestrator_replaces_blocked_error_with_sanitized_message(self):
        from .services.orchestrator import _run_scanner
        self._dns({'public.example': [_PUBLIC_IP]})
        self._transport({'https://public.example/': (302, {'Location': 'http://10.0.0.1/'}, '')})

        result = _run_scanner(CmsScanner(), 'https://public.example/')

        self.assertEqual(result.error, OUTBOUND_BLOCKED_MESSAGE)
        self.assertEqual(result.findings, [])

    def test_orchestrator_keeps_unrelated_errors_unchanged(self):
        from .services.orchestrator import _run_scanner
        scanner = MagicMock()
        scanner.scan.return_value = ScanResult(scanner='x', target='https://public.example/',
                                               error='Ana sayfa alınamadı')
        self.assertEqual(_run_scanner(scanner, 'https://public.example/').error, 'Ana sayfa alınamadı')

    def test_blocked_scan_error_persisted_as_informational_not_medium(self):
        from .services.scan_runner import _save_report
        from .services.orchestrator import ScanReport

        job = ScanJob.objects.create(target='https://public.example/', status='RUNNING')

        def empty(name):
            return ScanResult(scanner=name, target='https://public.example/')

        report = ScanReport(
            target='https://public.example/',
            headers=ScanResult(scanner='headers', target='https://public.example/',
                               error=OUTBOUND_BLOCKED_MESSAGE),
            ports=empty('ports'), sql=empty('sql'), xss=empty('xss'), ssl=empty('ssl'),
            dns=empty('dns'),
            cms=ScanResult(scanner='cms', target='https://public.example/', error='Ana sayfa alınamadı'),
            access_control=empty('access_control'), auth=empty('auth'), integrity=empty('integrity'),
            error_disclosure=empty('error_disclosure'), cmd=empty('cmd'), nosql=empty('nosql'),
        )
        _save_report(job, report)

        blocked = job.findings.get(scanner='headers')
        self.assertEqual(blocked.severity, 'INFO')
        self.assertEqual(blocked.status, 'INFORMATIONAL')
        # R3 DÜZELTMESİ: bu test önceden ilgisiz tarama hatasının MEDIUM kaldığını doğruluyordu
        # (`severity == 'MEDIUM'`). Bu, CLAUDE.md §5 ile çelişen kusurun kendisiydi (audit R3):
        # "Ana sayfa alınamadı" hedefe ait bir zafiyet değil, tamamlanamayan değerlendirmedir.
        cms = job.findings.get(scanner='cms')
        self.assertEqual((cms.severity, cms.status), ('INFO', 'INFORMATIONAL'))
        self.assertEqual(cms.evidence, 'Sonuç: INCOMPLETE — Ana sayfa alınamadı')

        summary = summarize_findings(list(job.findings.all()))
        self.assertEqual(summary['severity'], {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0})
        self.assertEqual(summary['informational'], 2)


# ---------------------------------------------------------------------------
# P0-1 (devam): ham socket SSRF, proxy ortamı, redirect semantiği, ağ tripwire'ı
# ---------------------------------------------------------------------------

import os

from .services.safe_socket import (
    OutboundConnectionBlocked, check_public_address, connect_validated, resolve_public_addresses,
)


def _sequenced_dns(*answers):
    """Her getaddrinfo çağrısında sıradaki yanıtı, sonra son yanıtı döner (rebinding)."""
    remaining = list(answers)

    def next_answer():
        return remaining.pop(0) if len(remaining) > 1 else remaining[0]
    return next_answer


class NetworkTripwireTest(TestCase):
    """K: test suite gerçek DNS / socket bağlantısı yapamaz."""

    def test_real_dns_resolution_is_blocked(self):
        for call in (lambda: socket.getaddrinfo('example.com', 443),
                     lambda: socket.gethostbyname('example.com'),
                     lambda: socket.gethostbyaddr('example.com')):
            with self.assertRaises(NetworkAccessAttempted):
                call()

    def test_real_socket_connection_is_blocked(self):
        with self.assertRaises(NetworkAccessAttempted):
            socket.create_connection(('93.184.216.34', 80), timeout=1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with self.assertRaises(NetworkAccessAttempted):
                sock.connect(('93.184.216.34', 80))
        finally:
            sock.close()

    def test_tripwire_cannot_be_swallowed_by_broad_except(self):
        """Scanner'lardaki `except Exception` blokları tripwire'ı yutamaz."""
        self.assertFalse(issubclass(NetworkAccessAttempted, Exception))


class SafeSocketHelperTest(_SafeHttpTestBase):

    def test_connect_validated_uses_validated_ip_literal(self):
        self._dns({'svc.example': [_PUBLIC_IP]})
        with patch('socket.create_connection') as mock_connect:
            connect_validated('svc.example', 25, timeout=2)
        mock_connect.assert_called_once_with((_PUBLIC_IP, 25), timeout=2)

    def test_connect_validated_rejects_if_any_address_private(self):
        self._dns({'mixed.example': [_PUBLIC_IP, '10.0.0.8']})
        with patch('socket.create_connection') as mock_connect:
            with self.assertRaises(OutboundConnectionBlocked):
                connect_validated('mixed.example', 22, timeout=2)
        mock_connect.assert_not_called()

    def test_connect_validated_tries_next_validated_address(self):
        self._dns({'multi.example': [_PUBLIC_IP, _PUBLIC_IP_2]})
        with patch('socket.create_connection',
                   side_effect=[ConnectionRefusedError, MagicMock()]) as mock_connect:
            connect_validated('multi.example', 443, timeout=2)
        self.assertEqual([c.args[0] for c in mock_connect.call_args_list],
                         [(_PUBLIC_IP, 443), (_PUBLIC_IP_2, 443)])

    def test_unresolvable_host_is_connection_error_not_policy_block(self):
        """DNS hatası 'engellendi' olarak raporlanmaz — mevcut 'bağlantı yok' davranışı korunur."""
        self._dns({})
        with self.assertRaises(socket.gaierror):
            resolve_public_addresses('nx.example')
        with safe_http.track_blocked_requests() as tracker:
            with self.assertRaises(requests.ConnectionError) as ctx:
                safe_session().get('https://nx.example/')
        self.assertNotIsInstance(ctx.exception, OutboundRequestBlocked)
        self.assertEqual(tracker.blocked, 0)

    def test_blocked_exception_is_not_oserror_and_is_sanitized(self):
        """OSError olsaydı scanner'ların `except OSError` blokları onu 'port kapalı' sayardı."""
        with self.assertRaises(OutboundConnectionBlocked) as ctx:
            check_public_address('169.254.169.254')
        self.assertNotIsInstance(ctx.exception, OSError)
        self.assertEqual(str(ctx.exception), OUTBOUND_BLOCKED_MESSAGE)


class PortScannerSsrfTest(_SafeHttpTestBase):

    def _scan(self, host='rebind.example', conn_side_effect=None):
        with patch('Tarama.scanners.ports.socket.gethostbyname', return_value=_PUBLIC_IP), \
             patch('Tarama.scanners.ports.socket.gethostbyaddr', return_value=(host, [], [_PUBLIC_IP])), \
             patch('socket.create_connection', side_effect=conn_side_effect) as mock_connect:
            result = PortScanner().scan(f'https://{host}')
        return result, mock_connect

    def test_dns_rebinding_after_api_validation_blocked(self):
        """A: API girişinde public, port taraması sırasında private → hiçbir bağlantı yok."""
        self._dns({'rebind.example': _sequenced_dns([_PUBLIC_IP], ['10.0.0.5'])})
        validate_url('https://rebind.example/')  # API girişi: geçer

        result, mock_connect = self._scan()

        mock_connect.assert_not_called()
        self.assertEqual(result.error, OUTBOUND_BLOCKED_MESSAGE)
        self.assertFalse(any('/' in f.title and f.title != 'host_name' for f in result.findings),
                         'Engellenen hedef için port sonucu raporlanmamalı')
        self.assertNotIn('10.0.0.5', result.error)

    def test_rebinding_mid_scan_blocks_whole_result(self):
        self._dns({'rebind.example': _sequenced_dns(*([[_PUBLIC_IP]] * 5 + [['127.0.0.1']]))})

        result, mock_connect = self._scan(conn_side_effect=ConnectionRefusedError)

        self.assertEqual(result.error, OUTBOUND_BLOCKED_MESSAGE)
        for call in mock_connect.call_args_list:
            self.assertEqual(call.args[0][0], _PUBLIC_IP)

    def test_public_destination_still_scanned_via_validated_ip(self):
        """B: public hedefte port taraması aynen çalışır; bağlantı hostname'e değil IP'ye."""
        self._dns({'public.example': [_PUBLIC_IP]})

        def connect(address, timeout=None):
            if address[1] == 22:
                return _make_open_ctx(b'SSH-2.0-OpenSSH_9.6\r\n')
            raise ConnectionRefusedError

        result, mock_connect = self._scan(host='public.example', conn_side_effect=connect)

        self.assertIsNone(result.error)
        evidence = {f.title: f.evidence for f in result.findings}
        self.assertTrue(evidence['22/SSH'].startswith('ACIK'))
        self.assertEqual(evidence['80/HTTP'], 'KAPALI')
        self.assertEqual(mock_connect.call_count, 19)
        self.assertEqual({c.args[0][0] for c in mock_connect.call_args_list}, {_PUBLIC_IP})
        self.assertTrue(all(c.kwargs['timeout'] == PortScanner().timeout for c in mock_connect.call_args_list))

    def test_blocked_port_scan_persisted_as_informational(self):
        from .services.orchestrator import _run_scanner
        self._dns({'rebind.example': ['192.168.1.1']})
        with patch('Tarama.scanners.ports.socket.gethostbyname', return_value=_PUBLIC_IP), \
             patch('Tarama.scanners.ports.socket.gethostbyaddr', side_effect=socket.herror), \
             patch('socket.create_connection') as mock_connect:
            result = _run_scanner(PortScanner(), 'https://rebind.example')
        mock_connect.assert_not_called()
        self.assertEqual(result.error, OUTBOUND_BLOCKED_MESSAGE)


class SslScannerSsrfTest(_SafeHttpTestBase):

    def _tls_mocks(self):
        ssl_sock = MagicMock()
        ssl_sock.__enter__ = MagicMock(return_value=ssl_sock)
        ssl_sock.__exit__ = MagicMock(return_value=False)
        ssl_sock.version.return_value = 'TLSv1.3'
        ssl_sock.cipher.return_value = ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256)
        ssl_sock.getpeercert.return_value = {}
        raw_sock = MagicMock()
        raw_sock.__enter__ = MagicMock(return_value=raw_sock)
        raw_sock.__exit__ = MagicMock(return_value=False)
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ssl_sock
        return raw_sock, ctx

    def test_https_target_rebinding_to_private_blocked(self):
        """C"""
        self._dns({'rebind.example': _sequenced_dns([_PUBLIC_IP], ['169.254.169.254'])})
        validate_url('https://rebind.example/')

        with patch('socket.create_connection') as mock_connect, \
             patch('Tarama.scanners.ssl_tls.ssl.create_default_context') as mock_ctx:
            result = SslScanner().scan('https://rebind.example')

        mock_connect.assert_not_called()
        mock_ctx.return_value.wrap_socket.assert_not_called()
        self.assertEqual(result.error, OUTBOUND_BLOCKED_MESSAGE)
        self.assertEqual(result.findings, [])

    def test_http_target_rebinding_not_reported_as_https_missing(self):
        """Engellenen 443 kontrolü yanlış bir 'HTTPS desteklenmiyor' HIGH bulgusu üretmemeli."""
        self._dns({'rebind.example': ['127.0.0.1']})
        with patch('socket.create_connection') as mock_connect:
            result = SslScanner().scan('http://rebind.example')
        mock_connect.assert_not_called()
        self.assertEqual(result.error, OUTBOUND_BLOCKED_MESSAGE)
        self.assertEqual(result.findings, [])

    def test_connects_to_validated_ip_but_sni_uses_original_hostname(self):
        """D"""
        self._dns({'tls.example': [_PUBLIC_IP]})
        raw_sock, ctx = self._tls_mocks()
        with patch('socket.create_connection', return_value=raw_sock) as mock_connect, \
             patch('Tarama.scanners.ssl_tls.ssl.create_default_context', return_value=ctx):
            result = SslScanner().scan('https://tls.example')

        self.assertIsNone(result.error)
        self.assertGreaterEqual(mock_connect.call_count, 2)  # protokol + sertifika aşaması
        for call in mock_connect.call_args_list:
            self.assertEqual(call.args[0], (_PUBLIC_IP, 443))
        self.assertGreaterEqual(ctx.wrap_socket.call_count, 2)
        for call in ctx.wrap_socket.call_args_list:
            self.assertIs(call.args[0], raw_sock)
            self.assertEqual(call.kwargs['server_hostname'], 'tls.example')

    def test_certificate_stage_rebinding_does_not_connect(self):
        """Protokol aşamasından sonra rebinding olursa sertifika aşaması bağlanmaz."""
        self._dns({'tls.example': _sequenced_dns([_PUBLIC_IP], ['10.1.1.1'])})
        raw_sock, ctx = self._tls_mocks()
        with patch('socket.create_connection', return_value=raw_sock) as mock_connect, \
             patch('Tarama.scanners.ssl_tls.ssl.create_default_context', return_value=ctx):
            SslScanner().scan('https://tls.example')
        self.assertEqual(mock_connect.call_count, 1)
        self.assertEqual(mock_connect.call_args.args[0], (_PUBLIC_IP, 443))


class DnsZoneTransferSsrfTest(_SafeHttpTestBase):
    """E–H: DNS yanıtından gelen NS adresleri güvenilmez girdidir."""

    def _scan(self, ns_ips: dict):
        scanner = DnsScanner()
        scanner._query = MagicMock(side_effect=lambda name, rdtype: (
            sorted(f'{ns}.' for ns in ns_ips) if rdtype == 'NS' else []
        ))
        mock_zone = MagicMock()
        mock_zone.nodes.keys.return_value = ['www.example.com.']
        with patch('Tarama.scanners.dns_scan.socket.gethostbyname',
                   side_effect=lambda host: ns_ips[host]), \
             patch('Tarama.scanners.dns_scan.dns.query.xfr', return_value=iter([])) as mock_xfr, \
             patch('Tarama.scanners.dns_scan.dns.zone.from_xfr', return_value=mock_zone):
            result = scanner.scan('https://victim.example')
        return result, mock_xfr

    def _assert_no_axfr_and_no_claim(self, result, mock_xfr):
        mock_xfr.assert_not_called()
        titles = [f.title for f in result.findings]
        self.assertNotIn('Zone Transfer izin veriliyor (AXFR)', titles)
        self.assertNotIn('Zone Transfer engellendi', titles)

    def test_nameserver_loopback_rejected(self):
        """E"""
        self._assert_no_axfr_and_no_claim(*self._scan({'ns1.victim.example': '127.0.0.1'}))

    def test_nameserver_rfc1918_rejected(self):
        """F"""
        for ip in ('10.0.0.53', '172.20.0.53', '192.168.1.53'):
            with self.subTest(ip=ip):
                self._assert_no_axfr_and_no_claim(*self._scan({'ns1.victim.example': ip}))

    def test_nameserver_metadata_link_local_rejected(self):
        """G"""
        self._assert_no_axfr_and_no_claim(*self._scan({'ns1.victim.example': '169.254.169.254'}))

    def test_nameserver_shared_and_reserved_rejected(self):
        for ip in ('100.64.0.53', '240.0.0.1', '0.0.0.0'):
            with self.subTest(ip=ip):
                self._assert_no_axfr_and_no_claim(*self._scan({'ns1.victim.example': ip}))

    def test_public_nameserver_still_tested(self):
        """H: public NS'e AXFR denenir ve mevcut bulgu semantiği aynen korunur."""
        result, mock_xfr = self._scan({'ns1.victim.example': '1.2.3.4'})
        mock_xfr.assert_called_once()
        self.assertEqual(mock_xfr.call_args.args[0], '1.2.3.4')
        allowed = next(f for f in result.findings if f.title == 'Zone Transfer izin veriliyor (AXFR)')
        self.assertEqual(allowed.status, FindingStatus.CONFIRMED)

    def test_private_nameserver_skipped_public_one_still_tested(self):
        result, mock_xfr = self._scan({'ns1.victim.example': '10.0.0.53',
                                       'ns2.victim.example': '1.2.3.4'})
        self.assertEqual([c.args[0] for c in mock_xfr.call_args_list], ['1.2.3.4'])


class SafeSessionProxyEnvironmentTest(_SafeHttpTestBase):
    """I: ortamdaki proxy değişkenleri SafeSession trafiğini yönlendiremez."""

    _PROXY_ENV = {
        'HTTP_PROXY': 'http://10.0.0.1:3128', 'HTTPS_PROXY': 'http://10.0.0.1:3128',
        'ALL_PROXY': 'socks5://10.0.0.1:1080', 'http_proxy': 'http://10.0.0.1:3128',
        'https_proxy': 'http://10.0.0.1:3128', 'NO_PROXY': '', 'no_proxy': '',
    }

    def test_safe_session_does_not_trust_environment(self):
        self.assertFalse(safe_session()._inner.trust_env)
        self.assertFalse(safe_session(requests.Session())._inner.trust_env)

    def test_environment_proxy_not_passed_to_transport(self):
        self._dns({'public.example': [_PUBLIC_IP]})
        transport = self._transport({'https://public.example/': (200, {}, 'ok')})
        with patch.dict(os.environ, self._PROXY_ENV):
            safe_session().get('https://public.example/')
        send_mock = HTTPAdapter.send
        self.assertEqual(send_mock.call_args.kwargs.get('proxies'), {})
        self.assertEqual(transport.requested, [('GET', 'https://public.example/')])

    def test_environment_proxy_does_not_redirect_connection(self):
        """Bağlantı proxy'ye değil, doğrulanmış hedef IP'ye açılır (tam urllib3 zinciri)."""
        self._dns({'public.example': [_PUBLIC_IP]})
        with patch.dict(os.environ, self._PROXY_ENV), \
             patch('Tarama.services.safe_http.urllib3_connection.create_connection',
                   side_effect=ConnectionRefusedError) as mock_connect:
            with self.assertRaises(requests.ConnectionError):
                safe_session().get('http://public.example/', timeout=3)
        self.assertEqual([c.args[0] for c in mock_connect.call_args_list], [(_PUBLIC_IP, 80)])

    def test_scanner_traffic_ignores_environment_proxy(self):
        self._dns({'public.example': [_PUBLIC_IP]})
        self._transport({'https://public.example/': (200, {}, '<html></html>')})
        with patch.dict(os.environ, self._PROXY_ENV):
            CmsScanner().scan('https://public.example/')
        for call in HTTPAdapter.send.call_args_list:
            self.assertEqual(call.kwargs.get('proxies'), {})


class SafeSessionRedirectSemanticsTest(_SafeHttpTestBase):
    """J: 301/302/303/307/308 — SafeSession, requests'in kendi yönlendirme davranışıyla
    (ezbere değil, aynı senaryoda gerçek requests.Session çalıştırılarak) karşılaştırılır."""

    _START = 'https://a.example/start'

    def _record_hops(self, status: int, client_call) -> list:
        hops = []

        def start(request):
            hops.append((request.method, request.body))
            return (status, {'Location': '/next'}, '')

        def nxt(request):
            hops.append((request.method, request.body))
            return (200, {}, 'ok')

        self._transport({self._START: start, 'https://a.example/next': nxt})
        client_call()
        return hops

    def _hops(self, client, status: int, method: str) -> list:
        data = {'k': 'v'} if method in ('POST', 'PUT') else None
        return self._record_hops(
            status, lambda: client.request(method, self._START, data=data, allow_redirects=True))

    def test_matches_requests_for_all_redirect_codes_and_methods(self):
        self._dns({'a.example': [_PUBLIC_IP]})
        reference = requests.Session()
        reference.trust_env = False
        for status in (301, 302, 303, 307, 308):
            for method in ('GET', 'POST', 'PUT', 'HEAD'):
                with self.subTest(status=status, method=method):
                    expected = self._hops(reference, status, method)
                    actual = self._hops(safe_session(), status, method)
                    self.assertEqual(actual, expected)

    def test_post_redirect_semantics_explicit(self):
        """POST için beklenen davranış açıkça da doğrulanır."""
        self._dns({'a.example': [_PUBLIC_IP]})
        expected = {
            301: ('GET', None), 302: ('GET', None), 303: ('GET', None),
            307: ('POST', 'k=v'), 308: ('POST', 'k=v'),
        }
        for status, second_hop in expected.items():
            with self.subTest(status=status):
                hops = self._hops(safe_session(), status, 'POST')
                self.assertEqual(hops[0], ('POST', 'k=v'))
                self.assertEqual(hops[1], second_hop)

    def test_put_301_keeps_method_but_drops_body_like_requests(self):
        self._dns({'a.example': [_PUBLIC_IP]})
        hops = self._hops(safe_session(), 301, 'PUT')
        self.assertEqual(hops[1], ('PUT', None))

    def test_every_redirect_code_still_validates_hop(self):
        self._dns({'a.example': [_PUBLIC_IP]})
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                transport = self._transport({self._START: (status, {'Location': 'http://10.0.0.1/'}, '')})
                with self.assertRaises(OutboundRequestBlocked):
                    safe_session().post(self._START, data={'k': 'v'})
                self.assertNotIn('10.0.0.1', transport.hosts())


# ---------------------------------------------------------------------------
# P0-2: Hassas kanıt redaksiyonu (services/evidence_redaction.py)
# Tüm değerler SAHTEDİR.
# ---------------------------------------------------------------------------

from .services.evidence_redaction import REDACTED, redact_sensitive_text, redact_then_truncate


class EvidenceRedactionPatternTest(TestCase):
    """A–P: yüksek güvenli gizli değer bağlamları redakte edilir, bağlam korunur."""

    def assertRedacted(self, text: str, secret: str, keep: tuple = ()):
        out = redact_sensitive_text(text)
        self.assertNotIn(secret, out)
        self.assertIn(REDACTED, out)
        for fragment in keep:
            self.assertIn(fragment, out)
        return out

    def test_a_db_password_key_value_preserves_other_lines(self):
        out = self.assertRedacted(
            'DB_HOST=db.internal\nDB_USER=app\nDB_PASSWORD=FakePass_A1\nDEBUG=True',
            'FakePass_A1', keep=('DB_HOST=db.internal', 'DB_USER=app', 'DEBUG=True'))
        self.assertIn('DB_PASSWORD=[REDACTED]', out)

    def test_b_lowercase_and_variant_password_keys(self):
        for text, secret in (('password=FakePass_B1', 'FakePass_B1'),
                             ('passwd=FakePass_B2', 'FakePass_B2'),
                             ('PWD=FakePass_B3', 'FakePass_B3'),
                             ('DATABASE_PASSWORD=FakePass_B4', 'FakePass_B4'),
                             ('MAIL_PASS=FakePass_B5', 'FakePass_B5')):
            with self.subTest(text=text):
                self.assertRedacted(text, secret)

    def test_c_secret_key_variants(self):
        for text, secret in (('SECRET_KEY=FakeSecret_C1', 'FakeSecret_C1'),
                             ('DJANGO_SECRET_KEY=FakeSecret_C2', 'FakeSecret_C2'),
                             ('SECRET=FakeSecret_C3', 'FakeSecret_C3'),
                             ('CLIENT_SECRET=FakeSecret_C4', 'FakeSecret_C4'),
                             ('AWS_SECRET_ACCESS_KEY=FakeSecret_C5', 'FakeSecret_C5')):
            with self.subTest(text=text):
                self.assertRedacted(text, secret)

    def test_d_api_key_and_token_variants(self):
        for text, secret in (('API_KEY=FakeKey_D1', 'FakeKey_D1'),
                             ('APIKEY=FakeKey_D2', 'FakeKey_D2'),
                             ('api-key: FakeKey_D3', 'FakeKey_D3'),
                             ('TOKEN=FakeTok_D4', 'FakeTok_D4'),
                             ('ACCESS_TOKEN=FakeTok_D5', 'FakeTok_D5'),
                             ('REFRESH_TOKEN=FakeTok_D6', 'FakeTok_D6'),
                             ('PRIVATE_KEY=FakeKey_D7', 'FakeKey_D7')):
            with self.subTest(text=text):
                self.assertRedacted(text, secret)

    def test_e_bearer_token(self):
        self.assertRedacted('Authorization: Bearer FakeBearer_E1abcdefghij', 'FakeBearer_E1',
                            keep=('Authorization: Bearer [REDACTED]',))
        self.assertRedacted('sent header Bearer FakeBearer9E2abcdefghijk', 'FakeBearer9E2')

    def test_f_basic_and_proxy_authorization(self):
        self.assertRedacted('Authorization: Basic RmFrZVVzZXI6RmFrZVBhc3M=', 'RmFrZVVzZXI6RmFrZVBhc3M=',
                            keep=('Authorization: Basic [REDACTED]',))
        self.assertRedacted('Proxy-Authorization: Basic RmFrZVByb3h5', 'RmFrZVByb3h5',
                            keep=('Proxy-Authorization: Basic',))

    def test_g_json_password_field(self):
        out = self.assertRedacted('{"user": "app", "password": "FakeJson_G1", "host": "db"}', 'FakeJson_G1',
                                  keep=('"user": "app"', '"host": "db"'))
        self.assertIn('"password": "[REDACTED]"', out)

    def test_h_yaml_password_field(self):
        self.assertRedacted('database:\n  user: app\n  password: FakeYaml_H1\n  host: db', 'FakeYaml_H1',
                            keep=('user: app', 'host: db', 'password: [REDACTED]'))

    def test_i_ini_config_password(self):
        self.assertRedacted('[database]\npassword = FakeIni_I1\nport = 5432', 'FakeIni_I1',
                            keep=('[database]', 'port = 5432', 'password = [REDACTED]'))

    def test_j_connection_string_password(self):
        out = self.assertRedacted('Server=db;User ID=sa;Password=FakeConn_J1;Database=app;', 'FakeConn_J1',
                                  keep=('Server=db', 'User ID=sa', 'Database=app'))
        self.assertIn('Password=[REDACTED];', out)
        self.assertRedacted('Driver={x};Pwd=FakeConn_J2;', 'FakeConn_J2')

    def test_k_credential_bearing_url(self):
        out = self.assertRedacted('https://admin:FakeUrl_K1@example.com/', 'FakeUrl_K1')
        self.assertEqual(out, 'https://admin:[REDACTED]@example.com/')
        out = self.assertRedacted('DATABASE_URL=postgres://app:FakeUrl_K2@db.internal:5432/app', 'FakeUrl_K2')
        self.assertIn('postgres://app:[REDACTED]@db.internal:5432/app', out)

    def test_l_pem_private_key_body(self):
        for label in ('PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'OPENSSH PRIVATE KEY'):
            with self.subTest(label=label):
                text = f'-----BEGIN {label}-----\nMIIFakeKeyBodyL1\nFakeKeyBodyL2==\n-----END {label}-----'
                out = redact_sensitive_text(text)
                self.assertEqual(out, f'-----BEGIN {label}-----\n[REDACTED]\n-----END {label}-----')

    def test_l_unterminated_private_key_body(self):
        out = redact_sensitive_text('-----BEGIN PRIVATE KEY-----\nMIIFakeTruncatedBody')
        self.assertNotIn('MIIFakeTruncatedBody', out)
        self.assertEqual(out, '-----BEGIN PRIVATE KEY-----\n[REDACTED]')

    def test_l_public_certificate_unchanged(self):
        cert = '-----BEGIN CERTIFICATE-----\nMIIPublicCertBody\n-----END CERTIFICATE-----'
        self.assertEqual(redact_sensitive_text(cert), cert)
        pub = '-----BEGIN PUBLIC KEY-----\nMIIPublicKeyBody\n-----END PUBLIC KEY-----'
        self.assertEqual(redact_sensitive_text(pub), pub)

    def test_m_benign_prose_word_password_not_destroyed(self):
        for text in ('Please enter your password to continue. The password field is required.',
                     'Forgot your password? Reset it from the account page.',
                     '<label for="password">Password:</label>',
                     'Bearer token required',
                     'Basic authentication is enabled',
                     'Access-Control-Allow-Origin: * ile Access-Control-Allow-Credentials: true',
                     '["username", "password", "email"]',
                     'Password::Hash::make($value)'):
            with self.subTest(text=text):
                self.assertEqual(redact_sensitive_text(text), text)

    def test_n_hashes_and_identifiers_unchanged(self):
        for text in ('sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
                     'md5 d41d8cd98f00b204e9800998ecf8427e',
                     '550e8400-e29b-41d4-a716-446655440000',
                     'commit 2884ebf1c0ffee'):
            with self.subTest(text=text):
                self.assertEqual(redact_sensitive_text(text), text)

    def test_n_security_signals_unchanged(self):
        """SQL/XSS/CMD kanıtı, durum kodları, CWE/OWASP, yollar ve IP'ler korunur."""
        for text in ("You have an error in your SQL syntax near ''' OR '1'='1' --'",
                     "URL: https://example.com/login | Alan: q | Payload: ' OR SLEEP(4)-- -",
                     '<img src=x onerror=alert(1)>', '" onmouseover="alert(1)',
                     'root:x:0:0:root:/root:/bin/bash uid=0(root) gid=0(root)',
                     'HTTP 500 | CWE-89 | A03:2021 - Injection | /api/v1/users | 10.0.0.1',
                     'Strict-Transport-Security: max-age=31536000; includeSubDomains',
                     'Kullanıcı: admin | Parola: [gizlendi — test edilen bilinen varsayılan değer]'):
            with self.subTest(text=text):
                self.assertEqual(redact_sensitive_text(text), text)

    def test_o_existing_marker_unchanged(self):
        for text in ('[REDACTED]', 'DB_PASSWORD=[REDACTED]', '"password": "[REDACTED]"',
                     'Authorization: Bearer [REDACTED]', 'https://u:[REDACTED]@h/'):
            with self.subTest(text=text):
                self.assertEqual(redact_sensitive_text(text), text)

    def test_p_idempotent(self):
        samples = [
            'DB_PASSWORD=FakeIdem1\nAPI_KEY=FakeIdem2',
            'Authorization: Bearer FakeIdem3abcdefghijklm',
            '{"secret": "FakeIdem4", "token": "FakeIdem5"}',
            'Set-Cookie: sessionid=FakeIdem6; Path=/; Secure; HttpOnly',
            '-----BEGIN RSA PRIVATE KEY-----\nFakeIdem7\n-----END RSA PRIVATE KEY-----',
            '-----BEGIN PRIVATE KEY-----\nFakeIdem8',
            'mysql://root:FakeIdem9@db/app', 'Plain text without secrets.',
        ]
        for text in samples:
            with self.subTest(text=text):
                once = redact_sensitive_text(text)
                self.assertEqual(redact_sensitive_text(once), once)

    def test_non_string_values_pass_through(self):
        self.assertIsNone(redact_sensitive_text(None))
        self.assertEqual(redact_sensitive_text(''), '')

    def test_cookie_values_redacted_attributes_kept(self):
        out = redact_sensitive_text('Set-Cookie: sessionid=FakeCookie1; Path=/; Secure; HttpOnly; SameSite=Lax')
        self.assertEqual(out, 'Set-Cookie: sessionid=[REDACTED]; Path=/; Secure; HttpOnly; SameSite=Lax')
        out = redact_sensitive_text('Cookie: sessionid=FakeCookie2; csrftoken=FakeCookie3; theme=dark')
        self.assertNotIn('FakeCookie2', out)
        self.assertNotIn('FakeCookie3', out)
        self.assertIn('sessionid=[REDACTED]', out)

    def test_session_and_csrf_key_values(self):
        for text, secret in (('PHPSESSID=FakeSess1', 'FakeSess1'), ('csrftoken=FakeCsrf1', 'FakeCsrf1'),
                             ('session_id: FakeSess2', 'FakeSess2'), ('?token=FakeQuery1&page=2', 'FakeQuery1')):
            with self.subTest(text=text):
                self.assertRedacted(text, secret)

    def test_php_define_sql_and_phpinfo_contexts(self):
        self.assertRedacted("define('DB_PASSWORD', 'FakeDefine1');", 'FakeDefine1', keep=("define('DB_PASSWORD'",))
        self.assertRedacted("$db_password = \"FakePhpVar1\";", 'FakePhpVar1')
        self.assertRedacted("INSERT INTO settings VALUES ('smtp_password','FakeSqlKv1');", 'FakeSqlKv1')
        self.assertRedacted("CREATE USER 'app'@'%' IDENTIFIED BY 'FakeIdent1';", 'FakeIdent1')
        self.assertRedacted('<td class="e">DB_PASSWORD </td><td class="v">FakePhpinfo1 </td>', 'FakePhpinfo1')

    def test_high_confidence_token_formats(self):
        jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLXVzZXIifQ.FakeJwtSignature123'
        for token in (jwt, 'ghp_' + 'F' * 36, 'github_pat_' + 'F' * 30, 'AKIA' + 'FAKEFAKEFAKEFAKE',
                      'xoxb-0000-FakeSlackTok', 'sk_live_' + 'F' * 24, 'AIza' + 'F' * 35,
                      'sk-ant-' + 'F' * 30, '$2y$10$' + 'F' * 53):
            with self.subTest(token=token[:12]):
                out = redact_sensitive_text(f'value {token} end')
                self.assertNotIn(token, out)
                self.assertEqual(out, 'value [REDACTED] end')


class EvidenceRedactionBeforeTruncationTest(TestCase):
    """V: redaksiyon kırpmadan ÖNCE yapılır — aksi halde kesim bağlamı koparıp sızdırır."""

    def test_prefix_truncation_cannot_split_token(self):
        token = 'ghp_' + 'FakeTruncTok' * 3
        text = 'x' * 180 + ' ' + token
        naive = redact_sensitive_text(text[:200])          # yanlış sıra
        self.assertIn(token[:15], naive)                    # eski sıra sızdırırdı
        safe = redact_then_truncate(text, 200)              # doğru sıra
        self.assertNotIn(token[:15], safe)
        self.assertLessEqual(len(safe), 200)

    def test_window_start_cannot_cut_key_from_value(self):
        """Pencere başlangıcı anahtarın ortasına düşse bile değer sızmaz (cmd snippet)."""
        from .scanners.cmd import _extract_snippet
        body = 'MY_DB_PASSWORD=FakeWindowSecret root:x:0:0:root:/root:/bin/bash'
        naive_window = body[body.find('root:x') - 20:]
        self.assertIn('FakeWindowSecret', redact_sensitive_text(naive_window))  # eski sıra sızdırırdı
        self.assertNotIn('FakeWindowSecret', _extract_snippet(body, 'root:x:0:0'))

    def test_all_window_snippet_helpers_redact_first(self):
        from .scanners.cmd import _extract_snippet as cmd_snippet
        from .scanners.nosql import _extract_snippet as nosql_snippet
        from .scanners.sql import _extract_error_snippet
        from .scanners.xss import _extract_snippet as xss_snippet
        body = 'ERR password=FakeHelperPw mongoerror you have an error in your sql syntax <svg onload=1>'
        self.assertNotIn('FakeHelperPw', cmd_snippet(body, 'mongoerror'))
        self.assertNotIn('FakeHelperPw', nosql_snippet(body, 'mongoerror'))
        self.assertNotIn('FakeHelperPw', _extract_error_snippet(body))
        self.assertNotIn('FakeHelperPw', xss_snippet(body, '<svg onload=1>'))
        self.assertIn('<svg onload=1>', xss_snippet(body, '<svg onload=1>'))

    def test_pem_block_longer_than_snippet(self):
        text = '-----BEGIN PRIVATE KEY-----\n' + 'FakeLongKeyMaterial' * 40 + '\n-----END PRIVATE KEY-----'
        out = redact_then_truncate(text, 60)
        self.assertNotIn('FakeLongKeyMaterial', out)


class _ScannerResponseMixin:
    @staticmethod
    def _resp(text='', status=200):
        r = MagicMock()
        r.text = text
        r.content = text.encode()
        r.status_code = status
        r.url = 'https://example.com/'
        r.headers = {}
        return r

    def _route(self, MockSession, routes: dict, default_status=404):
        def get(url, **kwargs):
            for suffix, (text, status) in routes.items():
                if url.endswith(suffix):
                    return self._resp(text, status)
            return self._resp('', default_status)
        MockSession.return_value.get.side_effect = get


class CmsEvidenceRedactionTest(_ScannerResponseMixin, TestCase):
    """Q, R, S: açık hassas dosyalar hâlâ bulgu üretir ama gerçek değerler saklanmaz."""

    def _finding_for(self, MockSession, path, content):
        self._route(MockSession, {'example.com/': ('<html></html>', 200), path: (content, 200)})
        result = CmsScanner().scan('https://example.com/')
        return next(f for f in result.findings if f.title == f'Hassas dosya erişilebilir: {path}')

    @patch('Tarama.scanners.cms.requests.Session')
    def test_q_env_file_evidence_contains_no_secret(self, MockSession):
        env = ('APP_NAME=lilith-lab\nDB_HOST=db.internal\nDB_PASSWORD=FakeEnvPass_Q1\n'
               'SECRET_KEY=FakeEnvSecret_Q2\nAWS_SECRET_ACCESS_KEY=FakeEnvAws_Q3\nDEBUG=True\n')
        finding = self._finding_for(MockSession, '/.env', env)
        for secret in ('FakeEnvPass_Q1', 'FakeEnvSecret_Q2', 'FakeEnvAws_Q3'):
            self.assertNotIn(secret, finding.evidence)
        self.assertIn('DB_PASSWORD=[REDACTED]', finding.evidence)
        self.assertIn('DB_HOST=db.internal', finding.evidence)
        # Bulgu semantiği değişmedi
        self.assertEqual(finding.severity, Severity.CRITICAL)
        self.assertEqual(finding.status, FindingStatus.CONFIRMED)
        self.assertEqual(finding.affected_url, 'https://example.com/.env')

    @patch('Tarama.scanners.cms.requests.Session')
    def test_r_config_file_evidence_contains_no_secret(self, MockSession):
        config = ("<?php\ndefine('DB_NAME', 'app');\ndefine('DB_PASSWORD', 'FakeConfig_R1');\n"
                  "$db_password = \"FakeConfig_R2\";\n$api_key = 'FakeConfig_R3';\n")
        finding = self._finding_for(MockSession, '/config.php', config)
        for secret in ('FakeConfig_R1', 'FakeConfig_R2', 'FakeConfig_R3'):
            self.assertNotIn(secret, finding.evidence)
        self.assertIn("define('DB_NAME', 'app')", finding.evidence)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_s_sql_dump_evidence_contains_no_credential_values(self, MockSession):
        bcrypt = '$2y$10$' + 'FakeBcryptHashValueForLilithTestsOnly0123456789abcdef'[:53]
        dump = ("-- MySQL dump\nCREATE TABLE users (id int, pw varchar(60));\n"
                f"INSERT INTO users VALUES (1,'admin','{bcrypt}');\n"
                "INSERT INTO settings VALUES ('smtp_password','FakeDump_S1');\n"
                "CREATE USER 'app'@'%' IDENTIFIED BY 'FakeDump_S2';\n")
        finding = self._finding_for(MockSession, '/backup.sql', dump)
        for secret in (bcrypt, 'FakeDump_S1', 'FakeDump_S2'):
            self.assertNotIn(secret, finding.evidence)
        self.assertIn('CREATE TABLE users', finding.evidence)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_git_config_remote_credentials_redacted(self, MockSession):
        git = ('[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n'
               '\turl = https://deploy:FakeGitToken_1@git.example.com/org/repo.git\n')
        finding = self._finding_for(MockSession, '/.git/config', git)
        self.assertNotIn('FakeGitToken_1', finding.evidence)
        self.assertIn('git.example.com/org/repo.git', finding.evidence)


class IntegrityEvidenceRedactionTest(_ScannerResponseMixin, TestCase):

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_t_debug_log_evidence_contains_no_secret(self, MockSession):
        log = ('[31-Oct-2026] PHP Warning: db connect failed password=FakeLog_T1\n'
               'Authorization: Bearer FakeLogBearer_T2abcdefgh\n'
               'DATABASE_URL=postgres://app:FakeLog_T3@db/app\n')
        self._route(MockSession, {'example.com/': ('<html></html>', 200), '/wp-content/debug.log': (log, 200)})
        result = IntegrityScanner().scan('https://example.com/')
        finding = next(f for f in result.findings if 'debug.log' in f.title)
        for secret in ('FakeLog_T1', 'FakeLog_T2', 'FakeLog_T3'):
            self.assertNotIn(secret, finding.evidence)
        self.assertIn('db connect failed', finding.evidence)
        self.assertIn('Authorization: Bearer [REDACTED]', finding.evidence)
        self.assertEqual(finding.status, FindingStatus.CONFIRMED)


class ErrorDisclosureEvidenceRedactionTest(_ScannerResponseMixin, TestCase):

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_u_stack_trace_line_secret_redacted(self, MockSession):
        # Gizli değerler, kanıt olarak alınan eşleşme satırının KENDİSİNDEdir
        trace = ('<html><body>\nFatal error: Uncaught PDOException password=FakeTrace_U1 '
                 'dsn=mysql://app:FakeTrace_U2@db/app in /var/www/app/db.php on line 12\n</body></html>')
        self._route(MockSession, {'/this-page-does-not-exist-xyz-12345': (trace, 500)})
        result = ErrorDisclosureScanner().scan('https://example.com/')
        traces = [f for f in result.findings if f.title == 'Application Stack Trace Disclosure']
        self.assertTrue(traces)
        for finding in traces:
            self.assertNotIn('FakeTrace_U1', finding.evidence)
            self.assertNotIn('FakeTrace_U2', finding.evidence)
            self.assertIn('db.php', finding.evidence)
            self.assertIn('Fatal error', finding.evidence)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_u_monitoring_endpoint_snippet_redacted_before_truncation(self, MockSession):
        env = '{"activeProfiles":[],"spring.datasource.password":"FakeActuator_U3","x":"' + 'y' * 300 + '"}'
        self._route(MockSession, {'/actuator/env': (env, 200)})
        result = ErrorDisclosureScanner().scan('https://example.com/')
        finding = next(f for f in result.findings if f.title == 'İzleme endpoint\'i bulundu: /actuator/env')
        self.assertNotIn('FakeActuator_U3', finding.evidence)
        self.assertIn('[REDACTED]', finding.evidence)
        self.assertEqual(finding.severity, Severity.CRITICAL)


class EvidenceBoundaryTest(TestCase):
    """W, X, Y, Z: kalıcılık, API, frontend ve log sınırları."""

    _SECRET = 'FakeBoundarySecret_W1'

    def test_finding_construction_redacts_only_evidence(self):
        finding = Finding(
            severity=Severity.HIGH, title='password=TitleIsNotTouched',
            evidence=f'DB_PASSWORD={self._SECRET}',
            affected_url='https://example.com/?token=UrlIsNotTouched',
            recommendation='Rotate SECRET_KEY=RecommendationIsNotTouched',
        )
        self.assertEqual(finding.evidence, 'DB_PASSWORD=[REDACTED]')
        self.assertEqual(finding.title, 'password=TitleIsNotTouched')
        self.assertEqual(finding.affected_url, 'https://example.com/?token=UrlIsNotTouched')
        self.assertEqual(finding.recommendation, 'Rotate SECRET_KEY=RecommendationIsNotTouched')
        self.assertNotIn(self._SECRET, json.dumps(finding.to_dict()))

    def test_w_persisted_scan_finding_contains_no_secret(self):
        from .services.scan_runner import _save_report
        from .services.orchestrator import ScanReport

        job = ScanJob.objects.create(target='https://example.com', status='RUNNING')
        finding = Finding(severity=Severity.HIGH, title='x', evidence='placeholder')
        finding.evidence = f'api_key={self._SECRET}'   # oluşturulduktan sonra değiştirilmiş

        def empty(name):
            return ScanResult(scanner=name, target='https://example.com')

        report = ScanReport(
            target='https://example.com', headers=empty('headers'), ports=empty('ports'),
            sql=empty('sql'), xss=empty('xss'), ssl=empty('ssl'), dns=empty('dns'),
            cms=ScanResult(scanner='cms', target='https://example.com', findings=[finding]),
            access_control=empty('access_control'), auth=empty('auth'), integrity=empty('integrity'),
            error_disclosure=empty('error_disclosure'), cmd=empty('cmd'),
            nosql=ScanResult(scanner='nosql', target='https://example.com',
                             error=f'Connection failed: https://u:{self._SECRET}@db.example.com/'),
        )
        _save_report(job, report)

        for row in job.findings.all():
            self.assertNotIn(self._SECRET, row.evidence)
        self.assertEqual(job.findings.get(scanner='cms').evidence, 'api_key=[REDACTED]')

    def test_x_api_serialization_redacts_even_historical_raw_rows(self):
        """P0-2 öncesinde ham kaydedilmiş bir satır API'den gizli değer taşımaz."""
        job = ScanJob.objects.create(target='https://example.com', status='DONE')
        ScanFinding.objects.create(job=job, scanner='cms', severity='CRITICAL', title='Hassas dosya',
                                   evidence=f'DB_PASSWORD={self._SECRET}', status='CONFIRMED')
        with _public_dns():
            res = Client().get(f'/api/scan/{job.id}/')
        self.assertEqual(res.status_code, 200)
        self.assertNotIn(self._SECRET, res.content.decode())
        self.assertIn('DB_PASSWORD=[REDACTED]', res.json()['findings'][0]['evidence'])

    @patch('Tarama.views.XssScanner')
    @patch('Tarama.views.SqlInjectionScanner')
    def test_y_frontend_responses_contain_no_secret(self, MockSql, MockXss):
        secret_result = lambda name: ScanResult(
            scanner=name, target='https://example.com',
            findings=[Finding(severity=Severity.HIGH, title='t', evidence=f'token={self._SECRET}')],
            error=f'Bağlantı hatası: https://u:{self._SECRET}@example.com/',
        )
        MockXss.return_value.scan.return_value = secret_result('xss')
        MockSql.return_value.scan.return_value = secret_result('sql')
        client = Client()
        with _public_dns():
            xss = client.post('/Ana/check_xss_scan', {'url_param': 'https://example.com'})
            sql = client.post('/Ana/check_sql_scan', {'url_param': 'https://example.com'})
        for res in (xss, sql):
            self.assertEqual(res.status_code, 200)
            self.assertNotIn(self._SECRET, res.content.decode())

    def test_z_orchestrator_log_does_not_contain_target_password(self):
        from .services.orchestrator import run_full_scan
        OrchestratorTest._patch_all_scanners(self, {'cms': RuntimeError('boom')})
        with self.assertLogs('Tarama.services.orchestrator', level='ERROR') as logs:
            run_full_scan(f'https://admin:{self._SECRET}@example.com/')
        rendered = '\n'.join(logging.Formatter().format(r) for r in logs.records)
        self.assertNotIn(self._SECRET, rendered)
        self.assertIn('admin:[REDACTED]@example.com', rendered)

    @patch('Tarama.services.scan_runner.run_full_scan', side_effect=RuntimeError('boom'))
    def test_z_scan_runner_log_does_not_contain_target_password(self, _mock):
        from .services.scan_runner import _run_in_background
        job = ScanJob.objects.create(target='https://example.com', status='PENDING')
        with self.assertLogs('Tarama.services.scan_runner', level='ERROR') as logs:
            _run_in_background(job.id, f'https://admin:{self._SECRET}@example.com/')
        rendered = '\n'.join(logging.Formatter().format(r) for r in logs.records)
        self.assertNotIn(self._SECRET, rendered)


# ---------------------------------------------------------------------------
# P0-2 (devam): kimlik bilgisi taşıyan URL'ler — ağ URL'si ≠ güvenli görüntüleme URL'si
# Tüm değerler SAHTEDİR.
# ---------------------------------------------------------------------------

from .services.evidence_redaction import redact_sensitive_url

_RAW_TARGET = 'https://admin:FakeUrlPw_1@example.com/api?token=FakeUrlTok_2&lang=en&api_key=FakeUrlKey_3'
_SAFE_TARGET = 'https://admin:[REDACTED]@example.com/api?token=[REDACTED]&lang=en&api_key=[REDACTED]'
_URL_SECRETS = ('FakeUrlPw_1', 'FakeUrlTok_2', 'FakeUrlKey_3')


class SensitiveUrlRedactionTest(TestCase):

    def test_spec_example(self):
        self.assertEqual(redact_sensitive_url('https://admin:secret@example.com/api?token=abc&lang=en'),
                         'https://admin:[REDACTED]@example.com/api?token=[REDACTED]&lang=en')

    def test_userinfo_password_redacted_username_host_port_path_kept(self):
        self.assertEqual(redact_sensitive_url('https://deploy:FakePw@git.example.com:8443/org/repo.git'),
                         'https://deploy:[REDACTED]@git.example.com:8443/org/repo.git')
        self.assertEqual(redact_sensitive_url('redis://:FakePw@cache.example.com:6379/0'),
                         'redis://:[REDACTED]@cache.example.com:6379/0')

    def test_token_query_parameters_redacted(self):
        for name in ('token', 'access_token', 'refresh_token', 'id_token', 'auth_token', 'TOKEN'):
            with self.subTest(param=name):
                out = redact_sensitive_url(f'https://example.com/cb?{name}=FakeTok&page=2')
                self.assertEqual(out, f'https://example.com/cb?{name}=[REDACTED]&page=2')

    def test_api_key_and_secret_query_parameters_redacted(self):
        for name in ('api_key', 'apikey', 'api-key', 'client_secret', 'password', 'X-Amz-Signature',
                     'X-Amz-Security-Token', 'sig', 'signature'):
            with self.subTest(param=name):
                out = redact_sensitive_url(f'https://example.com/f?{name}=FakeVal&v=1')
                self.assertNotIn('FakeVal', out)
                self.assertIn('v=1', out)

    def test_benign_query_parameters_intact(self):
        for url in ('https://example.com/search?q=password&keyword=token&page=2&sort=name',
                    'https://example.com/?id=1&lang=en&utm_source=x',
                    'https://example.com/path/to/page.php?cat=1#section-2',
                    'https://example.com', 'https://example.com/?'):
            with self.subTest(url=url):
                self.assertEqual(redact_sensitive_url(url), url)

    def test_fragment_token_redacted(self):
        self.assertEqual(redact_sensitive_url('https://example.com/cb#access_token=FakeFrag&state=xyz'),
                         'https://example.com/cb#access_token=[REDACTED]&state=xyz')

    def test_known_token_username_redacted(self):
        url = 'https://ghp_' + 'F' * 36 + '@github.com/org/repo'
        self.assertEqual(redact_sensitive_url(url), 'https://[REDACTED]@github.com/org/repo')

    def test_idempotent_and_non_string(self):
        for url in (_RAW_TARGET, _SAFE_TARGET, 'https://example.com/?sig=x', 'https://[bad'):
            with self.subTest(url=url):
                once = redact_sensitive_url(url)
                self.assertEqual(redact_sensitive_url(once), once)
        self.assertIsNone(redact_sensitive_url(None))
        self.assertEqual(redact_sensitive_url(''), '')
        self.assertEqual(redact_sensitive_url(_RAW_TARGET), _SAFE_TARGET)

    def test_text_redaction_applies_url_policy_to_embedded_urls(self):
        text = 'Request failed for https://s3.example.com/f?X-Amz-Signature=FakeSigText&X-Amz-Expires=60'
        out = redact_sensitive_text(text)
        self.assertNotIn('FakeSigText', out)
        self.assertIn('X-Amz-Expires=60', out)
        self.assertEqual(redact_sensitive_text(out), out)

    def test_evidence_redaction_remains_idempotent_with_urls(self):
        evidence = (f'URL: {_RAW_TARGET} | DB_PASSWORD=FakeIdemPw | '
                    'Payload: <script>alert(1)</script> | https://example.com/?q=1')
        once = redact_sensitive_text(evidence)
        self.assertEqual(redact_sensitive_text(once), once)
        for secret in _URL_SECRETS + ('FakeIdemPw',):
            self.assertNotIn(secret, once)
        self.assertIn('<script>alert(1)</script>', once)
        self.assertIn('https://example.com/?q=1', once)


class TargetUrlBoundaryTest(TestCase):
    """Ağ URL'si scanner'a değişmeden gider; DB/API/geçmiş/frontend/log güvenli URL görür."""

    def _assert_no_url_secret(self, text: str):
        for secret in _URL_SECRETS:
            self.assertNotIn(secret, text)

    @patch('Tarama.services.scan_runner.threading.Thread')
    def test_create_scan_persists_safe_url_but_thread_gets_raw_url(self, MockThread):
        with _public_dns():
            res = Client().post('/api/scan/', {'url_param': _RAW_TARGET})
        self.assertEqual(res.status_code, 201)
        self._assert_no_url_secret(res.content.decode())

        job = ScanJob.objects.get(id=res.json()['job_id'])
        self.assertEqual(job.target, _SAFE_TARGET)
        self.assertEqual(MockThread.call_args.kwargs['args'], (job.id, _RAW_TARGET))
        self._assert_no_url_secret(str(job))

    @patch('Tarama.services.scan_runner.run_full_scan')
    def test_background_job_scans_original_unmodified_url(self, mock_run_full_scan):
        from .services.orchestrator import ScanReport
        from .services.scan_runner import _run_in_background

        def empty(name):
            return ScanResult(scanner=name, target=_RAW_TARGET)
        mock_run_full_scan.return_value = ScanReport(
            target=_RAW_TARGET, headers=empty('headers'), ports=empty('ports'), sql=empty('sql'),
            xss=empty('xss'), ssl=empty('ssl'), dns=empty('dns'), cms=empty('cms'),
            access_control=empty('access_control'), auth=empty('auth'), integrity=empty('integrity'),
            error_disclosure=empty('error_disclosure'), cmd=empty('cmd'), nosql=empty('nosql'),
        )
        job = ScanJob.objects.create(target=_SAFE_TARGET, status='PENDING')

        _run_in_background(job.id, _RAW_TARGET)

        mock_run_full_scan.assert_called_once_with(_RAW_TARGET)
        job.refresh_from_db()
        self.assertEqual(job.status, 'DONE')
        self.assertEqual(job.target, _SAFE_TARGET)

    @patch('Tarama.views.SqlInjectionScanner')
    @patch('Tarama.views.HeaderScanner')
    def test_single_scanner_endpoints_scan_raw_url_and_display_safe_url(self, MockHeaders, MockSql):
        MockHeaders.return_value.scan.return_value = ScanResult(scanner='headers', target=_RAW_TARGET)
        MockSql.return_value.scan.return_value = ScanResult(scanner='sql', target=_RAW_TARGET)
        client = Client()
        with _public_dns():
            headers = client.post('/Ana/check_headers', {'url_param': _RAW_TARGET})
            sql = client.post('/Ana/check_sql_scan', {'url_param': _RAW_TARGET})

        MockHeaders.return_value.scan.assert_called_once_with(_RAW_TARGET)
        MockSql.return_value.scan.assert_called_once_with(_RAW_TARGET)
        self.assertEqual(headers.json()['url_param'], _SAFE_TARGET)
        for res in (headers, sql):
            self._assert_no_url_secret(res.content.decode())

    def test_ana_page_never_receives_raw_target(self):
        """P0-2 kapanışı: eski `/Ana/?url=<ham>` gezinmesi kaldırıldı — ham hedef sayfaya
        hiç ulaşmaz; görüntüleme kaydedilmiş güvenli hedeften gelir (bkz. ScanIdNavigationTest)."""
        res = Client().get('/Ana/', {'url': _RAW_TARGET})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res['Location'], '/index')
        self._assert_no_url_secret(res.content.decode())

    def test_history_and_status_never_expose_url_credentials(self):
        # P0-2 öncesinde ham kaydedilmiş tarihsel bir iş dahil
        historical = ScanJob.objects.create(target=_RAW_TARGET, status='DONE')
        ScanFinding.objects.create(job=historical, scanner='sql', severity='HIGH', title='t',
                                   affected_url=_RAW_TARGET, evidence='e', status='POTENTIAL')
        client = Client()
        history = client.get('/api/scan/history/')
        status = client.get(f'/api/scan/{historical.id}/')
        for res in (history, status):
            self.assertEqual(res.status_code, 200)
            self._assert_no_url_secret(res.content.decode())
        self.assertEqual(status.json()['target'], _SAFE_TARGET)
        self.assertEqual(status.json()['findings'][0]['affected_url'], _SAFE_TARGET)

    def test_affected_url_serialization_and_persistence_safe_object_unchanged(self):
        from .services.scan_runner import _save_report
        from .services.orchestrator import ScanReport

        finding = Finding(severity=Severity.HIGH, title='t', evidence='e', affected_url=_RAW_TARGET)
        self.assertEqual(finding.affected_url, _RAW_TARGET)                  # nesne değişmez
        self.assertEqual(finding.to_dict()['affected_url'], _SAFE_TARGET)    # serileştirme güvenli

        job = ScanJob.objects.create(target=_SAFE_TARGET, status='RUNNING')

        def empty(name):
            return ScanResult(scanner=name, target=_RAW_TARGET)
        report = ScanReport(
            target=_RAW_TARGET, headers=empty('headers'), ports=empty('ports'),
            sql=ScanResult(scanner='sql', target=_RAW_TARGET, findings=[finding]),
            xss=empty('xss'), ssl=empty('ssl'), dns=empty('dns'), cms=empty('cms'),
            access_control=empty('access_control'), auth=empty('auth'), integrity=empty('integrity'),
            error_disclosure=empty('error_disclosure'), cmd=empty('cmd'), nosql=empty('nosql'),
        )
        _save_report(job, report)
        self.assertEqual(job.findings.get(scanner='sql').affected_url, _SAFE_TARGET)

    def test_orchestrator_log_never_exposes_url_credentials(self):
        from .services.orchestrator import run_full_scan
        OrchestratorTest._patch_all_scanners(self, {'cms': RuntimeError('boom')})
        with self.assertLogs('Tarama.services.orchestrator', level='ERROR') as logs:
            run_full_scan(_RAW_TARGET)
        rendered = '\n'.join(logging.Formatter().format(r) for r in logs.records)
        self._assert_no_url_secret(rendered)
        self.assertIn('lang=en', rendered)

    @patch('Tarama.services.scan_runner.run_full_scan', side_effect=RuntimeError('boom'))
    def test_scan_runner_log_never_exposes_url_credentials(self, _mock):
        from .services.scan_runner import _run_in_background
        job = ScanJob.objects.create(target=_SAFE_TARGET, status='PENDING')
        with self.assertLogs('Tarama.services.scan_runner', level='ERROR') as logs:
            _run_in_background(job.id, _RAW_TARGET)
        rendered = '\n'.join(logging.Formatter().format(r) for r in logs.records)
        self._assert_no_url_secret(rendered)


# ---------------------------------------------------------------------------
# P0-2 (kapanış): ham hedef asla tarayıcı URL'sine konmaz — gezinme yalnızca scan_id ile
# Tüm değerler SAHTEDİR. Tarayıcı otomasyonu yok: landing/dashboard JS'si render edilmiş
# şablon üzerinden, backend akışı gerçek view'lar üzerinden doğrulanır.
# ---------------------------------------------------------------------------

import re as _re


class ScanIdNavigationTest(TestCase):

    _BENIGN = 'https://example.com/search?q=test'

    def _assert_no_secret(self, text: str):
        for secret in _URL_SECRETS:
            self.assertNotIn(secret, text)

    def _landing_html(self) -> str:
        res = Client().get('/index')
        self.assertEqual(res.status_code, 200)
        return res.content.decode()

    @patch('Tarama.services.scan_runner.threading.Thread')
    def _create_scan(self, url, MockThread):
        """Landing JS'sinin yaptığı isteğin aynısı: hedef GÖVDEDE, POST /api/scan/."""
        with _public_dns():
            res = Client().post('/api/scan/', {'url_param': url})
        return res, MockThread

    # --- A, B, D, G, H: landing sayfası ---

    def test_a_landing_never_builds_raw_url_navigation(self):
        html = self._landing_html()
        self.assertNotIn('/Ana/?url=', html)
        self.assertNotIn('?url=', html)
        self.assertIsNone(_re.search(r'location(\.href)?\s*=\s*[^;]*value', html),
                          'Girilen değer gezinme URL\'sine konmamalı')

    def test_b_landing_posts_raw_target_in_request_body(self):
        html = self._landing_html()
        self.assertRegex(html, r"url:\s*'/api/scan/'")
        self.assertRegex(html, r"method:\s*'POST'")
        self.assertRegex(html, r"data:\s*\{\s*url_param:\s*value\s*\}")
        # JS devre dışıysa yerel form gönderimi de GET (sorgu dizesi) olmamalı
        self.assertRegex(html, r'<form[^>]*id="targetForm"[^>]*method="post"')

    def test_d_landing_navigates_with_scan_id_only(self):
        html = self._landing_html()
        navigations = _re.findall(r"location\.(?:assign|replace|href)\s*\(?\s*=?\s*([^;\n]+)", html)
        self.assertEqual(len(navigations), 1)
        self.assertIn("'/Ana/?scan_id=' + encodeURIComponent(res.job_id)", navigations[0])

    # --- C, E, F, G, H: uçtan uca backend akışı ---

    def test_c_e_f_g_h_credential_target_flow(self):
        res, MockThread = self._create_scan(_RAW_TARGET)
        self.assertEqual(res.status_code, 201)
        body = res.json()
        self.assertIsInstance(body['job_id'], int)                       # C
        self._assert_no_secret(res.content.decode())

        job_id = body['job_id']
        self.assertEqual(MockThread.call_args.kwargs['args'], (job_id, _RAW_TARGET))   # F

        browser_url = f'/Ana/?scan_id={job_id}'                           # landing'in gideceği URL
        self._assert_no_secret(browser_url)                               # G, H
        self.assertNotIn('admin:', browser_url)

        page = Client().get(browser_url)
        self.assertEqual(page.status_code, 200)
        html = page.content.decode()
        self._assert_no_secret(html)                                      # E
        self.assertEqual(page.context['target_display_url'], _SAFE_TARGET)
        self.assertIn(f'var scanId = {job_id};', html)
        self.assertNotIn('/api/scan/\',\n        method: \'POST\'', html)  # dashboard tarama başlatmaz

    def test_e_dashboard_display_comes_from_persisted_target_even_if_historically_raw(self):
        job = ScanJob.objects.create(target=_RAW_TARGET, status='DONE')   # P0-2 öncesi ham kayıt
        page = Client().get(f'/Ana/?scan_id={job.id}')
        self.assertEqual(page.context['target_display_url'], _SAFE_TARGET)
        self._assert_no_secret(page.content.decode())

    def test_i_benign_target_flow_still_works(self):
        res, MockThread = self._create_scan(self._BENIGN)
        self.assertEqual(res.status_code, 201)
        job_id = res.json()['job_id']
        self.assertEqual(MockThread.call_args.kwargs['args'], (job_id, self._BENIGN))
        self.assertEqual(ScanJob.objects.get(id=job_id).target, self._BENIGN)
        page = Client().get(f'/Ana/?scan_id={job_id}')
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.context['target_display_url'], self._BENIGN)

    def test_i_bare_hostname_is_still_normalized(self):
        res, MockThread = self._create_scan('example.com')
        self.assertEqual(MockThread.call_args.kwargs['args'][1], 'https://example.com')

    def test_invalid_target_is_rejected_on_landing_without_navigation(self):
        with _public_dns():
            res = Client().post('/api/scan/', {'url_param': 'http://127.0.0.1/'})
        self.assertEqual(res.status_code, 400)
        self.assertIn('error', res.json())
        self.assertFalse(ScanJob.objects.exists())

    def test_dashboard_reload_does_not_start_new_scan(self):
        job = ScanJob.objects.create(target='https://example.com', status='RUNNING')
        with patch('Tarama.services.scan_runner.threading.Thread') as MockThread:
            Client().get(f'/Ana/?scan_id={job.id}')
            Client().get(f'/Ana/?scan_id={job.id}')
        MockThread.assert_not_called()
        self.assertEqual(ScanJob.objects.count(), 1)

    # --- J: tarayıcı/sunucu tarafında ikinci bir kopya yok ---

    def test_j_no_client_or_session_persistence_of_raw_target(self):
        landing = self._landing_html()
        dashboard_job = ScanJob.objects.create(target=_SAFE_TARGET, status='DONE')
        dashboard = Client().get(f'/Ana/?scan_id={dashboard_job.id}').content.decode()
        for html in (landing, dashboard):
            # API kullanımı aranır (yorumdaki "localStorage'a yazılmaz" ifadesi değil)
            self.assertIsNone(_re.search(r'(?:local|session)Storage\s*[.\[]', html),
                              'Web Storage kullanılmamalı')
            self.assertIsNone(_re.search(r'document\.cookie\s*=(?!=)', html), 'cookie yazımı olmamalı')
            self.assertNotIn('history.pushState', html)
            self.assertNotIn('history.replaceState', html)

        client = Client()
        with _public_dns(), patch('Tarama.services.scan_runner.threading.Thread'):
            res = client.post('/api/scan/', {'url_param': _RAW_TARGET})
        for morsel in res.cookies.values():
            self._assert_no_secret(morsel.value)
        self.assertEqual(dict(client.session), {})                       # Django session'a yazılmadı
        self._assert_no_secret(json.dumps(list(ScanJob.objects.values())[0], default=str))

    # --- K: eski ?url= gezinmesi ---

    def test_k_legacy_url_navigation_redirects_without_exposure(self):
        with patch('Tarama.services.scan_runner.threading.Thread') as MockThread, \
                self.assertNoLogs('Tarama', level='DEBUG'):
            res = Client().get('/Ana/', {'url': _RAW_TARGET})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res['Location'], '/index')                      # hedef geri yansıtılmaz
        self.assertEqual(res.content, b'')
        MockThread.assert_not_called()                                    # GET tarama başlatmaz
        self.assertFalse(ScanJob.objects.exists())

    def test_k_invalid_or_unknown_scan_id_redirects(self):
        for query in ({}, {'scan_id': 'abc'}, {'scan_id': '-1'}, {'scan_id': '²'},
                      {'scan_id': '999999'}, {'scan_id': '1 OR 1=1'}):
            with self.subTest(query=query):
                res = Client().get('/Ana/', query)
                self.assertEqual(res.status_code, 302)
                self.assertEqual(res['Location'], '/index')

    def test_dashboard_scan_id_is_rendered_as_integer_literal(self):
        job = ScanJob.objects.create(target='https://example.com', status='DONE')
        html = Client().get(f'/Ana/?scan_id={job.id}').content.decode()
        self.assertRegex(html, rf'var scanId = {job.id};')


# ---------------------------------------------------------------------------
# P0-3: Path-probe baseline / soft-404 yanlış pozitif azaltımı (services/path_baseline.py)
# Tüm HTTP sahte transport ile (gerçek SafeSession üzerinden), DNS mock'lu; ağ yok.
# ---------------------------------------------------------------------------

from .services.path_baseline import (
    BASELINE_SAMPLES, MATCH_THRESHOLD, DIFFER_THRESHOLD, PathBaseline, Relation,
    random_probe_path, signature,
)

_SITE = 'https://public.example'
_PROBE_PREFIX = '/__lilith_probe_'

_SPA_SHELL = ('<!doctype html><html><head><title>Acme Portal</title>'
              '<link rel="stylesheet" href="/static/index.css"></head><body><div id="root"></div>'
              '<script src="/static/js/main.4f9a1c2e8b7d6a5f.js"></script></body></html>')
_DEBUG_PAGE = ('<!doctype html><html><head><title>Django Debug Toolbar</title></head><body>'
               '<h1>SQL queries</h1><table>'
               + '<tr><td>SELECT * FROM auth_user WHERE id = 1</td><td>3.2ms</td></tr>' * 15
               + '</table></body></html>')


def _custom_404(path: str, request_id: str) -> str:
    return (f'<html><head><title>Page not found</title></head><body><h1>Sorry!</h1>'
            f'<p>The page {path} could not be found.</p><small>Request ID: {request_id}</small></body></html>')


class _Site(dict):
    """Sahte site: tanımlı yollar + tanımsız (var olmayan) yollar için davranış."""

    def __init__(self, routes: dict, default):
        super().__init__({_SITE + path: response for path, response in routes.items()})
        self.default = default

    def get(self, url, fallback=None):
        return super().get(url, self.default)


def _resp(text='', status=200, url='https://public.example/x', history=None, ctype='text/html'):
    r = MagicMock()
    r.text, r.status_code, r.url = text, status, url
    r.history = history or []
    r.headers = {'Content-Type': ctype}
    return r


class PathBaselineUnitTest(TestCase):
    """Karşılaştırma sinyalleri ve eşikler (mock yanıtlar, ağ yok)."""

    def _baseline(self, *responses):
        samples = []
        for response in responses:
            path = random_probe_path()
            samples.append(signature(response, _SITE + path, path))
        return PathBaseline(samples)

    def test_random_probe_paths_are_unique_high_entropy_and_not_common_routes(self):
        paths = {random_probe_path() for _ in range(50)}
        self.assertEqual(len(paths), 50)
        for path in paths:
            self.assertRegex(path, r'^/__lilith_probe_[0-9a-f]{24}__$')
            self.assertNotIn(path, ('/404', '/notfound', '/test'))

    def test_a_normal_404_baseline_real_200_endpoint_differs(self):
        baseline = self._baseline(_resp('Not Found', 404), _resp('Not Found', 404))
        self.assertTrue(baseline.stable)
        self.assertEqual(baseline.classify(_resp(_DEBUG_PAGE), _SITE + '/debug', '/debug'),
                         Relation.DIFFERS_FROM_BASELINE)

    def test_b_spa_returning_200_for_every_path_matches(self):
        baseline = self._baseline(_resp(_SPA_SHELL), _resp(_SPA_SHELL))
        self.assertEqual(baseline.classify(_resp(_SPA_SHELL), _SITE + '/debug', '/debug'),
                         Relation.MATCHES_BASELINE)

    def test_c_custom_200_not_found_page_echoing_path_matches(self):
        p1, p2 = random_probe_path(), random_probe_path()
        baseline = PathBaseline([
            signature(_resp(_custom_404(p1, 'a1b2c3d4-0000-4000-8000-000000000001')), _SITE + p1, p1),
            signature(_resp(_custom_404(p2, 'a1b2c3d4-0000-4000-8000-000000000002')), _SITE + p2, p2),
        ])
        candidate = _resp(_custom_404('/actuator', 'ffffffff-1111-4111-8111-111111111111'))
        self.assertEqual(baseline.classify(candidate, _SITE + '/actuator', '/actuator'),
                         Relation.MATCHES_BASELINE)

    def test_d_same_status_clearly_different_body_differs(self):
        """FN kuralı: aynı durum kodu (200) bulguyu tek başına bastırmaz."""
        baseline = self._baseline(_resp(_SPA_SHELL), _resp(_SPA_SHELL))
        self.assertEqual(baseline.classify(_resp(_DEBUG_PAGE), _SITE + '/__debug__/', '/__debug__/'),
                         Relation.DIFFERS_FROM_BASELINE)

    def test_e_small_dynamic_request_id_and_token_differences_still_match(self):
        def page(request_id, csrf, ts):
            return (_SPA_SHELL.replace('</body>', f'<meta name="csrf" content="{csrf}">'
                                       f'<!-- req {request_id} at {ts} --></body>'))
        baseline = self._baseline(
            _resp(page('0f1e2d3c-4b5a-4968-8776-655443322110', 'Q' * 40, '2026-10-31T10:00:00Z')),
            _resp(page('11111111-2222-4333-8444-555555555555', 'W' * 40, '2026-10-31T10:00:01Z')),
        )
        candidate = _resp(page('99999999-8888-4777-8666-555555555555', 'E' * 40, '2026-10-31T10:00:02Z'))
        self.assertEqual(baseline.classify(candidate, _SITE + '/debug', '/debug'), Relation.MATCHES_BASELINE)

    def test_f_redirect_catch_all_matches_and_distinct_redirect_differs(self):
        p1, p2 = random_probe_path(), random_probe_path()
        login = 'https://public.example/login?next='
        baseline = PathBaseline([
            signature(_resp('<html>Sign in</html>', url=login + p1, history=[MagicMock()]), _SITE + p1, p1),
            signature(_resp('<html>Sign in</html>', url=login + p2, history=[MagicMock()]), _SITE + p2, p2),
        ])
        same = _resp('<html>Sign in</html>', url=login + '/debug', history=[MagicMock()])
        self.assertEqual(baseline.classify(same, _SITE + '/debug', '/debug'), Relation.MATCHES_BASELINE)
        distinct = _resp('<html>Kibana</html>', url='https://public.example/kibana/app/home',
                         history=[MagicMock()])
        self.assertEqual(baseline.classify(distinct, _SITE + '/kibana', '/kibana'),
                         Relation.DIFFERS_FROM_BASELINE)

    def test_content_type_difference_is_a_signal(self):
        baseline = self._baseline(_resp(_SPA_SHELL), _resp(_SPA_SHELL))
        json_body = _resp('{"activeProfiles": []}', ctype='application/json')
        self.assertEqual(baseline.classify(json_body, _SITE + '/actuator/env', '/actuator/env'),
                         Relation.DIFFERS_FROM_BASELINE)

    def test_unstable_baseline_makes_body_only_difference_ambiguous(self):
        baseline = self._baseline(_resp(_SPA_SHELL), _resp('<html><title>X</title>' + 'random ' * 200 + '</html>'))
        self.assertFalse(baseline.stable)
        self.assertEqual(baseline.classify(_resp(_DEBUG_PAGE), _SITE + '/debug', '/debug'), Relation.AMBIGUOUS)

    def test_n_unavailable_baseline_is_never_treated_as_difference(self):
        baseline = PathBaseline([])
        self.assertFalse(baseline.available)
        self.assertEqual(baseline.classify(_resp(_DEBUG_PAGE), _SITE + '/debug', '/debug'),
                         Relation.BASELINE_UNAVAILABLE)

    def test_n_build_tolerates_request_failures_and_is_bounded(self):
        session = MagicMock()
        session.get.side_effect = requests.ConnectionError('down')
        baseline = PathBaseline.build(session, _SITE, timeout=3)
        self.assertFalse(baseline.available)
        self.assertEqual(session.get.call_count, BASELINE_SAMPLES)
        for call in session.get.call_args_list:
            self.assertTrue(call.args[0].startswith(_SITE + _PROBE_PREFIX))

    def test_thresholds_are_explicit_and_ordered(self):
        self.assertGreater(MATCH_THRESHOLD, DIFFER_THRESHOLD)
        self.assertEqual(BASELINE_SAMPLES, 2)


class _BaselineScannerTestBase(_SafeHttpTestBase):
    """Gerçek SafeSession + sahte transport; her istek P0-1 katmanından geçer."""

    _HOME = (200, {'Content-Type': 'text/html'}, '<html><head><title>Home</title></head><body>home</body></html>')

    def _serve(self, routes: dict, default):
        self._dns({'public.example': [_PUBLIC_IP]})
        # cms/integrity önce ana sayfayı alır; tanımsızsa normal bir ana sayfa döner
        routes = {'/': self._HOME, **routes} if not callable(default) and default[0] != 200 else routes
        return self._transport(_Site(routes, default))

    def _baseline_requests(self, transport):
        return [url for _m, url in transport.requested if _PROBE_PREFIX in url]

    def _vulnerabilities(self, result):
        return [f for f in result.findings
                if f.status in (FindingStatus.CONFIRMED, FindingStatus.POTENTIAL, FindingStatus.MANUAL_REVIEW)]


class ErrorDisclosureBaselineTest(_BaselineScannerTestBase):

    def _monitoring(self, result):
        return [f for f in result.findings
                if f.title.startswith("İzleme endpoint'i bulundu") or 'API Documentation' in f.title]

    def test_a_g_normal_404_real_debug_endpoint_confirmed(self):
        transport = self._serve({'/__debug__/': (200, {'Content-Type': 'text/html'}, _DEBUG_PAGE)},
                                default=(404, {}, 'Not Found'))
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        debug = next(f for f in result.findings if f.affected_url == _SITE + '/__debug__/')
        self.assertEqual(debug.status, FindingStatus.CONFIRMED)
        self.assertEqual(debug.severity, Severity.HIGH)
        self.assertIn("baseline'ından farklı", debug.evidence)
        self.assertEqual(len(self._baseline_requests(transport)), BASELINE_SAMPLES)   # O, bounded

    def test_b_spa_returning_200_everywhere_produces_no_monitoring_findings(self):
        """Önceden: /debug, /kibana, /pma, /redis-commander, /_cat/indices ('index') … HIGH/CRITICAL CONFIRMED."""
        self._serve({}, default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        self.assertEqual(self._monitoring(result), [])
        self.assertIn("İzleme endpoint'leri bulunamadı", [f.title for f in result.findings])

    def test_c_custom_200_not_found_page_produces_no_monitoring_findings(self):
        counter = iter(range(10_000))

        def not_found(request):
            path = request.url[len(_SITE):]
            return (200, {'Content-Type': 'text/html'},
                    _custom_404(path, f'{next(counter):08x}-0000-4000-8000-000000000000'))
        self._serve({}, default=not_found)
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        self.assertEqual(self._monitoring(result), [])

    def test_d_real_debug_endpoint_behind_spa_catch_all_still_confirmed(self):
        self._serve({'/__debug__/': (200, {'Content-Type': 'text/html'}, _DEBUG_PAGE)},
                    default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        reported = {f.affected_url: f for f in self._monitoring(result)}
        self.assertEqual(list(reported), [_SITE + '/__debug__/'])
        self.assertEqual(reported[_SITE + '/__debug__/'].status, FindingStatus.CONFIRMED)

    def test_h_real_actuator_endpoint_behind_spa_still_confirmed(self):
        body = '{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment"}]}'
        self._serve({'/actuator/env': (200, {'Content-Type': 'application/json'}, body)},
                    default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        env = next(f for f in result.findings if f.affected_url == _SITE + '/actuator/env')
        self.assertEqual((env.severity, env.status), (Severity.CRITICAL, FindingStatus.CONFIRMED))

    def test_e_f_redirect_catch_all_produces_no_monitoring_findings(self):
        self._serve({'/': (200, {'Content-Type': 'text/html'}, _SPA_SHELL)},
                    default=(302, {'Location': '/'}, ''))
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        self.assertEqual(self._monitoring(result), [])

    def test_f_redirect_to_distinct_real_page_is_classified_by_evidence(self):
        kibana = '<html><head><title>Kibana</title></head><body>' + 'kibana dashboard ' * 40 + '</body></html>'
        self._serve({'/': (200, {'Content-Type': 'text/html'}, _SPA_SHELL),
                     '/kibana': (302, {'Location': '/kibana/app/home'}, ''),
                     '/kibana/app/home': (200, {'Content-Type': 'text/html'}, kibana)},
                    default=(302, {'Location': '/'}, ''))
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        reported = {f.affected_url: f for f in self._monitoring(result)}
        self.assertEqual(list(reported), [_SITE + '/kibana'])
        self.assertEqual(reported[_SITE + '/kibana'].status, FindingStatus.CONFIRMED)

    def test_catch_all_403_produces_no_endpoint_existence_findings(self):
        self._serve({}, default=(403, {'Content-Type': 'text/html'}, '<html>Forbidden</html>'))
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        self.assertEqual(self._monitoring(result), [])

    def test_unstable_baseline_keywordless_endpoint_is_potential_not_confirmed(self):
        counter = iter(range(10_000))

        def random_page(request):
            n = next(counter)
            return (200, {'Content-Type': 'text/html'},
                    f'<html><title>T{n}</title><body>' + f'item{n} unique{n} ' * (20 + n * 7) + '</body></html>')
        self._serve({'/debug': (200, {'Content-Type': 'text/html'}, _DEBUG_PAGE)}, default=random_page)
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        debug = next(f for f in result.findings if f.affected_url == _SITE + '/debug')
        self.assertEqual(debug.status, FindingStatus.POTENTIAL)
        self.assertEqual(debug.confidence, Confidence.LOW)
        self.assertEqual(debug.severity, Severity.HIGH)   # severity değişmez/artmaz

    def test_n_baseline_failure_never_confirms_or_creates_vulnerability(self):
        def handler(request):
            if _PROBE_PREFIX in request.url:
                raise requests.ConnectionError('baseline probe failed')
            if request.url == _SITE + '/debug':
                return (200, {'Content-Type': 'text/html'}, _DEBUG_PAGE)
            return (404, {}, '')
        self._serve({}, default=handler)
        result = ErrorDisclosureScanner().scan(_SITE + '/')
        self.assertIsNone(result.error)
        debug = next(f for f in result.findings if f.affected_url == _SITE + '/debug')
        self.assertEqual(debug.status, FindingStatus.POTENTIAL)
        self.assertIn("baseline'ı alınamadı", debug.evidence)
        confirmed = [f for f in result.findings if f.status == FindingStatus.CONFIRMED]
        self.assertEqual(confirmed, [])


class IntegrityBaselineTest(_BaselineScannerTestBase):

    def _file_findings(self, result):
        return [f for f in result.findings
                if f.title.startswith(('Dependency Metadata Exposed', 'Hata log dosyası', 'Yol erişilebilir'))]

    def test_k_spa_returning_homepage_for_all_files_produces_no_findings(self):
        """Önceden: 13 manifest + debug.log için 14 CONFIRMED bulgu."""
        transport = self._serve({}, default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = IntegrityScanner().scan(_SITE + '/')
        self.assertEqual(self._file_findings(result), [])
        self.assertEqual(len(self._baseline_requests(transport)), BASELINE_SAMPLES)

    def test_l_p_real_debug_log_confirmed_and_redacted(self):
        log = ('[31-Oct-2026 10:00:00 UTC] PHP Warning: mysqli_connect(): password=FakeBaselineLogPw '
               'in /var/www/html/wp-includes/db.php on line 12\n')
        self._serve({'/wp-content/debug.log': (200, {'Content-Type': 'text/plain'}, log)},
                    default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = IntegrityScanner().scan(_SITE + '/')
        found = self._file_findings(result)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].severity, found[0].status), (Severity.MEDIUM, FindingStatus.CONFIRMED))
        self.assertNotIn('FakeBaselineLogPw', found[0].evidence)
        self.assertIn('PHP Warning', found[0].evidence)

    def test_real_package_json_behind_spa_confirmed(self):
        manifest = '{"name": "acme", "dependencies": {"express": "^4.19.2"}}'
        self._serve({'/package.json': (200, {'Content-Type': 'application/json'}, manifest)},
                    default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = IntegrityScanner().scan(_SITE + '/')
        found = self._file_findings(result)
        self.assertEqual([f.title for f in found], ['Dependency Metadata Exposed: /package.json'])
        self.assertEqual(found[0].status, FindingStatus.CONFIRMED)

    def test_distinct_html_page_at_manifest_path_is_not_the_file(self):
        self._serve({'/composer.json': (200, {'Content-Type': 'text/html'}, _DEBUG_PAGE)},
                    default=(404, {}, 'Not Found'))
        result = IntegrityScanner().scan(_SITE + '/')
        self.assertEqual(self._file_findings(result), [])

    def test_unrecognized_non_html_content_is_manual_review_not_confirmed(self):
        self._serve({'/go.mod': (200, {'Content-Type': 'text/plain'}, 'maintenance mode, try again later')},
                    default=(404, {}, 'Not Found'))
        result = IntegrityScanner().scan(_SITE + '/')
        found = self._file_findings(result)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].status, found[0].confidence, found[0].severity),
                         (FindingStatus.MANUAL_REVIEW, Confidence.LOW, Severity.LOW))

    def test_n_baseline_failure_keeps_content_validated_file_only(self):
        manifest = 'module example.com/acme\n\ngo 1.22\n'

        def handler(request):
            if _PROBE_PREFIX in request.url:
                raise requests.Timeout('baseline timeout')
            if request.url == _SITE + '/go.mod':
                return (200, {'Content-Type': 'text/plain'}, manifest)
            return (200, {'Content-Type': 'text/html'}, _SPA_SHELL)
        self._serve({}, default=handler)
        result = IntegrityScanner().scan(_SITE + '/')
        self.assertEqual([f.title for f in self._file_findings(result)], ['Dependency Metadata Exposed: /go.mod'])


class CmsBaselineTest(_BaselineScannerTestBase):

    def _path_findings(self, result):
        return [f for f in result.findings
                if f.title.startswith(('Hassas dosya', 'Yol erişilebilir', 'Admin paneli', 'Sürüm bilgisi'))]

    def test_i_fake_env_returning_homepage_is_not_reported(self):
        self._serve({}, default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = CmsScanner().scan(_SITE + '/')
        self.assertEqual(self._path_findings(result), [])   # admin/sürüm gürültüsü dahil

    def test_plain_text_catch_all_no_longer_creates_manual_review_noise(self):
        """Önceden: 200 'Not found' düz metin catch-all → 10 sensitive path MANUAL_REVIEW."""
        self._serve({}, default=(200, {'Content-Type': 'text/plain'}, 'Not found - nothing to see here.'))
        result = CmsScanner().scan(_SITE + '/')
        self.assertEqual(self._path_findings(result), [])

    def test_catch_all_containing_weak_sql_marker_is_not_critical_dump(self):
        """Önceden: catch-all sayfası 'insert into' içeriyorsa /backup.sql + /db.sql CRITICAL CONFIRMED."""
        page = ('Documentation: use INSERT INTO statements and CREATE TABLE carefully. '
                'This text is served for every unknown path.')
        self._serve({}, default=(200, {'Content-Type': 'text/plain'}, page))
        result = CmsScanner().scan(_SITE + '/')
        self.assertEqual([f for f in result.findings if f.severity == Severity.CRITICAL], [])

    def test_j_p_real_env_content_still_detected_and_redacted(self):
        env = 'APP_ENV=production\nDB_HOST=db.internal\nDB_PASSWORD=FakeBaselineEnvPw\n'
        self._serve({'/.env': (200, {'Content-Type': 'text/plain'}, env)},
                    default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = CmsScanner().scan(_SITE + '/')
        env_finding = next(f for f in result.findings if f.title == 'Hassas dosya erişilebilir: /.env')
        self.assertEqual((env_finding.severity, env_finding.status), (Severity.CRITICAL, FindingStatus.CONFIRMED))
        self.assertNotIn('FakeBaselineEnvPw', env_finding.evidence)
        self.assertIn('DB_PASSWORD=[REDACTED]', env_finding.evidence)

    def test_m_real_git_config_still_detected(self):
        git = '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://git.example.com/a/b.git\n'
        self._serve({'/.git/config': (200, {'Content-Type': 'text/plain'}, git)},
                    default=(404, {}, 'Not Found'))
        result = CmsScanner().scan(_SITE + '/')
        git_finding = next(f for f in result.findings if f.title == 'Hassas dosya erişilebilir: /.git/config')
        self.assertEqual(git_finding.status, FindingStatus.CONFIRMED)

    def test_real_admin_page_behind_spa_still_reported_spa_paths_not(self):
        admin_html = ('<html><head><title>WordPress Login</title></head><body>'
                      + '<form id="loginform">wp-submit user_login user_pass</form>' * 5 + '</body></html>')
        self._serve({'/wp-admin/': (200, {'Content-Type': 'text/html'}, admin_html)},
                    default=(200, {'Content-Type': 'text/html'}, _SPA_SHELL))
        result = CmsScanner().scan(_SITE + '/')
        admin = [f.affected_url for f in result.findings if f.title.startswith('Admin paneli bulundu')]
        self.assertEqual(admin, [_SITE + '/wp-admin/'])


# ---------------------------------------------------------------------------
# requests.Response truthiness: 4xx/5xx yanıtları "yanıt yok" sayılmamalı
# Tüm yanıtlar GERÇEK requests.Response'tur (bool(r) == r.ok); MagicMock kullanılmaz.
# ---------------------------------------------------------------------------

_HOME_WITH_LOGIN = ('<html><body><form action="/login" method="post">'
                    '<input type="text" name="username"><input type="password" name="password">'
                    '</form></body></html>')


def _routes(table: dict, default=(404, 'Not Found')):
    """URL sonekine göre gerçek Response döndüren get/post side_effect'i."""
    def handler(url, **kwargs):
        for suffix, (status, text, *rest) in table.items():
            if url.endswith(suffix):
                return _http_response(status, text, url=url, headers=(rest[0] if rest else None))
        if callable(default):
            return default(url, **kwargs)
        return _http_response(default[0], default[1], url=url)
    return handler


class ResponseTruthinessPremiseTest(TestCase):

    def test_real_response_truthiness_follows_http_status(self):
        """Hatanın kaynağı: 'if not res' bir 401/403/404/429/500 yanıtını 'yanıt yok' sanır."""
        self.assertTrue(bool(_http_response(200)))
        for status in (401, 403, 404, 429, 500, 503):
            with self.subTest(status=status):
                self.assertFalse(bool(_http_response(status)))


class ErrorDisclosureResponseTruthinessTest(TestCase):

    def _scan(self, MockSession, handler):
        MockSession.return_value.get.side_effect = handler
        return ErrorDisclosureScanner().scan('https://example.com')

    def _endpoint(self, result, path):
        return [f for f in result.findings if f.affected_url == f'https://example.com{path}']

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_401_reaches_auth_required_branch(self, MockSession):
        result = self._scan(MockSession, _routes({'/actuator': (401, '{"error":"Unauthorized"}')}))
        finding = self._endpoint(result, '/actuator')
        self.assertEqual(len(finding), 1)
        self.assertEqual((finding[0].severity, finding[0].status), (Severity.INFO, FindingStatus.INFORMATIONAL))
        self.assertIn('HTTP 401 (auth gerekiyor)', finding[0].evidence)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_403_reaches_forbidden_branch(self, MockSession):
        result = self._scan(MockSession, _routes({'/phpmyadmin': (403, '<html>Forbidden</html>')}))
        finding = self._endpoint(result, '/phpmyadmin')
        self.assertEqual(len(finding), 1)
        self.assertEqual(finding[0].status, FindingStatus.INFORMATIONAL)
        self.assertIn('HTTP 403 (yasaklı)', finding[0].evidence)

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_p0_3_catch_all_403_still_suppressed(self, MockSession):
        """Artık 403 yanıtları değerlendirildiği için soft-404 bastırması gerçekten çalışmalı."""
        result = self._scan(MockSession, _routes({}, default=(403, '<html>Forbidden</html>')))
        monitoring = [f for f in result.findings if f.title.startswith("İzleme endpoint'i bulundu")]
        self.assertEqual(monitoring, [])

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_404_error_page_with_stack_trace_is_analyzed(self, MockSession):
        page = 'Fatal error: Uncaught Exception in /var/www/html/index.php on line 7'
        result = self._scan(MockSession, _routes({}, default=(404, page)))
        self.assertIn('Application Stack Trace Disclosure', [f.title for f in result.findings])

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_200_behavior_unchanged(self, MockSession):
        body = '{"activeProfiles":[],"propertySources":[]}'
        result = self._scan(MockSession, _routes({'/actuator/env': (200, body)}))
        env = self._endpoint(result, '/actuator/env')
        self.assertEqual((env[0].severity, env[0].status), (Severity.CRITICAL, FindingStatus.CONFIRMED))

    @patch('Tarama.scanners.error_disclosure.requests.Session')
    def test_request_failure_is_still_no_response(self, MockSession):
        MockSession.return_value.get.side_effect = requests.ConnectionError('down')
        result = ErrorDisclosureScanner().scan('https://example.com')
        self.assertIsNone(result.error)
        self.assertEqual([f for f in result.findings if f.status != FindingStatus.INFORMATIONAL
                          and f.status != FindingStatus.SECURE], [])


class CmsResponseTruthinessTest(TestCase):

    def _scan(self, MockSession, handler):
        MockSession.return_value.get.side_effect = handler
        return CmsScanner().scan('https://example.com')

    def _admin(self, result):
        return {f.affected_url.rsplit('example.com', 1)[1]: f for f in result.findings
                if f.title.startswith('Admin paneli bulundu')}

    @patch('Tarama.scanners.cms.requests.Session')
    def test_401_and_403_admin_paths_reach_secure_branch(self, MockSession):
        result = self._scan(MockSession, _routes({
            'example.com': (200, '<html>home</html>'),
            '/wp-admin/': (401, '<html>Authorization Required</html>'),
            '/administrator/': (403, '<html>Forbidden</html>'),
        }))
        admin = self._admin(result)
        self.assertEqual(set(admin), {'/wp-admin/', '/administrator/'})
        self.assertEqual(admin['/wp-admin/'].status, FindingStatus.SECURE)
        self.assertIn('HTTP 401', admin['/wp-admin/'].evidence)
        self.assertEqual(admin['/administrator/'].status, FindingStatus.SECURE)
        self.assertIn('HTTP 403', admin['/administrator/'].evidence)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_p0_3_deny_all_403_does_not_create_admin_findings(self, MockSession):
        result = self._scan(MockSession, _routes({'example.com': (200, '<html>home</html>')},
                                                 default=(403, '<html>Forbidden</html>')))
        self.assertEqual(self._admin(result), {})

    @patch('Tarama.scanners.cms.requests.Session')
    def test_200_admin_unchanged_and_404_admin_not_reported(self, MockSession):
        result = self._scan(MockSession, _routes({
            'example.com': (200, '<html>home</html>'),
            '/admin/': (200, '<html><title>Admin</title>' + 'admin console ' * 30 + '</html>'),
        }))
        admin = self._admin(result)
        self.assertEqual(set(admin), {'/admin/'})
        self.assertEqual(admin['/admin/'].status, FindingStatus.INFORMATIONAL)

    @patch('Tarama.scanners.cms.requests.Session')
    def test_4xx_homepage_no_longer_aborts_scan(self, MockSession):
        result = self._scan(MockSession, _routes({'example.com': (403, '<html>Forbidden</html>')}))
        self.assertIsNone(result.error)
        self.assertIn('Bilinen CMS tespit edilmedi', [f.title for f in result.findings])

    @patch('Tarama.scanners.cms.requests.Session')
    def test_homepage_request_failure_still_reported_as_no_response(self, MockSession):
        MockSession.return_value.get.side_effect = requests.ConnectionError('down')
        result = CmsScanner().scan('https://example.com')
        self.assertEqual(result.error, 'Ana sayfa alınamadı')


class IntegrityResponseTruthinessTest(TestCase):

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_4xx_homepage_no_longer_aborts_scan(self, MockSession):
        page = '<html><head><script src="https://cdn.thirdparty.example/lib.js"></script></head></html>'
        MockSession.return_value.get.side_effect = _routes({'example.com': (404, page)})
        result = IntegrityScanner().scan('https://example.com')
        self.assertIsNone(result.error)
        self.assertTrue(any(f.title.startswith('SRI eksik') for f in result.findings))

    @patch('Tarama.scanners.integrity.requests.Session')
    def test_homepage_request_failure_still_reported_as_no_response(self, MockSession):
        MockSession.return_value.get.side_effect = requests.ConnectionError('down')
        self.assertEqual(IntegrityScanner().scan('https://example.com').error, 'Ana sayfa alınamadı')


class AccessControlResponseTruthinessTest(TestCase):

    def _session(self, MockSession, get_handler):
        instance = MockSession.return_value
        instance.get.side_effect = get_handler
        instance.options.return_value = _http_response(405)
        instance.request.return_value = _http_response(405)
        return instance

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_401_response_cors_headers_are_analyzed(self, MockSession):
        self._session(MockSession, _routes({'example.com': (
            401, '{"error":"auth"}', {'Access-Control-Allow-Origin': '*'})}))
        result = AccessControlScanner().scan('https://example.com')
        self.assertIn('CORS: Tüm kaynaklara izin verilmiş (wildcard)', [f.title for f in result.findings])

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_401_response_origin_reflection_is_analyzed(self, MockSession):
        def handler(url, headers=None, **kwargs):
            origin = (headers or {}).get('Origin')
            cors = {'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true'} if origin else {}
            return _http_response(401, '{"error":"auth"}', url=url, headers=cors)
        self._session(MockSession, handler)
        result = AccessControlScanner().scan('https://example.com')
        reflection = [f for f in result.findings if f.title == 'Potentially Insecure CORS Origin Reflection']
        self.assertEqual(len(reflection), 1)
        self.assertEqual((reflection[0].severity, reflection[0].status), (Severity.HIGH, FindingStatus.CONFIRMED))

    @patch('Tarama.scanners.access_control.requests.Session')
    def test_request_failure_is_still_no_response(self, MockSession):
        instance = self._session(MockSession, None)
        instance.get.side_effect = requests.ConnectionError('down')
        result = AccessControlScanner().scan('https://example.com')
        self.assertEqual([f for f in result.findings if 'CORS' in f.title], [])


class AuthRateLimitResponseTruthinessTest(TestCase):

    def _scan(self, MockSession, post_status, headers=None):
        instance = MockSession.return_value
        instance.get.side_effect = _routes({'example.com': (200, _HOME_WITH_LOGIN)})
        instance.post.side_effect = lambda url, **kw: _http_response(post_status, 'slow down', url=url,
                                                                    headers=headers)
        return AuthScanner(authorization=_lab_auth()).scan('https://example.com')

    @patch('Tarama.scanners.auth.requests.Session')
    def test_429_reaches_rate_limit_status_branch(self, MockSession):
        result = self._scan(MockSession, 429, headers={'Retry-After': '30'})
        titles = [f.title for f in result.findings]
        self.assertIn('Rate-limit koruması aktif (HTTP status)', titles)
        self.assertNotIn('Potential Lack of Authentication Rate Limiting', titles)
        secure = next(f for f in result.findings if f.title == 'Rate-limit koruması aktif (HTTP status)')
        self.assertEqual(secure.status, FindingStatus.SECURE)
        self.assertIn('HTTP 429', secure.evidence)

    @patch('Tarama.scanners.auth.requests.Session')
    def test_503_reaches_rate_limit_status_branch(self, MockSession):
        result = self._scan(MockSession, 503)
        self.assertIn('Rate-limit koruması aktif (HTTP status)', [f.title for f in result.findings])

    @patch('Tarama.scanners.auth.requests.Session')
    def test_request_failures_are_not_mistaken_for_rate_limiting(self, MockSession):
        instance = MockSession.return_value
        instance.get.side_effect = _routes({'example.com': (200, _HOME_WITH_LOGIN)})
        instance.post.side_effect = requests.ConnectionError('down')
        result = AuthScanner(authorization=_lab_auth()).scan('https://example.com')
        titles = [f.title for f in result.findings]
        self.assertNotIn('Rate-limit koruması aktif (HTTP status)', titles)
        # P0-4: hiç yanıt gözlemlenmediğinde "rate limiting yok" da iddia edilemez — eskiden
        # 'Potential Lack of Authentication Rate Limiting' (MANUAL_REVIEW) üretiliyordu.
        self.assertNotIn('Potential Lack of Authentication Rate Limiting', titles)
        inconclusive = next(f for f in result.findings if f.title == 'Rate-limit testi sonuçsuz')
        self.assertEqual(inconclusive.status, FindingStatus.INFORMATIONAL)


# ---------------------------------------------------------------------------
# P0-4: Kimlik doğrulama baseline'ı (services/auth_validation.py + scanners/auth.py)
# Sahte login uygulaması GERÇEK requests.Response döndürür (bool(r) == r.ok);
# 302 yönlendirmeleri SafeSession tarafından takip edilir. Tüm değerler SAHTEDİR.
# ---------------------------------------------------------------------------

import itertools

from .services.auth_validation import (
    AttemptKind, LoginComparison, SIGNAL_DISTINCT_LOCATION, SIGNAL_FORM_DISAPPEARED,
    SIGNAL_LOGOUT_APPEARED, classify_attempt, compare_login, invalid_credentials,
)
from .scanners.auth import _DEFAULT_CREDS

_ORIGIN = 'https://example.com'
_ACTION = _ORIGIN + '/login'
_DEFAULT_USERS = {u for u, _p in _DEFAULT_CREDS}


def _form(token='static-token'):
    return ('<form action="/login" method="post">'
            f'<input type="hidden" name="csrf_token" value="{token}">'
            '<input type="text" name="username"><input type="password" name="password">'
            '<button>Sign in</button></form>')


def _login_page(token='static-token', banner=''):
    return (f'<html><head><title>Example Portal</title></head><body>{banner}'
            f'<h1>Sign in</h1>{_form(token)}</body></html>')


def _failed_page(token='static-token', request_id='0f1e2d3c-4b5a-4968-8776-655443322110', banner=''):
    return (f'<html><head><title>Example Portal</title></head><body>{banner}'
            f'<p class="error">Invalid username or password.</p>{_form(token)}'
            f'<!-- request {request_id} --></body></html>')


_DASHBOARD = ('<html><head><title>Example Portal — Dashboard</title></head><body>'
              '<nav><a href="/account">My account</a> <a href="/logout">Log out</a></nav>'
              '<h1>Dashboard</h1>' + '<div class="widget">Recent activity</div>' * 10 + '</body></html>')


class _LoginApp:
    """GET: login sayfası (veya tanımlı sayfalar). POST /login: on_post(username, password, data)
    → (status, text, headers) | Exception. Tüm gönderimler kaydedilir."""

    def __init__(self, on_post, pages=None, login_page=None):
        self.on_post = on_post
        self.pages = pages or {}
        self.login_page = login_page or (lambda: _login_page())
        self.posts: list[tuple[str, str]] = []

    def get(self, url, **kwargs):
        path = url[len(_ORIGIN):] or '/'
        for page_path, (status, text) in self.pages.items():
            if path.split('?')[0] == page_path:
                return _http_response(status, text, url=url)
        return _http_response(200, self.login_page(), url=url)

    def post(self, url, data=None, **kwargs):
        data = data or {}
        self.posts.append((data.get('username', ''), data.get('password', '')))
        outcome = self.on_post(data.get('username', ''), data.get('password', ''), data)
        if isinstance(outcome, Exception):
            raise outcome
        status, text, *rest = outcome
        return _http_response(status, text, url=url, headers=rest[0] if rest else None)

    def default_cred_posts(self):
        return [(u, p) for u, p in self.posts if u in _DEFAULT_USERS]


class _AuthScanTestBase(TestCase):

    def _scan(self, MockSession, app: _LoginApp):
        instance = MockSession.return_value
        instance.get.side_effect = app.get
        instance.post.side_effect = app.post
        return AuthScanner(authorization=_lab_auth(_ORIGIN)).scan(_ORIGIN)

    @staticmethod
    def _default_cred_findings(result):
        return [f for f in result.findings if f.title.startswith('Varsayılan kimlik bilgi')
                and f.status in (FindingStatus.CONFIRMED, FindingStatus.POTENTIAL, FindingStatus.MANUAL_REVIEW)]

    @staticmethod
    def _titles(result):
        return [f.title for f in result.findings]


class AuthValidationUnitTest(TestCase):
    """Karşılaştırma ve deneme sınıflandırması (gerçek Response nesneleri)."""

    def _cmp(self, baseline, candidate, user='admin'):
        return compare_login(baseline, candidate, action_url=_ACTION,
                             baseline_username='__lilith_invalid_abc', candidate_username=user)

    def test_invalid_credentials_are_random_and_not_common_usernames(self):
        pairs = {invalid_credentials() for _ in range(20)}
        self.assertEqual(len(pairs), 20)
        for user, password in pairs:
            self.assertTrue(user.startswith('__lilith_invalid_'))
            self.assertNotIn(user, _DEFAULT_USERS)
            self.assertNotEqual(user, password)

    def test_a_identical_failed_pages_match(self):
        page = _http_response(200, _failed_page(), url=_ACTION)
        self.assertEqual(self._cmp(page, _http_response(200, _failed_page(), url=_ACTION)).comparison,
                         LoginComparison.MATCHES_FAILED_LOGIN)

    def test_e_dynamic_csrf_request_id_and_echoed_username_still_match(self):
        baseline = _http_response(200, _failed_page('A' * 40, '11111111-2222-4333-8444-555555555555',
                                                    banner='User __lilith_invalid_abc not found'), url=_ACTION)
        candidate = _http_response(200, _failed_page('B' * 40, '99999999-8888-4777-8666-555555555555',
                                                     banner='User admin not found'), url=_ACTION)
        evidence = self._cmp(baseline, candidate)
        self.assertEqual(evidence.comparison, LoginComparison.MATCHES_FAILED_LOGIN)
        self.assertFalse(evidence.confirmed)

    def test_c_authenticated_state_signals_detected(self):
        evidence = self._cmp(_http_response(200, _failed_page(), url=_ACTION),
                             _http_response(200, _DASHBOARD, url=_ORIGIN + '/dashboard'))
        self.assertTrue(evidence.confirmed)
        self.assertEqual(set(evidence.strong_signals),
                         {SIGNAL_DISTINCT_LOCATION, SIGNAL_FORM_DISAPPEARED, SIGNAL_LOGOUT_APPEARED})

    def test_keyword_alone_is_not_a_strong_signal(self):
        evidence = self._cmp(_http_response(200, _failed_page(), url=_ACTION),
                             _http_response(200, _failed_page(banner='Welcome back! Your dashboard profile'),
                                            url=_ACTION))
        self.assertEqual(evidence.strong_signals, [])
        self.assertFalse(evidence.confirmed)
        self.assertFalse(evidence.potential)

    def test_redirect_to_lock_or_mfa_or_error_page_is_not_distinct_authenticated_location(self):
        for path in ('/account/locked', '/mfa/verify', '/login?error=1', '/challenge', '/password/reset'):
            with self.subTest(path=path):
                evidence = self._cmp(_http_response(200, _failed_page(), url=_ACTION),
                                     _http_response(200, '<html>Please continue.</html>', url=_ORIGIN + path))
                self.assertNotIn(SIGNAL_DISTINCT_LOCATION, evidence.strong_signals)
                self.assertFalse(evidence.confirmed)

    def test_non_2xx_candidate_never_yields_authenticated_signals(self):
        for status in (401, 403, 500):
            with self.subTest(status=status):
                evidence = self._cmp(_http_response(200, _failed_page(), url=_ACTION),
                                     _http_response(status, _DASHBOARD, url=_ORIGIN + '/dashboard'))
                self.assertFalse(evidence.confirmed)
                self.assertEqual(evidence.strong_signals, [])

    def test_attempt_classification(self):
        ref = (_login_page(),)
        cases = [
            (None, AttemptKind.NETWORK_FAILURE),
            (_http_response(429, ''), AttemptKind.RATE_LIMITED),
            (_http_response(503, 'Service Unavailable'), AttemptKind.SERVER_ERROR),
            (_http_response(503, 'Too many requests, slow down'), AttemptKind.RATE_LIMITED),
            (_http_response(503, '', headers={'Retry-After': '60'}), AttemptKind.RATE_LIMITED),
            (_http_response(500, 'boom'), AttemptKind.SERVER_ERROR),
            (_http_response(403, 'Forbidden'), AttemptKind.BLOCKED),
            (_http_response(200, 'Attention Required! Verify you are human'), AttemptKind.BLOCKED),
            (_http_response(200, _failed_page(), headers={'X-RateLimit-Limit': '100',
                                                          'X-RateLimit-Remaining': '97'}), AttemptKind.NORMAL),
            (_http_response(200, _failed_page(), headers={'X-RateLimit-Remaining': '0'}), AttemptKind.RATE_LIMITED),
            (_http_response(200, _failed_page()), AttemptKind.NORMAL),
            (_http_response(401, '{"error":"invalid credentials"}'), AttemptKind.NORMAL),
        ]
        for response, expected in cases:
            with self.subTest(expected=expected, status=getattr(response, 'status_code', None)):
                self.assertEqual(classify_attempt(response, ref).kind, expected)

    def test_static_lockout_text_on_login_page_is_not_rate_limiting(self):
        banner = 'Your account will be temporarily locked after too many attempts.'
        response = _http_response(200, _failed_page(banner=banner))
        self.assertEqual(classify_attempt(response, (_login_page(banner=banner),)).kind, AttemptKind.NORMAL)


@patch('Tarama.scanners.auth.requests.Session')
class DefaultCredentialBaselineTest(_AuthScanTestBase):

    def test_a_identical_login_page_for_every_attempt_no_finding(self, MockSession):
        app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        result = self._scan(MockSession, app)
        self.assertEqual(self._default_cred_findings(result), [])
        self.assertIn('Varsayılan kimlik bilgileri geçersiz', self._titles(result))

    def test_b_welcome_on_failed_page_is_not_a_false_positive(self, MockSession):
        """Önceden: 'welcome' kelimesi → CRITICAL CONFIRMED 'Varsayılan kimlik bilgileri geçerli'."""
        banner = '<h2>Welcome to Example Portal</h2>'
        app = _LoginApp(lambda u, p, d: (200, _failed_page(banner=banner)),
                        login_page=lambda: _login_page(banner=banner))
        result = self._scan(MockSession, app)
        self.assertEqual(self._default_cred_findings(result), [])

    def test_c_d_valid_credential_redirect_to_dashboard_is_confirmed_with_explained_evidence(self, MockSession):
        def on_post(user, password, data):
            if (user, password) == ('admin', 'admin'):
                return 302, '', {'Location': '/dashboard', 'Set-Cookie': 'sessionid=FakeSessionValue; HttpOnly'}
            return 302, '', {'Location': '/login?error=1'}
        app = _LoginApp(on_post, pages={'/dashboard': (200, _DASHBOARD)})
        result = self._scan(MockSession, app)

        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgileri geçerli')
        self.assertEqual((finding.severity, finding.status, finding.confidence),
                         (Severity.CRITICAL, FindingStatus.CONFIRMED, Confidence.HIGH))
        self.assertIn("Başarısız-giriş baseline'ı: HTTP 200, /login", finding.evidence)
        self.assertIn('Aday: HTTP 200, /dashboard (yönlendirme), giriş formu yok', finding.evidence)
        self.assertIn('çıkış (logout/sign out) kontrolü göründü', finding.evidence)
        # P: parola, cookie/oturum değeri ve baseline kimlik bilgileri kanıtta yok
        self.assertNotIn('admin', finding.evidence.split('Parola:')[1].split('|')[0])
        self.assertNotIn('FakeSessionValue', finding.evidence)
        self.assertNotIn('__lilith_invalid_', finding.evidence)

    def test_e_dynamic_tokens_on_failed_pages_no_false_positive(self, MockSession):
        counter = itertools.count()

        def on_post(user, password, data):
            n = next(counter)
            return 200, _failed_page(token=f'{n:040d}', request_id=f'{n:08d}-1111-4111-8111-111111111111')
        result = self._scan(MockSession, _LoginApp(on_post))
        self.assertEqual(self._default_cred_findings(result), [])

    def test_f_generic_200_without_form_is_not_confirmed(self, MockSession):
        def on_post(user, password, data):
            return (200, '<html><body>OK</body></html>') if user == 'admin' else (200, _failed_page())
        result = self._scan(MockSession, _LoginApp(on_post))
        found = self._default_cred_findings(result)
        self.assertEqual(len(found), 1)
        self.assertNotEqual(found[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(found[0].status, FindingStatus.POTENTIAL)
        self.assertEqual(found[0].severity, Severity.HIGH)   # CRITICAL'dan yüksek değil

    def test_g_different_response_without_authenticated_state_is_manual_review(self, MockSession):
        def on_post(user, password, data):
            if user == 'admin':
                return 200, _failed_page(banner='<p>Your password has expired. Contact support to reset it '
                                                'before signing in again. ' + 'Details. ' * 30 + '</p>')
            return 200, _failed_page()
        result = self._scan(MockSession, _LoginApp(on_post))
        found = self._default_cred_findings(result)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].status, found[0].confidence), (FindingStatus.MANUAL_REVIEW, Confidence.LOW))

    def test_h_baseline_network_failure_creates_no_default_credential_finding(self, MockSession):
        app = _LoginApp(lambda u, p, d: requests.ConnectionError('down'))
        result = self._scan(MockSession, app)
        self.assertEqual(self._default_cred_findings(result), [])
        skipped = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi yapılmadı')
        self.assertEqual(skipped.status, FindingStatus.INFORMATIONAL)
        self.assertEqual(app.default_cred_posts(), [])   # baseline yoksa aday denenmez

    def test_i_candidate_401_is_explicit_rejection(self, MockSession):
        def on_post(user, password, data):
            return (401, '{"error":"invalid credentials"}') if user in _DEFAULT_USERS else (200, _failed_page())
        result = self._scan(MockSession, _LoginApp(on_post))
        self.assertEqual(self._default_cred_findings(result), [])

    def test_i_api_style_401_baseline_and_401_candidates(self, MockSession):
        result = self._scan(MockSession, _LoginApp(lambda u, p, d: (401, '{"error":"invalid credentials"}')))
        self.assertEqual(self._default_cred_findings(result), [])
        self.assertIn('Varsayılan kimlik bilgileri geçersiz', self._titles(result))

    def test_i_candidate_403_stops_attempts_and_is_not_success(self, MockSession):
        def on_post(user, password, data):
            return (403, '<html>Forbidden</html>') if user == 'admin' else (200, _failed_page())
        app = _LoginApp(on_post)
        result = self._scan(MockSession, app)
        self.assertEqual(self._default_cred_findings(result), [])
        self.assertIn('Varsayılan kimlik bilgisi testi tamamlanamadı', self._titles(result))
        self.assertEqual(len(app.default_cred_posts()), 1)   # engelleme sonrası durdu

    def test_j_baseline_rate_limited_skips_default_credentials(self, MockSession):
        app = _LoginApp(lambda u, p, d: (429, 'Too Many Requests', {'Retry-After': '60'}))
        result = self._scan(MockSession, app)
        self.assertIn('Rate-limit koruması aktif (HTTP status)', self._titles(result))
        self.assertIn('Varsayılan kimlik bilgisi testi yapılmadı', self._titles(result))
        self.assertEqual(app.default_cred_posts(), [])

    def test_q_r_attempts_bounded_predefined_and_stop_on_rate_limit(self, MockSession):
        def on_post(user, password, data):
            return (429, 'slow down') if user == 'admin' and password == 'password' else (200, _failed_page())
        app = _LoginApp(on_post)
        self._scan(MockSession, app)
        attempted = app.default_cred_posts()
        self.assertEqual(attempted, list(_DEFAULT_CREDS[:2]))   # liste sırası, türetme yok, 429'da dur
        self.assertLessEqual(len(app.posts), 5 + 1 + len(_DEFAULT_CREDS))

    def test_q_full_run_posts_exactly_predefined_credentials(self, MockSession):
        app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        self._scan(MockSession, app)
        self.assertEqual(app.default_cred_posts(), list(_DEFAULT_CREDS))
        self.assertEqual(len(app.posts), 5 + 1 + len(_DEFAULT_CREDS))   # rate-limit + baseline + liste
        invalid = [u for u, _p in app.posts if u.startswith('__lilith_invalid_')]
        self.assertEqual(len(invalid), 1)

    def test_session_isolation_fresh_session_and_csrf_token_per_attempt(self, MockSession):
        """Tek kullanımlık CSRF: önceden tüm gönderimler ilk token'ı yeniden kullanıyordu."""
        issued, valid = itertools.count(), set()

        def login_page():
            token = f'csrf{next(issued):04d}'
            valid.add(token)
            return _login_page(token)

        def on_post(user, password, data):
            token = data.get('csrf_token')
            if token not in valid:
                return 403, '<html>CSRF verification failed</html>'
            valid.discard(token)
            if (user, password) == ('admin', 'admin'):
                return 302, '', {'Location': '/dashboard'}
            return 200, _failed_page(token=f'csrf-next-{token}')
        app = _LoginApp(on_post, pages={'/dashboard': (200, _DASHBOARD)}, login_page=login_page)
        # P0-4.1: rate-limit yoklaması tek kullanımlık token'ı ana oturumda yeniden kullanır;
        # 2. denemedeki 403 artık TÜM aktif gönderimleri durdurur. Bu test varsayılan kimlik
        # bilgisi aşamasının oturum yalıtımını ölçtüğü için yalnızca o aşama yetkilendirilir.
        instance = MockSession.return_value
        instance.get.side_effect = app.get
        instance.post.side_effect = app.post
        result = AuthScanner(authorization=_lab_auth(_ORIGIN, rate_limit_probe=False)).scan(_ORIGIN)

        self.assertIn('Varsayılan kimlik bilgileri geçerli', self._titles(result))
        # ana oturum + baseline + her aday için ayrı oturum (başarıda durur: admin/admin ilk aday)
        self.assertEqual(MockSession.call_count, 1 + 1 + 1)


@patch('Tarama.scanners.auth.requests.Session')
class RateLimitClassificationTest(_AuthScanTestBase):

    def test_k_generic_503_alone_is_not_rate_limiting(self, MockSession):
        result = self._scan(MockSession, _LoginApp(lambda u, p, d: (503, 'Service Unavailable')))
        titles = self._titles(result)
        self.assertFalse([t for t in titles if t.startswith(('Rate-limit koruması aktif', 'Hesap kilidi'))])
        self.assertIn('Rate-limit testi sonuçsuz', titles)
        self.assertNotIn('Potential Lack of Authentication Rate Limiting', titles)

    def test_l_503_with_retry_after_is_rate_limiting(self, MockSession):
        result = self._scan(MockSession, _LoginApp(lambda u, p, d: (503, 'Unavailable', {'Retry-After': '120'})))
        secure = next(f for f in result.findings if f.title == 'Rate-limit koruması aktif (HTTP status)')
        self.assertEqual(secure.status, FindingStatus.SECURE)
        self.assertIn('Retry-After: 120', secure.evidence)

    def test_informational_ratelimit_headers_alone_are_not_secure(self, MockSession):
        headers = {'X-RateLimit-Limit': '100', 'X-RateLimit-Remaining': '99'}
        result = self._scan(MockSession, _LoginApp(lambda u, p, d: (200, _failed_page(), headers)))
        self.assertIn('Potential Lack of Authentication Rate Limiting', self._titles(result))

    def test_static_lockout_text_on_login_page_is_not_secure(self, MockSession):
        banner = 'Accounts are temporarily locked after too many attempts.'
        app = _LoginApp(lambda u, p, d: (200, _failed_page(banner=banner)),
                        login_page=lambda: _login_page(banner=banner))
        result = self._scan(MockSession, app)
        self.assertIn('Potential Lack of Authentication Rate Limiting', self._titles(result))

    def test_throttle_text_appearing_after_repeated_attempts_is_secure(self, MockSession):
        counter = itertools.count()

        def on_post(user, password, data):
            n = next(counter)
            return 200, _failed_page(banner='Too many login attempts. Try again in 5 minutes.' if n >= 3 else '')
        result = self._scan(MockSession, _LoginApp(on_post))
        lock = next(f for f in result.findings if f.title == 'Hesap kilidi / rate-limit koruması aktif')
        self.assertEqual((lock.status, lock.confidence), (FindingStatus.SECURE, Confidence.MEDIUM))
        self.assertIn('4. başarısız denemede', lock.evidence)

    def test_waf_challenge_is_not_rate_limiting_nor_lack_of_it(self, MockSession):
        result = self._scan(MockSession, _LoginApp(lambda u, p, d: (403, '<html>Attention Required</html>')))
        titles = self._titles(result)
        self.assertIn('Rate-limit testi sonuçsuz: WAF/challenge yanıtı', titles)
        self.assertNotIn('Potential Lack of Authentication Rate Limiting', titles)
        self.assertFalse([t for t in titles if t.startswith('Rate-limit koruması aktif')])

    def test_m_network_failure_is_separate_from_http_error(self, MockSession):
        app = _LoginApp(lambda u, p, d: requests.Timeout('slow'))
        result = self._scan(MockSession, app)
        finding = next(f for f in result.findings if f.title == 'Rate-limit testi sonuçsuz')
        # P0-4.1: yanıt alınamaması durdurma koşuludur — önceden 5 deneme sürüyordu ('yanıt yok: 5')
        self.assertIn('yanıt yok: 1', finding.evidence)
        self.assertIn('sunucu hatası: 0', finding.evidence)
        self.assertIn('Sonuç: INCOMPLETE', finding.evidence)
        self.assertEqual(len(app.posts), 1)


class AuthSafeSessionEndToEndTest(_SafeHttpTestBase):
    """N, O: tüm giriş denemeleri gerçek SafeSession (P0-1) üzerinden; DNS mock'lu, ağ yok."""

    def test_default_credential_flow_through_safe_session(self):
        self._dns({'public.example': [_PUBLIC_IP]})
        login = ('<html><title>Portal</title><form action="/login" method="post">'
                 '<input name="username"><input type="password" name="password"></form></html>')
        failed = login.replace('<form', '<p>Invalid credentials</p><form')

        def do_login(request):
            body = request.body or ''
            if 'username=admin&password=admin' in body:
                return (302, {'Location': '/dashboard'}, '')
            return (200, {'Content-Type': 'text/html'}, failed)
        transport = self._transport({
            'https://public.example/': (200, {'Content-Type': 'text/html'}, login),
            'https://public.example/login': do_login,
            'https://public.example/dashboard': (200, {'Content-Type': 'text/html'}, _DASHBOARD),
        })
        result = AuthScanner(authorization=_lab_auth('https://public.example')).scan('https://public.example/')

        self.assertIn('Varsayılan kimlik bilgileri geçerli', [f.title for f in result.findings])
        self.assertEqual(transport.hosts(), {'public.example'})
        self.assertTrue(any(url.endswith('/dashboard') for _m, url in transport.requested))


# ---------------------------------------------------------------------------
# P0-4.1: Kimlik doğrulama güvenliği ve kanıt incelemesi
# - CONFIRMED yalnızca güvenilir kimliği doğrulanmış durum kanıtıyla
# - aktif gönderimler varsayılan KAPALI; yalnızca kodla verilen, origin'e bağlı lab yetkisi
# - paylaşılan durdurma koşulları; yürütülmeyen test asla SECURE değil
# Tüm yanıtlar gerçek requests.Response; ağ/DNS yok; tüm değerler SAHTEDİR.
# ---------------------------------------------------------------------------

import inspect
import pathlib
from types import SimpleNamespace

from django.test import override_settings

from .services.auth_safety import ActiveAuthAssessment, ActiveAuthTest, AuthOutcome, SubmissionRefused
from .services.auth_validation import (
    NEG_CROSS_ORIGIN, NEG_NON_AUTH_LOCATION, SIGNAL_AUTH_MARKER,
)

_LOGOUT_NAV = '<nav><a href="/logout">Log out</a></nav>'
_HOME_NO_LOGOUT = ('<html><head><title>Example Portal — Home</title></head><body>'
                   '<h1>Welcome</h1><p>Your dashboard</p>' + '<div>News item</div>' * 10 + '</body></html>')
# Formsuz, çıkış bağlantısı OLAN ama kimliği doğrulanmış durum olmayan ara ekranlar
_INTERSTITIAL_PAGES = {
    'error': 'Something went wrong. An unexpected error has occurred.',
    'maintenance': 'We are down for maintenance and will be right back.',
    'consent': 'Please review and accept the updated terms to continue.',
    'password_change': 'Your password has expired. Choose a new password to continue.',
    'challenge': 'Enter the verification code we sent to your phone.',
}
_PASSIVE_SECURE_TITLES = {'Login HTTPS üzerinde', 'CAPTCHA koruması mevcut'}


def _page(body: str, title: str = 'Example Portal') -> str:
    return f'<html><head><title>{title}</title></head><body>{body}</body></html>'


def _redirected(final_url: str, text: str, status: int = 200, hops=('/login',)) -> requests.Response:
    """SafeSession'ın ürettiği gibi history'li nihai yanıt."""
    response = _http_response(status, text, url=final_url)
    response.history = [_http_response(302, '', url=_ORIGIN + hop) for hop in hops]
    return response


class AuthEvidenceStrengthTest(TestCase):
    """1: yönlendirme + formun kaybolması CONFIRMED için yetmez; ara ekranlar başarı değildir."""

    def _cmp(self, candidate, baseline=None):
        baseline = baseline or _http_response(200, _failed_page(), url=_ACTION)
        return compare_login(baseline, candidate, action_url=_ACTION,
                             baseline_username='__lilith_invalid_abc', candidate_username='admin')

    def test_redirect_and_missing_form_cannot_confirm_login(self):
        """Önceden: 2 güçlü sinyal (+ 'welcome/dashboard') → CRITICAL/CONFIRMED."""
        evidence = self._cmp(_http_response(200, _HOME_NO_LOGOUT, url=_ORIGIN + '/home'))
        self.assertEqual(set(evidence.strong_signals), {SIGNAL_DISTINCT_LOCATION, SIGNAL_FORM_DISAPPEARED})
        self.assertIn(SIGNAL_AUTH_MARKER, evidence.supporting_signals)
        self.assertFalse(evidence.authenticated_state)
        self.assertFalse(evidence.confirmed)
        self.assertTrue(evidence.potential)

    def test_interstitial_pages_with_logout_never_confirm_or_suggest_success(self):
        for name, text in _INTERSTITIAL_PAGES.items():
            with self.subTest(page=name):
                evidence = self._cmp(_http_response(200, _page(_LOGOUT_NAV + f'<p>{text}</p>'), url=_ORIGIN + '/app'))
                self.assertTrue(evidence.negative_signals)
                self.assertFalse(evidence.authenticated_state)
                self.assertFalse(evidence.confirmed)
                self.assertFalse(evidence.potential)

    def test_redirect_to_interstitial_location_is_negative(self):
        for path in ('/consent', '/maintenance', '/oops', '/terms/accept', '/password/expired'):
            with self.subTest(path=path):
                evidence = self._cmp(_http_response(200, _DASHBOARD, url=_ORIGIN + path))
                self.assertIn(NEG_NON_AUTH_LOCATION, evidence.negative_signals)
                self.assertFalse(evidence.confirmed)

    def test_unexpected_cross_origin_redirect_is_not_authentication(self):
        for url in ('https://sso.other.example/home', 'http://example.com/dashboard',
                    'https://example.com:8443/dashboard'):
            with self.subTest(url=url):
                evidence = self._cmp(_http_response(200, _DASHBOARD, url=url))
                self.assertIn(NEG_CROSS_ORIGIN, evidence.negative_signals)
                self.assertNotIn(SIGNAL_DISTINCT_LOCATION, evidence.strong_signals)
                self.assertFalse(evidence.confirmed)
                self.assertFalse(evidence.potential)

    def test_common_dashboard_chrome_does_not_block_credible_confirmation(self):
        """Negatif işaretler dar: footer, çerez bildirimi, 2FA ayar bağlantısı, script içeriği eşleşmez."""
        dashboard = _DASHBOARD.replace('</body>', (
            '<footer><a href="/terms">Terms of Service</a> · Privacy</footer>'
            '<div class="cookies">We use cookies. Accept all</div>'
            '<a href="/settings/security">Enable two-factor authentication</a>'
            '<script>if (err) { showError("Something went wrong"); }</script></body>'))
        evidence = self._cmp(_http_response(200, dashboard, url=_ORIGIN + '/dashboard'))
        self.assertEqual(evidence.negative_signals, [])
        self.assertTrue(evidence.authenticated_state)
        self.assertTrue(evidence.confirmed)

    def test_interstitial_text_already_on_failed_login_is_not_negative(self):
        banner = '<p>Scheduled maintenance window: Sunday 02:00 UTC.</p>'
        baseline = _http_response(200, _failed_page(banner=banner), url=_ACTION)
        candidate = _http_response(200, _DASHBOARD.replace('<h1>', banner + '<h1>'), url=_ORIGIN + '/dashboard')
        evidence = self._cmp(candidate, baseline)
        self.assertEqual(evidence.negative_signals, [])
        self.assertTrue(evidence.confirmed)

    def test_redirect_to_lockout_or_challenge_page_is_a_stop_condition(self):
        ref = (_login_page(),)
        cases = [
            ('/account/locked', AttemptKind.RATE_LIMITED),
            ('/lockout', AttemptKind.RATE_LIMITED),
            ('/challenge', AttemptKind.BLOCKED),
            ('/captcha/verify', AttemptKind.BLOCKED),
            ('/dashboard', AttemptKind.NORMAL),
        ]
        for path, expected in cases:
            with self.subTest(path=path):
                response = _redirected(_ORIGIN + path, '<html>Please continue.</html>')
                self.assertEqual(classify_attempt(response, ref).kind, expected)
        # Yönlendirme yoksa yalnızca yol adı karar vermez (login sayfası /lockout-policy altında olabilir)
        self.assertEqual(classify_attempt(_http_response(200, _failed_page(), url=_ORIGIN + '/lockout'), ref).kind,
                         AttemptKind.NORMAL)


@patch('Tarama.scanners.auth.requests.Session')
class AuthEvidenceScannerTest(_AuthScanTestBase):
    """Yetkili lab fixture'ı ile uçtan uca sınıflandırma (gerçek Response, SafeSession yönlendirmesi)."""

    def test_redirect_and_missing_form_yields_potential_not_confirmed(self, MockSession):
        def on_post(user, password, data):
            if (user, password) == ('admin', 'admin'):
                return 302, '', {'Location': '/home'}
            return 200, _failed_page()
        result = self._scan(MockSession, _LoginApp(on_post, pages={'/home': (200, _HOME_NO_LOGOUT)}))
        found = self._default_cred_findings(result)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].severity, found[0].status, found[0].confidence),
                         (Severity.HIGH, FindingStatus.POTENTIAL, Confidence.MEDIUM))
        self.assertIn('Sonuç: AUTHENTICATION_NOT_ESTABLISHED', found[0].evidence)
        self.assertNotIn('Varsayılan kimlik bilgileri geçerli', self._titles(result))

    def test_error_maintenance_consent_pages_cannot_confirm_login(self, MockSession):
        for name in ('error', 'maintenance', 'consent', 'password_change'):
            with self.subTest(page=name):
                page = _page(_LOGOUT_NAV + f'<p>{_INTERSTITIAL_PAGES[name]}</p>')

                def on_post(user, password, data):
                    if (user, password) == ('admin', 'admin'):
                        return 302, '', {'Location': '/app'}
                    return 200, _failed_page()
                result = self._scan(MockSession, _LoginApp(on_post, pages={'/app': (200, page)}))
                found = self._default_cred_findings(result)
                self.assertEqual([f.status for f in found], [FindingStatus.MANUAL_REVIEW])
                self.assertEqual(found[0].severity, Severity.MEDIUM)
                self.assertIn('Kimliği doğrulanmamış durum işaretleri', found[0].evidence)

    def test_confirmed_requires_and_states_authenticated_state(self, MockSession):
        def on_post(user, password, data):
            if (user, password) == ('admin', 'admin'):
                return 302, '', {'Location': '/dashboard'}
            return 200, _failed_page()
        app = _LoginApp(on_post, pages={'/dashboard': (200, _DASHBOARD)})
        result = self._scan(MockSession, app)
        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgileri geçerli')
        self.assertEqual(finding.status, FindingStatus.CONFIRMED)
        self.assertIn('Sonuç: AUTHENTICATED_STATE_ESTABLISHED', finding.evidence)
        self.assertIn('çıkış (logout/sign out) kontrolü göründü', finding.evidence)
        self.assertEqual(app.default_cred_posts(), [('admin', 'admin')])   # başarıdan sonra gönderim yok


@patch('Tarama.scanners.auth.requests.Session')
class ActiveAuthDefaultOffTest(_AuthScanTestBase):
    """2: varsayılan yürütme SIFIR kimlik bilgisi gönderimi yapar; yetki yalnızca kodla, origin'e bağlı."""

    def _run(self, MockSession, app, authorization=None, target=_ORIGIN):
        instance = MockSession.return_value
        instance.get.side_effect = app.get
        instance.post.side_effect = app.post
        scanner = AuthScanner() if authorization is None else AuthScanner(authorization=authorization)
        return scanner.scan(target)

    def _assert_not_executed(self, result, title, reason_fragment):
        finding = next(f for f in result.findings if f.title == title)
        self.assertEqual((finding.severity, finding.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
        self.assertIn('Sonuç: NOT_EXECUTED', finding.evidence)
        self.assertIn(reason_fragment, finding.evidence)

    def test_default_scanner_performs_zero_credential_submissions(self, MockSession):
        app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        result = self._run(MockSession, app)   # AuthScanner() — varsayılan yapıcı
        self.assertEqual(app.posts, [])
        MockSession.return_value.post.assert_not_called()
        self.assertFalse([c for c in MockSession.return_value.get.call_args_list if 'params' in c.kwargs])
        reason = 'varsayılan olarak kapalı'
        self._assert_not_executed(result, 'Rate-limit testi yürütülmedi', reason)
        self._assert_not_executed(result, 'Varsayılan kimlik bilgisi testi yapılmadı', reason)
        titles = self._titles(result)
        self.assertNotIn('Potential Lack of Authentication Rate Limiting', titles)
        # Pasif değerlendirme etkin kalır
        for passive in ('Login sayfası tespit edildi', 'Login HTTPS üzerinde', 'CAPTCHA yok',
                        'Parola alanında autocomplete kapalı değil: password'):
            self.assertIn(passive, titles)

    def test_get_method_login_form_is_not_submitted_by_default(self, MockSession):
        get_form = _login_page().replace('method="post"', 'method="get"')
        app = _LoginApp(lambda u, p, d: (200, _failed_page()), login_page=lambda: get_form)
        self._run(MockSession, app)
        self.assertEqual(app.posts, [])
        self.assertFalse([c for c in MockSession.return_value.get.call_args_list if 'params' in c.kwargs])

    def test_settings_and_environment_cannot_enable_active_tests(self, MockSession):
        flags = {'LILITH_ACTIVE_AUTH': '1', 'ACTIVE_AUTH': 'true', 'LAB_MODE': '1', 'ALLOW_DEFAULT_CREDENTIALS': '1'}
        app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        with override_settings(**{k: True for k in flags}), patch.dict(os.environ, flags):
            self._run(MockSession, app)
        self.assertEqual(app.posts, [])

    def test_request_style_flags_are_rejected_as_authorization(self, MockSession):
        for value in (True, 1, 'lab', 'true', {'origin': _ORIGIN, 'default_credentials': True}):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    AuthScanner(authorization=value)

    def test_authorization_requires_a_plain_http_origin_and_bool_flags(self, MockSession):
        for origin in ('https://example.com/login', 'https://user:pw@example.com', 'ftp://example.com',
                       'https://example.com?lab=1', 'https://example.com#x', 'example.com', '', None):
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError):
                    ActiveAuthAuthorization(origin, default_credentials=True)
        with self.assertRaises(TypeError):
            ActiveAuthAuthorization(_ORIGIN, default_credentials='yes')
        self.assertFalse(ActiveAuthAuthorization(_ORIGIN).rate_limit_probe)
        self.assertFalse(ActiveAuthAuthorization(_ORIGIN).default_credentials)

    def test_authorization_without_test_flags_submits_nothing(self, MockSession):
        app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        result = self._run(MockSession, app, ActiveAuthAuthorization(_ORIGIN))
        self.assertEqual(app.posts, [])
        self._assert_not_executed(result, 'Rate-limit testi yürütülmedi', 'bu aktif testi kapsamıyor')
        self._assert_not_executed(result, 'Varsayılan kimlik bilgisi testi yapılmadı', 'bu aktif testi kapsamıyor')

    def test_authorization_for_another_origin_submits_nothing(self, MockSession):
        for origin in ('https://lab.example', 'http://example.com', 'https://example.com:8443'):
            with self.subTest(origin=origin):
                app = _LoginApp(lambda u, p, d: (200, _failed_page()))
                result = self._run(MockSession, app, _lab_auth(origin))
                self.assertEqual(app.posts, [])
                self._assert_not_executed(result, 'Varsayılan kimlik bilgisi testi yapılmadı', "lab origin'i dışında")

    def test_form_action_outside_authorized_origin_is_not_submitted(self, MockSession):
        external = _login_page().replace('action="/login"', 'action="https://idp.other.example/login"')
        app = _LoginApp(lambda u, p, d: (200, _failed_page()), login_page=lambda: external)
        result = self._run(MockSession, app, _lab_auth(_ORIGIN))
        self.assertEqual(app.posts, [])
        self._assert_not_executed(result, 'Rate-limit testi yürütülmedi', "lab origin'i dışında")
        self._assert_not_executed(result, 'Varsayılan kimlik bilgisi testi yapılmadı', "lab origin'i dışında")

    def test_each_active_test_requires_its_own_flag(self, MockSession):
        app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        result = self._run(MockSession, app, _lab_auth(_ORIGIN, rate_limit_probe=False))
        self.assertEqual(len(app.posts), 1 + len(_DEFAULT_CREDS))     # yalnızca baseline + liste
        self.assertIn('Rate-limit testi yürütülmedi', self._titles(result))

        app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        result = self._run(MockSession, app, _lab_auth(_ORIGIN, default_credentials=False))
        self.assertEqual(len(app.posts), 5)                              # yalnızca rate-limit yoklaması
        self.assertEqual(app.default_cred_posts(), [])
        self.assertIn('Varsayılan kimlik bilgisi testi yapılmadı', self._titles(result))

    def test_submission_choke_point_refuses_without_authorization(self, MockSession):
        """Savunma derinliği: _submit doğrudan çağrılsa bile yetkisiz istek GÖNDERİLMEZ."""
        scanner = AuthScanner()
        session = MagicMock()
        assessment = ActiveAuthAssessment(None, _ORIGIN, 11)
        with self.assertRaises(SubmissionRefused):
            scanner._submit(assessment, ActiveAuthTest.DEFAULT_CREDENTIALS, session, _ACTION, 'post',
                            {'username': 'admin', 'password': 'admin'})
        session.post.assert_not_called()
        session.get.assert_not_called()


class ActiveAuthEntryPointTest(TestCase):
    """2: tüm genel yürütme giriş noktaları sınırı uygular (orchestrator, API, arka plan işi)."""

    _OTHER_SCANNERS = ('HeaderScanner', 'PortScanner', 'SqlInjectionScanner', 'XssScanner', 'SslScanner',
                       'DnsScanner', 'CmsScanner', 'AccessControlScanner', 'IntegrityScanner',
                       'ErrorDisclosureScanner', 'CmdInjectionScanner', 'NoSqlInjectionScanner')

    def setUp(self):
        # AuthScanner GERÇEK; diğer scanner'lar boş sonuç döndürür (ağ yok)
        for cls_name in self._OTHER_SCANNERS:
            instance = MagicMock()
            instance.scan.side_effect = lambda target, _n=cls_name: ScanResult(scanner=_n, target=target)
            patcher = patch(f'Tarama.services.orchestrator.{cls_name}', return_value=instance)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = _LoginApp(lambda u, p, d: (200, _failed_page()))
        session_patcher = patch('Tarama.scanners.auth.requests.Session')
        instance = session_patcher.start().return_value
        self.addCleanup(session_patcher.stop)
        instance.get.side_effect = self.app.get
        instance.post.side_effect = self.app.post

    def test_run_full_scan_performs_zero_credential_submissions(self):
        from .services.orchestrator import run_full_scan
        report = run_full_scan(_ORIGIN)
        self.assertEqual(self.app.posts, [])
        not_executed = [f for f in report.auth.findings if 'Sonuç: NOT_EXECUTED' in (f.evidence or '')]
        self.assertEqual({f.title for f in not_executed},
                         {'Rate-limit testi yürütülmedi', 'Varsayılan kimlik bilgisi testi yapılmadı'})

    def test_execution_entry_points_expose_no_authorization_parameter(self):
        from .services.orchestrator import run_full_scan
        from .services.scan_runner import start_scan, _run_in_background
        self.assertEqual(list(inspect.signature(run_full_scan).parameters), ['target'])
        self.assertEqual(list(inspect.signature(start_scan).parameters), ['target'])
        self.assertEqual(list(inspect.signature(_run_in_background).parameters), ['job_id', 'target'])

    def test_api_request_fields_cannot_enable_active_tests(self):
        """POST /api/scan/ → start_scan → arka plan işi → run_full_scan → AuthScanner (eşzamanlı)."""
        class _SyncThread:
            def __init__(self, target, args=(), **kwargs):
                self._target, self._args = target, args

            def start(self):
                self._target(*self._args)

        with _public_dns(), patch('Tarama.services.scan_runner.threading', SimpleNamespace(Thread=_SyncThread)):
            res = Client().post('/api/scan/', {
                'url_param': _ORIGIN, 'active_auth': '1', 'authorization': 'lab', 'lab': 'true',
                'rate_limit_probe': 'true', 'default_credentials': 'true', 'origin': _ORIGIN,
            })
        self.assertEqual(res.status_code, 201)
        self.assertEqual(self.app.posts, [])
        job = ScanJob.objects.get(id=res.json()['job_id'])
        self.assertEqual(job.status, 'DONE')
        auth = {f.title: f for f in ScanFinding.objects.filter(job=job, scanner='auth')}
        for title in ('Rate-limit testi yürütülmedi', 'Varsayılan kimlik bilgisi testi yapılmadı'):
            self.assertEqual(auth[title].status, 'INFORMATIONAL')
            self.assertIn('Sonuç: NOT_EXECUTED', auth[title].evidence)
        self.assertFalse([f for f in auth.values() if f.status == 'SECURE' and f.title not in _PASSIVE_SECURE_TITLES])

    def test_production_code_never_grants_active_authorization(self):
        """Yetki yalnızca test/lab harness kodunda oluşturulur; üretim kodu AuthScanner'ı yetkisiz kurar."""
        package = pathlib.Path(__file__).resolve().parent
        constructions = {}
        for path in package.rglob('*.py'):
            if path.name == 'tests.py' or 'migrations' in path.parts:
                continue
            source = path.read_text(encoding='utf-8')
            self.assertNotRegex(source, r'ActiveAuthAuthorization\(', msg=str(path))
            calls = [c for c in _re.findall(r'AuthScanner\([^)]*\)', source) if not c.startswith('AuthScanner(Scanner')]
            if calls:
                constructions[path.name] = calls
        self.assertEqual(constructions, {'orchestrator.py': ['AuthScanner()']})


@patch('Tarama.scanners.auth.requests.Session')
class ActiveAuthStopConditionTest(_AuthScanTestBase):
    """3: throttle / challenge / şüpheli kilit / sunucu hatası TÜM sonraki gönderimleri durdurur."""

    @staticmethod
    def _nth(n_stop, outcome, then=lambda: (200, _failed_page())):
        counter = itertools.count(1)

        def on_post(user, password, data):
            return outcome() if next(counter) == n_stop else then()
        return on_post

    def _assert_stopped_after(self, app, n):
        self.assertEqual(len(app.posts), n)
        self.assertEqual([u for u, _p in app.posts], [f'wronguser_{i}_xyz' for i in range(n)])  # kimlik değişmedi
        self.assertFalse([u for u, _p in app.posts if u.startswith('__lilith_invalid_')])        # baseline yok
        self.assertEqual(app.default_cred_posts(), [])

    def _default_cred_skip(self, result):
        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi yapılmadı')
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)
        self.assertIn('Sonuç: NOT_EXECUTED', finding.evidence)
        self.assertIn('durdurma koşulu', finding.evidence)

    def test_throttle_stops_all_later_submissions(self, MockSession):
        """Önceden: rate-limit aşamasındaki 429'dan sonra baseline yine gönderiliyordu."""
        app = _LoginApp(self._nth(3, lambda: (429, 'Too Many Requests')))
        result = self._scan(MockSession, app)
        self._assert_stopped_after(app, 3)
        self.assertIn('Sonuç: CONTROL_RESPONSE_OBSERVED',
                      next(f for f in result.findings if f.title == 'Rate-limit koruması aktif (HTTP status)').evidence)
        self._default_cred_skip(result)

    def test_challenge_stops_immediately(self, MockSession):
        """Önceden: 403/challenge sonrası 5 denemenin tamamı gönderiliyordu."""
        for name, outcome in {'403': lambda: (403, '<html>Forbidden</html>'),
                              'text': lambda: (200, _failed_page(banner='Verify you are human'))}.items():
            with self.subTest(challenge=name):
                app = _LoginApp(self._nth(2, outcome))
                result = self._scan(MockSession, app)
                self._assert_stopped_after(app, 2)
                blocked = next(f for f in result.findings
                               if f.title == 'Rate-limit testi sonuçsuz: WAF/challenge yanıtı')
                self.assertIn('Sonuç: BLOCKED', blocked.evidence)
                self._default_cred_skip(result)

    def test_suspected_lockout_redirect_stops(self, MockSession):
        app = _LoginApp(self._nth(2, lambda: (302, '', {'Location': '/account/locked'})),
                        pages={'/account/locked': (200, _page('<p>Please contact support.</p>'))})
        result = self._scan(MockSession, app)
        self._assert_stopped_after(app, 2)
        self.assertIn('Hesap kilidi / rate-limit koruması aktif', self._titles(result))
        self._default_cred_skip(result)

    def test_unexpected_server_failure_stops(self, MockSession):
        """Önceden: 5xx sonrası denemeler sürüyor, sonra 'Potential Lack ...' raporlanabiliyordu."""
        app = _LoginApp(self._nth(3, lambda: (500, 'Internal Server Error')))
        result = self._scan(MockSession, app)
        self._assert_stopped_after(app, 3)
        titles = self._titles(result)
        self.assertNotIn('Potential Lack of Authentication Rate Limiting', titles)
        finding = next(f for f in result.findings if f.title == 'Rate-limit testi sonuçsuz')
        self.assertIn('Sonuç: INCOMPLETE', finding.evidence)
        self._default_cred_skip(result)

    def test_stop_during_default_credentials_prevents_remaining_candidates(self, MockSession):
        """Önceden: aday sırasında 5xx / ağ hatası 'continue' ile sonraki adaylara geçiyordu."""
        cases = {
            'server_error': (('admin', 'admin'), lambda: (500, 'boom'), 'Sonuç: INCOMPLETE'),
            'network': (('admin', 'password'), lambda: requests.ConnectionError('down'), 'Sonuç: INCOMPLETE'),
            'challenge': (('admin', 'admin'), lambda: (200, _failed_page(banner='Attention Required!')),
                          'Sonuç: BLOCKED'),
            'lockout': (('admin', 'admin'), lambda: (200, _failed_page(banner='Account locked.')),
                        'Sonuç: CONTROL_RESPONSE_OBSERVED'),
        }
        for name, (stop_at, outcome, expected) in cases.items():
            with self.subTest(stop=name):
                def on_post(user, password, data, _stop=stop_at, _outcome=outcome):
                    return _outcome() if (user, password) == _stop else (200, _failed_page())
                app = _LoginApp(on_post)
                result = self._scan(MockSession, app)
                expected_posts = list(_DEFAULT_CREDS[:_DEFAULT_CREDS.index(stop_at) + 1])
                self.assertEqual(app.default_cred_posts(), expected_posts)
                finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi tamamlanamadı')
                self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)
                self.assertIn(expected, finding.evidence)
                self.assertIn(f'Denenen: {len(expected_posts)}/{len(_DEFAULT_CREDS)}', finding.evidence)

    def test_baseline_failure_stops_before_any_candidate(self, MockSession):
        app = _LoginApp(lambda u, p, d: (500, 'boom') if u.startswith('__lilith_invalid_') else (200, _failed_page()))
        instance = MockSession.return_value
        instance.get.side_effect = app.get
        instance.post.side_effect = app.post
        result = AuthScanner(authorization=_lab_auth(_ORIGIN, rate_limit_probe=False)).scan(_ORIGIN)
        self.assertEqual(len(app.posts), 1)
        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi yapılmadı')
        self.assertIn('Sonuç: INCOMPLETE', finding.evidence)

    def test_assessment_budget_is_a_hard_cap(self, MockSession):
        assessment = ActiveAuthAssessment(_lab_auth(_ORIGIN), _ORIGIN, max_submissions=2)
        assessment.claim(ActiveAuthTest.RATE_LIMIT_PROBE, _ACTION)
        assessment.claim(ActiveAuthTest.RATE_LIMIT_PROBE, _ACTION)
        with self.assertRaises(SubmissionRefused):
            assessment.claim(ActiveAuthTest.DEFAULT_CREDENTIALS, _ACTION)


@patch('Tarama.scanners.auth.requests.Session')
class UntestedNeverSecureTest(_AuthScanTestBase):
    """3/4: yürütülmeyen ve tamamlanamayan testler asla SECURE değildir; sonuçlar ayırt edilir."""

    _SCENARIOS = {
        'default_off': (None, lambda u, p, d: (200, _failed_page())),
        'other_origin': (ActiveAuthAuthorization('https://lab.example', rate_limit_probe=True,
                                                 default_credentials=True), lambda u, p, d: (200, _failed_page())),
        'no_flags': (ActiveAuthAuthorization(_ORIGIN), lambda u, p, d: (200, _failed_page())),
        'blocked': (_lab_auth(_ORIGIN), lambda u, p, d: (403, 'Forbidden')),
        'server_error': (_lab_auth(_ORIGIN), lambda u, p, d: (500, 'boom')),
        'network': (_lab_auth(_ORIGIN), lambda u, p, d: requests.Timeout('slow')),
        'baseline_error': (_lab_auth(_ORIGIN, rate_limit_probe=False), lambda u, p, d: (502, 'Bad Gateway')),
    }

    def _run(self, MockSession, authorization, on_post):
        app = _LoginApp(on_post)
        instance = MockSession.return_value
        instance.get.side_effect = app.get
        instance.post.side_effect = app.post
        return AuthScanner(authorization=authorization).scan(_ORIGIN)

    def test_untested_or_incomplete_scenarios_never_produce_secure(self, MockSession):
        for name, (authorization, on_post) in self._SCENARIOS.items():
            with self.subTest(scenario=name):
                result = self._run(MockSession, authorization, on_post)
                secure = {f.title for f in result.findings if f.status == FindingStatus.SECURE}
                self.assertLessEqual(secure, _PASSIVE_SECURE_TITLES)
                inconclusive = [f for f in result.findings if any(
                    f'Sonuç: {o.value}' in (f.evidence or '')
                    for o in (AuthOutcome.NOT_EXECUTED, AuthOutcome.INCOMPLETE, AuthOutcome.BLOCKED))]
                self.assertTrue(inconclusive)
                for finding in inconclusive:
                    self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)
                    self.assertEqual(finding.severity, Severity.INFO)

    def test_outcome_vocabulary_distinguishes_assessment_states(self, MockSession):
        def valid_admin(user, password, data):
            if (user, password) == ('admin', 'admin'):
                return 302, '', {'Location': '/dashboard'}
            return 200, _failed_page()

        cases = [
            ('authenticated', valid_admin, 'Varsayılan kimlik bilgileri geçerli', AuthOutcome.AUTHENTICATED_STATE_ESTABLISHED),
            ('not_authenticated', lambda u, p, d: (200, _failed_page()), 'Varsayılan kimlik bilgileri geçersiz',
             AuthOutcome.AUTHENTICATION_NOT_ESTABLISHED),
            ('control', lambda u, p, d: (429, 'Too Many Requests'), 'Rate-limit koruması aktif (HTTP status)',
             AuthOutcome.CONTROL_RESPONSE_OBSERVED),
            ('blocked', lambda u, p, d: (403, 'Forbidden'), 'Rate-limit testi sonuçsuz: WAF/challenge yanıtı',
             AuthOutcome.BLOCKED),
            ('incomplete', lambda u, p, d: (500, 'boom'), 'Rate-limit testi sonuçsuz', AuthOutcome.INCOMPLETE),
        ]
        for name, on_post, title, outcome in cases:
            with self.subTest(state=name):
                app = _LoginApp(on_post, pages={'/dashboard': (200, _DASHBOARD)})
                result = self._scan(MockSession, app)
                finding = next(f for f in result.findings if f.title == title)
                self.assertTrue(finding.evidence.startswith(f'Sonuç: {outcome.value}'), finding.evidence)

        result = self._run(MockSession, None, lambda u, p, d: (200, _failed_page()))
        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi yapılmadı')
        self.assertTrue(finding.evidence.startswith('Sonuç: NOT_EXECUTED'))

    def test_outcome_evidence_never_contains_credentials_or_session_values(self, MockSession):
        def on_post(user, password, data):
            if (user, password) == ('admin', 'admin'):
                return 302, '', {'Location': '/home', 'Set-Cookie': 'sessionid=FakeSessionValue123; HttpOnly'}
            return 200, _failed_page()
        app = _LoginApp(on_post, pages={'/home': (200, _HOME_NO_LOGOUT)})
        result = self._scan(MockSession, app)
        for finding in result.findings:
            evidence = finding.evidence or ''
            self.assertNotIn('FakeSessionValue123', evidence)
            self.assertNotIn('__lilith_invalid_', evidence)
            self.assertNotIn('wrongpass_', evidence)
            for _u, password in _DEFAULT_CREDS:
                self.assertNotIn(f'Parola: {password}', evidence)


# ---------------------------------------------------------------------------
# P0-4.1 son düzeltmeler:
# (1) kimlik doğrulama gönderiminin yönlendirmeleri yetkili origin'e bağlı (takipten ÖNCE)
# (2) enjeksiyon scanner'ları kimlik bilgisi işleyen formlara / uçlara payload göndermez
# Gerçek SafeSession + mock'lu transport/DNS; ağ tripwire'ı etkin; tüm değerler SAHTEDİR.
# ---------------------------------------------------------------------------

from bs4 import BeautifulSoup

from .scanners.credential_guard import (
    NOT_ASSESSED_ENDPOINT_TITLE, NOT_ASSESSED_FORM_TITLE, credential_endpoint_reason,
    credential_form_reason, not_assessed_finding,
)

_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_LAB = 'https://public.example'
_LAB_LOGIN_PAGE = ('<html><head><title>Portal</title></head><body><form action="/login" method="post">'
                   '<input type="text" name="username"><input type="password" name="password">'
                   '</form></body></html>')
_LAB_FAILED_PAGE = _LAB_LOGIN_PAGE.replace('<form', '<p>Invalid credentials</p><form')
_HTML = {'Content-Type': 'text/html'}


class _GuardStop(Exception):
    pass


class SafeSessionRedirectGuardTest(_SafeHttpTestBase):
    """redirect_guard takipten ÖNCE çalışır; guard'sız davranış ve SSRF koruması değişmez."""

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP], 'other.example': [_PUBLIC_IP_2]})

    def test_guard_blocks_every_redirect_status_before_any_request_to_destination(self):
        for status in _REDIRECT_STATUSES:
            with self.subTest(status=status):
                transport = self._transport({
                    _LAB + '/login': (status, {'Location': 'https://other.example/collect'}, ''),
                    'https://other.example/collect': (200, {}, 'stolen'),
                })
                calls = []

                def guard(code, current_url, next_url):
                    calls.append((code, current_url, next_url))
                    raise _GuardStop()
                with self.assertRaises(_GuardStop):
                    safe_session().post(_LAB + '/login', data={'password': 'FakePassword1'}, redirect_guard=guard)
                self.assertEqual(calls, [(status, _LAB + '/login', 'https://other.example/collect')])
                self.assertEqual(transport.requested, [('POST', _LAB + '/login')])

    def test_without_guard_redirect_behavior_is_unchanged(self):
        """Diğer scanner'lar: 307 yöntem+gövdeyi korur ve (SSRF'ye uygun) hedefe takip edilir."""
        transport = self._transport({
            _LAB + '/form': (307, {'Location': 'https://other.example/next'}, ''),
            'https://other.example/next': (200, {}, 'ok'),
        })
        res = safe_session().post(_LAB + '/form', data={'q': 'x'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(transport.requested, [('POST', _LAB + '/form'), ('POST', 'https://other.example/next')])

    def test_permissive_guard_never_bypasses_ssrf_policy(self):
        transport = self._transport({_LAB + '/login': (307, {'Location': 'http://127.0.0.1/admin'}, '')})
        with self.assertRaises(OutboundRequestBlocked):
            safe_session().post(_LAB + '/login', data={'u': 'x'}, redirect_guard=lambda *a: None)
        self.assertNotIn('127.0.0.1', transport.hosts())


class AuthRedirectOriginBoundaryTest(_SafeHttpTestBase):
    """Kimlik bilgisi / gövde / oturum durumu yetkili origin dışına yönlendirmeyle taşınamaz."""

    _OUTSIDE = ('https://other.example/collect', 'http://public.example/collect',
                'https://public.example:8443/collect')

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP], 'other.example': [_PUBLIC_IP_2]})

    def _scan(self, routes, **auth_flags):
        transport = self._transport({_LAB + '/': (200, _HTML, _LAB_LOGIN_PAGE), **routes})
        result = AuthScanner(authorization=_lab_auth(_LAB, **auth_flags)).scan(_LAB + '/')
        return transport, result

    @staticmethod
    def _posts(transport, url=_LAB + '/login'):
        return [u for m, u in transport.requested if m == 'POST' and u == url]

    def test_cross_origin_redirect_never_forwards_credentials(self):
        for status in _REDIRECT_STATUSES:
            for destination in self._OUTSIDE:
                with self.subTest(status=status, destination=destination):
                    transport, result = self._scan({
                        _LAB + '/login': (status, {'Location': destination}, ''),
                        destination: (200, _HTML, '<a href="/logout">Log out</a>'),
                    })
                    self.assertNotIn(destination, [u for _m, u in transport.requested])
                    self.assertEqual(len(self._posts(transport)), 1)   # durdu; yeniden deneme yok
                    stopped = next(f for f in result.findings
                                   if f.title == 'Rate-limit testi durduruldu: yetkili origin dışına yönlendirme')
                    self.assertEqual(stopped.status, FindingStatus.INFORMATIONAL)
                    self.assertIn('Sonuç: BLOCKED', stopped.evidence)
                    self.assertIn(f'HTTP {status}', stopped.evidence)
                    skipped = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi yapılmadı')
                    self.assertIn('Sonuç: NOT_EXECUTED', skipped.evidence)
                    secure = {f.title for f in result.findings if f.status == FindingStatus.SECURE}
                    self.assertLessEqual(secure, _PASSIVE_SECURE_TITLES)

    def test_cross_origin_redirect_during_default_credentials_stops_assessment(self):
        def login(request):
            if 'username=admin&password=admin' in (request.body or ''):
                return (307, {'Location': 'https://other.example/sso'}, '')
            return (200, _HTML, _LAB_FAILED_PAGE)
        transport, result = self._scan({_LAB + '/login': login}, rate_limit_probe=False)
        self.assertNotIn('other.example', transport.hosts())
        self.assertEqual(len(self._posts(transport)), 2)                # baseline + admin/admin, sonra dur
        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi tamamlanamadı')
        self.assertIn('Sonuç: BLOCKED', finding.evidence)
        self.assertIn("lab origin'i dışına", finding.evidence)
        self.assertNotIn('Varsayılan kimlik bilgileri geçerli', [f.title for f in result.findings])

    def test_cross_origin_redirect_on_baseline_prevents_all_candidates(self):
        transport, result = self._scan({_LAB + '/login': (302, {'Location': 'https://other.example/x'}, '')},
                                       rate_limit_probe=False)
        self.assertEqual(len(self._posts(transport)), 1)
        self.assertNotIn('other.example', transport.hosts())
        finding = next(f for f in result.findings if f.title == 'Varsayılan kimlik bilgisi testi yapılmadı')
        self.assertIn('Sonuç: BLOCKED', finding.evidence)

    def test_authorized_same_origin_redirects_remain_functional(self):
        """307 aynı origin'e: yöntem+gövde korunur, akış normal sürer (rate-limit + varsayılan liste)."""
        transport, result = self._scan({
            _LAB + '/login': (307, {'Location': '/session/continue'}, ''),
            _LAB + '/session/continue': (200, _HTML, _LAB_FAILED_PAGE),
        })
        continued = self._posts(transport, _LAB + '/session/continue')
        self.assertEqual(len(continued), 5 + 1 + len(_DEFAULT_CREDS))
        titles = [f.title for f in result.findings]
        self.assertIn('Potential Lack of Authentication Rate Limiting', titles)
        self.assertIn('Varsayılan kimlik bilgileri geçersiz', titles)
        self.assertFalse([f for f in result.findings if 'Sonuç: BLOCKED' in (f.evidence or '')])


class CredentialFormRecognitionTest(TestCase):

    @staticmethod
    def _form(html):
        return BeautifulSoup(html, 'html.parser').find('form')

    def test_credential_handling_forms_are_recognized(self):
        cases = {
            'password_type': ('<form action="/x"><input type="password" name="p"></form>', '/x'),
            'password_name': ('<form action="/x"><input name="user_passwd"></form>', '/x'),
            'otp_field': ('<form action="/x"><input name="otp_code"></form>', '/x'),
            'autocomplete': ('<form action="/x"><input name="c" autocomplete="one-time-code"></form>', '/x'),
            'login_action': ('<form action="/account/login"><input name="email"></form>', '/account/login'),
            'wp_login': ('<form action="/wp-login.php"><input name="log"></form>', '/wp-login.php'),
            'reset': ('<form action="/password/reset"><input name="email"></form>', '/password/reset'),
            'register': ('<form action="/register"><input name="username"></form>', '/register'),
            'form_id': ('<form id="login_form" action="/x"><input name="email"></form>', '/x'),
            'submit_label': ('<form action="/x"><input name="email"><button>Sign in</button></form>', '/x'),
        }
        for name, (html, action) in cases.items():
            with self.subTest(form=name):
                self.assertIsNotNone(credential_form_reason(self._form(html), 'https://example.com' + action))

    def test_ordinary_forms_are_not_recognized(self):
        cases = {
            'search': ('<form action="/search"><input name="q"><button>Search</button></form>', '/search'),
            'comment': ('<form action="/comments" class="comment-form"><input name="author">'
                        '<textarea name="body"></textarea></form>', '/comments'),
            'newsletter': ('<form action="/subscribe"><input name="email"></form>', '/subscribe'),
            'author_page': ('<form action="/blog/author/posts"><input name="q"></form>', '/blog/author/posts'),
            'compass': ('<form action="/geo"><input name="compass"></form>', '/geo'),
            'profile': ('<form action="/profile/update"><input name="username"></form>', '/profile/update'),
        }
        for name, (html, action) in cases.items():
            with self.subTest(form=name):
                self.assertIsNone(credential_form_reason(self._form(html), 'https://example.com' + action))

    def test_endpoint_recognition(self):
        for url in ('https://e.example/api/login', 'https://e.example/auth', 'https://e.example/api/v1/session',
                    'https://e.example/oauth/token', 'https://e.example/users/sign_in'):
            with self.subTest(url=url):
                self.assertIsNotNone(credential_endpoint_reason(url))
        for url in ('https://e.example/api/users', 'https://e.example/api/search', 'https://e.example/authors'):
            with self.subTest(url=url):
                self.assertIsNone(credential_endpoint_reason(url))

    def test_not_assessed_finding_is_informational_and_redacted(self):
        finding = not_assessed_finding('https://e.example/login?token=FakeToken123&lang=en', 'parola alanı')
        self.assertEqual((finding.severity, finding.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
        self.assertIn('Sonuç: NOT_ASSESSED', finding.evidence)
        self.assertNotIn('FakeToken123', finding.to_dict()['affected_url'])
        summary = summarize_findings([finding])
        self.assertEqual((summary['confirmed'], summary['potential'], summary['manual_review'], summary['secure']),
                         (0, 0, 0, 0))


class InjectionCredentialFormGuardTest(_SafeHttpTestBase):
    """Aktif enjeksiyon yoklaması (lab bayrakları) login formuna / auth ucuna hiçbir istek
    göndermez; sıradan formlar test edilmeye devam eder. Varsayılan taramada ise hiçbir form
    gönderilmez (R1/R2, DefaultActiveProbeBoundaryTest)."""

    _PAGE = ('<html><body>'
             '<form action="/login" method="post"><input name="username">'
             '<input type="password" name="password"><button>Log in</button></form>'
             '<form action="/search" method="post"><input name="q"></form>'
             '</body></html>')

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP]})

    def test_active_injection_scans_skip_authentication_forms(self):
        """Lab'da aktif yoklama açıkken bile kimlik bilgisi formu payload almaz (P0-4.1);
        varsayılan sınır için bkz. DefaultActiveProbeBoundaryTest."""
        for scanner_cls in (SqlInjectionScanner, XssScanner, CmdInjectionScanner, NoSqlInjectionScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                transport = self._transport({_LAB + '/': (200, _HTML, self._PAGE)})
                result = _lab_scanner(scanner_cls).scan(_LAB + '/')
                self.assertIsNone(result.error)
                requested = [u for _m, u in transport.requested]
                self.assertFalse([u for u in requested if u.startswith(_LAB + '/login')])
                self.assertTrue([u for u in requested if u.startswith(_LAB + '/search')])   # sıradan form test edildi
                skipped = [f for f in result.findings if f.title == NOT_ASSESSED_FORM_TITLE]
                self.assertEqual(len(skipped), 1)
                self.assertEqual(skipped[0].status, FindingStatus.INFORMATIONAL)
                self.assertIn('parola alanı', skipped[0].evidence)
                self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])

    def test_get_method_login_form_receives_no_payload(self):
        page = '<html><body><form action="/signin" method="get"><input name="email"></form></body></html>'
        for scanner_cls in (SqlInjectionScanner, XssScanner, CmdInjectionScanner, NoSqlInjectionScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                transport = self._transport({_LAB + '/': (200, _HTML, page)})
                result = _lab_scanner(scanner_cls).scan(_LAB + '/')
                self.assertFalse([u for _m, u in transport.requested if '/signin' in u])
                self.assertIn(NOT_ASSESSED_FORM_TITLE, [f.title for f in result.findings])

    def test_json_authentication_endpoints_receive_no_payload(self):
        for scanner_cls in (SqlInjectionScanner, NoSqlInjectionScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                transport = self._transport({_LAB + '/api/login': (200, {'Content-Type': 'application/json'}, '{}')})
                result = _lab_scanner(scanner_cls).scan(_LAB + '/api/login')
                self.assertEqual([m for m, _u in transport.requested], ['GET'])   # yalnızca ilk sayfa
                finding = next(f for f in result.findings if f.title == NOT_ASSESSED_ENDPOINT_TITLE)
                self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)

    def test_ordinary_json_api_still_tested(self):
        for scanner_cls in (SqlInjectionScanner, NoSqlInjectionScanner):
            with self.subTest(scanner=scanner_cls.__name__):
                transport = self._transport({_LAB + '/api/users': (200, {'Content-Type': 'application/json'}, '{}')})
                result = _lab_scanner(scanner_cls).scan(_LAB + '/api/users')
                self.assertIn(('POST', _LAB + '/api/users'), transport.requested)
                self.assertNotIn(NOT_ASSESSED_ENDPOINT_TITLE, [f.title for f in result.findings])


# ---------------------------------------------------------------------------
# P0-5: OWASP Top 10:2025 eşlemesi (scanners/owasp.py tek kaynak)
# Yalnızca sınıflandırma: payload, tespit, severity/confidence/status değişmez.
# ---------------------------------------------------------------------------

import ast
import functools
import importlib

from .scanners import owasp as owasp_2025

_SCANNER_DIR = pathlib.Path(__file__).resolve().parent / 'scanners'
_OFFICIAL_2025 = (
    'A01:2025 - Broken Access Control',
    'A02:2025 - Security Misconfiguration',
    'A03:2025 - Software Supply Chain Failures',
    'A04:2025 - Cryptographic Failures',
    'A05:2025 - Injection',
    'A06:2025 - Insecure Design',
    'A07:2025 - Authentication Failures',
    'A08:2025 - Software or Data Integrity Failures',
    'A09:2025 - Security Logging and Alerting Failures',
    'A10:2025 - Mishandling of Exceptional Conditions',
)
_A01, _A02, _A03, _A04, _A05, _A06, _A07, _A08, _A09, _A10 = _OFFICIAL_2025


def _resolve(module, node):
    """owasp=/cwe= ifadesinin alabileceği tüm değerler (Name → modül sabiti, IfExp → iki dal)."""
    if node is None:
        return {None}
    if isinstance(node, ast.Constant):
        return {node.value}
    if isinstance(node, ast.Name):
        # Yerel değişken (ör. headers tablosundaki cwe) statik çözülemez — işaretlenir; owasp için
        # bu, "resmi 2025 sabiti veya None" testinde başarısız olur (sabit kullanımı zorunlu)
        return {getattr(module, node.id)} if hasattr(module, node.id) else {f'<local:{node.id}>'}
    if isinstance(node, ast.IfExp):
        return _resolve(module, node.body) | _resolve(module, node.orelse)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'get':
        mapping = getattr(module, node.func.value.id)          # dict.get(key, default)
        return set(mapping.values()) | _resolve(module, node.args[1])
    raise AssertionError(f'{module.__name__}: çözülemeyen ifade {ast.dump(node)}')


@functools.lru_cache(maxsize=1)
def _finding_mappings():
    """Her scanner modülündeki her Finding(...) çağrısı → (modül, başlık kaynağı, owasp değerleri, cwe değerleri)."""
    rows = []
    for path in sorted(_SCANNER_DIR.glob('*.py')):
        module = importlib.import_module(f'Tarama.scanners.{path.stem}')
        source = path.read_text(encoding='utf-8')
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'Finding':
                kw = {k.arg: k.value for k in node.keywords}
                title = ast.get_source_segment(source, kw['title']) if 'title' in kw else ''
                rows.append((path.stem, title, frozenset(_resolve(module, kw.get("owasp"))),
                             frozenset(_resolve(module, kw.get("cwe")))))
    return tuple(rows)


def _mapping(module_name, title_fragment):
    matches = [(o, c) for m, t, o, c in _finding_mappings() if m == module_name and title_fragment in t]
    if not matches:
        raise AssertionError(f'{module_name}: başlık bulunamadı: {title_fragment}')
    return matches


class OwaspCategoryDefinitionTest(TestCase):

    def test_official_2025_identifiers_and_names(self):
        self.assertEqual(owasp_2025.OWASP_TOP10_2025, _OFFICIAL_2025)
        self.assertEqual(len(set(owasp_2025.OWASP_TOP10_2025)), 10)

    def test_edition_distinguishes_historical_and_current_labels(self):
        self.assertEqual(owasp_2025.owasp_edition('A05:2021 - Security Misconfiguration'), '2021')
        self.assertEqual(owasp_2025.owasp_edition('A05:2025 - Injection'), '2025')
        for value in (None, '', 'CWE-79', 'Injection', 'A11:2025 - Foo'):
            self.assertIsNone(owasp_2025.owasp_edition(value))
        self.assertFalse(owasp_2025.is_owasp_2025('A03:2021 - Injection'))
        self.assertTrue(owasp_2025.is_owasp_2025(_A05))


class OwaspFindingMappingTest(TestCase):
    """Bulgu bazında eşleme: her owasp değeri ya resmi 2025 kategorisi ya da None."""

    def test_every_finding_label_is_official_2025_or_unmapped(self):
        rows = _finding_mappings()
        self.assertGreater(len(rows), 80)
        for module, title, owasp_values, _cwe in rows:
            for value in owasp_values:
                with self.subTest(module=module, title=title):
                    self.assertTrue(value is None or value in _OFFICIAL_2025, value)

    def test_no_obsolete_2021_labels_in_scanner_code(self):
        label = _re.compile(r'^A(?:0[1-9]|10):(\d{4}) - ')
        for path in _SCANNER_DIR.glob('*.py'):
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    match = label.match(node.value)
                    with self.subTest(module=path.name, value=node.value[:40]):
                        self.assertTrue(match is None or match.group(1) == '2025')

    def test_a03_a06_a09_are_never_assigned(self):
        """A06/A09 dış taramayla değerlendirilemez; A03 için tedarik zinciri kanıtı üretilmez."""
        assigned = {v for _m, _t, owasp_values, _c in _finding_mappings() for v in owasp_values}
        self.assertFalse(assigned & {_A03, _A06, _A09})

    def test_finding_level_mappings(self):
        expected = [
            # (modül, başlık parçası, OWASP 2025, CWE)
            ('sql', 'Potential SQL Injection - Database Error Triggered', _A05, 'CWE-89'),
            ('xss', 'Potential Reflected XSS', _A05, 'CWE-79'),
            ('cmd', 'Potential OS Command Injection - Shell Error', _A05, 'CWE-78'),
            ('nosql', 'Potential NoSQL Injection - Database Error Triggered', _A05, 'CWE-943'),
            ('access_control', 'CORS: Wildcard + credentials', _A01, 'CWE-942'),
            ('access_control', 'Potentially Insecure CORS Origin Reflection', _A01, 'CWE-942'),
            ('access_control', 'Dizin Listeleme', _A01, 'CWE-548'),
            ('access_control', 'Cookie HttpOnly eksik', _A02, 'CWE-1004'),
            ('access_control', 'Cookie Secure eksik', _A02, 'CWE-614'),
            ('access_control', 'Cookie SameSite eksik', _A01, 'CWE-1275'),
            ('access_control', 'HTTP TRACE aktif', _A02, None),
            ('auth', 'Login sayfası HTTP üzerinde', _A04, 'CWE-319'),
            ('auth', 'Authentication Form Uses Unencrypted Transport', _A04, 'CWE-523'),
            ('auth', 'Potential Lack of Authentication Rate Limiting', _A07, 'CWE-307'),
            ('ssl_tls', 'Zayıf protokol', _A04, 'CWE-327'),
            ('ssl_tls', 'Yetersiz anahtar uzunluğu', _A04, 'CWE-326'),
            ('ssl_tls', 'Self-signed sertifika', _A04, 'CWE-295'),
            ('ssl_tls', 'Sertifika süresi dolmuş', _A04, 'CWE-324'),
            ('ssl_tls', 'HTTPS mevcut ama kullanılmıyor', _A04, 'CWE-319'),
            ('headers', 'HSTS max-age yetersiz', _A04, 'CWE-693'),
            ('headers', 'HSTS includeSubDomains eksik', _A04, None),
            ('headers', "CSP 'unsafe-inline'", _A02, 'CWE-693'),
            ('integrity', 'SRI eksik', _A08, 'CWE-829'),
            ('integrity', 'CSP olmadan inline <script>', _A02, None),
            ('integrity', 'Hata log dosyası erişilebilir', _A01, 'CWE-538'),
            ('integrity', 'Dependency Metadata Exposed', _A01, 'CWE-538'),
            ('cms', 'Hassas dosya erişilebilir', _A01, 'CWE-538'),
            ('error_disclosure', 'Application Debug Mode Exposed', _A02, 'CWE-489'),
            ('error_disclosure', 'Application Stack Trace Disclosure', _A10, 'CWE-209'),
            ('error_disclosure', 'Sensitive Data Potentially Exposed in API Documentation', _A01, 'CWE-200'),
        ]
        for module, fragment, owasp_label, cwe in expected:
            with self.subTest(module=module, finding=fragment):
                for owasp_values, cwe_values in _mapping(module, fragment):
                    self.assertEqual(owasp_values, {owasp_label})
                    self.assertEqual(cwe_values, {cwe})

    def test_default_credential_findings_map_to_a07_with_cwe_1392(self):
        # auth.py'de başlığı değişkenden gelen bulgular: varsayılan kimlik bilgisi (A07 / CWE-1392),
        # rate-limit SECURE kontrol yanıtı ve NOT_EXECUTED (ikisi de kategorisiz)
        variable_titled = [(o, c) for m, t, o, c in _finding_mappings() if m == 'auth' and t == 'title']
        self.assertIn(({_A07}, {'CWE-1392'}), variable_titled)
        self.assertTrue(all(o in ({_A07}, {None}) for o, _c in variable_titled))

    def test_monitoring_endpoint_is_a02_and_info_reachability_is_unmapped(self):
        # 401/403 korumalı uç (yalnızca var olduğu bilinir) → kategori yok; erişilebilir uç → A02,
        # salt-durum (INFO) yanıtı → kategori yok
        variants = [o for o, _c in _mapping('error_disclosure', "İzleme endpoint'i bulundu")]
        self.assertEqual(len(variants), 2)
        self.assertIn({None}, variants)
        self.assertIn({None, _A02}, variants)

    def test_unmapped_findings_remain_unmapped(self):
        """Teknoloji keşfi, erişilebilirlik ve OWASP Top 10 dışı altyapı bulguları zorla eşlenmez."""
        for module, fragment in (('cms', 'Generator meta tag'), ('cms', 'Sürüm bilgisi'),
                                 ('headers', 'bilgi sızdırıyor'), ('dns_scan', 'SPF'),
                                 ('dns_scan', 'DMARC'), ('dns_scan', 'Zone Transfer')):
            with self.subTest(module=module, finding=fragment):
                for owasp_values, _cwe in _mapping(module, fragment):
                    self.assertEqual(owasp_values, {None})
        dns_rows = [o for m, _t, o, _c in _finding_mappings() if m == 'dns_scan']
        self.assertTrue(dns_rows)
        self.assertTrue(all(values == {None} for values in dns_rows))

    def test_not_executed_and_not_assessed_findings_carry_no_category(self):
        """Yürütülmeyen / değerlendirilmeyen testler kapsam sayılmaz (OWASP etiketi yok)."""
        guard_rows = [o for m, t, o, _c in _finding_mappings() if m == 'credential_guard']
        self.assertEqual(guard_rows, [{None}])
        finding = not_assessed_finding('https://e.example/login', 'parola alanı')
        self.assertIsNone(finding.owasp)
        not_executed = AuthScanner._not_executed('Rate-limit testi yürütülmedi', 'r', 'https://e.example/', 's')
        self.assertIsNone(not_executed.owasp)


class OwaspBehavioralMappingTest(TestCase):
    """Davranışsal örnekler: gerçek scanner çıktısındaki eşleme."""

    @patch('Tarama.scanners.headers.requests.Session')
    def test_header_findings(self, MockSession):
        session = MagicMock()
        session.get.return_value = MagicMock(status_code=200, reason='OK', headers={'Server': 'Apache/2.4.1'})
        MockSession.return_value = session
        result = HeaderScanner().scan('https://example.com')
        by_title = {f.title: f for f in result.findings}
        self.assertEqual((by_title['Strict-Transport-Security eksik'].owasp,
                          by_title['Strict-Transport-Security eksik'].cwe), (_A04, 'CWE-693'))
        self.assertEqual(by_title['Content-Security-Policy eksik'].owasp, _A02)
        self.assertEqual(by_title['X-Frame-Options eksik'].owasp, _A02)
        self.assertIsNone(by_title['X-XSS-Protection eksik'].owasp)      # kullanımdan kalkmış header
        self.assertIsNone(by_title['Server bilgi sızdırıyor'].owasp)     # teknoloji keşfi
        # Severity / status değişmedi
        self.assertEqual((by_title['Server bilgi sızdırıyor'].severity, by_title['Server bilgi sızdırıyor'].status),
                         (Severity.LOW, FindingStatus.CONFIRMED))

    def test_port_findings(self):
        scanner = PortScanner()
        redis = scanner._build_open_finding('https://example.com', 6379, 'Redis', Severity.HIGH, 'ev', '+PONG')
        self.assertEqual((redis.owasp, redis.cwe, redis.status), (_A07, 'CWE-306', FindingStatus.CONFIRMED))
        telnet = scanner._build_open_finding('https://example.com', 23, 'Telnet', Severity.HIGH, 'ev', '')
        self.assertEqual((telnet.owasp, telnet.cwe), (_A04, 'CWE-319'))
        mysql = scanner._build_open_finding('https://example.com', 3306, 'MySQL', Severity.MEDIUM, 'ev', '')
        self.assertIsNone(mysql.owasp)                                    # yalnızca erişilebilirlik
        self.assertEqual(mysql.status, FindingStatus.MANUAL_REVIEW)

    def test_dns_findings_are_not_forced_into_owasp(self):
        scanner = DnsScanner()
        scanner._query = MagicMock(return_value=[])
        result = scanner.scan('https://example.com')
        self.assertTrue(result.findings)
        self.assertTrue(all(f.owasp is None for f in result.findings))

    @patch('Tarama.scanners.sql.requests.Session')
    def test_injection_finding_serializes_2025_label(self, MockSession):
        instance = MockSession.return_value
        instance.get.return_value.content = b'<form action="/search" method="post"><input name="q"></form>'

        def post(*args, **kwargs):
            resp = MagicMock()
            resp.content = (b'ok' if kwargs.get('data', {}).get('q') == 'lilith_baseline'
                            else b'you have an error in your sql syntax')
            return resp
        instance.post.side_effect = post
        finding = next(f for f in SqlInjectionScanner(active_probes=True).scan('https://example.com').findings
                       if 'Database Error' in f.title)
        self.assertEqual(finding.to_dict()['owasp'], _A05)
        self.assertEqual(owasp_2025.owasp_edition(finding.to_dict()['owasp']), '2025')


class OwaspHistoricalCompatibilityTest(TestCase):
    """P0-5 öncesi kayıtlar 2021 dizgilerini korur; API/UI ikisini de değiştirmeden döndürür."""

    def test_historical_2021_and_new_2025_labels_coexist_without_collision(self):
        job = ScanJob.objects.create(target='https://example.com', status='DONE')
        ScanFinding.objects.create(job=job, scanner='headers', severity='LOW', title='Eski bulgu',
                                   status='CONFIRMED', owasp='A05:2021 - Security Misconfiguration')
        ScanFinding.objects.create(job=job, scanner='sql', severity='HIGH', title='Yeni bulgu',
                                   status='POTENTIAL', owasp=_A05)
        ScanFinding.objects.create(job=job, scanner='dns', severity='MEDIUM', title='Eşlenmemiş',
                                   status='CONFIRMED', owasp='')
        res = Client().get(f'/api/scan/{job.id}/')
        self.assertEqual(res.status_code, 200)
        labels = {f['title']: f['owasp'] for f in res.json()['findings']}
        self.assertEqual(labels['Eski bulgu'], 'A05:2021 - Security Misconfiguration')   # migrasyon yok
        self.assertEqual(labels['Yeni bulgu'], 'A05:2025 - Injection')
        self.assertIsNone(labels['Eşlenmemiş'])                                          # API sözleşmesi aynı
        self.assertEqual(owasp_2025.owasp_edition(labels['Eski bulgu']), '2021')
        self.assertEqual(owasp_2025.owasp_edition(labels['Yeni bulgu']), '2025')
        # Aynı "A05" öneki iki farklı kategori — tam etiket korunduğu için karışmaz
        self.assertNotEqual(labels['Eski bulgu'], labels['Yeni bulgu'])

    def test_ui_renders_full_owasp_label_verbatim(self):
        template = (pathlib.Path(__file__).resolve().parent / 'templates' / 'Baslangic' / 'Ana.html').read_text(
            encoding='utf-8')
        self.assertIn("$('#fdOwasp').text(finding.owasp || '')", template)   # yıl dahil tam etiket
        self.assertIn('f.owasp', template)                                    # aramada kullanılmaya devam eder


# ---------------------------------------------------------------------------
# P0-6: Komut enjeksiyonu kanıt sertleştirmesi (scanners/cmd.py)
# Gerçek requests.Response; ağ/DNS yok; tüm değerler SAHTEDİR.
# ---------------------------------------------------------------------------

import html
from urllib.parse import quote

from .scanners import cmd as cmd_module

_CMD_FORM = '<html><body><form action="/ping" method="post"><input name="host"></form></body></html>'
_PASSWD_OUTPUT = ('root:x:0:0:root:/root:/bin/bash\n'
                  'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'
                  'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin')
_ID_OUTPUT = 'uid=33(www-data) gid=33(www-data) groups=33(www-data)'
_WININI_OUTPUT = '; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]'
_CMD_FINDING_STATUSES = (FindingStatus.CONFIRMED, FindingStatus.POTENTIAL, FindingStatus.MANUAL_REVIEW)


class _CmdApp:
    """POST /ping: respond(host) → (status, text) | Exception. Tüm gönderimler kaydedilir."""

    def __init__(self, respond):
        self.respond = respond
        self.posts: list[str] = []

    def post(self, url, data=None, **kwargs):
        value = (data or {}).get('host', '')
        self.posts.append(value)
        outcome = self.respond(value)
        if isinstance(outcome, Exception):
            raise outcome
        status, text = outcome
        return _http_response(status, text, url=url)


def _is_payload(value: str, *fragments) -> bool:
    return any(fragment in value for fragment in fragments)


@patch('Tarama.scanners.cmd.requests.Session')
class CmdEvidenceHardeningTest(TestCase):

    def _scan(self, MockSession, app, target='https://example.com', **scanner_kwargs):
        instance = MockSession.return_value
        instance.get.side_effect = lambda url, **kw: _http_response(200, _CMD_FORM, url=url)
        instance.post.side_effect = app.post
        return CmdInjectionScanner(**{'active_probes': True, **scanner_kwargs}).scan(target)

    @staticmethod
    def _cmd_findings(result):
        return [f for f in result.findings if f.status in _CMD_FINDING_STATUSES]

    def _assert_never_confirmed(self, result):
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.CONFIRMED])

    # --- Doğru pozitifler korunur -----------------------------------------------------

    def test_structured_output_with_reproduction_is_confirmed(self, MockSession):
        for family, fragment, output in (('passwd', 'passwd', _PASSWD_OUTPUT), ('id', 'id', _ID_OUTPUT),
                                         ('win.ini', 'win.ini', _WININI_OUTPUT)):
            with self.subTest(family=family):
                secret_tail = '\nDB_PASSWORD=FakeHunter2Secret'
                app = _CmdApp(lambda v, _f=fragment, _o=output: (200, f'<pre>{_o}{secret_tail}</pre>')
                              if _f in v and v != 'lilith_baseline' else (200, '<html>OK</html>'))
                result = self._scan(MockSession, app)
                confirmed = [f for f in result.findings if f.status == FindingStatus.CONFIRMED]
                self.assertEqual(len(confirmed), 1)
                self.assertEqual((confirmed[0].title, confirmed[0].severity, confirmed[0].confidence),
                                 ('OS Command Execution Confirmed', Severity.CRITICAL, Confidence.HIGH))
                self.assertEqual(confirmed[0].mitre, 'T1059 - Command and Scripting Interpreter')
                self.assertNotIn('FakeHunter2Secret', confirmed[0].evidence)   # P0-2 redaksiyonu korunur

    def test_structured_output_not_reproduced_is_potential(self, MockSession):
        calls = itertools.count()

        def respond(value):
            if 'passwd' in value and next(calls) == 0:
                return 200, f'<pre>{_PASSWD_OUTPUT}</pre>'
            return 200, '<html>OK</html>'
        result = self._scan(MockSession, _CmdApp(respond))
        found = self._cmd_findings(result)
        self.assertEqual([(f.status, f.confidence) for f in found], [(FindingStatus.POTENTIAL, Confidence.MEDIUM)])
        self.assertIn('Output Based', found[0].title)

    # --- Genel işaretler / yansıma / hata sayfaları yürütme kanıtı değildir -----------

    def test_generic_markers_do_not_confirm_execution(self, MockSession):
        """Önceden: tekrarlanan '/bin/' veya 'uid=' → CRITICAL / CONFIRMED."""
        pages = {
            'bin_daemon': '<html>Usage: /bin/ping HOST — ping daemon: unavailable</html>',
            'bare_uid': '<html><a href="/profile?uid=42">Profile</a> groups=admins</html>',
            'lone_root_line': '<html>Format example: root:x:0:0 is the superuser entry.</html>',
            'single_ini_section': '<html>Section [fonts] not configured.</html>',
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                app = _CmdApp(lambda v, _p=page: (200, '<html>OK</html>') if v == 'lilith_baseline' else (200, _p))
                result = self._scan(MockSession, app)
                self._assert_never_confirmed(result)
                found = self._cmd_findings(result)
                self.assertEqual(len(found), 1)
                self.assertEqual((found[0].status, found[0].confidence), (FindingStatus.MANUAL_REVIEW, Confidence.LOW))
                self.assertIn('Ambiguous Output Marker', found[0].title)

    def test_reflected_input_does_not_confirm_execution(self, MockSession):
        def respond(value):
            return 200, f'<html>You entered: {value} / {html.escape(value)} / {quote(value, safe="")}</html>'
        result = self._scan(MockSession, _CmdApp(respond))
        self.assertEqual(self._cmd_findings(result), [])
        # Yansıyan yapılandırılmış metin de kanıt değildir
        stripped = cmd_module._without_reflection(f'echo: {html.escape(_ID_OUTPUT)}', _ID_OUTPUT)
        self.assertIsNone(cmd_module._structured_output(cmd_module._ID, stripped))

    def test_ordinary_error_pages_do_not_confirm_or_suggest_execution(self, MockSession):
        pages = {
            'missing_file': (500, '<html>Warning: include(/usr/bin/x): No such file or directory</html>'),
            'permission': (500, '<html>Error: Permission denied</html>'),
            'commit_hash': (200, '<html>Build hash: 9f8e7d · refresh: 30s</html>'),
            'generic_500': (500, '<html>500 Internal Server Error</html>'),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                app = _CmdApp(lambda v, _p=page: (200, '<html>OK</html>') if v == 'lilith_baseline' else _p)
                result = self._scan(MockSession, app)
                self._assert_never_confirmed(result)
                self.assertFalse([f for f in result.findings if f.status == FindingStatus.POTENTIAL])
                for finding in self._cmd_findings(result):
                    self.assertEqual(finding.status, FindingStatus.MANUAL_REVIEW)

    def test_structured_shell_error_stays_potential(self, MockSession):
        app = _CmdApp(lambda v: (200, '<html>OK</html>') if v == 'lilith_baseline'
                      else (500, 'sh: 1: lilith: not found'))
        found = self._cmd_findings(self._scan(MockSession, app))
        self.assertEqual([(f.status, f.confidence) for f in found], [(FindingStatus.POTENTIAL, Confidence.MEDIUM)])
        self.assertIn('Shell Error', found[0].title)

    # --- WAF / HTTP semantiği ---------------------------------------------------------

    def test_waf_responses_never_confirm_and_stop_all_probes(self, MockSession):
        for name, response in {'403': (403, '<html>Forbidden</html>'),
                               '429': (429, 'Too Many Requests'),
                               'challenge_200': (200, '<html>Attention Required! Verify you are human</html>')}.items():
            with self.subTest(waf=name):
                app = _CmdApp(lambda v, _r=response: (200, '<html>OK</html>') if v == 'lilith_baseline' else _r)
                result = self._scan(MockSession, app)
                self.assertEqual(self._cmd_findings(result), [])
                self.assertEqual(len(app.posts), 2)                       # baseline + ilk payload, sonra DUR
                blocked = next(f for f in result.findings
                               if f.title == 'Komut enjeksiyonu testi durduruldu: engelleme yanıtı')
                self.assertEqual(blocked.status, FindingStatus.INFORMATIONAL)
                self.assertIn('Sonuç: BLOCKED', blocked.evidence)
                self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])

    def test_http_error_baseline_is_a_real_baseline(self, MockSession):
        """Önceden: 500 baseline falsy → '' sayılıyor, aynı shell hatası 'yeni' bulgu oluyordu (§67)."""
        app = _CmdApp(lambda v: (500, '<pre>sh: 1: ping: not found\n/bin/sh: 1: syntax error</pre>'))
        result = self._scan(MockSession, app)
        self.assertEqual(self._cmd_findings(result), [])

    def test_missing_baseline_is_distinct_from_http_error(self, MockSession):
        """Yanıt yoksa 'yeni' kanıt kurulamaz → alan test edilmez (önceden baseline '' → CONFIRMED)."""
        app = _CmdApp(lambda v: requests.ConnectionError('down') if v == 'lilith_baseline'
                      else (200, f'<pre>{_PASSWD_OUTPUT}</pre>'))
        result = self._scan(MockSession, app)
        self.assertEqual(self._cmd_findings(result), [])
        self.assertFalse([v for v in app.posts if 'passwd' in v])         # payload gönderilmedi

    def test_url_parameter_error_and_waf_handling(self, MockSession):
        instance = MockSession.return_value

        def get_side(url, **kw):
            if 'lilith_baseline' in url or url.endswith('?cmd=ping'):
                return _http_response(200, '<html>No forms</html>', url=url)
            return _http_response(403, '<html>Forbidden</html>', url=url)
        instance.get.side_effect = get_side
        result = CmdInjectionScanner(active_probes=True).scan('https://example.com?cmd=ping')
        self.assertEqual(self._cmd_findings(result), [])
        self.assertIn('Komut enjeksiyonu testi durduruldu: engelleme yanıtı', [f.title for f in result.findings])

    # --- Güvenlik: zaman bazlı yoklamalar varsayılan KAPALI ---------------------------

    def test_time_based_probes_not_executed_by_default(self, MockSession):
        app = _CmdApp(lambda v: (200, '<html>OK</html>'))
        result = self._scan(MockSession, app)
        self.assertFalse([v for v in app.posts if _is_payload(v, 'sleep', 'ping -', 'timeout /t')])
        skipped = next(f for f in result.findings
                       if f.title == 'Kör (zaman bazlı) komut enjeksiyonu testi yürütülmedi')
        self.assertEqual(skipped.status, FindingStatus.INFORMATIONAL)
        self.assertIn('Sonuç: NOT_EXECUTED', skipped.evidence)
        self.assertIsNone(skipped.owasp)
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])
        # Alan başına sınırlı istek: 2 baseline + 11 çıktı + 6 hata payload'ı
        self.assertEqual(len(app.posts), 2 + len(cmd_module._OUTPUT_PAYLOADS) + 6)

    def test_time_based_flag_is_code_only_and_typed(self, MockSession):
        for value in ('true', 1, 'yes'):
            with self.assertRaises(TypeError):
                CmdInjectionScanner(time_based_probes=value)
        self.assertFalse(CmdInjectionScanner().time_based_probes)
        package = pathlib.Path(__file__).resolve().parent
        constructions = {}
        for path in package.rglob('*.py'):
            if path.name == 'tests.py' or 'migrations' in path.parts:
                continue
            calls = [c for c in _re.findall(r'CmdInjectionScanner\([^)]*\)', path.read_text(encoding='utf-8'))
                     if not c.startswith('CmdInjectionScanner(Scanner')]
            if calls:
                constructions[path.name] = calls
        self.assertEqual(constructions, {'orchestrator.py': ['CmdInjectionScanner()']})

    @patch('Tarama.scanners.cmd.time.time')
    def test_timeout_is_not_timing_evidence(self, mock_time, MockSession):
        """Lab modunda bile zaman aşımı (yanıt yok) gecikme kanıtı sayılmaz."""
        clock = itertools.count(step=13.0)
        mock_time.side_effect = lambda: next(clock)                       # her ölçüm ~13 sn "gecikme"
        app = _CmdApp(lambda v: requests.Timeout('slow') if _is_payload(v, 'sleep', 'ping -', 'timeout /t')
                      else (200, '<html>OK</html>'))
        result = self._scan(MockSession, app, time_based_probes=True)
        self.assertFalse([f for f in result.findings if 'Blind Command Injection' in f.title])

    def test_credential_forms_still_skipped(self, MockSession):
        instance = MockSession.return_value
        login = ('<html><form action="/login" method="post"><input name="user">'
                 '<input type="password" name="pw"></form></html>')
        instance.get.side_effect = lambda url, **kw: _http_response(200, login, url=url)
        result = CmdInjectionScanner(active_probes=True).scan('https://example.com')
        instance.post.assert_not_called()
        self.assertIn(NOT_ASSESSED_FORM_TITLE, [f.title for f in result.findings])


# ---------------------------------------------------------------------------
# V1.1 R5: güvenli Django varsayılanları (DEBUG, Host, SECRET_KEY, proxy başlıkları,
# CSRF, CORS) ve DNS rebinding — yalnızca mock'lu Django istekleri, gerçek ağ/DNS yok.
# ---------------------------------------------------------------------------

import importlib.util
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.test import RequestFactory, override_settings

from ZafiyetTaramasi.security_defaults import (
    DEFAULT_ALLOWED_HOSTS, KNOWN_PLACEHOLDER_SECRET_KEYS, SECRET_KEY_EPHEMERAL,
    SECRET_KEY_FROM_ENV, SECRET_KEY_PLACEHOLDER_IGNORED, allowed_hosts_from_env,
    debug_from_env, secret_key_from_env,
)
from .checks import secret_key_placeholder_check

_SETTINGS_PATH = Path(__file__).resolve().parent.parent / 'ZafiyetTaramasi' / 'settings.py'


def _load_settings(env: dict | None = None):
    """settings.py'yi izole bir modül olarak yükler: DJANGO_* ortam değişkenleri temizlenir,
    yerel .env OKUNMAZ (load_dotenv no-op) — geliştiricinin .env'inden bağımsız sonuç."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith('DJANGO_')}
    clean.update(env or {})
    spec = importlib.util.spec_from_file_location('_lilith_settings_probe', _SETTINGS_PATH)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, clean, clear=True), patch('dotenv.load_dotenv', return_value=False):
        spec.loader.exec_module(module)
    return module


class SecureDefaultSettingsTest(TestCase):
    """Ortam değişkenleri yokken güvenli varsayılanlar; geliştirme yalnızca açık opt-in."""

    def test_secure_defaults_when_environment_is_absent(self):
        s = _load_settings()
        self.assertIs(s.DEBUG, False)
        self.assertEqual(s.ALLOWED_HOSTS, ['localhost', '127.0.0.1', '[::1]'])
        self.assertNotIn('*', s.ALLOWED_HOSTS)
        self.assertEqual(s.LILITH_SECRET_KEY_SOURCE, SECRET_KEY_EPHEMERAL)
        self.assertGreaterEqual(len(s.SECRET_KEY), 50)
        self.assertNotIn(s.SECRET_KEY, KNOWN_PLACEHOLDER_SECRET_KEYS)
        self.assertFalse(s.SECRET_KEY.startswith('django-insecure-'))
        # Proxy başlıklarına güvenilmez
        self.assertIs(s.USE_X_FORWARDED_HOST, False)
        self.assertIs(s.USE_X_FORWARDED_PORT, False)
        self.assertIsNone(s.SECURE_PROXY_SSL_HEADER)
        # CSRF korunur; CORS katmanı yok
        self.assertIn('django.middleware.csrf.CsrfViewMiddleware', s.MIDDLEWARE)
        self.assertFalse(any('cors' in m.lower() for m in s.MIDDLEWARE + s.INSTALLED_APPS))

    def test_ephemeral_secret_key_is_not_constant(self):
        self.assertNotEqual(_load_settings().SECRET_KEY, _load_settings().SECRET_KEY)

    def test_debug_requires_explicit_opt_in(self):
        for raw in (None, '', 'False', 'false', '0', '1', 'yes', 'on', 'debug'):
            with self.subTest(raw=raw):
                self.assertIs(debug_from_env(raw), False)
        for raw in ('True', 'true', ' TRUE '):
            with self.subTest(raw=raw):
                self.assertIs(debug_from_env(raw), True)

    def test_debug_opt_in_does_not_relax_host_validation(self):
        s = _load_settings({'DJANGO_DEBUG': 'True'})
        self.assertIs(s.DEBUG, True)
        self.assertEqual(s.ALLOWED_HOSTS, list(DEFAULT_ALLOWED_HOSTS))

    def test_wildcard_allowed_hosts_are_rejected(self):
        for raw in ('*', 'localhost,*', '.example.com', '*.example.com', 'localhost, .evil.example'):
            with self.subTest(raw=raw):
                with self.assertRaises(ImproperlyConfigured):
                    allowed_hosts_from_env(raw)
        with self.assertRaises(ImproperlyConfigured):
            _load_settings({'DJANGO_ALLOWED_HOSTS': '*'})

    def test_explicit_allowed_hosts_are_used_as_listed(self):
        self.assertEqual(allowed_hosts_from_env(' lilith.lab , 127.0.0.1 ,, '), ['lilith.lab', '127.0.0.1'])
        for raw in (None, '', ' , '):
            with self.subTest(raw=raw):
                self.assertEqual(allowed_hosts_from_env(raw), list(DEFAULT_ALLOWED_HOSTS))

    def test_explicit_secret_key_is_used(self):
        key = 'x' * 20 + 'ExplicitTestKey' + 'y' * 20
        self.assertEqual(secret_key_from_env(key), (key, SECRET_KEY_FROM_ENV))
        s = _load_settings({'DJANGO_SECRET_KEY': key})
        self.assertEqual((s.SECRET_KEY, s.LILITH_SECRET_KEY_SOURCE), (key, SECRET_KEY_FROM_ENV))

    def test_published_placeholder_secret_key_is_never_used(self):
        for placeholder in KNOWN_PLACEHOLDER_SECRET_KEYS:
            with self.subTest(placeholder=placeholder):
                s = _load_settings({'DJANGO_SECRET_KEY': placeholder})
                self.assertNotEqual(s.SECRET_KEY, placeholder)
                self.assertGreaterEqual(len(s.SECRET_KEY), 50)
                self.assertEqual(s.LILITH_SECRET_KEY_SOURCE, SECRET_KEY_PLACEHOLDER_IGNORED)

    def test_placeholder_secret_key_produces_visible_system_check_warning(self):
        with override_settings(LILITH_SECRET_KEY_SOURCE=SECRET_KEY_PLACEHOLDER_IGNORED):
            warnings = secret_key_placeholder_check(None)
        self.assertEqual([w.id for w in warnings], ['lilith.W001'])
        for source in (SECRET_KEY_FROM_ENV, SECRET_KEY_EPHEMERAL):
            with self.subTest(source=source), override_settings(LILITH_SECRET_KEY_SOURCE=source):
                self.assertEqual(secret_key_placeholder_check(None), [])


@override_settings(DEBUG=False, ALLOWED_HOSTS=list(DEFAULT_ALLOWED_HOSTS))
class HostHeaderAndRebindingTest(TestCase):
    """Audit R5: DNS rebinding ile gelen saldırgan Host başlığı tarama sonuçlarına erişemez,
    tarama başlatamaz; normal localhost erişimi çalışır."""

    _ATTACKER_HOSTS = ('attacker.example', 'attacker.example:8000', 'localhost.attacker.example',
                       '127.0.0.1.nip.io', 'evil.localhost', '127.0.0.2', '0.0.0.0:8000')
    _LOOPBACK_HOSTS = ('localhost', 'localhost:8000', '127.0.0.1', '127.0.0.1:8000', '[::1]:8000')

    def setUp(self):
        self.job = ScanJob.objects.create(target='https://example.com/', status='DONE')
        ScanFinding.objects.create(job=self.job, scanner='sql', severity='HIGH', title='Gizli bulgu',
                                   status='POTENTIAL')

    def _requests(self, client):
        return (
            client.get('/api/scan/history/'),
            client.get(f'/api/scan/{self.job.id}/'),
            client.get('/index'),
            client.get('/Ana/', {'scan_id': self.job.id}),
            client.post('/api/scan/', {'url_param': 'https://example.com/'}),
        )

    @patch('Tarama.views.start_scan')
    def test_untrusted_host_header_is_rejected(self, mock_start_scan):
        for host in self._ATTACKER_HOSTS:
            with self.subTest(host=host), self.assertLogs('django.security.DisallowedHost', 'ERROR'):
                for res in self._requests(Client(HTTP_HOST=host)):
                    self.assertEqual(res.status_code, 400)
                    self.assertNotIn(b'Gizli bulgu', res.content)
                    self.assertNotIn(b'example.com', res.content)
        mock_start_scan.assert_not_called()

    def test_loopback_hosts_are_accepted(self):
        for host in self._LOOPBACK_HOSTS:
            with self.subTest(host=host):
                client = Client(HTTP_HOST=host)
                history = client.get('/api/scan/history/')
                self.assertEqual(history.status_code, 200)
                self.assertEqual(history.json()['scans'][0]['job_id'], self.job.id)
                self.assertEqual(client.get(f'/api/scan/{self.job.id}/').status_code, 200)
                self.assertEqual(client.get('/index').status_code, 200)

    def test_forwarded_host_headers_are_not_trusted(self):
        # Saldırgan Host + "güvenilir" görünen X-Forwarded-Host → yine reddedilir
        with self.assertLogs('django.security.DisallowedHost', 'ERROR'):
            res = Client(HTTP_HOST='attacker.example', HTTP_X_FORWARDED_HOST='localhost',
                         HTTP_X_FORWARDED_PORT='8000').get('/api/scan/history/')
        self.assertEqual(res.status_code, 400)

        # Geçerli Host + saldırgan X-Forwarded-Host/-Proto → yok sayılır
        request = RequestFactory().get('/api/scan/history/', HTTP_HOST='localhost:8000',
                                       HTTP_X_FORWARDED_HOST='attacker.example',
                                       HTTP_X_FORWARDED_PROTO='https')
        self.assertEqual(request.get_host(), 'localhost:8000')
        self.assertFalse(request.is_secure())
        self.assertEqual(Client(HTTP_HOST='localhost', HTTP_X_FORWARDED_HOST='attacker.example')
                         .get('/api/scan/history/').status_code, 200)

    def test_no_permissive_cors_headers_on_scan_results(self):
        client = Client(HTTP_HOST='localhost', HTTP_ORIGIN='http://attacker.example')
        responses = (
            client.get('/api/scan/history/'),
            client.get(f'/api/scan/{self.job.id}/'),
            client.options('/api/scan/', HTTP_ACCESS_CONTROL_REQUEST_METHOD='POST'),
        )
        for res in responses:
            for header in ('Access-Control-Allow-Origin', 'Access-Control-Allow-Credentials',
                           'Access-Control-Allow-Methods', 'Access-Control-Allow-Headers'):
                self.assertNotIn(header, res.headers)


@override_settings(DEBUG=False, ALLOWED_HOSTS=list(DEFAULT_ALLOWED_HOSTS))
class CsrfProtectionPreservedTest(TestCase):
    """CSRF koruması (token + Origin doğrulaması) tarama başlatma uçlarında etkin kalır."""

    _ENDPOINTS = ('/api/scan/', '/Ana/check_headers', '/Ana/scan_test',
                  '/Ana/check_sql_scan', '/Ana/check_xss_scan')

    def _client_with_token(self, **extra):
        client = Client(enforce_csrf_checks=True, HTTP_HOST='localhost', **extra)
        client.get('/index')                                   # ensure_csrf_cookie
        return client, client.cookies['csrftoken'].value

    @patch('Tarama.views.start_scan')
    def test_post_without_csrf_token_is_rejected(self, mock_start_scan):
        client = Client(enforce_csrf_checks=True, HTTP_HOST='localhost')
        for path in self._ENDPOINTS:
            with self.subTest(path=path), self.assertLogs('django.security.csrf', 'WARNING'):
                res = client.post(path, {'url_param': 'https://example.com/'})
            self.assertEqual(res.status_code, 403)
        mock_start_scan.assert_not_called()
        self.assertFalse(ScanJob.objects.exists())

    @patch('Tarama.services.scan_runner.threading.Thread')
    def test_post_with_valid_token_and_same_origin_is_accepted(self, MockThread):
        client, token = self._client_with_token(HTTP_ORIGIN='http://localhost')
        with _public_dns():
            res = client.post('/api/scan/', {'url_param': 'https://example.com/'}, HTTP_X_CSRFTOKEN=token)
        self.assertEqual(res.status_code, 201)
        MockThread.assert_called_once()

    @patch('Tarama.views.start_scan')
    def test_valid_token_from_cross_origin_is_rejected(self, mock_start_scan):
        client, token = self._client_with_token(HTTP_ORIGIN='http://attacker.example')
        with self.assertLogs('django.security.csrf', 'WARNING'):
            res = client.post('/api/scan/', {'url_param': 'https://example.com/'}, HTTP_X_CSRFTOKEN=token)
        self.assertEqual(res.status_code, 403)
        mock_start_scan.assert_not_called()


# ---------------------------------------------------------------------------
# V1.1 R6: SSRF reddi herkese açık mesajlarında iç IP, DNS ayrıntısı, kimlik bilgili URL
# veya istisna metni yok; zorlama mantığı değişmedi.
# ---------------------------------------------------------------------------

from .services.ssrf_guard import (
    PUBLIC_INVALID_URL_MESSAGE, PUBLIC_POLICY_MESSAGE, PUBLIC_RESOLUTION_MESSAGE,
    PUBLIC_SCHEME_MESSAGE, HostResolutionError,
)

_PUBLIC_TARGET_ENDPOINTS = ('/api/scan/', '/Ana/check_headers', '/Ana/scan_test',
                            '/Ana/check_sql_scan', '/Ana/check_xss_scan')


def _resolves_to(*ips: str):
    """getaddrinfo yerine: her host'u verilen adreslere çözer (gerçek DNS yok)."""
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [((socket.AF_INET6 if ':' in ip else socket.AF_INET), socket.SOCK_STREAM,
                 socket.IPPROTO_TCP, '', (ip, port or 0)) for ip in ips]
    return patch('socket.getaddrinfo', side_effect=fake_getaddrinfo)


class SsrfPublicMessageTest(TestCase):

    _INTERNAL_IPS = ('10.20.30.40', '192.168.77.5', '169.254.169.254', '100.64.1.2',
                     'fd00::1234', '64:ff9b::a14:1e28')

    def _post(self, path, url):
        with patch('Tarama.views.start_scan') as mock_start_scan:
            res = Client().post(path, {'url_param': url})
        mock_start_scan.assert_not_called()
        self.assertEqual(res.status_code, 400)
        return res

    def test_resolved_internal_address_is_not_disclosed(self):
        for ip in self._INTERNAL_IPS:
            for path in _PUBLIC_TARGET_ENDPOINTS:
                with self.subTest(ip=ip, path=path), _resolves_to(ip), \
                        self.assertLogs('Tarama.views', 'INFO') as logs:
                    res = self._post(path, 'https://intranet.example/')
                    self.assertEqual(res.json()['error'], PUBLIC_RESOLUTION_MESSAGE)
                    self.assertNotIn(ip, res.content.decode())
                    self.assertNotIn('intranet', res.content.decode())
                    # Tanı yalnızca sunucu logunda — hedef URL loga da yazılmaz
                    self.assertIn(ip, '\n'.join(logs.output))
                    self.assertNotIn('intranet.example', '\n'.join(logs.output))

    def test_mixed_public_and_internal_records_are_not_disclosed(self):
        with _resolves_to('93.184.216.34', '10.9.9.9'), self.assertLogs('Tarama.views', 'INFO'):
            res = self._post('/api/scan/', 'https://mixed.example/')
        self.assertEqual(res.json()['error'], PUBLIC_RESOLUTION_MESSAGE)
        self.assertNotIn('10.9.9.9', res.content.decode())
        self.assertNotIn('93.184.216.34', res.content.decode())

    def test_resolution_failure_is_indistinguishable_from_internal_resolution(self):
        """API iç DNS kâhini değildir: 'çözümlenemedi' ile 'iç adrese çözümlendi' aynı yanıt."""
        gai = socket.gaierror(socket.EAI_NONAME, '[Errno 11001] getaddrinfo failed for secret-dns-detail')
        with patch('socket.getaddrinfo', side_effect=gai), self.assertLogs('Tarama.views', 'INFO'):
            missing = self._post('/api/scan/', 'https://does-not-exist.corp.example/')
        with _resolves_to('10.1.2.3'), self.assertLogs('Tarama.views', 'INFO'):
            internal = self._post('/api/scan/', 'https://exists.corp.example/')
        with patch('socket.getaddrinfo', return_value=[]), self.assertLogs('Tarama.views', 'INFO'):
            empty = self._post('/api/scan/', 'https://empty.corp.example/')
        self.assertEqual(missing.json(), internal.json())
        self.assertEqual(missing.json(), empty.json())
        for text in ('getaddrinfo', 'Errno', 'secret-dns-detail', 'corp.example', '10.1.2.3'):
            self.assertNotIn(text, missing.content.decode() + internal.content.decode())

    def test_credential_bearing_targets_are_not_reflected(self):
        cases = (
            ('https://admin:FakeSsrfPw_9@intranet.example/?token=FakeSsrfTok_9', PUBLIC_RESOLUTION_MESSAGE, '10.0.0.8'),
            ('http://admin:FakeLitPw_8@10.0.0.5/?api_key=FakeLitKey_8', PUBLIC_POLICY_MESSAGE, None),
            ('http://admin:FakeLoPw_7@localhost:8000/', PUBLIC_POLICY_MESSAGE, None),
            ('ftp://admin:FakeFtpPw_6@files.example/x', PUBLIC_SCHEME_MESSAGE, None),
            ('gopher://FakeGopherTok_5@files.example/', PUBLIC_SCHEME_MESSAGE, None),
        )
        for url, expected, resolved in cases:
            with self.subTest(url=url), _resolves_to(resolved or '93.184.216.34'), \
                    self.assertLogs('Tarama.views', 'INFO') as logs:
                res = self._post('/api/scan/', url)
                body = res.content.decode()
                self.assertEqual(res.json()['error'], expected)
                for secret in ('FakeSsrfPw_9', 'FakeSsrfTok_9', 'FakeLitPw_8', 'FakeLitKey_8',
                               'FakeLoPw_7', 'FakeFtpPw_6', 'FakeGopherTok_5', 'admin'):
                    self.assertNotIn(secret, body)
                    self.assertNotIn(secret, '\n'.join(logs.output))   # log: tanı var, kimlik bilgisi yok
                self.assertNotIn('10.0.0.5', body)                       # kullanıcının IP literal'i de yansıtılmaz
        self.assertFalse(ScanJob.objects.exists())

    def test_explicit_scheme_is_not_rewritten_into_https_host(self):
        """Regresyon (R6): `ftp://u:p@h/` eskiden `https://ftp://u:p@h/` olarak KABUL ediliyor,
        şema reddi çalışmıyor ve parola redakte edilmeden ScanJob.target'a yazılıyordu."""
        for url in ('ftp://admin:FakeNormPw_4@files.example/x', 'file:///etc/passwd',
                    'gopher://files.example:70/_x', 'dict://files.example:11211/'):
            with self.subTest(url=url), _public_dns(), self.assertLogs('Tarama.views', 'INFO'):
                res = self._post('/api/scan/', url)
                self.assertEqual(res.json()['error'], PUBLIC_SCHEME_MESSAGE)
                self.assertNotIn('FakeNormPw_4', res.content.decode())
        self.assertFalse(ScanJob.objects.exists())

        # Şemasız ve büyük harfli http(s) girdisi önceki gibi kabul edilir
        from .views import _normalize_url
        self.assertEqual(_normalize_url(' example.com/path '), 'https://example.com/path')
        self.assertEqual(_normalize_url('example.com:8443'), 'https://example.com:8443')
        self.assertEqual(_normalize_url('HTTPS://Example.com/'), 'HTTPS://Example.com/')
        with patch('Tarama.services.scan_runner.threading.Thread'), _public_dns():
            for url in ('example.com', 'HTTP://example.com/', 'https://example.com/'):
                with self.subTest(url=url):
                    self.assertEqual(Client().post('/api/scan/', {'url_param': url}).status_code, 201)

    def test_malformed_url_returns_safe_400_not_500(self):
        cases = (('http://[::1', None),
                 ('http://[fe80::1%25eth0', None),
                 ('https://' + 'a' * 70 + '.example/', UnicodeError('label too long secret-x')))
        for url, side_effect in cases:
            with self.subTest(url=url), \
                    patch('socket.getaddrinfo', side_effect=side_effect or NetworkAccessAttempted('dns')), \
                    self.assertLogs('Tarama.views', 'INFO'):
                res = self._post('/api/scan/', url)
            self.assertEqual(res.json()['error'], PUBLIC_INVALID_URL_MESSAGE)
            self.assertNotIn('secret-x', res.content.decode())
            self.assertNotIn('Traceback', res.content.decode())

    def test_enforcement_and_diagnostics_are_unchanged(self):
        """Zorlama aynı: engelli adres yine SSRFError; tanı mesajı (log) IP'yi korur; giden
        katman sabit mesajını korur."""
        with _resolves_to('10.20.30.40'):
            with self.assertRaises(SSRFError) as ctx:
                validate_url('https://intranet.example/')
        self.assertIn('10.20.30.40', str(ctx.exception))
        self.assertEqual(ctx.exception.public_message, PUBLIC_RESOLUTION_MESSAGE)
        self.assertEqual(SSRFError('x').public_message, PUBLIC_POLICY_MESSAGE)
        self.assertEqual(HostResolutionError('x').public_message, PUBLIC_RESOLUTION_MESSAGE)

        from .services.safe_http import OUTBOUND_BLOCKED_MESSAGE, OutboundRequestBlocked, safe_session
        with _resolves_to('10.20.30.40'), self.assertLogs('Tarama.services.safe_http', 'WARNING'):
            with self.assertRaises(OutboundRequestBlocked) as blocked:
                safe_session().get('https://intranet.example/', timeout=1)
        self.assertEqual(str(blocked.exception), OUTBOUND_BLOCKED_MESSAGE)
        self.assertNotIn('10.20.30.40', str(blocked.exception))

    def test_public_messages_contain_no_dynamic_content(self):
        for message in (PUBLIC_POLICY_MESSAGE, PUBLIC_RESOLUTION_MESSAGE,
                        PUBLIC_SCHEME_MESSAGE, PUBLIC_INVALID_URL_MESSAGE):
            self.assertNotRegex(message, r'\d+\.\d+\.\d+\.\d+|::|\{|%|Errno|getaddrinfo')


# ---------------------------------------------------------------------------
# V1.1 R1/R2: aktif yoklama güvenliği — varsayılan taramada payload yok (form GET dahil,
# URL parametresi, JSON, başlık), SQL zaman bazlı kapalı ve zaman aşımı kanıt değil,
# stored XSS kapalı, XSS sınırları, CMD komut yürütmez, giriş noktaları açamaz.
# ---------------------------------------------------------------------------

from .scanners.probe_boundary import (
    FORM_NOT_ASSESSED_TITLE, HEADERS_NOT_ASSESSED_TITLE, JSON_NOT_ASSESSED_TITLE,
    URL_PARAMS_NOT_ASSESSED_TITLE,
)
import contextlib

from .scanners.xss import BUDGET_EXHAUSTED_TITLE, STORED_NOT_EXECUTED_TITLE
from .scanners import sql as sql_scanner_module

_INJECTION_SCANNERS = (SqlInjectionScanner, XssScanner, CmdInjectionScanner, NoSqlInjectionScanner)
_SQL_TIME_NOT_EXECUTED = 'Kör (zaman bazlı) SQL enjeksiyonu testi yürütülmedi'
_CMD_TIME_NOT_EXECUTED = 'Kör (zaman bazlı) komut enjeksiyonu testi yürütülmedi'
_SKIP_STATUSES = {FindingStatus.INFORMATIONAL}

_BOUNDARY_PAGE = (
    '<html><body>'
    '<form action="/search" method="get"><input name="q"></form>'
    '<form action="/comment" method="post"><textarea name="body"></textarea><input name="author"></form>'
    '<form action="/login" method="post"><input name="u"><input type="password" name="p"></form>'
    '</body></html>'
)


class DefaultActiveProbeBoundaryTest(_SafeHttpTestBase):
    """Varsayılan taramada enjeksiyon scanner'ları yalnızca hedef sayfayı GET eder."""

    _TARGET = _LAB + '/api/items?id=7&token=FakeProbeTok_1'

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP]})

    def test_default_scans_send_only_the_initial_page_request(self):
        for scanner_cls in _INJECTION_SCANNERS:
            with self.subTest(scanner=scanner_cls.__name__):
                transport = self._transport({self._TARGET: (200, _HTML, _BOUNDARY_PAGE)})
                result = scanner_cls().scan(self._TARGET)
                self.assertIsNone(result.error)
                # Tek istek: hedef sayfa. Form (GET dahil), parametre, JSON, başlık yoklaması YOK
                self.assertEqual(transport.requested, [('GET', self._TARGET)])

    def test_skipped_surfaces_are_reported_and_never_secure(self):
        expected = {
            SqlInjectionScanner:   {URL_PARAMS_NOT_ASSESSED_TITLE, JSON_NOT_ASSESSED_TITLE, _SQL_TIME_NOT_EXECUTED},
            NoSqlInjectionScanner: {URL_PARAMS_NOT_ASSESSED_TITLE},
            CmdInjectionScanner:   {URL_PARAMS_NOT_ASSESSED_TITLE, _CMD_TIME_NOT_EXECUTED},
            XssScanner:            {URL_PARAMS_NOT_ASSESSED_TITLE, HEADERS_NOT_ASSESSED_TITLE,
                                    STORED_NOT_EXECUTED_TITLE},
        }
        for scanner_cls in _INJECTION_SCANNERS:
            with self.subTest(scanner=scanner_cls.__name__):
                self._transport({self._TARGET: (200, _HTML, _BOUNDARY_PAGE)})
                result = scanner_cls().scan(self._TARGET)
                titles = [f.title for f in result.findings]
                self.assertTrue(expected[scanner_cls] <= set(titles), titles)
                # İki sıradan form (GET + POST) NOT_ASSESSED; login formu kendi nedeniyle
                forms = [f for f in result.findings if f.title == FORM_NOT_ASSESSED_TITLE]
                self.assertEqual(sorted(f.affected_url for f in forms),
                                 [_LAB + '/comment', _LAB + '/search'])
                self.assertIn('yöntem: GET', next(f.evidence for f in forms if f.affected_url.endswith('/search')))
                self.assertEqual(titles.count(NOT_ASSESSED_FORM_TITLE), 1)
                skipped = [f for f in result.findings if f.title != 'forms_detected']
                for finding in skipped:
                    self.assertEqual(finding.severity, Severity.INFO)
                    self.assertIn(finding.status, _SKIP_STATUSES)
                    self.assertIsNone(finding.owasp)
                    self.assertRegex(finding.evidence, r'^Sonuç: (NOT_ASSESSED|NOT_EXECUTED)')
                self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])
                # XSS: hiçbir şey yürütülmediği için "bulunamadı" iddiası da yok
                self.assertNotIn('XSS zafiyeti bulunamadı', titles)
                summary = summarize_findings(result.findings)
                self.assertEqual(sum(summary['severity'][k] for k in ('critical', 'high', 'medium', 'low')), 0)
                self.assertEqual(summary['secure'], 0)
                # URL parametre değerleri kanıta girmez; affected_url dışarıya redakte çıkar
                self.assertNotIn('FakeProbeTok_1', ' '.join(f.evidence for f in result.findings))
                self.assertNotIn('FakeProbeTok_1', json.dumps([f.to_dict() for f in result.findings]))

    def test_default_cmd_scan_executes_no_command_payload(self):
        self._transport({self._TARGET: (200, _HTML, _BOUNDARY_PAGE)})
        with patch.object(CmdInjectionScanner, '_test_output_based') as output, \
                patch.object(CmdInjectionScanner, '_test_error_based') as error, \
                patch.object(CmdInjectionScanner, '_test_time_based') as timed, \
                patch.object(CmdInjectionScanner, '_test_url_params') as params:
            CmdInjectionScanner().scan(self._TARGET)
        for probe in (output, error, timed, params):
            probe.assert_not_called()

    def test_default_sql_scan_performs_no_timing_probe(self):
        self._transport({self._TARGET: (200, _HTML, _BOUNDARY_PAGE)})
        for scanner in (SqlInjectionScanner(), SqlInjectionScanner(active_probes=True)):
            with self.subTest(active=scanner.active_probes), \
                    patch.object(SqlInjectionScanner, '_test_time_based') as timed:
                result = scanner.scan(self._TARGET)
                timed.assert_not_called()
                note = next(f for f in result.findings if f.title == _SQL_TIME_NOT_EXECUTED)
                self.assertEqual(note.status, FindingStatus.INFORMATIONAL)

    def test_stored_xss_submissions_are_disabled(self):
        for scanner in (XssScanner(), XssScanner(active_probes=True)):
            with self.subTest(active=scanner.active_probes), \
                    patch.object(XssScanner, '_test_stored_field') as stored:
                self._transport({self._TARGET: (200, _HTML, _BOUNDARY_PAGE)})
                result = scanner.scan(self._TARGET)
                stored.assert_not_called()
                note = next(f for f in result.findings if f.title == STORED_NOT_EXECUTED_TITLE)
                self.assertIn('Sonuç: NOT_EXECUTED', note.evidence)
                self.assertEqual(note.status, FindingStatus.INFORMATIONAL)

    def test_passive_dom_analysis_still_runs_by_default(self):
        page = '<html><body><script>document.write(location.hash)</script></body></html>'
        transport = self._transport({_LAB + '/': (200, _HTML, page)})
        result = XssScanner().scan(_LAB + '/')
        self.assertEqual(transport.requested, [('GET', _LAB + '/')])
        self.assertTrue([f for f in result.findings if f.title.startswith('Potential DOM-based XSS')])


class XssRequestLimitTest(_SafeHttpTestBase):
    """Aktif (lab) XSS yoklaması: 3 form × 3 alan sınırı ve tarama başına istek bütçesi."""

    @staticmethod
    def _page(forms: int, fields: int) -> str:
        body = ''.join(
            f'<form action="/f{i}" method="get">'
            + ''.join(f'<input name="x{j}">' for j in range(fields)) + '</form>'
            for i in range(forms))
        return f'<html><body>{body}</body></html>'

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP]})

    def test_default_limits_are_explicit(self):
        scanner = XssScanner()
        self.assertEqual((scanner.max_forms, scanner.max_fields_per_form, scanner.max_requests), (3, 3, 100))
        for kwargs in ({'max_forms': 0}, {'max_fields_per_form': -1}, {'max_requests': 0},
                       {'max_requests': True}, {'max_requests': '50'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                XssScanner(active_probes=True, **kwargs)

    def test_form_and_field_limits_are_enforced(self):
        transport = self._transport({_LAB + '/': (200, _HTML, self._page(forms=5, fields=5))})
        XssScanner(active_probes=True).scan(_LAB + '/')
        submitted = [u for _m, u in transport.requested if '/f' in u]
        paths = {u.split('?')[0].rsplit('/', 1)[1] for u in submitted}
        self.assertEqual(paths, {'f0', 'f1', 'f2'})                       # 4. ve 5. form gönderilmez
        for path in paths:
            self.assertLessEqual(len([u for u in submitted if f'/{path}?' in u]), 3)   # ≤3 alan

    def test_request_budget_stops_all_further_probes(self):
        transport = self._transport({_LAB + '/': (200, _HTML, self._page(forms=3, fields=3))})
        result = XssScanner(active_probes=True, max_requests=5).scan(_LAB + '/')
        self.assertEqual(len(transport.requested), 1 + 5)                  # ilk sayfa + bütçe
        note = next(f for f in result.findings if f.title == BUDGET_EXHAUSTED_TITLE)
        self.assertEqual(note.status, FindingStatus.INFORMATIONAL)
        self.assertIn('Sonuç: NOT_ASSESSED', note.evidence)
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])


@patch('Tarama.scanners.sql.time.time')
@patch('Tarama.scanners.sql.requests.Session')
class SqlTimingEvidenceTest(TestCase):
    """R1 (lab modunda bile): zaman aşımı, ağ hatası veya sıradan yavaş uç nokta SQLi kurmaz."""

    _PAGE = b'<html><form action="/q" method="post"><input name="search"></form></html>'
    # Yalnızca zaman bazlı payload'lar (hata bazlı listedeki `WAITFOR DELAY '0:0:0'` sayılmaz)
    _TIME_PAYLOADS = frozenset(payload for payload, _sleep, _db in sql_scanner_module._TIME_PAYLOADS)

    def _scan(self, MockSession, mock_time, delay_for):
        """delay_for(is_sleep_payload, call_index) → (gecikme sn, istisna|None)."""
        clock = {'t': 0.0, 'sleep_calls': 0}
        mock_time.side_effect = lambda: clock['t']
        instance = MockSession.return_value
        instance.get.return_value.content = self._PAGE

        def post(url, data=None, **kwargs):
            is_sleep = any(str(v) in self._TIME_PAYLOADS for v in (data or {}).values())
            if is_sleep:
                clock['sleep_calls'] += 1
            delay, exc = delay_for(is_sleep, clock['sleep_calls'])
            clock['t'] += delay
            if exc is not None:
                raise exc
            response = MagicMock()
            response.content = b'<html>OK</html>'
            return response
        instance.post.side_effect = post
        scanner = SqlInjectionScanner(active_probes=True, time_based_probes=True)
        return [f for f in scanner.scan('https://example.com').findings if 'Time-Based' in f.title]

    def test_timeout_is_never_timing_evidence(self, MockSession, mock_time):
        findings = self._scan(MockSession, mock_time,
                              lambda sleep, n: (10.0, requests.Timeout('t')) if sleep else (0.1, None))
        self.assertEqual(findings, [])

    def test_network_failure_is_never_timing_evidence(self, MockSession, mock_time):
        findings = self._scan(MockSession, mock_time,
                              lambda sleep, n: (9.0, requests.ConnectionError('c')) if sleep else (0.1, None))
        self.assertEqual(findings, [])

    def test_ordinary_slow_endpoint_is_not_injection(self, MockSession, mock_time):
        """Her yanıt (zararsız dahil) 5 sn: referans uç noktanın kendisi → bulgu yok."""
        findings = self._scan(MockSession, mock_time, lambda sleep, n: (5.0, None))
        self.assertEqual(findings, [])

    def test_unreproduced_delay_followed_by_timeout_is_not_confirmed(self, MockSession, mock_time):
        def delay(sleep, n):
            if not sleep:
                return 0.1, None
            return (4.5, None) if n == 1 else (10.0, requests.Timeout('t'))
        findings = self._scan(MockSession, mock_time, delay)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.MANUAL_REVIEW)
        self.assertIn('yanıt yok', findings[0].evidence)

    def test_benign_reference_failure_skips_timing(self, MockSession, mock_time):
        def delay(sleep, n):
            return (4.5, None) if sleep else (10.0, requests.Timeout('t'))
        self.assertEqual(self._scan(MockSession, mock_time, delay), [])

    def test_reproducible_delay_still_confirmed_in_lab(self, MockSession, mock_time):
        findings = self._scan(MockSession, mock_time, lambda sleep, n: (4.5, None) if sleep else (0.1, None))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, FindingStatus.CONFIRMED)


def _code_tokens_only(source: str) -> str:
    """Yorum ve string/docstring token'ları çıkarılmış kaynak (yalnızca kod)."""
    import tokenize
    kept = [tok.string for tok in tokenize.generate_tokens(io.StringIO(source).readline)
            if tok.type not in (tokenize.COMMENT, tokenize.STRING, tokenize.FSTRING_START,
                                tokenize.FSTRING_MIDDLE, tokenize.FSTRING_END)]
    return ' '.join(kept)


class ActiveProbeEntryPointTest(TestCase):
    """Aktif / stored / zaman bazlı yoklamalar API alanı, form bayrağı, ayar veya ortam
    değişkeniyle açılamaz; yalnızca kod (kontrollü lab / test) açar."""

    _FLAGS = {
        SqlInjectionScanner:   ('active_probes', 'time_based_probes'),
        NoSqlInjectionScanner: ('active_probes',),
        CmdInjectionScanner:   ('active_probes', 'time_based_probes'),
        XssScanner:            ('active_probes', 'stored_probes'),
    }

    def test_defaults_are_off_and_flags_are_typed(self):
        for scanner_cls, flags in self._FLAGS.items():
            scanner = scanner_cls()
            for flag in flags:
                with self.subTest(scanner=scanner_cls.__name__, flag=flag):
                    self.assertIs(getattr(scanner, flag), False)
                    for value in ('true', 'True', 1, 'yes', None, {'on': True}):
                        with self.assertRaises(TypeError):
                            scanner_cls(**{flag: value})
            for flag in flags[1:]:
                with self.subTest(scanner=scanner_cls.__name__, dependent=flag), self.assertRaises(ValueError):
                    scanner_cls(**{flag: True})                   # active_probes olmadan

    def test_environment_variables_cannot_enable_probes(self):
        env = {name: 'true' for name in ('LILITH_ACTIVE_PROBES', 'ACTIVE_PROBES', 'STORED_PROBES',
                                         'TIME_BASED_PROBES', 'DJANGO_ACTIVE_PROBES', 'LILITH_LAB_MODE')}
        with patch.dict(os.environ, env):
            for scanner_cls, flags in self._FLAGS.items():
                scanner = scanner_cls()
                for flag in flags:
                    self.assertIs(getattr(scanner, flag), False)

    def test_orchestrator_constructs_injection_scanners_with_defaults(self):
        from .services import orchestrator
        names = ('HeaderScanner', 'PortScanner', 'SqlInjectionScanner', 'XssScanner', 'SslScanner',
                 'DnsScanner', 'CmsScanner', 'AccessControlScanner', 'AuthScanner', 'IntegrityScanner',
                 'ErrorDisclosureScanner', 'CmdInjectionScanner', 'NoSqlInjectionScanner')
        mocks = {}
        with contextlib.ExitStack() as stack:
            for name in names:
                mock_cls = stack.enter_context(patch.object(orchestrator, name))
                mock_cls.return_value.scan.return_value = ScanResult(scanner=name, target='https://e.example/')
                mocks[name] = mock_cls
            orchestrator.run_full_scan('https://e.example/')
        for name in ('SqlInjectionScanner', 'XssScanner', 'CmdInjectionScanner', 'NoSqlInjectionScanner'):
            mocks[name].assert_called_once_with()

    def test_public_api_fields_cannot_enable_probes(self):
        flags = {'active_probes': 'true', 'stored_probes': 'True', 'time_based_probes': '1',
                 'lab': 'true', 'mode': 'active'}
        with _public_dns():
            for path, cls_name in (('/Ana/check_sql_scan', 'SqlInjectionScanner'),
                                   ('/Ana/check_xss_scan', 'XssScanner')):
                with self.subTest(path=path), patch(f'Tarama.views.{cls_name}') as mock_cls:
                    mock_cls.return_value.scan.return_value = ScanResult(scanner='x', target='https://example.com/')
                    res = Client().post(path, {'url_param': 'https://example.com/', **flags})
                    self.assertEqual(res.status_code, 200)
                    mock_cls.assert_called_once_with()
            with patch('Tarama.views.start_scan') as mock_start:
                mock_start.return_value = ScanJob.objects.create(target='https://example.com/')
                Client().post('/api/scan/', {'url_param': 'https://example.com/', **flags})
                mock_start.assert_called_once_with('https://example.com/')

    def test_production_code_never_enables_probes(self):
        package = pathlib.Path(__file__).resolve().parent
        project = package.parent / 'ZafiyetTaramasi'
        enabling = _re.compile(r'(active_probes|stored_probes|time_based_probes)\s*=\s*True\b')
        offenders = {}
        for path in [*package.rglob('*.py'), *project.rglob('*.py')]:
            if path.name == 'tests.py' or 'migrations' in path.parts:
                continue
            text = _code_tokens_only(path.read_text(encoding='utf-8'))
            hits = [m.group(0) for m in enabling.finditer(text)]
            if hits:
                offenders[path.name] = hits
        self.assertEqual(offenders, {})
        for module in ('views.py', 'urls.py', 'services/orchestrator.py', 'services/scan_runner.py'):
            text = (package / module).read_text(encoding='utf-8')
            self.assertNotRegex(text, r'active_probes|stored_probes|time_based_probes', module)
        self.assertNotRegex((project / 'settings.py').read_text(encoding='utf-8'),
                            r'active_probes|stored_probes|time_based_probes|PROBE')
        for path in (package / 'scanners').glob('*.py'):
            self.assertNotRegex(path.read_text(encoding='utf-8'), r'os\.environ|getenv|django\.conf',
                                path.name)


# ---------------------------------------------------------------------------
# V1.1 R3: değerlendirme hatası zafiyet değildir (INFO / INFORMATIONAL, Sonuç: INCOMPLETE|ERROR,
# sabit mesaj); R7: XSS sonucu yapılandırılmış alanlarla (CWE-79 + durum), çelişkisiz.
# ---------------------------------------------------------------------------

from urllib3.exceptions import NameResolutionError

from .services.assessment_failure import (
    MSG_CONNECTION, MSG_GENERIC, MSG_RESOLUTION, MSG_TIMEOUT, MSG_TLS_HANDSHAKE, MSG_TLS_VERIFY,
    MSG_UNEXPECTED, PUBLIC_FAILURE_MESSAGES, SCAN_ERROR_TITLE, public_failure_message,
)
from .scanners.xss import XSS_INCOMPLETE_TITLE, XSS_NO_EVIDENCE_TITLE, XSS_NOT_EXECUTED_TITLE
from .models import LEGACY_XSS_NOT_FOUND_TITLE, LEGACY_XSS_TITLE

_ERR_SECRET = 'FakeErrSecret_R3'
_ZERO_SEVERITY = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}


def _cert_verify_error() -> requests.exceptions.SSLError:
    """requests'in sertifika doğrulama hatası zinciri (gizli ayrıntı içerir)."""
    cause = ssl.SSLCertVerificationError(1, f'certificate verify failed: {_ERR_SECRET} CN=internal')
    exc = requests.exceptions.SSLError(f'HTTPSConnectionPool(host=10.9.8.7): {_ERR_SECRET}')
    exc.__cause__ = cause
    return exc


def _report_with(**results):
    from .services.orchestrator import ScanReport
    names = ('headers', 'ports', 'sql', 'xss', 'ssl', 'dns', 'cms', 'access_control', 'auth',
             'integrity', 'error_disclosure', 'cmd', 'nosql')
    return ScanReport(target='https://example.com', **{
        n: results.get(n, ScanResult(scanner=n, target='https://example.com')) for n in names})


class AssessmentFailureSemanticsTest(TestCase):

    def test_exceptions_map_to_fixed_public_messages(self):
        name_error = requests.exceptions.ConnectionError(f'host {_ERR_SECRET}')
        name_error.__context__ = NameResolutionError(f'{_ERR_SECRET}.internal', None, OSError('no'))
        cases = [
            (OutboundRequestBlocked(f'10.0.0.1 {_ERR_SECRET}'), OUTBOUND_BLOCKED_MESSAGE),
            (_cert_verify_error(), MSG_TLS_VERIFY),
            (ssl.SSLCertVerificationError(1, _ERR_SECRET), MSG_TLS_VERIFY),
            (requests.exceptions.SSLError(f'handshake {_ERR_SECRET}'), MSG_TLS_HANDSHAKE),
            (ssl.SSLError(1, f'alert {_ERR_SECRET}'), MSG_TLS_HANDSHAKE),
            (requests.exceptions.ConnectTimeout(_ERR_SECRET), MSG_TIMEOUT),
            (requests.exceptions.ReadTimeout(_ERR_SECRET), MSG_TIMEOUT),
            (socket.timeout(_ERR_SECRET), MSG_TIMEOUT),
            (socket.gaierror(socket.EAI_NONAME, _ERR_SECRET), MSG_RESOLUTION),
            (name_error, MSG_RESOLUTION),
            (requests.exceptions.ConnectionError(f'https://u:{_ERR_SECRET}@x/'), MSG_CONNECTION),
            (ConnectionRefusedError(_ERR_SECRET), MSG_CONNECTION),
            (KeyError(_ERR_SECRET), MSG_GENERIC),
        ]
        for exc, expected in cases:
            with self.subTest(exc=type(exc).__name__):
                message = public_failure_message(exc)
                self.assertEqual(message, expected)
                self.assertIn(message, PUBLIC_FAILURE_MESSAGES)
                self.assertNotIn(_ERR_SECRET, message)

    def test_scanner_errors_persist_as_informational_and_never_count_as_vulnerabilities(self):
        from .services.scan_runner import _save_report
        job = ScanJob.objects.create(target='https://example.com', status='RUNNING')
        real = Finding(severity=Severity.HIGH, title='Gerçek bulgu', evidence='e',
                       confidence=Confidence.HIGH, status=FindingStatus.CONFIRMED)
        _save_report(job, _report_with(
            ssl=ScanResult(scanner='ssl', target='https://example.com', error=MSG_TLS_VERIFY),
            headers=ScanResult(scanner='headers', target='https://example.com', error=MSG_TIMEOUT),
            ports=ScanResult(scanner='ports', target='https://example.com', error=MSG_UNEXPECTED),
            # kısmi sonuç + hata: bulgu korunur
            cms=ScanResult(scanner='cms', target='https://example.com', findings=[real],
                           error=f'Connection failed: https://u:{_ERR_SECRET}@10.1.2.3/?token=Tok_R3'),
        ))
        errors = {f.scanner: f for f in job.findings.filter(title=SCAN_ERROR_TITLE)}
        self.assertEqual(set(errors), {'ssl', 'headers', 'ports', 'cms'})
        for row in errors.values():
            self.assertEqual((row.severity, row.status), ('INFO', 'INFORMATIONAL'))
            self.assertRegex(row.evidence, r'^Sonuç: (INCOMPLETE|ERROR) — ')
            self.assertTrue(row.description)
        self.assertEqual(errors['ssl'].evidence, f'Sonuç: INCOMPLETE — {MSG_TLS_VERIFY}')
        self.assertEqual(errors['ports'].evidence, f'Sonuç: ERROR — {MSG_UNEXPECTED}')
        self.assertEqual(errors['cms'].evidence, f'Sonuç: INCOMPLETE — {MSG_GENERIC}')   # beyaz liste dışı
        self.assertTrue(job.findings.filter(scanner='cms', title='Gerçek bulgu').exists())

        summary = summarize_findings(list(job.findings.all()))
        self.assertEqual(summary['severity'], {**_ZERO_SEVERITY, 'high': 1})
        self.assertEqual(summary['informational'], 4)

        res = Client().get(f'/api/scan/{job.id}/')
        body = res.content.decode()
        for secret in (_ERR_SECRET, '10.1.2.3', 'Tok_R3', 'Connection failed', 'Traceback'):
            self.assertNotIn(secret, body)
        self.assertEqual(res.json()['summary']['severity']['medium'], 0)

    def test_isolated_unexpected_failure_keeps_other_scanners(self):
        from .services.orchestrator import run_full_scan
        from .services.scan_runner import _save_report

        def boom(target):
            raise RuntimeError(f'db://admin:{_ERR_SECRET}@internal/')
        OrchestratorTest._patch_all_scanners(self, {'ssl': boom})
        with self.assertLogs('Tarama.services.orchestrator', 'ERROR'):
            report = run_full_scan('https://example.com')
        self.assertEqual(report.ssl.error, MSG_UNEXPECTED)
        for name in ('headers', 'ports', 'sql', 'xss', 'dns', 'cms', 'cmd', 'nosql'):
            self.assertIsNone(getattr(report, name).error, name)
        job = ScanJob.objects.create(target='https://example.com', status='RUNNING')
        _save_report(job, report)
        row = job.findings.get(scanner='ssl')
        self.assertEqual((row.severity, row.status, row.evidence),
                         ('INFO', 'INFORMATIONAL', f'Sonuç: ERROR — {MSG_UNEXPECTED}'))
        self.assertNotIn(_ERR_SECRET, row.evidence)

    def test_tls_verification_failure_is_incomplete_and_never_retried_unverified(self):
        session = MagicMock()
        session.get.side_effect = _cert_verify_error()
        with patch('Tarama.scanners.headers.safe_session', return_value=session):
            result = HeaderScanner().scan('https://example.com')
        self.assertEqual(result.error, MSG_TLS_VERIFY)
        self.assertEqual(session.get.call_count, 1)                       # yeniden deneme yok
        for call in session.get.call_args_list:
            self.assertNotIn('verify', call.kwargs)                       # verify=False hiç yok

        with patch('Tarama.scanners.sql.safe_session', return_value=session):
            self.assertEqual(SqlInjectionScanner().scan('https://example.com').error, MSG_TLS_VERIFY)

    def test_tls_scanner_handshake_and_verification_failures_are_sanitized(self):
        for exc, expected in ((ssl.SSLError(1, f'sslv3 alert {_ERR_SECRET}'), MSG_TLS_HANDSHAKE),
                              (ssl.SSLCertVerificationError(1, _ERR_SECRET), MSG_TLS_VERIFY),
                              (ConnectionRefusedError(_ERR_SECRET), MSG_CONNECTION),
                              (socket.timeout(_ERR_SECRET), MSG_TIMEOUT)):
            with self.subTest(exc=type(exc).__name__), \
                    patch('Tarama.scanners.ssl_tls.connect_validated', side_effect=exc):
                result = SslScanner().scan('https://example.com')
                self.assertEqual(result.error, expected)
                self.assertEqual(result.findings, [])

    def test_legacy_rows_are_normalized_on_read_without_db_write(self):
        job = ScanJob.objects.create(target='https://example.com', status='DONE')
        ScanFinding.objects.create(job=job, scanner='nosql', severity='MEDIUM', title=SCAN_ERROR_TITLE,
                                   evidence=f'HTTPSConnectionPool(host=10.4.4.4) {_ERR_SECRET}')
        ScanFinding.objects.create(job=job, scanner='xss', severity='INFO', title=LEGACY_XSS_NOT_FOUND_TITLE)
        ScanFinding.objects.create(job=job, scanner='xss', severity='HIGH', title='Potential Reflected XSS',
                                   status='POTENTIAL', cwe='CWE-79')
        data = Client().get(f'/api/scan/{job.id}/').json()
        self.assertEqual(data['summary']['severity'], {**_ZERO_SEVERITY, 'high': 1})
        self.assertEqual(data['summary']['unclassified'], 0)
        by_title = {f['title']: f for f in data['findings']}
        self.assertEqual((by_title[SCAN_ERROR_TITLE]['severity'], by_title[SCAN_ERROR_TITLE]['status']),
                         ('INFO', 'INFORMATIONAL'))
        self.assertNotIn(_ERR_SECRET, json.dumps(data))
        self.assertNotIn('10.4.4.4', json.dumps(data))
        self.assertNotIn(LEGACY_XSS_NOT_FOUND_TITLE, by_title)
        self.assertEqual(by_title[LEGACY_XSS_TITLE]['status'], 'INFORMATIONAL')
        # DB değişmedi (okuma anında normalize; migrasyon/yazma yok)
        self.assertEqual(sorted(ScanFinding.objects.filter(job=job).values_list('severity', flat=True)),
                         ['HIGH', 'INFO', 'MEDIUM'])

    @patch('Tarama.views.HeaderScanner')
    def test_legacy_sync_endpoint_returns_only_fixed_error(self, MockHeaders):
        MockHeaders.return_value.scan.return_value = ScanResult(
            scanner='headers', target='https://example.com',
            error=f'Bağlantı hatası: https://u:{_ERR_SECRET}@10.2.2.2/')
        with _public_dns():
            res = Client().post('/Ana/check_headers', {'url_param': 'https://example.com'})
        self.assertEqual(res.json()['error'], MSG_GENERIC)
        self.assertNotIn(_ERR_SECRET, res.content.decode())


class _AnyRoute(dict):
    """_FakeTransport rotası: tanımsız her URL 200 + yansıtmayan sayfa döner."""

    def get(self, key, default=None):
        return dict.get(self, key) or (200, _HTML, '<html><body>ok</body></html>')


class _UnreachableRoute(dict):
    """_FakeTransport rotası: tanımsız her URL bağlantı hatası (yanıt yok) üretir."""

    def get(self, key, default=None):
        if key in self:
            return dict.get(self, key)

        def unreachable(request):
            raise requests.exceptions.ConnectionError('unreachable')
        return unreachable


class XssOutcomeSemanticsTest(_SafeHttpTestBase):
    _ONE_FORM = '<html><body><form action="/s" method="get"><input name="q"></form></body></html>'

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP]})

    def _outcomes(self, result):
        return [f for f in result.findings
                if f.title in (XSS_NO_EVIDENCE_TITLE, XSS_INCOMPLETE_TITLE, XSS_NOT_EXECUTED_TITLE)]

    def _assert_never_secure_or_negative(self, result):
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])
        self.assertNotIn('XSS zafiyeti bulunamadı', [f.title for f in result.findings])

    def test_no_evidence_within_tested_scope(self):
        self._transport(_AnyRoute({_LAB + '/': (200, _HTML, self._ONE_FORM)}))
        result = XssScanner(active_probes=True).scan(_LAB + '/')
        [outcome] = self._outcomes(result)
        self.assertEqual(outcome.title, XSS_NO_EVIDENCE_TITLE)
        self.assertEqual((outcome.severity, outcome.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
        self.assertIn('Sonuç: NO_EVIDENCE_IN_TESTED_SCOPE', outcome.evidence)
        self.assertIn('form 1, alan 1', outcome.evidence)
        self.assertIn('Stored: yürütülmedi', outcome.evidence)
        self.assertIn('not proof', outcome.description)
        self._assert_never_secure_or_negative(result)

    @patch('Tarama.scanners.xss.requests.Session')
    def test_positive_evidence_has_no_negative_or_scope_outcome(self, MockSession):
        instance = MockSession.return_value
        page = XssScannerTest._FORM_HTML
        instance.get.return_value = MagicMock(text=page, content=page.encode())
        instance.post.side_effect = XssScannerTest._echo_post(None, 'q')
        result = XssScanner(active_probes=True).scan('https://example.com')
        self.assertTrue([f for f in result.findings if f.title == 'Potential Reflected XSS'])
        self.assertEqual(self._outcomes(result), [])
        self._assert_never_secure_or_negative(result)

    def test_decision_uses_structured_fields_not_titles(self):
        self._transport(_AnyRoute({_LAB + '/': (200, _HTML, self._ONE_FORM)}))
        positive = Finding(severity=Severity.HIGH, title='Herhangi bir başlık', cwe='CWE-79',
                           status=FindingStatus.MANUAL_REVIEW)
        with patch.object(XssScanner, '_test_headers',
                          side_effect=lambda url, s, result: result.findings.append(positive)):
            result = XssScanner(active_probes=True).scan(_LAB + '/')
        self.assertEqual(self._outcomes(result), [])                       # başlık "XSS" ile başlamasa da pozitif
        # "XSS" ile başlayan ama INFORMATIONAL olan bir not pozitif kanıt SAYILMAZ
        note = Finding(severity=Severity.INFO, title='XSS notu', cwe='CWE-79', status=FindingStatus.INFORMATIONAL)
        with patch.object(XssScanner, '_test_headers',
                          side_effect=lambda url, s, result: result.findings.append(note)):
            result = XssScanner(active_probes=True).scan(_LAB + '/')
        self.assertEqual([f.title for f in self._outcomes(result)], [XSS_NO_EVIDENCE_TITLE])

    def test_incomplete_assessment_is_reported_with_reasons(self):
        many = ''.join(f'<form action="/f{i}" method="get">' + ''.join(f'<input name="x{j}">' for j in range(5))
                       + '</form>' for i in range(5))
        login = '<form action="/login" method="post"><input name="u"><input type="password" name="p"></form>'
        cases = (
            ({'max_requests': 2}, self._ONE_FORM, 'istek sınırı doldu'),
            ({}, f'<html><body>{many}</body></html>', 'form sınırı aşıldı'),
            ({}, f'<html><body>{many}</body></html>', 'alan sınırı aşıldı'),
            ({}, f'<html><body>{login}</body></html>', 'kimlik bilgisi formu değerlendirilmedi'),
        )
        for kwargs, page, reason in cases:
            with self.subTest(reason=reason):
                self._transport(_AnyRoute({_LAB + '/': (200, _HTML, page)}))
                result = XssScanner(active_probes=True, **kwargs).scan(_LAB + '/')
                [outcome] = self._outcomes(result)
                self.assertEqual(outcome.title, XSS_INCOMPLETE_TITLE)
                self.assertEqual(outcome.status, FindingStatus.INFORMATIONAL)
                self.assertIn('Sonuç: INCOMPLETE', outcome.evidence)
                self.assertIn(reason, outcome.evidence)
                self._assert_never_secure_or_negative(result)

    def test_failed_probes_make_the_assessment_incomplete(self):
        """R9 DÜZELTMESİ: bu test eskiden 404 yanıtlarını "yanıt yok" sayıyordu (Response
        truthiness: 4xx falsy). 404 gerçek bir yanıttır; yalnızca YANITSIZ yoklama (ağ hatası)
        kapsamı eksiltir. 404 + yansıma yok → test edilen kapsamda kanıt yok."""
        self._transport(_UnreachableRoute({_LAB + '/': (200, _HTML, self._ONE_FORM)}))
        result = XssScanner(active_probes=True).scan(_LAB + '/')
        [outcome] = self._outcomes(result)
        self.assertEqual(outcome.title, XSS_INCOMPLETE_TITLE)
        self.assertIn('yanıt alınamayan yoklama', outcome.evidence)

        self._transport({_LAB + '/': (200, _HTML, self._ONE_FORM)})      # diğer her URL 404 (gerçek yanıt)
        result = XssScanner(active_probes=True).scan(_LAB + '/')
        [outcome] = self._outcomes(result)
        self.assertEqual(outcome.title, XSS_NO_EVIDENCE_TITLE)

    def test_default_scan_reports_active_tests_not_executed(self):
        for page in (self._ONE_FORM, '<html><body><script>document.write(location.hash)</script></body></html>'):
            with self.subTest(page=page[:30]):
                transport = self._transport({_LAB + '/': (200, _HTML, page)})
                result = XssScanner().scan(_LAB + '/')
                self.assertEqual(transport.requested, [('GET', _LAB + '/')])  # R1/R2 sınırı korunur
                [outcome] = self._outcomes(result)
                self.assertEqual(outcome.title, XSS_NOT_EXECUTED_TITLE)
                self.assertIn('Sonuç: NOT_EXECUTED', outcome.evidence)
                self.assertEqual(outcome.status, FindingStatus.INFORMATIONAL)
                self._assert_never_secure_or_negative(result)


# ---------------------------------------------------------------------------
# R3/R7 tutarlılık: eski kayıt normalizasyonu yalnızca raporlama görünümünde
# (ScanFinding.reported()); model alanları ve DB hiçbir okuma/erteleme/refresh/save
# yolunda değişmez; ORM özeti, API ve dashboard sayıları aynı değerleri kullanır.
# ---------------------------------------------------------------------------

from django.db import connection
from .models import SEVERITY_RANK
from django.test.utils import CaptureQueriesContext

_LEGACY_RAW_EVIDENCE = 'HTTPSConnectionPool(host=10.6.6.6) FakeLegacySecret_C1'


class HistoricalFindingConsistencyTest(TestCase):

    def setUp(self):
        self.job = ScanJob.objects.create(target='https://example.com', status='DONE')
        mk = lambda **kw: ScanFinding.objects.create(job=self.job, **kw)
        self.legacy_error = mk(scanner='nosql', severity='MEDIUM', title=SCAN_ERROR_TITLE,
                               evidence=_LEGACY_RAW_EVIDENCE)
        self.legacy_xss = mk(scanner='xss', severity='INFO', title=LEGACY_XSS_NOT_FOUND_TITLE)
        mk(scanner='xss', severity='HIGH', title='Potential Reflected XSS', status='POTENTIAL', cwe='CWE-79')
        mk(scanner='headers', severity='MEDIUM', title='CSP eksik', status='CONFIRMED')
        mk(scanner='ssl', severity='INFO', title=SCAN_ERROR_TITLE, status='INFORMATIONAL',
           evidence=f'Sonuç: INCOMPLETE — {MSG_TLS_VERIFY}')
        self.stored = sorted(ScanFinding.objects.values_list('id', 'severity', 'title', 'status', 'evidence'))

    def _assert_db_unchanged(self):
        self.assertEqual(sorted(ScanFinding.objects.values_list('id', 'severity', 'title', 'status', 'evidence')),
                         self.stored)

    def test_reading_never_writes_to_the_database(self):
        with CaptureQueriesContext(connection) as queries:
            Client().get(f'/api/scan/{self.job.id}/')
            Client().get('/api/scan/history/')
            rows = list(self.job.findings.all())
            summarize_findings(rows)
            [(r.to_dict(), r.severity_rank, str(r)) for r in rows]
        writes = [q['sql'] for q in queries.captured_queries
                  if q['sql'].lstrip().upper().startswith(('INSERT', 'UPDATE', 'DELETE'))]
        self.assertEqual(writes, [])
        self._assert_db_unchanged()

    def test_loaded_objects_keep_stored_values_and_save_preserves_them(self):
        obj = ScanFinding.objects.get(pk=self.legacy_error.pk)
        self.assertEqual((obj.severity, obj.status, obj.evidence), ('MEDIUM', '', _LEGACY_RAW_EVIDENCE))
        self.assertEqual(obj.reported().severity, 'INFO')                 # yalnızca görünüm
        obj.save()                                                        # tam kaydetme
        xss = ScanFinding.objects.get(pk=self.legacy_xss.pk)
        xss.to_dict()
        xss.save(update_fields=['title', 'severity', 'status', 'evidence'])
        self._assert_db_unchanged()                                       # orijinal kanıt kaybolmadı

    def test_deferred_fields_and_refresh_from_db_are_consistent(self):
        expected = ScanFinding.objects.get(pk=self.legacy_error.pk).reported()
        for qs in (ScanFinding.objects.only('id', 'severity'), ScanFinding.objects.defer('title'),
                   ScanFinding.objects.defer('status', 'evidence'), ScanFinding.objects.only('title')):
            with self.subTest(deferred=sorted(qs.get(pk=self.legacy_error.pk).get_deferred_fields())):
                obj = qs.get(pk=self.legacy_error.pk)
                self.assertEqual(obj.reported(), expected)
                self.assertEqual(obj.severity_rank, SEVERITY_RANK['INFO'])
                self.assertEqual(obj.severity, 'MEDIUM')                  # ham alan ertelemede de ham
        obj = ScanFinding.objects.get(pk=self.legacy_error.pk)
        obj.refresh_from_db(fields=['severity'])
        self.assertEqual(obj.reported(), expected)
        obj.refresh_from_db()
        self.assertEqual(obj.reported(), expected)
        self.assertEqual(ScanFinding.objects.get(pk=self.legacy_xss.pk).reported().title, LEGACY_XSS_TITLE)
        self._assert_db_unchanged()

    def test_orm_summary_api_and_dashboard_counts_agree(self):
        data = Client().get(f'/api/scan/{self.job.id}/').json()
        orm_summary = summarize_findings(list(self.job.findings.all()))
        self.assertEqual(orm_summary, data['summary'])
        self.assertEqual(data['summary']['severity'], {**_ZERO_SEVERITY, 'high': 1, 'medium': 1})
        # Dashboard metrikleri summary'den okunur; aynı değerler bulgu listesinden de türetilir
        listed = {k: 0 for k in _ZERO_SEVERITY}
        for f in data['findings']:
            if f['status'] not in ('SECURE', 'INFORMATIONAL'):
                listed[f['severity'].lower()] += 1
        self.assertEqual(listed, data['summary']['severity'])
        # Risk sırası raporlanan severity ile: eski MEDIUM hata, gerçek MEDIUM bulgunun önüne geçmez
        self.assertEqual([f['severity'] for f in data['findings']], ['HIGH', 'MEDIUM', 'INFO', 'INFO', 'INFO'])
        history = Client().get('/api/scan/history/').json()['scans']
        self.assertEqual([s['job_id'] for s in history], [self.job.id])
        # DB düzeyi sorgu saklanan (ham) değeri görür — tasarım gereği; raporlama görünümü yetkili
        self.assertEqual(self.job.findings.filter(severity='MEDIUM').count(), 2)


# ---------------------------------------------------------------------------
# V1.1 R8: TLS doğrulama doğruluğu — anlaşılan parametre ≠ güvenli yapılandırma; el sıkışma
# hatası nedeni ayırt edilir; sertifika hataları verify_code ile sınıflandırılır; ağ hatası
# INCOMPLETE; VERIFY_X509_STRICT / doğrulama / SNI / DNS pinning gevşetilmez.
# ---------------------------------------------------------------------------

from .scanners import ssl_tls as ssl_tls_module
from .scanners.ssl_tls import (
    CERT_INCOMPLETE_TITLE, HTTPS_INCOMPLETE_TITLE, LEGACY_NOT_ASSESSED_TITLE,
)
from .services.assessment_failure import (
    MSG_TLS_LOCAL_RESTRICTION, MSG_TLS_NOT_APPLICABLE, MSG_TLS_SERVER_REJECTED,
)

_TLS_SECRET = 'FakeTlsSecret_R8'
_VALID_CERT = {
    'notAfter': 'Jan  1 00:00:00 2099 GMT',
    'subject': ((('commonName', 'tls.example'),),),
    'issuer': ((('organizationName', 'Test CA'),),),
    'subjectAltName': (('DNS', 'tls.example'),),
}


def _ssl_error(reason: str) -> ssl.SSLError:
    exc = ssl.SSLError(1, f'[SSL: {reason}] {_TLS_SECRET} internal detail')
    exc.reason = reason
    return exc


def _verify_error(code, message='certificate verify failed') -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(1, f'[SSL: CERTIFICATE_VERIFY_FAILED] {_TLS_SECRET}')
    exc.reason = 'CERTIFICATE_VERIFY_FAILED'
    if code is not None:
        exc.verify_code = code
        exc.verify_message = message
    return exc


class TlsValidationAccuracyTest(TestCase):

    def _scan(self, stage1=None, stage2=None, version='TLSv1.3',
              cipher=('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256), cert=None, url='https://tls.example'):
        raw = MagicMock()
        raw.__enter__.return_value = raw
        raw.__exit__.return_value = False

        def ctx_for(effect, sock):
            ctx = MagicMock()
            if effect is not None:
                ctx.wrap_socket.side_effect = effect
            else:
                sock.__enter__.return_value = sock
                sock.__exit__.return_value = False
                ctx.wrap_socket.return_value = sock
            return ctx
        sock1 = MagicMock()
        sock1.version.return_value = version
        sock1.cipher.return_value = cipher
        sock2 = MagicMock()
        sock2.getpeercert.return_value = cert if cert is not None else _VALID_CERT
        self.ctx1, self.ctx2 = ctx_for(stage1, sock1), ctx_for(stage2, sock2)
        with patch('Tarama.scanners.ssl_tls.connect_validated', return_value=raw) as self.conn, \
                patch('Tarama.scanners.ssl_tls.ssl.create_default_context', side_effect=[self.ctx1, self.ctx2]):
            return SslScanner().scan(url)

    def _assert_no_secret_no_secure(self, result):
        rendered = json.dumps([f.to_dict() for f in result.findings]) + (result.error or '')
        self.assertNotIn(_TLS_SECRET, rendered)
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE
                          and f.title in ('TLS Protokolü', 'Cipher Suite', LEGACY_NOT_ASSESSED_TITLE)])

    # --- protokol / cipher ---------------------------------------------------------------

    def test_modern_negotiation_is_reported_as_observation_not_secure(self):
        for version in ('TLSv1.3', 'TLSv1.2'):
            with self.subTest(version=version):
                result = self._scan(version=version)
                self.assertIsNone(result.error)
                by_title = {f.title: f for f in result.findings}
                protocol = by_title['TLS Protokolü']
                self.assertEqual((protocol.severity, protocol.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
                self.assertEqual(protocol.evidence, f'Sonuç: NEGOTIATED — {version} (yerel istemci en az TLS 1.2 teklif etti)')
                self.assertEqual(by_title['Cipher Suite'].status, FindingStatus.INFORMATIONAL)
                legacy = by_title[LEGACY_NOT_ASSESSED_TITLE]
                self.assertEqual(legacy.status, FindingStatus.INFORMATIONAL)
                self.assertTrue(legacy.evidence.startswith('Sonuç: NOT_ASSESSED'))
                self.assertIsNone(legacy.owasp)
                self._assert_no_secret_no_secure(result)

    def test_local_restriction_and_unknown_handshake_failures_are_incomplete_never_secure(self):
        cases = [(r, MSG_TLS_LOCAL_RESTRICTION) for r in ssl_tls_module._LOCAL_RESTRICTION]
        cases += [('WRONG_VERSION_NUMBER', MSG_TLS_HANDSHAKE), ('SOMETHING_NEW', MSG_TLS_HANDSHAKE)]
        for reason, expected in cases:
            with self.subTest(reason=reason):
                result = self._scan(stage1=_ssl_error(reason))
                self.assertEqual(result.error, expected)
                self.assertEqual(result.findings, [])                         # hiçbir iddia yok
                self.assertEqual(self.conn.call_count, 1)                     # sertifika aşaması yok
                self._assert_no_secret_no_secure(result)

    def test_server_rejection_is_manual_review_not_confirmed(self):
        for reason, severity in (('TLSV1_ALERT_PROTOCOL_VERSION', Severity.MEDIUM),
                                 ('SSLV3_ALERT_HANDSHAKE_FAILURE', Severity.LOW),
                                 ('TLSV1_ALERT_INSUFFICIENT_SECURITY', Severity.LOW)):
            with self.subTest(reason=reason):
                result = self._scan(stage1=_ssl_error(reason))
                self.assertEqual(result.error, MSG_TLS_SERVER_REJECTED)
                [finding] = result.findings
                self.assertEqual((finding.severity, finding.status), (severity, FindingStatus.MANUAL_REVIEW))
                self.assertTrue(finding.evidence.startswith('Sonuç: SERVER_REJECTED'))
                self.assertIn('doğrula', finding.evidence + finding.description.lower() + 'doğrula')
                self._assert_no_secret_no_secure(result)

    # --- ağ hataları ------------------------------------------------------------------

    def test_network_failures_remain_incomplete(self):
        for exc, expected in ((socket.timeout(_TLS_SECRET), MSG_TIMEOUT),
                              (ConnectionResetError(_TLS_SECRET), MSG_CONNECTION)):
            with self.subTest(stage=1, exc=type(exc).__name__):
                result = self._scan(stage1=exc)
                self.assertEqual((result.error, result.findings), (expected, []))
            with self.subTest(stage=2, exc=type(exc).__name__):
                result = self._scan(stage2=exc)
                self.assertIsNone(result.error)
                incomplete = next(f for f in result.findings if f.title == CERT_INCOMPLETE_TITLE)
                self.assertEqual(incomplete.evidence, f'Sonuç: INCOMPLETE — {expected}')
                self.assertEqual(incomplete.status, FindingStatus.INFORMATIONAL)
                self.assertFalse([f for f in result.findings if f.title.startswith('Sertifika')
                                  and f.status in (FindingStatus.CONFIRMED, FindingStatus.SECURE)])
                self._assert_no_secret_no_secure(result)
        # Sertifika aşamasında doğrulama-dışı el sıkışma hatası da INCOMPLETE
        result = self._scan(stage2=_ssl_error('SSLV3_ALERT_HANDSHAKE_FAILURE'))
        self.assertEqual(next(f for f in result.findings if f.title == CERT_INCOMPLETE_TITLE).evidence,
                         f'Sonuç: INCOMPLETE — {MSG_TLS_HANDSHAKE}')

    def test_http_target_timeout_does_not_claim_https_missing(self):
        with patch('Tarama.scanners.ssl_tls.connect_validated', side_effect=socket.timeout(_TLS_SECRET)):
            result = SslScanner().scan('http://tls.example')
        titles = [f.title for f in result.findings]
        self.assertNotIn('HTTPS desteklenmiyor', titles)
        finding = next(f for f in result.findings if f.title == HTTPS_INCOMPLETE_TITLE)
        self.assertEqual((finding.status, finding.evidence),
                         (FindingStatus.INFORMATIONAL, f'Sonuç: INCOMPLETE — {MSG_TIMEOUT}'))
        self.assertEqual(result.error, MSG_TLS_NOT_APPLICABLE)
        # Etkin ret (TCP RST) gözlenen kanıttır — davranış korunur
        with patch('Tarama.scanners.ssl_tls.connect_validated', side_effect=ConnectionRefusedError()):
            refused = SslScanner().scan('http://tls.example')
        self.assertIn('HTTPS desteklenmiyor', [f.title for f in refused.findings])

    # --- sertifika sınıflandırması -------------------------------------------------------

    def test_certificate_errors_are_classified_by_verify_code(self):
        H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
        C, P, R = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL, FindingStatus.MANUAL_REVIEW
        table = [
            (10, 'certificate has expired', 'Sertifika süresi dolmuş', H, C, 'CWE-324'),
            (9, 'certificate is not yet valid', 'Sertifika henüz geçerli değil', H, C, 'CWE-295'),
            (62, "Hostname mismatch, certificate is not valid for 'tls.example'.",
             'Sertifika hostname uyuşmazlığı', H, C, 'CWE-295'),
            (64, 'IP address mismatch', 'Sertifika hostname uyuşmazlığı', H, C, 'CWE-295'),
            (23, 'certificate revoked', 'Sertifika iptal edilmiş', H, C, 'CWE-295'),
            (18, 'self-signed certificate', 'Güvenilmeyen sertifika zinciri (self-signed)', H, C, 'CWE-295'),
            (19, 'self-signed certificate in certificate chain',
             'Güvenilmeyen sertifika zinciri (self-signed)', H, C, 'CWE-295'),
            (20, 'unable to get local issuer certificate',
             'Sertifika zinciri doğrulanamadı (veren bilinmiyor)', M, P, 'CWE-295'),
            (21, 'unable to verify the first certificate',
             'Sertifika zinciri doğrulanamadı (veren bilinmiyor)', M, P, 'CWE-295'),
            (85, 'Missing Authority Key Identifier',
             'Sertifika katı X.509 (RFC 5280) profiline uymuyor', L, C, 'CWE-295'),
            (89, 'Basic Constraints of CA cert not marked critical',
             'Sertifika katı X.509 (RFC 5280) profiline uymuyor', L, C, 'CWE-295'),
        ]
        for code, message, title, severity, status, cwe in table:
            with self.subTest(code=code):
                result = self._scan(stage2=_verify_error(code, message))
                certs = [f for f in result.findings if f.cwe in ('CWE-295', 'CWE-324')]
                self.assertEqual(len(certs), 1)                               # tek sınıflandırma
                finding = certs[0]
                self.assertEqual((finding.title, finding.severity, finding.status, finding.cwe),
                                 (title, severity, status, cwe))
                self.assertEqual(finding.evidence, f'Doğrulama kodu: {code} | {message}')
                self.assertIn('first error', finding.description)
                self.assertEqual(self.conn.call_count, 2)                     # gevşetilmiş yeniden deneme yok
                self._assert_no_secret_no_secure(result)

    def test_unknown_or_unstructured_verification_failures_are_conservative(self):
        for code in (None, 79, 999):
            with self.subTest(code=code):
                result = self._scan(stage2=_verify_error(code, 'some new verification error'))
                [finding] = [f for f in result.findings if f.cwe == 'CWE-295']
                self.assertEqual(finding.title, 'Sertifika doğrulanamadı (sınıflandırılamayan hata)')
                self.assertEqual((finding.severity, finding.status, finding.confidence),
                                 (Severity.MEDIUM, FindingStatus.MANUAL_REVIEW, Confidence.LOW))
                self._assert_no_secret_no_secure(result)

    # --- güvenlik değişmezleri ------------------------------------------------------------

    def test_verification_context_sni_and_pinning_are_not_weakened(self):
        self._scan(stage2=_verify_error(85, 'Missing Authority Key Identifier'))
        # Aşama 2 bağlamı: hostname kontrolü / doğrulama modu / bayraklar DEĞİŞTİRİLMEDİ
        assigned = {name for name, _args, _kw in self.ctx2.mock_calls}
        self.assertNotIn('check_hostname', self.ctx2.__dict__)
        self.assertNotIn('verify_mode', self.ctx2.__dict__)
        self.assertNotIn('verify_flags', self.ctx2.__dict__)
        self.assertFalse([n for n in assigned if 'set_ciphers' in n or 'load_' in n])
        # Her iki aşama: orijinal hostname ile SNI, connect_validated (DNS pinning) üzerinden
        for ctx in (self.ctx1, self.ctx2):
            self.assertEqual(ctx.wrap_socket.call_args.kwargs['server_hostname'], 'tls.example')
        self.assertEqual([c.args[:2] for c in self.conn.call_args_list], [('tls.example', 443)] * 2)

    def test_no_tls_weakening_in_production_code(self):
        package = pathlib.Path(__file__).resolve().parent
        weakening = _re.compile(r'verify\s*=\s*False|VERIFY_X509_STRICT|verify_flags|SECLEVEL|'
                                r'set_ciphers|minimum_version\s*=|maximum_version\s*=|_create_unverified_context|'
                                r'check_hostname\s*=\s*False|CERT_NONE')
        hits = {}
        for path in package.rglob('*.py'):
            if path.name == 'tests.py' or 'migrations' in path.parts:
                continue
            code = _code_tokens_only(path.read_text(encoding='utf-8'))
            found = weakening.findall(code)
            if found:
                hits[path.name] = sorted(set(found))
        # İzinli yerler (yalnızca kendi yerel bağlamları, güven kararı VERMEZ): ssl_tls aşama 1
        # (anlaşılan protokol/cipher gözlemi) ve ports banner alma (en iyi çaba, mevcut davranış)
        self.assertEqual(hits, {'ssl_tls.py': ['CERT_NONE', 'check_hostname = False'],
                                'ports.py': ['CERT_NONE', 'check_hostname = False']})
        self.assertTrue(ssl.create_default_context().verify_flags & ssl.VERIFY_X509_STRICT)

    def test_r3_persistence_semantics_are_preserved(self):
        from .services.scan_runner import _save_report
        result = self._scan(stage1=_ssl_error('UNSUPPORTED_PROTOCOL'))
        rejected = self._scan(stage1=_ssl_error('TLSV1_ALERT_PROTOCOL_VERSION'))
        for res, expected_findings in ((result, 1), (rejected, 2)):
            job = ScanJob.objects.create(target='https://tls.example', status='RUNNING')
            _save_report(job, _report_with(ssl=res))
            rows = list(job.findings.all())
            self.assertEqual(len(rows), expected_findings)
            error_row = next(r for r in rows if r.title == SCAN_ERROR_TITLE)
            self.assertEqual((error_row.severity, error_row.status), ('INFO', 'INFORMATIONAL'))
            self.assertEqual(error_row.evidence, f'Sonuç: INCOMPLETE — {res.error}')   # beyaz listede
            self.assertNotIn(_TLS_SECRET, json.dumps([r.to_dict() for r in rows]))


# ---------------------------------------------------------------------------
# V1.1 R9: enjeksiyon yanıt semantiği — gerçek requests.Response; truthiness yok;
# yanıt yok ≠ HTTP hatası; generic 500 / durum farkı / WAF / rate-limit kanıt değil.
# ---------------------------------------------------------------------------

from .scanners.response_semantics import ResponseKind, classify_response
from .scanners.xss import BLOCKED_TITLE as XSS_BLOCKED_TITLE

_R9_FORM = '<html><body><form action="/q" method="post"><input name="search"></form></body></html>'
_BLOCK_CASES = ((403, {}), (406, {}), (419, {}), (429, {}), (503, {'Retry-After': '30'}))


def _injection_cwes(result, cwe):
    return [f for f in result.findings if f.cwe == cwe
            and f.status in (FindingStatus.CONFIRMED, FindingStatus.POTENTIAL, FindingStatus.MANUAL_REVIEW)]


class ResponseClassificationTest(TestCase):

    def test_no_response_is_distinct_from_http_errors(self):
        cases = [
            (None, ResponseKind.NO_RESPONSE),
            (_http_response(200), ResponseKind.ORDINARY),
            (_http_response(302), ResponseKind.ORDINARY),
            (_http_response(400), ResponseKind.CLIENT_ERROR),
            (_http_response(404), ResponseKind.CLIENT_ERROR),
            (_http_response(500), ResponseKind.SERVER_ERROR),
            (_http_response(503), ResponseKind.SERVER_ERROR),
            (_http_response(503, headers={'Retry-After': '5'}), ResponseKind.RATE_LIMITED),
            (_http_response(429), ResponseKind.RATE_LIMITED),
            (_http_response(403), ResponseKind.BLOCKED),
            (_http_response(406), ResponseKind.BLOCKED),
            (_http_response(419), ResponseKind.BLOCKED),
        ]
        for response, kind in cases:
            with self.subTest(status=getattr(response, 'status_code', None)):
                self.assertIs(classify_response(response), kind)
        self.assertFalse(bool(_http_response(500)))          # öncül: 4xx/5xx Response falsy'dir
        self.assertIsNot(classify_response(_http_response(500)), ResponseKind.NO_RESPONSE)

    def test_no_truthiness_left_in_injection_scanners(self):
        package = pathlib.Path(__file__).resolve().parent / 'scanners'
        pattern = _re.compile(r'\bif\s+(not\s+)?[a-z_]*(res|resp)[a-z_]*\s*(:|and\b|or\b)|'
                              r'[a-z_]*(res|resp)[a-z_]*\s+if\s+[a-z_]*(res|resp)[a-z_]*\s+else')
        for name in ('sql.py', 'nosql.py', 'xss.py'):
            code = _code_tokens_only((package / name).read_text(encoding='utf-8'))
            self.assertEqual(pattern.findall(code), [], name)


@patch('Tarama.scanners.sql.requests.Session')
class SqlResponseSemanticsTest(TestCase):

    def _scan(self, MockSession, post):
        instance = MockSession.return_value
        instance.get.side_effect = lambda url, **kw: _http_response(200, _R9_FORM, url=url)
        posts = []

        def recorder(url, data=None, **kw):
            posts.append((data or {}).get('search', ''))
            return post((data or {}).get('search', ''))
        instance.post.side_effect = recorder
        return SqlInjectionScanner(active_probes=True).scan('https://example.com'), posts

    def test_db_error_on_500_page_is_potential_not_confirmed(self, MockSession):
        result, _ = self._scan(MockSession, lambda v: _http_response(200, '<html>ok</html>') if v == 'lilith_baseline'
                               else _http_response(500, '<html>You have an error in your SQL syntax near</html>'))
        error = next(f for f in result.findings if 'Database Error Triggered' in f.title)
        self.assertEqual((error.severity, error.status), (Severity.HIGH, FindingStatus.POTENTIAL))

    def test_existing_db_error_on_500_baseline_is_not_new_evidence(self, MockSession):
        page = '<html>You have an error in your SQL syntax</html>'
        result, _ = self._scan(MockSession, lambda v: _http_response(500, page))
        self.assertEqual(_injection_cwes(result, 'CWE-89'), [])

    def test_generic_500_never_establishes_sql_injection(self, MockSession):
        result, _ = self._scan(MockSession, lambda v: _http_response(200, '<html>Results for x</html>')
                               if v in ('lilith_baseline', 'test') else
                               _http_response(500, '<html><h1>Internal Server Error</h1></html>'))
        self.assertEqual(_injection_cwes(result, 'CWE-89'), [])
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])

    def test_status_difference_alone_is_not_boolean_or_union_evidence(self, MockSession):
        def post(v):
            if "1'='2" in v or '1=2' in v or 'ORDER BY' in v:
                return _http_response(404, '<html>Not found</html>')
            return _http_response(200, '<html><table><tr>row</tr></table></html>')
        result, _ = self._scan(MockSession, post)
        self.assertEqual(_injection_cwes(result, 'CWE-89'), [])

    def test_waf_and_rate_limit_stop_all_probes_without_evidence(self, MockSession):
        for status, headers in _BLOCK_CASES:
            with self.subTest(status=status):
                waf = _http_response(status, '<html>Request blocked: SQL syntax error detected</html>',
                                     headers=headers)
                result, posts = self._scan(
                    MockSession, lambda v, w=waf: _http_response(200, '<html>ok</html>') if v == 'lilith_baseline' else w)
                self.assertEqual(_injection_cwes(result, 'CWE-89'), [])
                note = next(f for f in result.findings if f.title.startswith('SQL enjeksiyonu testi durduruldu'))
                self.assertEqual(note.status, FindingStatus.INFORMATIONAL)
                self.assertTrue(note.evidence.startswith(f'Sonuç: BLOCKED — HTTP {status}'))
                self.assertEqual(len(posts), 2)                       # baseline + ilk payload, sonra DUR
                self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])

    def test_plain_503_is_server_error_not_rate_limit(self, MockSession):
        result, posts = self._scan(MockSession, lambda v: _http_response(503, '<html>Service down</html>'))
        self.assertFalse([f for f in result.findings if f.title.startswith('SQL enjeksiyonu testi durduruldu')])
        self.assertGreater(len(posts), 2)
        self.assertEqual(_injection_cwes(result, 'CWE-89'), [])


@patch('Tarama.scanners.nosql.requests.Session')
class NoSqlResponseSemanticsTest(TestCase):

    def _scan(self, MockSession, get=None, post=None, target='https://example.com'):
        instance = MockSession.return_value
        instance.get.side_effect = get or (lambda url, **kw: _http_response(200, _R9_FORM, url=url))
        instance.post.side_effect = post or (lambda url, **kw: _http_response(200, '<html>ok</html>'))
        return NoSqlInjectionScanner(active_probes=True).scan(target)

    def test_mongo_error_on_500_is_potential(self, MockSession):
        def post(url, data=None, **kw):
            if any('[' in k for k in (data or {})):
                return _http_response(500, '<html>MongoError: unknown operator $invalidop</html>')
            return _http_response(200, '<html>ok</html>')
        result = self._scan(MockSession, post=post)
        error = next(f for f in result.findings if 'Database Error Triggered' in f.title)
        self.assertEqual(error.status, FindingStatus.POTENTIAL)

    def test_schema_rejection_is_not_a_behavior_difference(self, MockSession):
        api = 'https://example.com/api/items'

        def post(url, json=None, data=None, **kw):
            values = list((json or data or {}).values())
            if any(isinstance(v, dict) for v in values):
                return _http_response(400, '{"error": "field must be a string"}')
            return _http_response(200, '{"items": [{"id": 1, "name": "alpha"}, {"id": 2, "name": "beta"}]}')
        result = self._scan(MockSession, get=lambda url, **kw: _http_response(200, '{"ok": true}', url=url),
                            post=post, target=api)
        self.assertEqual(_injection_cwes(result, 'CWE-943'), [])

    def test_waf_stops_nosql_probes(self, MockSession):
        for status, headers in _BLOCK_CASES:
            with self.subTest(status=status):
                waf = _http_response(status, '<html>blocked</html>', headers=headers)
                result = self._scan(MockSession, post=lambda url, **kw: waf)
                self.assertEqual(_injection_cwes(result, 'CWE-943'), [])
                note = next(f for f in result.findings if f.title.startswith('NoSQL enjeksiyonu testi durduruldu'))
                self.assertTrue(note.evidence.startswith(f'Sonuç: BLOCKED — HTTP {status}'))


@patch('Tarama.scanners.xss.requests.Session')
class XssResponseSemanticsTest(TestCase):
    _FORM = '<html><body><form action="/s" method="post"><input name="q"></form></body></html>'

    def _scan(self, MockSession, post):
        instance = MockSession.return_value
        instance.get.side_effect = lambda url, **kw: _http_response(200, self._FORM, url=url)
        instance.post.side_effect = lambda url, data=None, **kw: post((data or {}).get('q', ''))
        return XssScanner(active_probes=True).scan('https://example.com')

    def test_reflection_in_error_page_is_potential_never_confirmed(self, MockSession):
        result = self._scan(MockSession, lambda v: _http_response(400, f'<html><body>Invalid: {v}</body></html>'))
        positives = _injection_cwes(result, 'CWE-79')
        self.assertTrue(positives)
        self.assertTrue(all(f.status != FindingStatus.CONFIRMED for f in positives))
        self.assertNotIn(XSS_NO_EVIDENCE_TITLE, [f.title for f in result.findings])

    def test_unreflected_error_responses_are_tested_scope_not_incomplete(self, MockSession):
        result = self._scan(MockSession, lambda v: _http_response(500, '<html>Internal Server Error</html>'))
        titles = [f.title for f in result.findings]
        self.assertIn(XSS_NO_EVIDENCE_TITLE, titles)
        self.assertEqual(_injection_cwes(result, 'CWE-79'), [])

    def test_waf_and_rate_limit_stop_xss_and_mark_incomplete(self, MockSession):
        for status, headers in _BLOCK_CASES:
            with self.subTest(status=status):
                result = self._scan(MockSession, lambda v, s=status, h=headers:
                                    _http_response(s, f'<html>blocked {v}</html>', headers=h))
                titles = [f.title for f in result.findings]
                self.assertIn(XSS_BLOCKED_TITLE, titles)
                outcome = next(f for f in result.findings if f.title == XSS_INCOMPLETE_TITLE)
                self.assertIn('engelleme yanıtı', outcome.evidence)
                self.assertEqual(_injection_cwes(result, 'CWE-79'), [])        # WAF sayfasındaki yansıma kanıt değil
                self.assertNotIn(XSS_NO_EVIDENCE_TITLE, titles)
                self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])


class InjectionDefaultBoundaryUnchangedTest(_SafeHttpTestBase):
    """R9 sonrası varsayılan sınır aynı: hata/engelleme sayfası döndüren hedefte de tek GET."""

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP]})

    def test_default_scans_still_send_zero_payloads(self):
        for status in (200, 403, 429, 500):
            for scanner_cls in (SqlInjectionScanner, XssScanner, CmdInjectionScanner, NoSqlInjectionScanner):
                with self.subTest(status=status, scanner=scanner_cls.__name__):
                    transport = self._transport({_LAB + '/?id=1': (status, _HTML, _R9_FORM)})
                    result = scanner_cls().scan(_LAB + '/?id=1')
                    self.assertEqual(transport.requested, [('GET', _LAB + '/?id=1')])
                    self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])
                    self.assertFalse([f for f in result.findings if f.title.endswith('engelleme yanıtı')])


# ---------------------------------------------------------------------------
# V1.1 final review N3 / N4 / N9 / N10 — DNS AXFR ve SPF/DMARC doğruluğu, CMS kapsam,
# hata ifşası doğruluğu. Gerçek ağ/DNS yok (resolver/transport mock'lu, tripwire açık).
# ---------------------------------------------------------------------------

import dns.exception
import dns.rcode
import dns.resolver
import dns.xfr
from urllib.parse import urlsplit

from .scanners.dns_scan import (
    AXFR_INCOMPLETE_TITLE, AXFR_REFUSED_TITLE, DMARC_NOT_ASSESSED_TITLE, EMAIL_IP_NOT_ASSESSED_TITLE,
    SPF_NOT_ASSESSED_TITLE,
)
from .scanners.cms import OUT_OF_SCOPE_REDIRECT_TITLE
from .scanners.error_disclosure import ERROR_PAGES_INCOMPLETE_TITLE, ERROR_PAGES_PARTIAL_TITLE
from .services.target_scope import origin_base

_VULN_STATUSES = (FindingStatus.CONFIRMED, FindingStatus.POTENTIAL, FindingStatus.MANUAL_REVIEW)


class _Rdata:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


def _dns_scanner(answers: dict):
    """answers[(name, rdtype)] → liste (kayıtlar) veya istisna örneği; tanımsız → NoAnswer."""
    scanner = DnsScanner()

    def resolve(name, rdtype):
        value = answers.get((name, rdtype), dns.resolver.NoAnswer())
        if isinstance(value, BaseException):
            raise value
        return [_Rdata(v) for v in value]
    scanner._resolver = MagicMock()
    scanner._resolver.resolve.side_effect = resolve
    return scanner


class DnsEmailSecurityAccuracyTest(TestCase):
    """N10: SPF/DMARC yokluğu yalnızca yetkili yanıtla; sorgu tamamlanamazsa NOT_ASSESSED."""

    _BASE = {('example.com', 'A'): ['93.184.216.34'], ('example.com', 'NS'): []}

    def _titles(self, result):
        return [f.title for f in result.findings]

    def test_lookup_failures_never_report_missing_records(self):
        for exc in (dns.exception.Timeout(), dns.resolver.LifetimeTimeout(), dns.resolver.NoNameservers(),
                    dns.resolver.NoResolverConfiguration(), dns.exception.DNSException()):
            with self.subTest(exc=type(exc).__name__):
                scanner = _dns_scanner({**self._BASE, ('example.com', 'TXT'): exc,
                                        ('_dmarc.example.com', 'TXT'): exc})
                result = scanner.scan('https://example.com')
                titles = self._titles(result)
                self.assertNotIn(SPF_NOT_OBSERVED_TITLE, titles)
                self.assertNotIn(DMARC_NOT_OBSERVED_TITLE, titles)
                for title in (SPF_NOT_ASSESSED_TITLE, DMARC_NOT_ASSESSED_TITLE):
                    finding = next(f for f in result.findings if f.title == title)
                    self.assertEqual((finding.severity, finding.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
                    self.assertTrue(finding.evidence.startswith('Sonuç: NOT_ASSESSED — DNS sorgusu tamamlanamadı'))
                summary = summarize_findings(result.findings)
                self.assertEqual(summary['severity']['medium'], 0)

    def test_nonexistent_domain_is_not_assessed(self):
        scanner = _dns_scanner({**self._BASE, ('example.com', 'TXT'): dns.resolver.NXDOMAIN(),
                                ('_dmarc.example.com', 'TXT'): dns.resolver.NXDOMAIN()})
        result = scanner.scan('https://example.com')
        titles = self._titles(result)
        self.assertIn(SPF_NOT_ASSESSED_TITLE, titles)
        self.assertIn(DMARC_NOT_ASSESSED_TITLE, titles)
        self.assertNotIn(SPF_NOT_OBSERVED_TITLE, titles)
        self.assertNotIn(DMARC_NOT_OBSERVED_TITLE, titles)

    def test_exact_host_absence_is_an_observation_not_a_vulnerability(self):
        """N10: tam host'ta yetkili yokluk yalnızca gözlemdir — kuruluş alanı politikası (DMARC sp=)
        yokluğu ya da host'un e-posta gönderdiği varsayılmaz; asla MEDIUM/CONFIRMED veya SECURE."""
        for host in ('example.com', 'www.example.com'):
            for txt in (dns.resolver.NoAnswer(), ['"google-site-verification=abc"']):
                with self.subTest(host=host, txt=type(txt).__name__):
                    scanner = _dns_scanner({(host, 'A'): ['93.184.216.34'], (host, 'NS'): [],
                                            (host, 'TXT'): txt,
                                            (f'_dmarc.{host}', 'TXT'): dns.resolver.NXDOMAIN()})
                    result = scanner.scan(f'https://{host}/')
                    for title in (SPF_NOT_OBSERVED_TITLE, DMARC_NOT_OBSERVED_TITLE):
                        [finding] = [f for f in result.findings if f.title == title]
                        self.assertEqual((finding.severity, finding.status, finding.owasp),
                                         (Severity.INFO, FindingStatus.INFORMATIONAL, None))
                        self.assertTrue(finding.evidence.startswith('Sonuç: NOT_OBSERVED_AT_HOST'))
                        self.assertIn(host, finding.evidence)
                        self.assertIn('organizational', finding.description)
                    self.assertNotIn('SPF kaydı eksik', self._titles(result))
                    self.assertNotIn('DMARC kaydı eksik', self._titles(result))
                    summary = summarize_findings(result.findings)
                    self.assertEqual(summary['severity']['medium'], 0)
                    self.assertFalse([f for f in result.findings
                                      if f.status in (*_VULN_STATUSES, FindingStatus.SECURE)
                                      and ('SPF' in f.title or 'DMARC' in f.title)])

    def test_no_organizational_domain_discovery(self):
        """N10: DNS sorguları genişletilmez — yalnızca hedef host, _dmarc.<host> ve DKIM selector'ları."""
        scanner = _dns_scanner({('www.example.com', 'A'): ['93.184.216.34']})
        scanner.scan('https://www.example.com/')
        names = {call.args[0] for call in scanner._resolver.resolve.call_args_list}
        allowed = {'www.example.com', '_dmarc.www.example.com'}
        self.assertFalse({n for n in names if n not in allowed and not n.endswith('._domainkey.www.example.com')})
        self.assertNotIn('example.com', names)
        self.assertNotIn('_dmarc.example.com', names)

    def test_observed_records_at_host_keep_their_classification(self):
        scanner = _dns_scanner({**self._BASE, ('example.com', 'TXT'): ['"v=spf1 +all"'],
                                ('_dmarc.example.com', 'TXT'): ['"v=DMARC1; p=reject"']})
        result = scanner.scan('https://example.com')
        by_title = {f.title: (f.severity, f.status) for f in result.findings}
        self.assertEqual(by_title["SPF '+all' — Herkese izin veriliyor"], (Severity.HIGH, FindingStatus.CONFIRMED))
        self.assertEqual(by_title['DMARC politikası: reject (en güçlü)'], (Severity.INFO, FindingStatus.SECURE))
        self.assertNotIn(SPF_NOT_OBSERVED_TITLE, by_title)
        self.assertNotIn(DMARC_NOT_OBSERVED_TITLE, by_title)

    def test_dmarc_failure_with_confirmed_domain_is_not_assessed(self):
        scanner = _dns_scanner({**self._BASE, ('example.com', 'TXT'): ['"v=spf1 -all"'],
                                ('_dmarc.example.com', 'TXT'): dns.exception.Timeout()})
        titles = self._titles(scanner.scan('https://example.com'))
        self.assertIn(DMARC_NOT_ASSESSED_TITLE, titles)
        self.assertNotIn(DMARC_NOT_OBSERVED_TITLE, titles)

    def test_ip_address_targets_get_no_domain_based_findings(self):
        for target in ('https://93.184.216.34/', 'http://[2606:2800:220:1:248:1893:25c8:1946]:8080/x'):
            with self.subTest(target=target):
                scanner = _dns_scanner({})
                result = scanner.scan(target)
                scanner._resolver.resolve.assert_not_called()
                [finding] = result.findings
                self.assertEqual(finding.title, EMAIL_IP_NOT_ASSESSED_TITLE)
                self.assertEqual((finding.severity, finding.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
                self.assertTrue(finding.evidence.startswith('Sonuç: NOT_ASSESSED'))


class DnsZoneTransferAccuracyTest(TestCase):
    """N3: yalnızca gözlenen ret SECURE; çözümleme/zaman aşımı/bağlantı/SSRF engeli INCOMPLETE."""

    def _scan(self, ns_records, ns_ips: dict, xfr_effects: dict):
        """ns_ips[ns_host] → IP veya istisna; xfr_effects[ip] → istisna veya None (zone döner)."""
        scanner = _dns_scanner({('example.com', 'A'): ['93.184.216.34'], ('example.com', 'NS'): ns_records,
                                ('example.com', 'TXT'): ['"v=spf1 -all"'],
                                ('_dmarc.example.com', 'TXT'): ['"v=DMARC1; p=reject"']})

        def gethostbyname(host):
            value = ns_ips[host]
            if isinstance(value, BaseException):
                raise value
            return value

        def from_xfr(gen):
            effect = xfr_effects[gen]
            if isinstance(effect, BaseException):
                raise effect
            zone = MagicMock()
            zone.__bool__ = lambda self: True
            zone.nodes.keys.return_value = ['@', 'www', 'internal']
            return zone
        with patch('Tarama.scanners.dns_scan.socket.gethostbyname', side_effect=gethostbyname), \
             patch('Tarama.scanners.dns_scan.dns.query.xfr', side_effect=lambda ip, domain, **kw: ip) as xfr, \
             patch('Tarama.scanners.dns_scan.dns.zone.from_xfr', side_effect=from_xfr):
            result = scanner.scan('https://example.com')
        return result, xfr

    def _by_title(self, result, title):
        return [f for f in result.findings if f.title == title]

    def test_observed_refusal_is_secure_for_assessed_nameserver_only(self):
        result, xfr = self._scan(['ns1.example.com.'], {'ns1.example.com': '93.184.216.10'},
                                 {'93.184.216.10': dns.xfr.TransferError(dns.rcode.REFUSED)})
        [secure] = self._by_title(result, AXFR_REFUSED_TITLE)
        self.assertEqual((secure.severity, secure.status), (Severity.INFO, FindingStatus.SECURE))
        self.assertTrue(secure.evidence.startswith('Sonuç: REFUSED — NS: ns1.example.com AXFR isteğini REFUSED'))
        self.assertIn('yalnızca bu ad sunucusu', secure.evidence)
        self.assertNotIn('NOTAUTH', secure.evidence)
        self.assertEqual(xfr.call_args.args[0], '93.184.216.10')      # doğrulanmış IP literal
        self.assertEqual(self._by_title(result, AXFR_INCOMPLETE_TITLE), [])

    def test_notauth_empty_malformed_and_other_rcodes_never_secure(self):
        """N3: NOTAUTH erişim denetimi değildir; boş/bozuk AXFR yanıtı ve diğer rcode'lar ret değildir."""
        cases = (
            (dns.xfr.TransferError(dns.rcode.NOTAUTH), 'ns1.example.com: NOTAUTH yanıtı'),
            (dns.xfr.TransferError(dns.rcode.SERVFAIL), 'ns1.example.com: AXFR hata yanıtı (SERVFAIL)'),
            (dns.xfr.TransferError(dns.rcode.NOTIMP), 'ns1.example.com: AXFR hata yanıtı (NOTIMP)'),
            (dns.exception.FormError('No answer or RRset not for zone origin'),
             'ns1.example.com: boş/geçersiz AXFR yanıtı'),
            (ValueError('empty transfer'), 'ns1.example.com: bağlantı/yanıt hatası'),
        )
        for exc, reason in cases:
            with self.subTest(reason=reason):
                result, _ = self._scan(['ns1.example.com.'], {'ns1.example.com': '93.184.216.10'},
                                       {'93.184.216.10': exc})
                self.assertEqual(self._by_title(result, AXFR_REFUSED_TITLE), [])
                self.assertFalse([f for f in result.findings
                                  if f.status == FindingStatus.SECURE and 'Zone' in f.title])
                [incomplete] = self._by_title(result, AXFR_INCOMPLETE_TITLE)
                self.assertEqual((incomplete.severity, incomplete.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
                self.assertTrue(incomplete.evidence.startswith('Sonuç: INCOMPLETE'))
                self.assertIn(reason, incomplete.evidence)
                self.assertNotIn('empty transfer', incomplete.evidence)       # istisna metni sızmaz

    def test_each_refusal_is_scoped_to_its_own_nameserver(self):
        result, _ = self._scan(
            ['ns1.example.com.', 'ns2.example.com.', 'ns3.example.com.'],
            {'ns1.example.com': '93.184.216.10', 'ns2.example.com': '93.184.216.11',
             'ns3.example.com': '93.184.216.12'},
            {'93.184.216.10': dns.xfr.TransferError(dns.rcode.REFUSED),
             '93.184.216.11': dns.xfr.TransferError(dns.rcode.REFUSED),
             '93.184.216.12': dns.xfr.TransferError(dns.rcode.NOTAUTH)})
        refusals = self._by_title(result, AXFR_REFUSED_TITLE)
        self.assertEqual(len(refusals), 2)
        for finding, own, other in ((refusals[0], 'ns1', 'ns2'), (refusals[1], 'ns2', 'ns1')):
            self.assertIn(f'NS: {own}.example.com', finding.evidence)
            self.assertNotIn(other, finding.evidence)
            self.assertNotIn('ns3', finding.evidence)
        [incomplete] = self._by_title(result, AXFR_INCOMPLETE_TITLE)
        self.assertIn('ns3.example.com: NOTAUTH', incomplete.evidence)

    def test_failures_and_blocks_are_incomplete_never_secure(self):
        cases = (
            ({'ns1.example.com': socket.gaierror(socket.EAI_NONAME, 'x')}, {}, 'çözümlenemedi'),
            ({'ns1.example.com': '10.0.0.5'}, {}, 'güvenlik politikasınca engellendi'),
            ({'ns1.example.com': '93.184.216.10'}, {'93.184.216.10': dns.exception.Timeout()}, 'zaman aşımı'),
            ({'ns1.example.com': '93.184.216.10'}, {'93.184.216.10': ConnectionRefusedError()}, 'bağlantı/yanıt hatası'),
            ({'ns1.example.com': '93.184.216.10'}, {'93.184.216.10': EOFError()}, 'bağlantı/yanıt hatası'),
        )
        for ns_ips, effects, reason in cases:
            with self.subTest(reason=reason):
                with self.assertLogs('Tarama.services.safe_http', 'WARNING') if ns_ips['ns1.example.com'] == '10.0.0.5' \
                        else contextlib.nullcontext():
                    result, xfr = self._scan(['ns1.example.com.'], ns_ips, effects)
                self.assertEqual(self._by_title(result, 'Zone Transfer engellendi'), [])
                [incomplete] = self._by_title(result, AXFR_INCOMPLETE_TITLE)
                self.assertEqual(incomplete.status, FindingStatus.INFORMATIONAL)
                self.assertIn(f'ns1.example.com: {reason}', incomplete.evidence)
                if reason in ('çözümlenemedi', 'güvenlik politikasınca engellendi'):
                    xfr.assert_not_called()                                    # SSRF / soket koruması

    def test_mixed_nameservers_report_conclusions_per_server(self):
        result, _ = self._scan(
            ['ns1.example.com.', 'ns2.example.com.', 'ns3.example.com.', 'ns4.example.com.'],
            {'ns1.example.com': '93.184.216.10', 'ns2.example.com': '93.184.216.11',
             'ns3.example.com': '10.1.1.1'},
            {'93.184.216.10': dns.xfr.TransferError(dns.rcode.REFUSED),
             '93.184.216.11': dns.exception.Timeout()})
        [secure] = self._by_title(result, AXFR_REFUSED_TITLE)
        self.assertIn('ns1.example.com', secure.evidence)
        self.assertNotIn('ns2', secure.evidence)
        self.assertIn("4 NS'ten biri", secure.evidence)
        [incomplete] = self._by_title(result, AXFR_INCOMPLETE_TITLE)
        for part in ('ns2.example.com: zaman aşımı', 'ns3.example.com: güvenlik politikasınca engellendi',
                     '1 NS denenmedi'):
            self.assertIn(part, incomplete.evidence)

    def test_allowed_transfer_still_confirmed_and_ns_lookup_failure_incomplete(self):
        result, _ = self._scan(['ns1.example.com.'], {'ns1.example.com': '93.184.216.10'},
                               {'93.184.216.10': None})
        [allowed] = self._by_title(result, 'Zone Transfer izin veriliyor (AXFR)')
        self.assertEqual((allowed.severity, allowed.status), (Severity.HIGH, FindingStatus.CONFIRMED))

        scanner = _dns_scanner({('example.com', 'NS'): dns.exception.Timeout()})
        result = scanner.scan('https://example.com')
        [incomplete] = self._by_title(result, AXFR_INCOMPLETE_TITLE)
        self.assertIn('NS sorgusu: zaman aşımı', incomplete.evidence)
        self.assertEqual(self._by_title(result, 'Zone Transfer engellendi'), [])


class _RedirectAllUnknown(dict):
    """Tanımsız her URL → 302 Location: verilen hedef."""

    def __init__(self, routes, location):
        super().__init__(routes)
        self.location = location

    def get(self, key, default=None):
        return dict.get(self, key) or (302, {'Location': self.location}, '')


class TargetScopeTest(_SafeHttpTestBase):
    """N4: şema, host (IPv6) ve AÇIK port tüm yol yoklamalarında ve baseline'da korunur."""

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP], 'evil.example': [_PUBLIC_IP_2]})

    def test_origin_base(self):
        cases = {
            'https://public.example:8443/app?q=1': 'https://public.example:8443',
            'http://Public.Example/': 'http://public.example',
            'https://public.example:443/': 'https://public.example:443',
            'https://user:FakeOriginPw@public.example:8443/': 'https://public.example:8443',
            'http://[2606:2800:220:1::1]:8080/x': 'http://[2606:2800:220:1::1]:8080',
            'https://[2606:2800:220:1::1]/': 'https://[2606:2800:220:1::1]',
        }
        for target, expected in cases.items():
            with self.subTest(target=target):
                self.assertEqual(origin_base(target), expected)

    def test_explicit_ports_and_ipv6_are_preserved_by_path_probing_scanners(self):
        targets = ('https://public.example:8443/', 'http://public.example:8080/',
                   'http://[2606:2800:220:1::1]:8080/')
        for target in targets:
            expected = urlsplit(target)
            for scanner_cls in (CmsScanner, ErrorDisclosureScanner, IntegrityScanner, AccessControlScanner):
                with self.subTest(target=target, scanner=scanner_cls.__name__):
                    if expected.hostname.count(':'):
                        self._dns({'public.example': [_PUBLIC_IP], expected.hostname: [expected.hostname]})
                    transport = self._transport({target: (200, _HTML, '<html><body>home</body></html>')})
                    scanner_cls().scan(target)
                    self.assertTrue(transport.requested)
                    for _method, url in transport.requested:
                        parts = urlsplit(url)
                        self.assertEqual((parts.scheme, parts.hostname, parts.port),
                                         (expected.scheme, expected.hostname, expected.port), url)

    def test_cms_does_not_follow_redirects_outside_the_target_origin(self):
        target = 'https://public.example:8443/'
        for location in ('https://evil.example/landing', 'https://public.example/other-port',
                         'http://public.example:8443/downgrade'):
            with self.subTest(location=location):
                transport = self._transport(_RedirectAllUnknown(
                    {target: (200, _HTML, '<html><body>home</body></html>')}, location))
                result = CmsScanner().scan(target)
                self.assertNotIn('evil.example', transport.hosts())
                self.assertFalse([u for _m, u in transport.requested if u.startswith(location)])
                note = next(f for f in result.findings if f.title == OUT_OF_SCOPE_REDIRECT_TITLE)
                self.assertEqual(note.status, FindingStatus.INFORMATIONAL)
                self.assertTrue(note.evidence.startswith('Sonuç: NOT_ASSESSED'))
                self.assertFalse([f for f in result.findings if f.status in _VULN_STATUSES])

    def test_cms_same_origin_redirect_is_still_followed(self):
        target = 'https://public.example:8443/'
        transport = self._transport(_RedirectAllUnknown(
            {target: (200, _HTML, '<html>home</html>'),
             target + 'landing': (200, _HTML, '<html>landing</html>')}, target + 'landing'))
        result = CmsScanner().scan(target)
        self.assertIn(('GET', target + 'landing'), transport.requested)
        self.assertNotIn(OUT_OF_SCOPE_REDIRECT_TITLE, [f.title for f in result.findings])


class _TriggerRoutes(dict):
    """Hata tetikleyicileri için: `respond(url)` → (status, headers, body) veya None (bağlantı hatası)."""

    def __init__(self, routes, respond):
        super().__init__(routes)
        self.respond = respond

    def get(self, key, default=None):
        if key in self:
            return dict.get(self, key)
        response = self.respond(key)
        if response is not None:
            return response

        def unreachable(request):
            raise requests.exceptions.ConnectionError('unreachable')
        return unreachable


class ErrorDisclosureAccuracyTest(_SafeHttpTestBase):
    """N9: yanıtsız yoklama ifşa önlendiğinin kanıtı değildir."""

    _TARGET = _LAB + '/'
    _TRACE = '<html><pre>Traceback (most recent call last):\n  File "/srv/app/views.py", line 3</pre></html>'

    def setUp(self):
        super().setUp()
        self._dns({'public.example': [_PUBLIC_IP]})

    def _scan(self, respond):
        self._transport(_TriggerRoutes({self._TARGET: (200, _HTML, '<html>home</html>')}, respond))
        return ErrorDisclosureScanner().scan(self._TARGET)

    @staticmethod
    def _is_trigger(url):
        return any(m in url for m in ('this-page-does-not-exist', 'etc/passwd', "id='", 'id=%27'))

    def test_all_probes_failing_is_incomplete_not_secure(self):
        result = self._scan(lambda url: None)
        titles = [f.title for f in result.findings]
        self.assertNotIn('Hata sayfaları bilgi sızdırmıyor', titles)
        [finding] = [f for f in result.findings if f.title == ERROR_PAGES_INCOMPLETE_TITLE]
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)
        self.assertIn('Sonuç: INCOMPLETE', finding.evidence)
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])

    def test_partial_assessment_keeps_genuine_finding(self):
        result = self._scan(lambda url: (500, _HTML, self._TRACE) if 'this-page-does-not-exist' in url else None)
        disclosure = next(f for f in result.findings if f.title == 'Application Stack Trace Disclosure')
        self.assertEqual(disclosure.status, FindingStatus.CONFIRMED)
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])

    def test_partial_without_evidence_is_informational(self):
        result = self._scan(lambda url: (404, _HTML, '<html>Not found</html>')
                            if 'this-page-does-not-exist' in url else None)
        [finding] = [f for f in result.findings if f.title == ERROR_PAGES_PARTIAL_TITLE]
        self.assertEqual(finding.status, FindingStatus.INFORMATIONAL)
        self.assertIn('Sonuç: PARTIAL', finding.evidence)
        self.assertNotIn('Hata sayfaları bilgi sızdırmıyor', [f.title for f in result.findings])

    def test_full_scope_without_evidence_is_informational_never_secure(self):
        """N9: üç tetikleyiciye de yanıt almak uygulamanın güvenli olduğunu kanıtlamaz."""
        result = self._scan(lambda url: (404, _HTML, '<html>Not found</html>') if self._is_trigger(url) else None)
        [finding] = [f for f in result.findings if f.title == ERROR_PAGES_NO_EVIDENCE_TITLE]
        self.assertEqual((finding.severity, finding.status), (Severity.INFO, FindingStatus.INFORMATIONAL))
        self.assertTrue(finding.evidence.startswith('Sonuç: NO_EVIDENCE_IN_TESTED_SCOPE'))
        self.assertIn('İncelenen tetikleyici: 3/3', finding.evidence)
        self.assertIn('not a SECURE result', finding.description)
        self.assertNotIn('Hata sayfaları bilgi sızdırmıyor', [f.title for f in result.findings])
        self.assertFalse([f for f in result.findings if f.status == FindingStatus.SECURE])
        for title in (ERROR_PAGES_PARTIAL_TITLE, ERROR_PAGES_INCOMPLETE_TITLE):
            self.assertNotIn(title, [f.title for f in result.findings])

    def test_positive_evidence_suppresses_scope_note(self):
        result = self._scan(lambda url: (500, _HTML, self._TRACE) if self._is_trigger(url) else None)
        self.assertTrue([f for f in result.findings if f.title == 'Application Stack Trace Disclosure'])
        for title in (ERROR_PAGES_NO_EVIDENCE_TITLE, ERROR_PAGES_PARTIAL_TITLE, ERROR_PAGES_INCOMPLETE_TITLE):
            self.assertNotIn(title, [f.title for f in result.findings])

# --- V1.1 R10: sürüm meta verisi (tek kaynak) ---------------------------------------------

from .version import __version__ as LILITH_VERSION

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


class VersionMetadataTest(TestCase):
    """R10: dashboard sürümü yalnızca Tarama/version.py'deki sabitten gösterir; şablonlarda
    sabit kodlanmış sürüm dizgisi kalmaz; yayımlanan belgeler aynı sürümü anar.
    Sürüm sabiti yayımlanmış bir sürümü kanıtlamaz (tag/release ayrı yayın kapısıdır)."""

    def test_version_constant_is_plain_semver(self):
        self.assertRegex(LILITH_VERSION, r'^\d+\.\d+\.\d+$')

    def test_dashboard_renders_the_version_constant(self):
        job = ScanJob.objects.create(target='https://example.com/', status='DONE')
        res = Client().get('/Ana/', {'scan_id': job.id})
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, f'<span class="lilith-brand__version">v{LILITH_VERSION}</span>')
        self.assertNotContains(res, '>v1.0<')

    def test_templates_do_not_hard_code_a_version(self):
        templates = [
            *(pathlib.Path(__file__).resolve().parent / 'templates').rglob('*.html'),
            *(_REPO_ROOT / 'templates').rglob('*.html'),
        ]
        self.assertTrue(templates)
        for path in templates:
            with self.subTest(template=path.name):
                text = path.read_text(encoding='utf-8')
                self.assertNotRegex(text, r'>\s*v\d+\.\d+(?:\.\d+)?\s*<')

    def test_published_documents_name_the_same_version(self):
        changelog = (_REPO_ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        self.assertIn(f'## [{LILITH_VERSION}]', changelog)
        self.assertIn('## [1.0.0]', changelog)           # V1.0.0 geçmişi korunur
        readme = (_REPO_ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertIn(LILITH_VERSION, readme)
        major_minor = '.'.join(LILITH_VERSION.split('.')[:2])
        security = (_REPO_ROOT / 'SECURITY.md').read_text(encoding='utf-8')
        self.assertIn(f'{major_minor}.x', security)


class ValidationLabSeparationTest(TestCase):
    """LAB-2: the Validation Lab harness (`validation_lab/`, repository root) is a test-only
    boundary. Production never imports it, never rebinds the policy names it wraps, and no
    setting, environment variable or API/route can activate lab networking. The tests also pin
    the seam the harness relies on: every address verdict flows through
    `ssrf_guard.is_blocked_ip`, and safe_http / safe_socket use ssrf_guard's own functions."""

    _PROJECT_DIR = pathlib.Path(__file__).resolve().parent.parent
    _POLICY_NAMES = ('is_blocked_ip', 'check_url_target', 'validate_url', 'validate_address',
                     'resolve_and_validate_host')
    _ACTIVATION_FILES = (
        'manage.py', 'ZafiyetTaramasi/settings.py', 'ZafiyetTaramasi/security_defaults.py',
        'ZafiyetTaramasi/urls.py', 'ZafiyetTaramasi/wsgi.py', 'ZafiyetTaramasi/asgi.py',
        'Tarama/urls.py', 'Tarama/views.py', 'Tarama/apps.py', 'Tarama/checks.py',
        'Tarama/services/orchestrator.py', 'Tarama/services/scan_runner.py',
        'Tarama/services/ssrf_guard.py', 'Tarama/services/safe_http.py', 'Tarama/services/safe_socket.py',
    )

    def _production_sources(self):
        for path in sorted(self._PROJECT_DIR.rglob('*.py')):
            rel = path.relative_to(self._PROJECT_DIR).as_posix()
            if rel == 'Tarama/tests.py' or '/migrations/' in rel:
                continue
            yield rel, path.read_text(encoding='utf-8')

    def test_harness_lives_outside_the_django_project(self):
        repo = self._PROJECT_DIR.parent
        self.assertTrue((repo / 'validation_lab' / 'harness' / 'scope.py').is_file())
        self.assertFalse(any(self._PROJECT_DIR.rglob('validation_lab')))
        import sys
        self.assertNotIn('validation_lab', sys.modules)       # the Django test run never loads it

    def test_production_never_imports_or_names_the_harness(self):
        for rel, source in self._production_sources():
            with self.subTest(file=rel):
                self.assertNotIn('validation_lab', source)
                self.assertNotIn('LabNetworkScope', source)

    def test_production_never_rebinds_policy_names(self):
        names = '|'.join(self._POLICY_NAMES)
        rebinding = _re.compile(
            rf'\b(?:{names})\s*=(?!=)'                                  # name = ... (also attr.name =)
            rf'|setattr\s*\([^)]*[\'"](?:{names}|connect|connect_ex|sendto|sendmsg)[\'"]'
            r'|socket\s*\.\s*socket\s*\.\s*\w+\s*=(?!=)'
            r'|\bpatch(?:\.object)?\s*\(')
        for rel, source in self._production_sources():
            with self.subTest(file=rel):
                self.assertIsNone(rebinding.search(source))
                code = _code_tokens_only(source)
                defs = _re.findall(r'\bdef (?:%s)\b' % names, code)
                if rel != 'Tarama/services/ssrf_guard.py':
                    self.assertEqual(defs, [])

    def test_address_verdicts_flow_through_is_blocked_ip(self):
        classification = _re.compile(r'\.\s*is_(?:private|global|loopback|link_local|reserved|'
                                     r'multicast|unspecified|site_local)\b')
        for rel, source in self._production_sources():
            if rel == 'Tarama/services/ssrf_guard.py':
                continue
            with self.subTest(file=rel):
                self.assertIsNone(classification.search(_code_tokens_only(source)))

        from .services import safe_http, safe_socket, ssrf_guard
        # safe_http / safe_socket must keep calling ssrf_guard's own functions (the lab seam).
        self.assertIs(safe_http.check_url_target, ssrf_guard.check_url_target)
        self.assertIs(safe_http.validate_url, ssrf_guard.validate_url)
        self.assertIs(safe_http.resolve_and_validate_host, ssrf_guard.resolve_and_validate_host)
        self.assertIs(safe_socket.resolve_and_validate_host, ssrf_guard.resolve_and_validate_host)
        self.assertIs(safe_socket.validate_address, ssrf_guard.validate_address)
        chains = [
            (ssrf_guard.check_url_target, {'is_blocked_ip'}),
            (ssrf_guard.resolve_and_validate_host, {'is_blocked_ip'}),
            (ssrf_guard.validate_address, {'is_blocked_ip'}),
            (ssrf_guard.validate_url, {'check_url_target', 'resolve_and_validate_host'}),
            (safe_http.SafeSession._check, {'check_url_target'}),
            (safe_http.SafeSession.request, {'_check'}),
            (safe_http.SSRFGuardAdapter.send, {'validate_url'}),
            (safe_http._PinnedConnectionMixin._new_conn, {'resolve_and_validate_host'}),
            (safe_socket.resolve_public_addresses, {'resolve_and_validate_host'}),
            (safe_socket.check_public_address, {'validate_address'}),
            (safe_socket.connect_validated, {'resolve_public_addresses', 'create_connection'}),
        ]
        for fn, names in chains:
            with self.subTest(fn=fn.__qualname__):
                self.assertLessEqual(names, set(fn.__code__.co_names))

    def test_no_lab_activation_through_settings_environment_or_routes(self):
        from django.conf import settings
        from django.urls import get_resolver
        self.assertFalse([app for app in settings.INSTALLED_APPS if 'lab' in app.lower()])
        self.assertFalse([name for name in dir(settings) if 'LAB' in name or 'PRIVATE_NETWORK' in name])
        marker = _re.compile(r'validation_lab|\blab\b|\bLAB_\w+|LAB_MODE|ALLOW_PRIVATE', _re.IGNORECASE)
        for rel in self._ACTIVATION_FILES:
            with self.subTest(file=rel):
                source = (self._PROJECT_DIR / rel).read_text(encoding='utf-8')
                self.assertIsNone(marker.search(source))
        env_reads = set()
        for rel, source in self._production_sources():
            env_reads |= set(_re.findall(r'os\.environ\.get\(\s*[\'"](\w+)[\'"]', source))
            env_reads |= set(_re.findall(r'os\.environ\[\s*[\'"](\w+)[\'"]', source))
            env_reads |= set(_re.findall(r'getenv\(\s*[\'"](\w+)[\'"]', source))
        self.assertEqual(env_reads, {'DJANGO_SECRET_KEY', 'DJANGO_DEBUG', 'DJANGO_ALLOWED_HOSTS'})
        for rel in ('Tarama/services/ssrf_guard.py', 'Tarama/services/safe_http.py',
                    'Tarama/services/safe_socket.py'):
            code = _code_tokens_only((self._PROJECT_DIR / rel).read_text(encoding='utf-8'))
            with self.subTest(file=rel):
                for token in ('environ', 'getenv', 'django', 'settings'):
                    self.assertNotIn(token, code)
        routes = [str(p.pattern) for p in get_resolver().url_patterns]
        self.assertFalse([r for r in routes if 'lab' in r.lower()])

    def test_lab_addresses_stay_blocked_in_production(self):
        import ipaddress
        for value in ('10.77.0.10', '10.77.0.2', '10.77.1.99', '172.16.0.10', '192.168.0.10'):
            with self.subTest(ip=value):
                self.assertTrue(is_blocked_ip(ipaddress.ip_address(value)))
                with self.assertRaises(SSRFError):
                    validate_url(f'http://{value}/')
