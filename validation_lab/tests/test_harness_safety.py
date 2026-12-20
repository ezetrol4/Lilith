"""LAB-2 safety regression tests for the test-only integration boundary.

Mocked transport only: `_support.install_tripwires()` makes every real DNS lookup or socket
egress raise. No container, network, scan or active scenario is involved.
"""
import ipaddress
import os
import socket
import subprocess
import sys
import threading
import tomllib
import unittest
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from validation_lab.tests import _support
from validation_lab.tests._support import (
    FAKE_DNS, NETWORK_FIXTURE, TRANSPORT_LOG, NetworkAccessAttempted, TransportReached,
)
from validation_lab.harness import isolation, manifest as manifest_mod, process, scope
from validation_lab.harness.errors import (
    IsolationNotVerified, LabAbort, LabConfigurationError, LabEgressDenied, LabProcessError,
)
from validation_lab.harness.isolation import Route, SystemView, verify_isolation
from validation_lab.harness.manifest import load_manifest, parse_manifest
from validation_lab.harness.scope import ACTIVE, INACTIVE, LOCKDOWN, LabNetworkScope, LabScopeViolation

sg = scope._ssrf_guard
sh = scope._safe_http
ss = scope._safe_socket

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOWED_IP = ipaddress.ip_address("10.77.0.10")


def setUpModule():
    _support.install_tripwires()            # already installed by the package import; idempotent
    # Production connect helpers close their socket only on OSError; the tripwire and the lab
    # guard raise BaseException on purpose, so those sockets are closed by the scope at exit.
    warnings.filterwarnings("ignore", category=ResourceWarning)


def tearDownModule():
    # The blockers are never removed. Fail if any test thread is still alive.
    _support.assert_test_threads_finished()


def _production_snapshot():
    return {
        "sg.is_blocked_ip": sg.is_blocked_ip,
        "sg.check_url_target": sg.check_url_target,
        "sh.check_url_target": sh.check_url_target,
        "sh.validate_url": sh.validate_url,
        "ss.validate_address": ss.validate_address,
        "ss.resolve_and_validate_host": ss.resolve_and_validate_host,
        **{f"socket.{n}": vars(socket.socket).get(n) for n in scope.SOCKET_METHODS},
    }


def _fixture_data():
    return tomllib.loads(NETWORK_FIXTURE.read_text(encoding="utf-8"))


def _good_view(manifest, **overrides):
    values = dict(
        platform="linux",
        euid=1000,
        ipv4_routes=(
            Route("eth0", manifest.lab_subnet, ipaddress.IPv4Address("0.0.0.0")),
            Route("lo", ipaddress.IPv4Network("127.0.0.0/8"), ipaddress.IPv4Address("0.0.0.0")),
        ),
        ipv6_interfaces=("lo",),
        nameservers=(str(manifest.lab_dns),),
        search_domains=("lab.test",),
    )
    values.update(overrides)
    return SystemView(**values)


class _HarnessTestBase(unittest.TestCase):
    def setUp(self):
        self.manifest = load_manifest(NETWORK_FIXTURE)
        self.attestation = verify_isolation(self.manifest, _good_view(self.manifest))
        self.production = _production_snapshot()
        FAKE_DNS.clear()
        TRANSPORT_LOG.clear()
        self.addCleanup(FAKE_DNS.clear)
        self.addCleanup(self._reset_scope_state)

    def _reset_scope_state(self):
        # Test hygiene only (runs after the test's own cleanups, which release and join its
        # threads): a test that deliberately leaves LOCKDOWN must not leak it. Fail closed: the
        # lab guards are never removed while a test thread is still alive.
        alive = [t.name for t in threading.enumerate()
                 if t is not threading.main_thread() and (t.join(10) or t.is_alive())]
        if alive:
            raise AssertionError(f"test thread(s) still alive: {alive}; lab guards left installed")
        with scope._State.lock:
            if scope._State.mode != INACTIVE:
                scope._close_inet_sockets()
                scope._restore(scope._State.patches)
                scope._State.mode, scope._State.scope = INACTIVE, None
                scope._State.patches, scope._State.lingering = (), ()

    def assertProductionRestored(self):
        self.assertEqual(scope.current_mode(), INACTIVE)
        self.assertEqual(_production_snapshot(), self.production)
        self.assertTrue(sg.is_blocked_ip(ALLOWED_IP), "production must block RFC 1918 again")

    def dedicated_process(self):
        """Simulates `python -m validation_lab` (the test runner itself is not a lab process)."""
        patcher = mock.patch.object(scope, "assert_dedicated_lab_process", lambda: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def lab_scope(self, targets=("fixture-web",), **kwargs):
        return LabNetworkScope(self.manifest, self.attestation, list(targets), **kwargs)


# --- 1. manifest ---

class ManifestValidationTest(_HarnessTestBase):

    def mutate(self, change):
        data = _fixture_data()
        change(data)
        return data

    def assertRejected(self, change, fragment=""):
        with self.assertRaises(LabConfigurationError) as ctx:
            parse_manifest(self.mutate(change))
        self.assertIn(fragment, str(ctx.exception))

    def test_fixture_is_valid_and_digest_is_stable(self):
        again = load_manifest(NETWORK_FIXTURE)
        self.assertEqual(again.digest, self.manifest.digest)
        self.assertEqual([t.id for t in self.manifest.targets], ["fixture-web", "second-web", "dns-auth"])
        changed = parse_manifest(self.mutate(lambda d: d["target"][0]["origin"][0]["paths"].append("/x/")))
        self.assertNotEqual(changed.digest, self.manifest.digest)

    def test_missing_unreadable_or_invalid_manifest(self):
        with self.assertRaises(LabConfigurationError):
            load_manifest(REPO_ROOT / "validation_lab" / "tests" / "fixtures" / "does-not-exist.toml")
        with self.assertRaises(LabConfigurationError):
            load_manifest(REPO_ROOT / "validation_lab" / "tests" / "fixtures")      # a directory
        for bad in ("not = [valid", "manifest_version = \"0.1.0\"\n"):
            with self.subTest(bad=bad), mock.patch.object(Path, "read_bytes", return_value=bad.encode()):
                with self.assertRaises(LabConfigurationError):
                    load_manifest(NETWORK_FIXTURE)
        with self.assertRaises(LabConfigurationError):
            parse_manifest(["not", "a", "table"])

    def test_unknown_or_missing_keys(self):
        self.assertRejected(lambda d: d.update(lab_mode=True), "unknown keys")
        self.assertRejected(lambda d: d["network"].update(allow_private=True), "unknown keys")
        self.assertRejected(lambda d: d["target"][0].update(allow_all=True), "unknown keys")
        self.assertRejected(lambda d: d["target"][0]["origin"][0].update(any_path=True), "unknown keys")
        self.assertRejected(lambda d: d["network"].pop("lab_dns"), "missing")
        self.assertRejected(lambda d: d.update(target=[]), "at least one")
        self.assertRejected(lambda d: d.update(manifest_version="1"), "manifest_version")

    def test_network_ranges(self):
        cases = {
            "public subnet": lambda d: d["network"].update(lab_subnet="8.8.8.0/24"),
            "broad subnet": lambda d: d["network"].update(lab_subnet="10.77.0.0/16"),
            "ipv6 subnet": lambda d: d["network"].update(lab_subnet="fd00::/120"),
            "cgnat subnet": lambda d: d["network"].update(lab_subnet="100.64.0.0/24"),
            "overlap": lambda d: d["network"].update(forbidden_subnet="10.77.0.0/25"),
            "gateway outside": lambda d: d["network"].update(lab_gateway="10.77.5.1"),
            "dns is gateway": lambda d: d["network"].update(lab_dns="10.77.0.1"),
            "network address": lambda d: d["network"].update(lab_dns="10.77.0.0"),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.assertRejected(change)

    def test_target_addresses(self):
        cases = {
            "public": lambda d: d["target"][0].update(ipv4="93.184.216.34"),
            "ipv6": lambda d: d["target"][0].update(ipv4="fd00::10"),
            "loopback": lambda d: d["target"][0].update(ipv4="127.0.0.1"),
            "forbidden net": lambda d: d["target"][0].update(ipv4="10.77.1.10"),
            "gateway": lambda d: d["target"][0].update(ipv4="10.77.0.1"),
            "lab dns": lambda d: d["target"][0].update(ipv4="10.77.0.2"),
            "duplicate address": lambda d: d["target"][1].update(ipv4="10.77.0.10"),
            "duplicate id": lambda d: d["target"][1].update(id="fixture-web"),
            "honeypot in lab net": lambda d: d["honeypot"][0].update(ipv4="10.77.0.99"),
            "honeypot id clash": lambda d: d["honeypot"][0].update(id="fixture-web"),
            "bad port": lambda d: d["target"][0].update(raw={"tcp": [0]}),
            "bool port": lambda d: d["target"][0].update(raw={"tcp": [True]}),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.assertRejected(change)

    def test_hostnames_and_origins(self):
        origin = lambda d: d["target"][0]["origin"][0]          # noqa: E731
        cases = {
            "public hostname": lambda d: d["target"][0].update(hostnames=["fixture.example.com"]),
            "upper case": lambda d: d["target"][0].update(hostnames=["Fixture.lab.test"]),
            "bare suffix": lambda d: d["target"][0].update(hostnames=["lab.test"]),
            "shared hostname": lambda d: d["target"][1].update(hostnames=["fixture.lab.test"]),
            "no port": lambda d: origin(d).update(url="http://fixture.lab.test"),
            "path in url": lambda d: origin(d).update(url="http://fixture.lab.test:80/app"),
            "userinfo": lambda d: origin(d).update(url="http://u:p@fixture.lab.test:80"),
            "foreign host": lambda d: origin(d).update(url="http://second.lab.test:80"),
            "ftp scheme": lambda d: origin(d).update(url="ftp://fixture.lab.test:21"),
            "dot segment": lambda d: origin(d).update(paths=["/app/../admin/"]),
            "encoded path": lambda d: origin(d).update(paths=["/app%2f"]),
            "relative path": lambda d: origin(d).update(paths=["app/"]),
            "empty paths": lambda d: origin(d).update(paths=[]),
            "duplicate origin": lambda d: d["target"][0]["origin"].append(dict(origin(d))),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.assertRejected(change)


# --- 2. isolation verification ---

class IsolationVerificationTest(_HarnessTestBase):

    def assertNotVerified(self, view, fragment):
        with self.assertRaises(IsolationNotVerified) as ctx:
            verify_isolation(self.manifest, view)
        self.assertIn(fragment, str(ctx.exception))

    def test_good_view_produces_attestation(self):
        self.assertEqual(self.attestation.manifest_digest, self.manifest.digest)
        self.assertEqual(self.attestation.pid, os.getpid())

    def test_each_failed_check_refuses(self):
        m = self.manifest
        zero = ipaddress.IPv4Address("0.0.0.0")
        cases = {
            "Linux lab container": dict(platform="win32"),
            "root": dict(euid=0),
            "default route": dict(ipv4_routes=(Route("eth0", m.lab_subnet, zero),
                                               Route("eth0", ipaddress.IPv4Network("0.0.0.0/0"),
                                                     ipaddress.IPv4Address("10.77.0.1")))),
            "gatewayed route": dict(ipv4_routes=(Route("eth0", m.lab_subnet, zero),
                                                 Route("eth0", ipaddress.IPv4Network("10.77.0.128/25"),
                                                       ipaddress.IPv4Address("10.77.0.1")))),
            "route outside": dict(ipv4_routes=(Route("eth0", m.lab_subnet, zero),
                                               Route("eth1", ipaddress.IPv4Network("192.168.0.0/24"), zero))),
            "not attached": dict(ipv4_routes=(Route("eth1", m.forbidden_subnet, zero),)),
            "IPv6": dict(ipv6_interfaces=("lo", "eth0")),
            "lab DNS": dict(nameservers=(str(m.lab_dns), "8.8.8.8")),
            "search domains": dict(search_domains=("lab.test", "corp.example")),
        }
        for fragment, override in cases.items():
            with self.subTest(fragment):
                self.assertNotVerified(_good_view(m, **override), fragment)
        with self.assertRaises(IsolationNotVerified):
            verify_isolation(None, _good_view(m))

    def test_unverifiable_host_fails_closed(self):
        with mock.patch.object(isolation.sys, "platform", "win32"):
            with self.assertRaises(IsolationNotVerified):
                isolation.read_system_view()
            with self.assertRaises(IsolationNotVerified):
                verify_isolation(self.manifest)              # reads the system view itself
        with mock.patch.object(isolation.sys, "platform", "linux"), \
                mock.patch("builtins.open", side_effect=PermissionError("denied")), \
                mock.patch.object(isolation.os, "geteuid", create=True, return_value=1000):
            with self.assertRaises(IsolationNotVerified):
                isolation.read_system_view()

    def test_procfs_and_resolver_parsing(self):
        route_table = (
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
            "eth0\t00004D0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
            "eth0\t00000000\t01004D0A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        )
        routes = isolation._parse_proc_routes(route_table)
        self.assertEqual(routes[0].destination, ipaddress.IPv4Network("10.77.0.0/24"))
        self.assertEqual(routes[1].destination.prefixlen, 0)
        self.assertEqual(str(routes[1].gateway), "10.77.0.1")
        self.assertNotVerified(_good_view(self.manifest, ipv4_routes=routes), "default route")
        with self.assertRaises(ValueError):
            isolation._parse_proc_routes("garbage")
        names, search = isolation._parse_resolv_conf("# c\nnameserver 10.77.0.2\nsearch lab.test\noptions ndots:1\n")
        self.assertEqual((names, search), (("10.77.0.2",), ("lab.test",)))

    def test_attestation_cannot_be_forged_reused_or_stale(self):
        forged = isolation.IsolationAttestation(self.manifest.digest, os.getpid(), 0.0, ("forged",))
        other = parse_manifest(dict(_fixture_data(), manifest_version="0.2.0"))
        now = self.attestation.verified_at
        with self.assertRaises(IsolationNotVerified):
            isolation.check_attestation(None, self.manifest)
        with self.assertRaises(IsolationNotVerified):
            isolation.check_attestation(forged, self.manifest)
        with self.assertRaises(IsolationNotVerified):
            isolation.check_attestation(self.attestation, other)
        with mock.patch.object(isolation.os, "getpid", return_value=os.getpid() + 1):
            with self.assertRaises(IsolationNotVerified):
                isolation.check_attestation(self.attestation, self.manifest)
        with self.assertRaises(IsolationNotVerified):
            isolation.check_attestation(self.attestation, self.manifest,
                                        now=lambda: now + isolation.ATTESTATION_MAX_AGE_SECONDS + 1)
        isolation.check_attestation(self.attestation, self.manifest, now=lambda: now + 1)


# --- 3. dedicated lab process ---

class DedicatedProcessTest(_HarnessTestBase):

    def fake_main(self, name):
        module = SimpleNamespace(__spec__=SimpleNamespace(name=name) if name else None)
        return mock.patch.dict(sys.modules, {"__main__": module})

    def test_only_python_m_validation_lab(self):
        for name in (None, "unittest.__main__", "manage", "django.__main__"):
            with self.subTest(name), self.fake_main(name):
                with self.assertRaises(LabProcessError):
                    process.assert_dedicated_lab_process()
        with self.fake_main(process.LAB_ENTRY_MODULE):
            process.assert_dedicated_lab_process()

    def test_server_or_test_runner_modules_refused(self):
        for module in ("django.core.management.commands.runserver", "django.test.runner",
                       "django.core.wsgi", "gunicorn"):
            with self.subTest(module), self.fake_main(process.LAB_ENTRY_MODULE), \
                    mock.patch.dict(sys.modules, {module: SimpleNamespace()}):
                with self.assertRaises(LabProcessError):
                    process.assert_dedicated_lab_process()

    def test_requires_main_thread_and_quiescent_process(self):
        release = threading.Event()
        worker = threading.Thread(target=release.wait, name="pre-existing")
        worker.start()
        try:
            with self.fake_main(process.LAB_ENTRY_MODULE):
                with self.assertRaises(LabProcessError):
                    process.assert_dedicated_lab_process()
        finally:
            release.set()
            worker.join()
        errors = []

        def from_worker():
            try:
                with self.fake_main(process.LAB_ENTRY_MODULE):
                    process.assert_dedicated_lab_process()
            except LabProcessError as exc:
                errors.append(exc)
        worker = threading.Thread(target=from_worker)
        worker.start()
        worker.join()
        self.assertEqual(len(errors), 1)

    def test_scope_refused_in_test_runner_process_and_nothing_patched(self):
        with self.assertRaises(LabProcessError):
            self.lab_scope().__enter__()
        self.assertProductionRestored()


# --- 4. entering the scope (fail closed) ---

class ScopeActivationTest(_HarnessTestBase):

    def test_isolation_failures_refuse_before_any_patch(self):
        self.dedicated_process()
        forged = isolation.IsolationAttestation(self.manifest.digest, os.getpid(), 0.0, ("forged",))
        for attestation in (None, forged, "verified", True):
            with self.subTest(attestation=attestation):
                with self.assertRaises(IsolationNotVerified):
                    LabNetworkScope(self.manifest, attestation, ["fixture-web"]).__enter__()
                self.assertProductionRestored()

    def test_invalid_scope_arguments(self):
        cases = ([], "fixture-web", ["unknown"], ["honeypot-forbidden"], ["fixture-web", "fixture-web"])
        for targets in cases:
            with self.subTest(targets=targets):
                with self.assertRaises(LabConfigurationError):
                    LabNetworkScope(self.manifest, self.attestation, targets)
        with self.assertRaises(LabConfigurationError):
            LabNetworkScope(_fixture_data(), self.attestation, ["fixture-web"])
        for timeout in (0, -1, True, "5"):
            with self.subTest(timeout=timeout), self.assertRaises(LabConfigurationError):
                self.lab_scope(thread_join_timeout=timeout)
        self.assertProductionRestored()

    def test_seam_drift_refuses(self):
        self.dedicated_process()
        drifts = [
            (sh, "check_url_target", lambda url: "x"),               # safe_http no longer uses ssrf_guard's
            (sh, "validate_url", lambda url: url),
            (ss, "validate_address", lambda a: a),
            (sg, "is_blocked_ip", lambda ip: False),                 # someone already rebound it
        ]
        for owner, name, replacement in drifts:
            with self.subTest(name=f"{owner.__name__}.{name}"):
                with mock.patch.object(owner, name, replacement):
                    with self.assertRaises(LabProcessError):
                        self.lab_scope().__enter__()
                self.assertProductionRestored()

    def test_scope_is_single_use_and_not_reentrant(self):
        self.dedicated_process()
        first = self.lab_scope()
        with first:
            with self.assertRaises(LabProcessError):
                self.lab_scope().__enter__()
        with self.assertRaises(LabProcessError):
            first.__enter__()
        self.assertProductionRestored()

    def test_self_test_failure_aborts_and_restores(self):
        self.dedicated_process()
        with mock.patch.object(LabNetworkScope, "_endpoint_permitted", return_value=True):
            with self.assertRaises(LabAbort):
                self.lab_scope().__enter__()
        self.assertProductionRestored()

    def test_partial_install_failure_restores(self):
        class Locked:
            def __setattr__(self, name, value):
                raise AttributeError("read-only")
        owner = SimpleNamespace(value="original")
        patches = (scope._Patch(owner, "value", True, "original", "lab"),
                   scope._Patch(Locked(), "value", False, None, "lab"))
        with self.assertRaises(AttributeError):
            scope._install(patches)
        self.assertEqual(owner.value, "original")


# --- 5. authorized targets, origins and endpoints ---

class ScopePolicyTest(_HarnessTestBase):

    def setUp(self):
        super().setUp()
        self.dedicated_process()
        patcher = mock.patch.object(sh.logger, "disabled", True)   # blocked requests log a WARNING
        patcher.start()
        self.addCleanup(patcher.stop)

    def assertUrlRefused(self, url):
        with self.assertRaises(sg.SSRFError, msg=url):
            sg.check_url_target(url)
        with self.assertRaises(sg.SSRFError, msg=url):
            sh.check_url_target(url)

    def test_address_verdict_is_exact_authorized_ipv4_only(self):
        with self.lab_scope():
            self.assertFalse(sg.is_blocked_ip(ALLOWED_IP))
            for value in ("10.77.0.11", "10.77.0.53",           # manifest targets, not authorized
                          "10.77.1.99",                          # honeypot
                          "10.77.0.1", "10.77.1.1", "10.77.0.2", # gateways, lab DNS
                          "10.77.0.12", "10.0.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254",
                          "8.8.8.8", "93.184.216.34", "::1", "::ffff:10.77.0.10",
                          "64:ff9b::a4d:a", "2002:a4d:a::", "fd00::10"):
                with self.subTest(ip=value):
                    self.assertTrue(sg.is_blocked_ip(ipaddress.ip_address(value)))
                    with self.assertRaises(sg.SSRFError):
                        sg.validate_address(value)
        self.assertProductionRestored()

    def test_origin_and_endpoint_scope(self):
        with self.lab_scope():
            for url in ("http://fixture.lab.test/app/", "http://fixture.lab.test:80/app/login.php?x=1",
                        "http://FIXTURE.lab.test./static/a.css", "https://fixture.lab.test/anything",
                        "http://fixture.lab.test/app"):
                with self.subTest(url=url):
                    self.assertEqual(sg.check_url_target(url), "fixture.lab.test")
            for url in (
                "http://fixture.lab.test/admin/",                 # outside the path scope
                "http://fixture.lab.test/application",            # prefix is a path segment, not a string
                "http://fixture.lab.test/app/../admin/",          # dot segments
                "http://fixture.lab.test/app/%2e%2e/admin/",      # encoded dot segments
                "http://fixture.lab.test/app/%252e%252e/admin/",  # double-encoded
                "http://fixture.lab.test/app/..%5cadmin",         # encoded backslash
                "http://fixture.lab.test:8080/app/",              # undeclared port
                "https://fixture.lab.test:8443/",
                "http://second.lab.test:8080/",                   # manifest target, not authorized
                "http://ns1.lab.test/",
                "http://10.77.0.10/app/",                         # authorized IP, but no IP-literal origin
                "http://10.77.1.99/",                             # honeypot
                "http://example.com/", "https://example.com/", "http://localhost/",
                "http://169.254.169.254/latest/meta-data/", "http://[::1]/",
                "http://user:pw@fixture.lab.test/app/",           # userinfo
                "http://fixture.lab.test:80@example.com/app/",    # userinfo trick
                "ftp://fixture.lab.test/app/",
            ):
                with self.subTest(url=url):
                    self.assertUrlRefused(url)
        self.assertProductionRestored()

    def test_dns_pinning_rejects_unauthorized_answers(self):
        cases = {
            "authorized": (["10.77.0.10"], None),
            "honeypot": (["10.77.1.99"], sg.SSRFError),
            "other manifest target": (["10.77.0.11"], sg.SSRFError),
            "public": (["93.184.216.34"], sg.SSRFError),
            "mixed": (["10.77.0.10", "8.8.8.8"], sg.SSRFError),
            "ipv6": (["fd00::10"], sg.SSRFError),
        }
        with self.lab_scope():
            for name, (answer, error) in cases.items():
                with self.subTest(name):
                    FAKE_DNS["fixture.lab.test"] = answer
                    if error is None:
                        self.assertEqual(sg.validate_url("http://fixture.lab.test/app/"), "http://fixture.lab.test/app/")
                        self.assertEqual(ss.resolve_public_addresses("fixture.lab.test"), ["10.77.0.10"])
                    else:
                        with self.assertRaises(error):
                            sg.validate_url("http://fixture.lab.test/app/")
            FAKE_DNS.pop("fixture.lab.test")           # unknown name → the tripwire, never real DNS
            with self.assertRaises(NetworkAccessAttempted):
                sg.validate_url("http://fixture.lab.test/app/")
        self.assertProductionRestored()

    def test_pinned_connection_reaches_only_the_validated_address(self):
        FAKE_DNS["fixture.lab.test"] = ["10.77.0.10"]
        with self.lab_scope():
            with self.assertRaises(TransportReached) as ctx:
                sh._PinnedHTTPConnection("fixture.lab.test", 80, timeout=3)._new_conn()
            self.assertEqual(ctx.exception.address, ("10.77.0.10", 80))
            FAKE_DNS["fixture.lab.test"] = ["10.77.1.99"]                 # rebinding to the honeypot
            with self.assertRaises(Exception) as ctx:
                sh._PinnedHTTPConnection("fixture.lab.test", 80, timeout=3)._new_conn()
            self.assertNotIsInstance(ctx.exception, TransportReached)
        self.assertEqual(TRANSPORT_LOG, [("connect", ("10.77.0.10", 80))])
        self.assertProductionRestored()

    def test_raw_socket_endpoints(self):
        FAKE_DNS["fixture.lab.test"] = ["10.77.0.10"]
        with self.assertRaises(LabAbort):                      # undeclared port → violation → abort
            with self.lab_scope(targets=("fixture-web", "dns-auth")) as lab:
                with self.assertRaises(TransportReached):
                    ss.connect_validated("fixture.lab.test", 22, 3)          # declared raw tcp
                with self.assertRaises(TransportReached):
                    ss.connect_validated("fixture.lab.test", 443, 3)         # declared https origin
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    with self.assertRaises(TransportReached):
                        udp.sendto(b"q", ("10.77.0.2", 53))                  # lab DNS
                    with self.assertRaises(TransportReached):
                        udp.sendto(b"q", ("10.77.0.53", 53))                 # authorized DNS target
                self.assertEqual(lab.violations, [])
                with self.assertRaises(LabEgressDenied):
                    ss.connect_validated("fixture.lab.test", 3306, 3)        # IP allowed, port not
                self.assertEqual(len(lab.violations), 1)
        self.assertEqual([a for _op, a in TRANSPORT_LOG],
                         [("10.77.0.10", 22), ("10.77.0.10", 443), ("10.77.0.2", 53), ("10.77.0.53", 53)])
        self.assertProductionRestored()

    def test_transport_guard_denials_are_violations(self):
        attempts = [
            (socket.AF_INET, socket.SOCK_STREAM, "connect", ("8.8.8.8", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, "connect", ("10.77.1.99", 80)),
            (socket.AF_INET, socket.SOCK_STREAM, "connect_ex", ("10.77.0.11", 8080)),
            (socket.AF_INET, socket.SOCK_STREAM, "connect", ("fixture.lab.test", 80)),   # name, not IP
            (socket.AF_INET, socket.SOCK_DGRAM, "sendto", ("8.8.8.8", 53)),
            (socket.AF_INET, socket.SOCK_DGRAM, "sendto", ("10.77.0.2", 5353)),
            (socket.AF_INET6, socket.SOCK_STREAM, "connect", ("::1", 80, 0, 0)),
        ]
        for family, kind, op, address in attempts:
            with self.subTest(op=op, address=address):
                TRANSPORT_LOG.clear()
                with self.assertRaises(LabAbort):
                    with self.lab_scope() as lab, socket.socket(family, kind) as sock:
                        with self.assertRaises(LabEgressDenied):
                            if op == "sendto":
                                sock.sendto(b"x", address)
                            else:
                                getattr(sock, op)(address)
                        self.assertEqual(len(lab.violations), 1)
                self.assertEqual(TRANSPORT_LOG, [])
                self.assertProductionRestored()

    def test_violation_swallowed_by_scanner_code_still_aborts(self):
        with self.assertRaises(LabAbort):
            with self.lab_scope():
                def swallowing_worker():
                    try:
                        with socket.socket() as sock:
                            sock.connect(("8.8.8.8", 80))
                    except BaseException:       # deliberately hostile: hides the denial
                        pass
                with ThreadPoolExecutor(max_workers=2) as pool:
                    pool.submit(swallowing_worker).result()
        self.assertEqual(TRANSPORT_LOG, [])
        self.assertProductionRestored()


# --- 6. redirects through the real SafeSession (mocked transport) ---

class _FakeHttp:
    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def __call__(self, adapter, request, *args, **kwargs):
        import io
        import requests
        from requests.structures import CaseInsensitiveDict
        self.requested.append(request.url)
        status, headers = self.routes.get(request.url, (404, {}))
        resp = requests.Response()
        resp.status_code, resp.reason = status, "Found" if 300 <= status < 400 else "OK"
        resp.headers = CaseInsensitiveDict(headers)
        resp._content, resp._content_consumed = b"", True
        resp.raw, resp.url, resp.request = io.BytesIO(b""), request.url, request
        return resp


class RedirectScopeTest(_HarnessTestBase):

    def setUp(self):
        super().setUp()
        self.dedicated_process()
        import requests
        FAKE_DNS.update({"fixture.lab.test": ["10.77.0.10"], "second.lab.test": ["10.77.0.11"]})
        for patcher in (mock.patch("requests.utils.proxy_bypass", return_value=False),
                        mock.patch.object(sh.logger, "disabled", True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.http = _FakeHttp({})
        patcher = mock.patch.object(requests.adapters.HTTPAdapter, "send", autospec=True, side_effect=self.http)
        patcher.start()
        self.addCleanup(patcher.stop)

    def redirect_to(self, location):
        self.http.routes = {"http://fixture.lab.test/app/": (302, {"Location": location}),
                            "http://fixture.lab.test/app/next": (200, {}),
                            "https://fixture.lab.test/app/": (200, {})}
        self.http.requested = []
        return sh.safe_session().get("http://fixture.lab.test/app/", timeout=3)

    def test_in_scope_redirects_are_followed(self):
        with self.lab_scope():
            for location in ("/app/next", "http://fixture.lab.test/app/next", "https://fixture.lab.test/app/"):
                with self.subTest(location=location):
                    self.assertEqual(self.redirect_to(location).status_code, 200)
                    self.assertEqual(len(self.http.requested), 2)
        self.assertProductionRestored()

    def test_out_of_scope_redirects_are_refused_before_sending(self):
        locations = (
            "http://second.lab.test:8080/",              # other manifest target
            "http://fixture.lab.test/admin/",            # out of path scope
            "/app/../admin/",
            "http://fixture.lab.test:8080/app/",         # other port
            "http://10.77.1.99/",                        # honeypot
            "http://10.77.0.10/app/",                    # IP literal of the authorized target
            "http://example.com/",                       # public — refused before any DNS lookup
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost/app/",
        )
        with self.lab_scope():
            for location in locations:
                with self.subTest(location=location):
                    with self.assertRaises(sh.OutboundRequestBlocked):
                        self.redirect_to(location)
                    self.assertEqual(self.http.requested, ["http://fixture.lab.test/app/"])
        self.assertProductionRestored()

    def test_rebinding_mid_session_is_refused(self):
        with self.lab_scope():
            FAKE_DNS["fixture.lab.test"] = ["10.77.1.99"]
            with self.assertRaises(sh.OutboundRequestBlocked):
                sh.safe_session().get("http://fixture.lab.test/app/", timeout=3)
            self.assertEqual(self.http.requested, [])
        self.assertProductionRestored()


    def test_http_session_cannot_carry_lab_access_out_of_the_scope(self):
        with self.lab_scope():
            session = sh.safe_session()
            self.http.routes = {"http://fixture.lab.test/app/": (200, {})}
            self.assertEqual(session.get("http://fixture.lab.test/app/", timeout=3).status_code, 200)
        self.assertProductionRestored()
        self.http.requested = []
        with self.assertRaises(sh.OutboundRequestBlocked):      # production policy, re-validated per request
            session.get("http://fixture.lab.test/app/", timeout=3)
        self.assertEqual(self.http.requested, [])

    def test_http_session_cannot_carry_public_access_into_the_scope(self):
        FAKE_DNS["public.example"] = ["93.184.216.34"]
        session = sh.safe_session()
        self.http.routes = {"http://public.example/": (200, {})}
        self.assertEqual(session.get("http://public.example/", timeout=3).status_code, 200)
        with self.lab_scope():
            self.http.requested = []
            with self.assertRaises(sh.OutboundRequestBlocked):
                session.get("http://public.example/", timeout=3)
            self.assertEqual(self.http.requested, [])
        self.assertProductionRestored()


class ConnectionBoundaryTest(_HarnessTestBase):
    """No socket opened under one policy survives into the other."""

    def setUp(self):
        super().setUp()
        self.dedicated_process()

    def test_open_socket_before_the_scope_is_refused(self):
        for family, kind in ((socket.AF_INET, socket.SOCK_STREAM), (socket.AF_INET, socket.SOCK_DGRAM),
                             (socket.AF_INET6, socket.SOCK_STREAM)):
            with self.subTest(family=family, kind=kind), socket.socket(family, kind):
                with self.assertRaises(LabProcessError):
                    self.lab_scope().__enter__()
                self.assertProductionRestored()

    def test_sockets_left_open_in_the_scope_are_closed_before_restoration(self):
        FAKE_DNS["fixture.lab.test"] = ["10.77.0.10"]
        kept = []
        with self.lab_scope() as lab:
            kept.append(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            kept.append(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            try:
                ss.connect_validated("fixture.lab.test", 22, 3)       # socket leaked by the tripwire
            except TransportReached as exc:
                leaked_traceback = exc.__traceback__                  # keeps the leaked socket referenced
        self.assertTrue(all(sock.fileno() == -1 for sock in kept))
        self.assertGreaterEqual(lab.sockets_closed_at_exit, 3)
        self.assertEqual(scope._open_inet_sockets(), [])
        self.assertProductionRestored()
        del leaked_traceback

    def test_socket_that_cannot_be_closed_locks_down(self):
        class Stuck:
            family = socket.AF_INET

            def fileno(self):
                return 7

            def close(self):
                raise OSError("cannot close")
        stuck, real = Stuck(), scope._open_inet_sockets
        lab = self.lab_scope()
        lab.__enter__()
        with mock.patch.object(scope, "_open_inet_sockets", lambda: [stuck] + real()):
            with self.assertRaises(LabAbort):
                lab.__exit__(None, None, None)
            self.assertEqual(scope.current_mode(), LOCKDOWN)
            self.assertTrue(sg.is_blocked_ip(ALLOWED_IP))            # deny-all, not production
            with self.assertRaises(LabProcessError):
                scope.release_lockdown()                              # still cannot close
            self.assertEqual(scope.current_mode(), LOCKDOWN)
        scope.release_lockdown()
        self.assertProductionRestored()

    def test_exception_paths_close_sockets_and_restore(self):
        kept = []
        with self.assertRaises(RuntimeError):
            with self.lab_scope():
                kept.append(socket.socket())
                raise RuntimeError("scanner bug")
        self.assertEqual(kept[0].fileno(), -1)
        self.assertProductionRestored()


class TestContainmentTest(_HarnessTestBase):
    """The test process itself cannot reach the network, whatever a test or thread does."""

    def test_blockers_are_installed_for_the_whole_process_and_never_removed(self):
        self.assertTrue(_support.tripwires_installed())
        self.assertFalse(hasattr(_support, "remove_tripwires"))

    def test_audit_hook_blocks_c_level_socket_and_resolver_events(self):
        # sys.audit raises the same events CPython's _socket raises before each system call;
        # no socket is created, so this can never reach the network even if the hook were broken.
        for event in sorted(_support.AUDIT_BLOCKED_EVENTS):
            with self.subTest(event=event), self.assertRaises(NetworkAccessAttempted):
                sys.audit(event, None, ("192.0.2.1", 9))
        sys.audit("socket.__new__", None, socket.AF_INET, socket.SOCK_STREAM, 0)   # creation is not egress

    def test_teardown_fails_closed_while_a_test_thread_is_alive(self):
        release = threading.Event()
        worker = threading.Thread(target=release.wait, args=(30,), name="lingering-test-thread")
        self.addCleanup(worker.join)
        self.addCleanup(release.set)
        worker.start()
        with self.assertRaises(RuntimeError):
            _support.assert_test_threads_finished(timeout=0.01)
        self.assertTrue(_support.tripwires_installed())

    def test_scope_state_reset_fails_closed_while_a_test_thread_is_alive(self):
        self.dedicated_process()
        release = threading.Event()
        worker = threading.Thread(target=release.wait, args=(30,), name="stuck-in-lockdown")
        self.addCleanup(worker.join)
        self.addCleanup(release.set)
        with self.assertRaises(LabAbort):
            with self.lab_scope(thread_join_timeout=0.01):
                worker.start()
        with mock.patch.object(threading.Thread, "join", lambda self, timeout=None: None):
            with self.assertRaises(AssertionError):
                self._reset_scope_state()
        self.assertEqual(scope.current_mode(), LOCKDOWN)          # guards still installed
        release.set()
        worker.join()
        scope.release_lockdown()
        self.assertProductionRestored()

    def test_child_processes_start_behind_the_same_blockers(self):
        script = ("import socket; assert _support.tripwires_installed(); "
                  "blocked = []\n"
                  "for event in sorted(_support.AUDIT_BLOCKED_EVENTS):\n"
                  "    try: sys.audit(event, None, ('192.0.2.1', 9))\n"
                  "    except _support.NetworkAccessAttempted: blocked.append(event)\n"
                  "print(len(blocked))")
        out = subprocess.run([sys.executable, "-E", "-s", "-c", _support.BOOTSTRAP + script],
                             cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(out.stdout.strip(), str(len(_support.AUDIT_BLOCKED_EVENTS)), out.stderr)


# --- 7. worker threads and restoration ---

class WorkerThreadPolicyTest(_HarnessTestBase):

    def setUp(self):
        super().setUp()
        self.dedicated_process()

    def test_policy_identical_in_nested_thread_pools(self):
        def probe(_):
            return (sg.is_blocked_ip(ALLOWED_IP), sg.is_blocked_ip(ipaddress.ip_address("10.77.1.99")),
                    scope.current_mode())

        def scanner(_):                        # like ports: a pool inside an orchestrator worker
            with ThreadPoolExecutor(max_workers=4) as inner:
                return list(inner.map(probe, range(8)))

        with self.lab_scope():
            with ThreadPoolExecutor(max_workers=13) as outer:
                results = [r for batch in outer.map(scanner, range(13)) for r in batch]
        self.assertEqual(set(results), {(False, True, ACTIVE)})
        self.assertProductionRestored()

    def test_restoration_waits_for_worker_threads(self):
        exiting, observed = threading.Event(), []

        def late_worker():
            exiting.wait(10)
            observed.append((sg.is_blocked_ip(ALLOWED_IP), scope.current_mode()))

        worker = threading.Thread(target=late_worker, name="late-scanner-worker")
        self.addCleanup(worker.join)           # LIFO: released, then joined, even if the test fails
        self.addCleanup(exiting.set)
        lab = self.lab_scope()
        original_join = lab._join_scope_threads

        def join_signalling():
            exiting.set()                      # the scope body has finished; the worker still runs
            return original_join()
        with mock.patch.object(lab, "_join_scope_threads", join_signalling):
            with lab:
                worker.start()
        self.assertEqual(observed, [(False, ACTIVE)])   # the worker still saw the lab policy
        self.assertProductionRestored()

    def test_lingering_worker_locks_down_instead_of_restoring(self):
        release, results = threading.Event(), []

        def stuck_worker():
            release.wait(10)
            results.append(sg.is_blocked_ip(ALLOWED_IP))
            try:
                sg.check_url_target("http://fixture.lab.test/app/")
            except sg.SSRFError:
                results.append("url-refused")
            try:
                with socket.socket() as sock:
                    sock.connect(("10.77.0.10", 80))
            except LabEgressDenied:
                results.append("socket-denied")
            except TransportReached:           # only if the policy was wrongly restored
                results.append("socket-reached")

        worker = threading.Thread(target=stuck_worker, name="stuck-scanner-worker")
        self.addCleanup(worker.join)           # LIFO: released, then joined, even if the test fails
        self.addCleanup(release.set)
        with self.assertRaises(LabAbort):
            with self.lab_scope(thread_join_timeout=0.05):
                worker.start()
        self.assertEqual(scope.current_mode(), LOCKDOWN)
        self.assertIsNot(sg.is_blocked_ip, self.production["sg.is_blocked_ip"])   # not restored
        self.assertTrue(sg.is_blocked_ip(ALLOWED_IP))                                # but denies all
        with self.assertRaises(LabProcessError):
            scope.release_lockdown()                                                 # worker alive
        with self.assertRaises(LabProcessError):
            self.lab_scope().__enter__()
        release.set()
        worker.join()
        self.assertEqual(results, [True, "url-refused", "socket-denied"])
        self.assertEqual(TRANSPORT_LOG, [])
        scope.release_lockdown()
        self.assertProductionRestored()
        with self.assertRaises(LabProcessError):
            scope.release_lockdown()


class ExceptionRestorationTest(_HarnessTestBase):

    def setUp(self):
        super().setUp()
        self.dedicated_process()

    def test_exceptions_propagate_and_policy_is_restored(self):
        for error in (RuntimeError("scanner bug"), KeyboardInterrupt(), sg.SSRFError("x"), SystemExit(1)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    with self.lab_scope():
                        raise error
                self.assertProductionRestored()

    def test_tampering_during_scope_locks_down(self):
        for owner, name in ((sg, "is_blocked_ip"), (sh, "check_url_target"), (socket.socket, "connect")):
            with self.subTest(name=name):
                with self.assertRaises(LabAbort):
                    with self.lab_scope() as lab:
                        setattr(owner, name, lambda *a, **k: False)
                self.assertEqual(scope.current_mode(), LOCKDOWN)
                self.assertIs(vars(owner)[name], next(p.replacement for p in scope._State.patches
                                                      if p.owner is owner and p.name == name))
                self.assertTrue(sg.is_blocked_ip(ALLOWED_IP))
                scope.release_lockdown()
                self.assertProductionRestored()
                del lab


# --- 8. production behavior is unchanged ---

class ProductionUnchangedTest(_HarnessTestBase):

    def test_importing_the_harness_changes_nothing(self):
        script = (
            "import sys, socket; sys.path.insert(0, 'ZafiyetTaramasi');"
            "from Tarama.services import ssrf_guard as sg, safe_http as sh;"
            "before = (sg.is_blocked_ip, sg.check_url_target, sh.check_url_target, dict(vars(socket.socket)));"
            "import validation_lab.harness.scope, validation_lab.__main__;"
            "after = (sg.is_blocked_ip, sg.check_url_target, sh.check_url_target, dict(vars(socket.socket)));"
            "assert before == after, 'import changed policy';"
            "assert not any(m.startswith('django') for m in sys.modules), 'harness imported Django';"
            "print('ok')"
        )
        out = subprocess.run([sys.executable, "-E", "-s", "-c", _support.BOOTSTRAP + script], cwd=REPO_ROOT,
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(out.stdout.strip(), "ok", out.stderr)

    def test_production_ssrf_policy_outside_the_scope(self):
        self.dedicated_process()
        for phase in ("before", "after"):
            with self.subTest(phase=phase):
                for value in ("10.77.0.10", "10.77.1.99", "127.0.0.1", "169.254.169.254", "fd00::10"):
                    self.assertTrue(sg.is_blocked_ip(ipaddress.ip_address(value)))
                self.assertFalse(sg.is_blocked_ip(ipaddress.ip_address("93.184.216.34")))
                with self.assertRaises(sg.SSRFError):
                    sg.check_url_target("http://10.77.0.10/")
                # Production has no origin scope: any public host name passes the URL check.
                self.assertEqual(sg.check_url_target("http://example.com/x"), "example.com")
                self.assertEqual(sh.check_url_target("http://example.com/x"), "example.com")
            if phase == "before":
                with self.lab_scope():
                    pass
        self.assertProductionRestored()

    def test_preflight_cli_fails_closed_outside_the_container(self):
        if sys.platform.startswith("linux"):
            self.skipTest("only meaningful on a host that is not the lab container")
        # The child runs `python -m validation_lab` semantics (runpy) behind the same blockers.
        script = ("import runpy; sys.argv = ['validation_lab', 'preflight', {manifest!r}, 'fixture-web']; "
                  "runpy.run_module('validation_lab', run_name='__main__', alter_sys=True)"
                  ).format(manifest=str(NETWORK_FIXTURE))
        out = subprocess.run([sys.executable, "-E", "-s", "-c", _support.BOOTSTRAP + script],
                             cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertIn("LAB REFUSED", out.stderr)

    def test_harness_does_not_enable_active_probes_or_auth(self):
        """No harness module can enable active probes or active auth. LAB-3 refinement: the
        manifest schema (`scenarios.py`) must NAME the flags to validate them, so there (and only
        there) they may appear inside string literals; nowhere may they appear as code."""
        import io
        import tokenize
        flags = ("active_probes", "time_based_probes", "stored_probes", "rate_limit_probe",
                 "default_credentials")
        everywhere = ("ActiveAuthAuthorization", "auth_safety", "os.environ", "getenv",
                      "DJANGO_SETTINGS_MODULE", "django.conf", "settings.configure")
        for path in sorted((REPO_ROOT / "validation_lab").rglob("*.py")):
            if "tests" in path.relative_to(REPO_ROOT / "validation_lab").parts:
                continue
            text = path.read_text(encoding="utf-8")
            code = " ".join(tok.string for tok in tokenize.generate_tokens(io.StringIO(text).readline)
                            if tok.type not in (tokenize.COMMENT, tokenize.STRING, tokenize.FSTRING_START,
                                                tokenize.FSTRING_MIDDLE, tokenize.FSTRING_END))
            for token in everywhere:
                with self.subTest(file=path.name, token=token):
                    self.assertNotIn(token, text)
            for token in flags:
                with self.subTest(file=path.name, flag=token):
                    self.assertNotIn(token, code)                    # never used as code
                    if path.name != "scenarios.py":
                        self.assertNotIn(token, text)                # not even mentioned elsewhere

    def test_default_scanner_flags_unchanged_inside_the_scope(self):
        import importlib.util
        if importlib.util.find_spec("bs4") is None:
            self.skipTest("scanner dependencies not installed in this interpreter")
        from Tarama.scanners.sql import SqlInjectionScanner
        from Tarama.scanners.xss import XssScanner
        from Tarama.scanners.cmd import CmdInjectionScanner
        from Tarama.scanners.nosql import NoSqlInjectionScanner
        from Tarama.scanners.auth import AuthScanner
        self.dedicated_process()
        with self.lab_scope():
            for cls in (SqlInjectionScanner, XssScanner, CmdInjectionScanner, NoSqlInjectionScanner):
                with self.subTest(scanner=cls.__name__):
                    self.assertFalse(cls().active_probes)
            self.assertIsNone(AuthScanner().authorization)
        self.assertProductionRestored()


if __name__ == "__main__":
    unittest.main()
