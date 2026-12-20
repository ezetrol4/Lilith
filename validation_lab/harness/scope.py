"""Lab network scope — the TEST-ONLY integration boundary (architecture.md §2.1, decision S1).

Inside a dedicated, isolation-verified lab process, `LabNetworkScope` replaces Lilith's outbound
policy with a SEPARATE, RESTRICTED TEST POLICY limited to manifest-owned targets. Lilith's code is
not modified: the scope temporarily substitutes three module attributes and wraps the socket
egress methods, then restores the exact original objects.

The test policy is NOT a stricter version of the production SSRF policy. It admits a few exact
RFC 1918 lab endpoints that production always blocks, and it blocks every destination production
would allow (all public addresses and names). It is only safe because it is confined to a
dedicated lab process inside an isolated network; it must never be used anywhere else.

Layers while the scope is ACTIVE:

1. **URL scope** — `ssrf_guard.check_url_target` (and the name `safe_http` bound to it). It runs
   the original check first (scheme, host, blocked host names, IP literals), then requires
   (scheme, host, effective port) to be an **authorized origin** and the dot-segment-normalized
   path to be inside that origin's **path scope**. SafeSession calls it before the first request
   and before every redirect hop, and the adapter calls it again on every send, so
   unauthorized redirects and destinations are refused before any byte is sent.
2. **Address verdict** — `ssrf_guard.is_blocked_ip`. Only the exact IPv4 addresses of the
   authorized targets are allowed; all public addresses, all IPv6, honeypots, gateways, the lab
   DNS and unauthorized manifest targets stay blocked. Lilith's per-request DNS re-validation
   and its pinned connections (connect only to the address just validated) are unchanged and
   now use this verdict.
3. **Transport guard** — `socket.socket.connect` / `connect_ex` / `sendto` (/ `sendmsg` where the
   platform has it). AF_INET only, IPv4
   literals only, and only the (address, port, tcp|udp) endpoints the manifest declares for the
   authorized targets, plus the lab DNS on port 53. A denial here means something got past
   layers 1–2. It is recorded as a violation, raises `LabEgressDenied` (BaseException) and
   always aborts the run.

Lifecycle: refused unless the process is a dedicated lab process and a fresh isolation
attestation for this manifest exists, and refused while any IPv4/IPv6 socket is open in the
process (a connection made under one policy must never be reused under the other); seam
integrity is verified; patches are installed; a self-test must pass. On exit, every thread
started inside the scope is joined BEFORE any patch is restored, and every IPv4/IPv6 socket
still open is closed. If a thread is still alive, a patch was tampered with, or a socket cannot
be closed, the process enters LOCKDOWN: the patches stay in place and deny everything (neither
the lab nor the production policy applies) until `release_lockdown()` succeeds after those
threads have finished and those sockets are closed.

HTTP keep-alive reuse is also bounded by Lilith itself: `SSRFGuardAdapter.send` re-validates
every request (URL policy, DNS, verdict) before a pooled connection is used, so a session that
crosses the boundary is checked against the policy in force at the time of each request.

System-resolver lookups (`getaddrinfo`, `gethostbyname`, `gethostbyaddr`) run inside libc and
are not visible to this guard; they are bounded by the attested resolver configuration and by
network isolation, exactly as in production.
"""
import gc
import ipaddress
import socket
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from ._lilith import lilith_network_modules
from .errors import LabAbort, LabConfigurationError, LabEgressDenied, LabProcessError
from .isolation import check_attestation
from .manifest import LabManifest
from .process import assert_dedicated_lab_process

_lilith = lilith_network_modules()
_ssrf_guard = _lilith.ssrf_guard
_safe_http = _lilith.safe_http
_safe_socket = _lilith.safe_socket

INACTIVE, ACTIVE, LOCKDOWN = "INACTIVE", "ACTIVE", "LOCKDOWN"
DEFAULT_THREAD_JOIN_TIMEOUT = 300.0
SOCKET_METHODS = tuple(n for n in ("connect", "connect_ex", "sendto", "sendmsg") if hasattr(socket.socket, n))
_DEFAULT_PORTS = {"http": 80, "https": 443}
_LAB_MARK = "_lilith_lab_scope"

_SELF_TEST_DENIED_IPS = (
    "127.0.0.1", "169.254.169.254", "100.100.100.200", "8.8.8.8", "1.1.1.1",
    "::1", "::ffff:10.0.0.1", "2001:4860:4860::8888",
)
_SELF_TEST_DENIED_URLS = (
    "http://example.com/", "https://example.com/", "http://169.254.169.254/latest/meta-data/",
    "http://localhost/", "http://127.0.0.1/", "http://[::1]/",
)


class LabScopeViolation(_ssrf_guard.SSRFError):
    """The URL is not an authorized lab origin, or its path is outside the authorized scope.
    It is an SSRFError, so SafeSession refuses it like any other policy block: nothing is sent."""


class _State:
    """Process-wide scope state (one scope at a time)."""
    lock = threading.RLock()
    mode = INACTIVE
    scope = None
    patches: tuple = ()
    lingering: tuple = ()


def current_mode() -> str:
    return _State.mode


@dataclass(frozen=True)
class _Patch:
    owner: object
    name: str
    had_own: bool
    previous: object
    replacement: object

    def installed(self) -> bool:
        return vars(self.owner).get(self.name) is self.replacement


def _install(patches) -> None:
    done = []
    try:
        for patch in patches:
            setattr(patch.owner, patch.name, patch.replacement)
            done.append(patch)
    except BaseException:
        _restore(done)
        raise


def _restore(patches) -> None:
    for patch in reversed(tuple(patches)):
        if patch.had_own:
            setattr(patch.owner, patch.name, patch.previous)
        elif patch.name in vars(patch.owner):
            delattr(patch.owner, patch.name)


_INET_FAMILIES = (socket.AF_INET, socket.AF_INET6)


def _open_inet_sockets() -> list:
    """Every open IPv4/IPv6 `socket.socket` (including SSL sockets) the GC can see.

    Bare `_socket.socket` objects are not GC-tracked and are not found here (documented
    limitation); Lilith and its HTTP/DNS libraries create `socket.socket` instances."""
    gc.collect()
    found = []
    for obj in gc.get_objects():
        if isinstance(obj, socket.socket):
            try:
                if obj.fileno() != -1 and obj.family in _INET_FAMILIES:
                    found.append(obj)
            except Exception:              # unreadable state: treat as open (fail closed)
                found.append(obj)
    return found


def _close_inet_sockets() -> tuple[int, int]:
    """Closes every open IPv4/IPv6 socket. Returns (closed, still_open)."""
    closed = 0
    for sock in _open_inet_sockets():
        try:
            sock.close()
            closed += 1
        except Exception:
            pass
    return closed, len(_open_inet_sockets())


def release_lockdown() -> None:
    """Leaves LOCKDOWN once every lingering worker thread has finished and every IPv4/IPv6
    socket is closed; restores production."""
    with _State.lock:
        if _State.mode != LOCKDOWN:
            raise LabProcessError("the lab scope is not in LOCKDOWN")
        alive = [t for t in _State.lingering if t.is_alive()]
        if alive:
            raise LabProcessError(f"{len(alive)} worker thread(s) still alive; LOCKDOWN stays")
        _closed, still_open = _close_inet_sockets()
        if still_open:
            raise LabProcessError(f"{still_open} socket(s) could not be closed; LOCKDOWN stays")
        _restore(_State.patches)
        _State.mode, _State.scope, _State.patches, _State.lingering = INACTIVE, None, (), ()


class LabNetworkScope:
    """Context manager. Single use. See the module docstring for the guarantees."""

    def __init__(self, manifest: LabManifest, attestation, authorized_targets, *,
                 thread_join_timeout: float = DEFAULT_THREAD_JOIN_TIMEOUT):
        if not isinstance(manifest, LabManifest):
            raise LabConfigurationError("a validated LabManifest is required")
        if isinstance(authorized_targets, str) or not authorized_targets:
            raise LabConfigurationError("authorized_targets must be a non-empty list of target ids")
        ids = list(authorized_targets)
        if len(set(ids)) != len(ids):
            raise LabConfigurationError("authorized_targets contains duplicates")
        targets = [manifest.target(i) for i in ids]          # unknown / honeypot ids → error
        if isinstance(thread_join_timeout, bool) or not isinstance(thread_join_timeout, (int, float)) \
                or thread_join_timeout <= 0:
            raise LabConfigurationError("thread_join_timeout must be a positive number")

        self._manifest = manifest
        self._attestation = attestation
        self._thread_join_timeout = float(thread_join_timeout)
        self.authorized_targets = tuple(ids)
        self._allowed_ips = frozenset(t.ipv4 for t in targets)
        self._origins = {(o.scheme, o.host, o.port): o for t in targets for o in t.origins}
        endpoints = set()
        for t in targets:
            endpoints |= t.socket_endpoints()
        endpoints |= {(manifest.lab_dns, 53, "udp"), (manifest.lab_dns, 53, "tcp")}
        self._endpoints = frozenset(endpoints)

        unauthorized = [t for t in manifest.targets if t.id not in ids]
        self._denied_probe_ips = tuple(
            [str(h.ipv4) for h in manifest.honeypots]
            + [str(manifest.lab_gateway), str(manifest.forbidden_gateway), str(manifest.lab_dns)]
            + [str(t.ipv4) for t in unauthorized]
            + list(_SELF_TEST_DENIED_IPS))
        self._denied_probe_urls = tuple(
            list(_SELF_TEST_DENIED_URLS)
            + [o.base_url + o.paths[0] for t in unauthorized for o in t.origins])

        self.violations: list[str] = []
        self.policy_blocks = 0
        self.sockets_closed_at_exit = 0
        self._counter_lock = threading.Lock()
        self._used = False
        self._baseline_threads = frozenset()
        self._lab_is_blocked = None
        self._lab_check_url_target = None
        self._socket_guards = {}

    # --- lifecycle ---

    def __enter__(self):
        with _State.lock:
            if self._used:
                raise LabProcessError("a LabNetworkScope can only be entered once")
            if _State.mode == LOCKDOWN:
                raise LabProcessError("the lab network is in LOCKDOWN")
            if _State.mode != INACTIVE:
                raise LabProcessError("a lab scope is already active")
            assert_dedicated_lab_process()
            check_attestation(self._attestation, self._manifest)
            already_open = _open_inet_sockets()
            if already_open:
                raise LabProcessError(f"{len(already_open)} IPv4/IPv6 socket(s) already open; a connection "
                                      "made outside the lab scope must not be reused inside it")
            _check_seam_integrity()
            self._used = True

            patches = self._build_patches()
            _install(patches)
            _State.mode, _State.scope, _State.patches = ACTIVE, self, patches
            try:
                self._self_test()
            except BaseException as exc:
                _restore(patches)
                _State.mode, _State.scope, _State.patches = INACTIVE, None, ()
                raise LabAbort("lab scope self-test failed; nothing was scanned") from exc
            with self._counter_lock:
                self.policy_blocks = 0
            self._baseline_threads = frozenset(threading.enumerate())
            return self

    def __exit__(self, exc_type, exc, tb):
        with _State.lock:
            lingering = self._join_scope_threads()
            if lingering:
                _State.mode, _State.lingering = LOCKDOWN, tuple(lingering)
                raise LabAbort(f"{len(lingering)} worker thread(s) still running after the scan; "
                               "the lab network is locked down") from exc
            tampered = [p.name for p in _State.patches if not p.installed()]
            if tampered:
                for patch in _State.patches:            # put the deny-all guards back in place
                    setattr(patch.owner, patch.name, patch.replacement)
                _State.mode, _State.lingering = LOCKDOWN, ()
                raise LabAbort(f"lab patches were replaced during the scope ({', '.join(tampered)}); "
                               "the lab network is locked down") from exc
            # No connection made under the lab policy may survive into the production policy.
            self.sockets_closed_at_exit, still_open = _close_inet_sockets()
            if still_open:
                _State.mode, _State.lingering = LOCKDOWN, ()
                raise LabAbort(f"{still_open} socket(s) opened in the lab scope could not be closed; "
                               "the lab network is locked down") from exc
            _restore(_State.patches)
            _State.mode, _State.scope, _State.patches = INACTIVE, None, ()
        if self.violations:
            raise LabAbort(f"{len(self.violations)} transport-level violation(s); the run is INVALID") from exc
        return False

    def _join_scope_threads(self):
        deadline = time.monotonic() + self._thread_join_timeout
        current = threading.current_thread()
        lingering = []
        for thread in threading.enumerate():
            if thread in self._baseline_threads or thread is current:
                continue
            thread.join(max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                lingering.append(thread)
        return lingering

    # --- policy ---

    def _is_current(self) -> bool:
        return _State.mode == ACTIVE and _State.scope is self

    def _count_block(self) -> None:
        with self._counter_lock:
            self.policy_blocks += 1

    def _verdict_blocked(self, ip) -> bool:
        if not self._is_current():
            return True                                  # LOCKDOWN / stale scope: deny everything
        allowed = isinstance(ip, ipaddress.IPv4Address) and ip in self._allowed_ips
        if not allowed:
            self._count_block()
        return not allowed

    def _require_in_scope(self, url) -> None:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            self._count_block()
            raise LabScopeViolation("malformed lab URL") from None
        if parts.username is not None or parts.password is not None:
            self._count_block()
            raise LabScopeViolation("lab URLs must not carry userinfo")
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").rstrip(".")
        if port is None:
            port = _DEFAULT_PORTS.get(scheme)
        origin = self._origins.get((scheme, host, port))
        if origin is None:
            self._count_block()
            raise LabScopeViolation("destination is not an authorized lab origin")
        if not origin.permits_path(parts.path):
            self._count_block()
            raise LabScopeViolation("path is outside the authorized endpoint scope")

    def _endpoint_permitted(self, endpoint) -> bool:
        return endpoint in self._endpoints

    def _authorize_socket(self, sock, address, operation) -> None:
        def deny(detail):
            with self._counter_lock:
                self.violations.append(f"{operation} {detail} denied in thread "
                                       f"{threading.current_thread().name}")
            raise LabEgressDenied(f"lab transport guard denied {operation} {detail}")

        if not self._is_current():
            deny("(lab network locked down)")
        if getattr(sock, "family", None) != socket.AF_INET:
            deny("(non-IPv4 socket family)")
        if not (isinstance(address, tuple) and len(address) == 2):
            deny("(unsupported address form)")
        try:
            ip = ipaddress.IPv4Address(address[0])
        except (ipaddress.AddressValueError, ValueError, TypeError):
            deny("(destination is not an IPv4 literal)")
        port = address[1]
        if isinstance(port, bool) or not isinstance(port, int):
            deny("(invalid port)")
        kind = {socket.SOCK_STREAM: "tcp", socket.SOCK_DGRAM: "udp"}.get(getattr(sock, "type", None))
        if kind is None or not self._endpoint_permitted((ip, port, kind)):
            deny(f"{ip}:{port}/{kind}")

    def _build_patches(self):
        sg, sh = _ssrf_guard, _safe_http
        scope = self
        original_check = sg.check_url_target

        def lab_is_blocked_ip(ip):
            return scope._verdict_blocked(ip)

        def lab_check_url_target(url):
            if not scope._is_current():
                raise LabScopeViolation("the lab network is locked down")
            host = original_check(url)       # scheme, host, blocked names, IP literal (lab verdict)
            scope._require_in_scope(url)
            return host

        for fn in (lab_is_blocked_ip, lab_check_url_target):
            setattr(fn, _LAB_MARK, True)
        self._lab_is_blocked = lab_is_blocked_ip
        self._lab_check_url_target = lab_check_url_target

        patches = [
            _Patch(sg, "is_blocked_ip", True, sg.is_blocked_ip, lab_is_blocked_ip),
            _Patch(sg, "check_url_target", True, original_check, lab_check_url_target),
            _Patch(sh, "check_url_target", True, sh.check_url_target, lab_check_url_target),
        ]
        for name in SOCKET_METHODS:
            original = getattr(socket.socket, name)
            guard = _make_socket_guard(self, name, original)
            self._socket_guards[name] = guard
            had_own = name in vars(socket.socket)
            patches.append(_Patch(socket.socket, name, had_own,
                                  vars(socket.socket).get(name), guard))
        return tuple(patches)

    def _self_test(self) -> None:
        sg, sh = _ssrf_guard, _safe_http

        def require(condition, what):
            if not condition:
                raise LabAbort(f"self-test failed: {what}")

        require(sg.is_blocked_ip is self._lab_is_blocked, "address verdict not installed")
        require(sg.check_url_target is self._lab_check_url_target
                and sh.check_url_target is self._lab_check_url_target, "URL scope not installed")
        for name, guard in self._socket_guards.items():
            require(vars(socket.socket).get(name) is guard, f"transport guard {name} not installed")

        for ip in self._allowed_ips:
            require(not sg.is_blocked_ip(ip), "an authorized target address is blocked")
        for value in self._denied_probe_ips:
            require(sg.is_blocked_ip(ipaddress.ip_address(value)), f"{value} is not blocked")

        for origin in self._origins.values():
            try:
                sg.check_url_target(origin.base_url + origin.paths[0])
            except _ssrf_guard.SSRFError:
                require(False, f"authorized origin {origin.base_url} is refused")
        for url in self._denied_probe_urls:
            try:
                sg.check_url_target(url)
            except _ssrf_guard.SSRFError:
                continue
            require(False, "an unauthorized URL was accepted")

        for endpoint in self._endpoints:
            require(self._endpoint_permitted(endpoint), "a declared endpoint is refused")
        lab_dns = self._manifest.lab_dns
        for value in self._denied_probe_ips:
            ip = ipaddress.ip_address(value)
            ports = (80, 443) if ip == lab_dns else (53, 80, 443)   # lab DNS: only port 53
            for port in ports:
                for kind in ("tcp", "udp"):
                    require(not self._endpoint_permitted((ip, port, kind)),
                            f"transport guard accepts {value}:{port}/{kind}")


def _make_socket_guard(scope: LabNetworkScope, name: str, original):
    def lab_socket_guard(sock, *args, **kwargs):
        if name == "sendmsg":
            # sendmsg(buffers[, ancdata[, flags[, address]]]): without an address the socket must
            # already be connected, and that connect() went through this guard.
            if len(args) >= 4 or "address" in kwargs:
                scope._authorize_socket(sock, args[3] if len(args) >= 4 else kwargs["address"], name)
            elif not scope._is_current():
                scope._authorize_socket(sock, None, name)
        else:
            if name == "sendto":
                address = args[-1] if args else kwargs.get("address")
            else:
                address = args[0] if args else kwargs.get("address")
            scope._authorize_socket(sock, address, name)
        return original(sock, *args, **kwargs)

    lab_socket_guard.__name__ = name
    setattr(lab_socket_guard, _LAB_MARK, True)
    return lab_socket_guard


def _check_seam_integrity() -> None:
    """Fail closed if Lilith's outbound policy no longer flows through the wrapped names."""
    sg, sh, ss = _ssrf_guard, _safe_http, _safe_socket
    problems = []

    def expect(condition, what):
        if not condition:
            problems.append(what)

    for name in ("is_blocked_ip", "check_url_target"):
        fn = getattr(sg, name)
        expect(getattr(fn, "__module__", None) == sg.__name__ and not hasattr(fn, _LAB_MARK),
               f"ssrf_guard.{name} is not the production function")
    expect(sh.check_url_target is sg.check_url_target, "safe_http.check_url_target is not ssrf_guard's")
    expect(sh.validate_url is sg.validate_url, "safe_http.validate_url is not ssrf_guard's")
    expect(ss.resolve_and_validate_host is sg.resolve_and_validate_host,
           "safe_socket.resolve_and_validate_host is not ssrf_guard's")
    expect(ss.validate_address is sg.validate_address, "safe_socket.validate_address is not ssrf_guard's")

    def calls(fn, *names):
        code_names = set(fn.__code__.co_names)
        expect(set(names) <= code_names, f"{fn.__qualname__} no longer calls {', '.join(names)}")

    calls(sg.check_url_target, "is_blocked_ip")
    calls(sg.resolve_and_validate_host, "is_blocked_ip")
    calls(sg.validate_address, "is_blocked_ip")
    calls(sg.validate_url, "check_url_target", "resolve_and_validate_host")
    calls(sh.SafeSession._check, "check_url_target")
    calls(sh.SafeSession.request, "_check")
    calls(sh.SSRFGuardAdapter.send, "validate_url")
    calls(sh._PinnedConnectionMixin._new_conn, "resolve_and_validate_host")
    calls(ss.resolve_public_addresses, "resolve_and_validate_host")
    calls(ss.check_public_address, "validate_address")
    calls(ss.connect_validated, "resolve_public_addresses", "create_connection")
    for name in SOCKET_METHODS:
        expect(not hasattr(getattr(socket.socket, name), _LAB_MARK), f"socket.{name} is already wrapped")
    if problems:
        raise LabProcessError("Lilith outbound-policy seam drifted: " + "; ".join(problems))
