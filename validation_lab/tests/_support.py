"""Test support: network blockers and fixtures. No real DNS lookup or connection is possible.

Two independent blockers are installed **once per process and never removed** (LAB-2 closure;
see architecture.md §2.3 — a removable tripwire let a lingering test thread reach the network):

1. **Audit hook** (`sys.addaudithook`, permanent by design in CPython): every C-level socket
   egress or resolver event (`socket.connect` — also raised by `connect_ex` —, `socket.sendto`,
   `socket.sendmsg`, `socket.getaddrinfo`, `socket.gethostbyname`, `socket.gethostbyaddr`,
   `socket.getnameinfo`) raises `NetworkAccessAttempted` before the system call. This also covers
   code that bypasses the Python-level wrappers (`_socket` directly) and threads that outlive a
   test, a test module, or the test run itself.
2. **Python-level tripwires** (mocked transport):
   - `socket.getaddrinfo` answers only from the in-memory `FAKE_DNS` table, and for IP literals
     (pure computation, no network); any other name raises `NetworkAccessAttempted`.
   - `gethostbyname(_ex)`, `gethostbyaddr` raise `NetworkAccessAttempted`. The stdlib
     `create_connection` is left as is: it only uses the faked `getaddrinfo` and the socket
     methods below, so it exercises the real call chain without reaching the network.
   - `socket.socket.connect` / `connect_ex` / `sendto` / `sendmsg` record the attempt in
     `TRANSPORT_LOG` and raise `TransportReached` instead of touching the network. The lab
     transport guard wraps these, so a test sees exactly which attempts got past the guard.

Both exceptions derive from BaseException so no `except Exception` can hide them. Child Python
processes started by tests must begin with `BOOTSTRAP`, which installs the same blockers.

Rule (CLAUDE.md, architecture.md §2.3): deliberately broken network-policy mutation runs are NOT
performed on a developer host; only inside an environment whose OS/container-level isolation has
been verified independently (LAB-5).
"""
import ipaddress
import socket
import sys
import threading
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
NETWORK_FIXTURE = FIXTURES / "network.toml"

FAKE_DNS: dict[str, list[str]] = {}
TRANSPORT_LOG: list[tuple[str, object]] = []
AUDIT_BLOCKED: list[str] = []
_patchers: list = []
_audit_hook_installed = False

AUDIT_BLOCKED_EVENTS = frozenset({
    "socket.connect", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo",
    "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo",
})

# First statement of every child Python process a test starts (`python -c BOOTSTRAP + ...`).
BOOTSTRAP = (
    "import sys; sys.path.insert(0, {root!r}); "
    "from validation_lab.tests import _support; _support.install_tripwires(); "
).format(root=str(REPO_ROOT))


class NetworkAccessAttempted(BaseException):
    pass


class TransportReached(BaseException):
    def __init__(self, operation, address):
        super().__init__(f"{operation} {address!r}")
        self.operation = operation
        self.address = address


def _audit_blocker(event, args):
    if event in AUDIT_BLOCKED_EVENTS:
        AUDIT_BLOCKED.append(event)
        raise NetworkAccessAttempted(f"blocked by the test audit hook: {event}")


def _fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if isinstance(host, bytes):
        host = host.decode("ascii")
    port_number = int(port) if port not in (None, "") else 0
    if host in FAKE_DNS:
        addresses = FAKE_DNS[host]
    else:
        try:
            ipaddress.ip_address(str(host).split("%", 1)[0])
        except ValueError:
            raise NetworkAccessAttempted(f"getaddrinfo({host!r})") from None
        addresses = [host]
    results = []
    for value in addresses:
        if ":" in value:
            results.append((socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (value, port_number, 0, 0)))
        else:
            results.append((socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (value, port_number)))
    return results


def _refuse(name):
    def refuse(*args, **kwargs):
        raise NetworkAccessAttempted(name)
    return refuse


def _transport(name):
    def reached(sock, *args, **kwargs):
        if name == "sendto":
            address = args[-1]
        elif name == "sendmsg":
            address = args[3] if len(args) >= 4 else None
        else:
            address = args[0]
        TRANSPORT_LOG.append((name, address))
        raise TransportReached(name, address)
    return reached


SOCKET_METHODS = tuple(n for n in ("connect", "connect_ex", "sendto", "sendmsg") if hasattr(socket.socket, n))


def install_tripwires():
    """Idempotent. Installs both blockers for the rest of the process lifetime."""
    global _audit_hook_installed
    if not _audit_hook_installed:
        sys.addaudithook(_audit_blocker)
        _audit_hook_installed = True
    if _patchers:
        return
    _patchers.extend([
        mock.patch.object(socket, "getaddrinfo", _fake_getaddrinfo),
        mock.patch.object(socket, "gethostbyname", _refuse("gethostbyname")),
        mock.patch.object(socket, "gethostbyname_ex", _refuse("gethostbyname_ex")),
        mock.patch.object(socket, "gethostbyaddr", _refuse("gethostbyaddr")),
    ] + [mock.patch.object(socket.socket, n, _transport(n)) for n in SOCKET_METHODS])
    for patcher in _patchers:
        patcher.start()


def tripwires_installed() -> bool:
    return (_audit_hook_installed and socket.getaddrinfo is _fake_getaddrinfo
            and all(getattr(vars(socket.socket).get(n), "__name__", "") == "reached" for n in SOCKET_METHODS))


def assert_test_threads_finished(timeout: float = 30.0) -> None:
    """Module teardown: every test thread must have ended. The blockers are NEVER removed, so a
    thread that is still alive keeps running against them (fail closed) and the run fails."""
    alive = []
    for thread in threading.enumerate():
        if thread is threading.main_thread():
            continue
        thread.join(timeout)
        if thread.is_alive():
            alive.append(thread.name)
    if alive:
        raise RuntimeError(f"test thread(s) still alive at teardown: {', '.join(alive)}; "
                           "network blockers stay installed")
