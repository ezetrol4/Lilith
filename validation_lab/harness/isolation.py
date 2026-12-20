"""Isolation verification and attestation (fail closed).

`verify_isolation` reads the process's own view of the network (Linux procfs and
`/etc/resolv.conf`) and returns an `IsolationAttestation` only if every check passes. Anything
it cannot read or parse is a failure. On a non-Linux host (for example the operator's Windows
machine) verification always fails, so the lab scope cannot be entered outside the container.

What is checked here is only what the lab process can see from inside. Egress capture, the
honeypot counters and detector validation are controller-side checks (architecture.md §4.4,
LAB-5) and are not replaced by this attestation.
"""
import ipaddress
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass, field

from .errors import IsolationNotVerified
from .manifest import LAB_DNS_SUFFIX, LabManifest

ATTESTATION_MAX_AGE_SECONDS = 600.0
_RTF_UP = 0x1
_ZERO = ipaddress.IPv4Address("0.0.0.0")

# Module-private capability: only verify_isolation() can produce a valid attestation.
_ATTESTATION_TOKEN = object()


@dataclass(frozen=True)
class Route:
    iface: str
    destination: ipaddress.IPv4Network
    gateway: ipaddress.IPv4Address


@dataclass(frozen=True)
class SystemView:
    platform: str
    euid: int | None
    ipv4_routes: tuple[Route, ...]
    ipv6_interfaces: tuple[str, ...]     # interfaces that hold an IPv6 address
    nameservers: tuple[str, ...]
    search_domains: tuple[str, ...]


@dataclass(frozen=True)
class IsolationAttestation:
    manifest_digest: str
    pid: int
    verified_at: float                   # time.monotonic()
    checks: tuple[str, ...]
    _token: object = field(default=None, repr=False, compare=False)


def read_system_view() -> SystemView:
    """Reads the in-container network view. Any read or parse problem → IsolationNotVerified."""
    if not sys.platform.startswith("linux"):
        raise IsolationNotVerified("isolation can only be verified inside the Linux lab container",
                                   (f"platform={sys.platform}",))
    try:
        with open("/proc/net/route", encoding="ascii") as fh:
            routes = _parse_proc_routes(fh.read())
        try:
            with open("/proc/net/if_inet6", encoding="ascii") as fh:
                ipv6 = tuple(sorted({line.split()[-1] for line in fh if line.strip()}))
        except FileNotFoundError:
            ipv6 = ()                    # IPv6 disabled in the kernel: acceptable
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            nameservers, search = _parse_resolv_conf(fh.read())
    except (OSError, ValueError, IndexError, struct.error) as exc:
        raise IsolationNotVerified("network view could not be read", (type(exc).__name__,)) from None
    return SystemView(platform=sys.platform, euid=os.geteuid(), ipv4_routes=routes,
                      ipv6_interfaces=ipv6, nameservers=nameservers, search_domains=search)


def verify_isolation(manifest: LabManifest, view: SystemView | None = None, *,
                     now=time.monotonic) -> IsolationAttestation:
    if not isinstance(manifest, LabManifest):
        raise IsolationNotVerified("a validated manifest is required")
    if view is None:
        view = read_system_view()

    failures = []
    if not view.platform.startswith("linux"):
        failures.append("not running in the Linux lab container")
    if view.euid is None or view.euid == 0:
        failures.append("lab process must not run as root")

    lab_attached = False
    for route in view.ipv4_routes:
        if route.iface == "lo":
            continue
        if route.destination.prefixlen == 0:
            failures.append(f"default route present on {route.iface}")
            continue
        if route.gateway != _ZERO:
            failures.append(f"gatewayed route present on {route.iface}")
        if route.destination.subnet_of(manifest.lab_subnet):
            lab_attached = True
        elif not route.destination.subnet_of(manifest.forbidden_subnet):
            failures.append(f"route outside the lab networks on {route.iface}")
    if not lab_attached:
        failures.append("not attached to the lab network")

    non_loopback_v6 = [i for i in view.ipv6_interfaces if i != "lo"]
    if non_loopback_v6:
        failures.append("IPv6 is enabled on a non-loopback interface")

    if view.nameservers != (str(manifest.lab_dns),):
        failures.append("resolver is not exactly the lab DNS")
    if any(d.rstrip(".") != LAB_DNS_SUFFIX for d in view.search_domains):
        failures.append("resolver search domains outside lab.test")

    if failures:
        raise IsolationNotVerified("isolation verification failed", tuple(failures))
    return IsolationAttestation(
        manifest_digest=manifest.digest,
        pid=os.getpid(),
        verified_at=now(),
        checks=("linux", "non-root", "no-default-route", "routes-within-lab", "lab-attached",
                "ipv6-disabled", "resolver-is-lab-dns"),
        _token=_ATTESTATION_TOKEN,
    )


def check_attestation(attestation, manifest: LabManifest, *, now=time.monotonic,
                      max_age: float = ATTESTATION_MAX_AGE_SECONDS) -> None:
    if not isinstance(attestation, IsolationAttestation) or attestation._token is not _ATTESTATION_TOKEN:
        raise IsolationNotVerified("no isolation attestation produced by verify_isolation()")
    if attestation.pid != os.getpid():
        raise IsolationNotVerified("attestation belongs to another process")
    if attestation.manifest_digest != manifest.digest:
        raise IsolationNotVerified("attestation was made for a different manifest")
    age = now() - attestation.verified_at
    if age < 0 or age > max_age:
        raise IsolationNotVerified("attestation is stale; verify isolation again")


def _parse_proc_routes(text: str) -> tuple[Route, ...]:
    lines = text.strip().splitlines()
    if not lines or not lines[0].split() or lines[0].split()[0] != "Iface":
        raise ValueError("unexpected /proc/net/route format")
    routes = []
    for line in lines[1:]:
        cols = line.split()
        if len(cols) < 8:
            raise ValueError("short route line")
        flags = int(cols[3], 16)
        if not flags & _RTF_UP:
            continue
        dest = _le_hex_ip(cols[1])
        gateway = _le_hex_ip(cols[2])
        mask = _le_hex_ip(cols[7])
        routes.append(Route(cols[0], ipaddress.IPv4Network(f"{dest}/{mask}", strict=False), gateway))
    return tuple(routes)


def _le_hex_ip(value: str) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(socket.inet_ntoa(struct.pack("<L", int(value, 16))))


def _parse_resolv_conf(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    nameservers, search = [], []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if not parts:
            continue
        if parts[0] == "nameserver" and len(parts) >= 2:
            nameservers.append(parts[1])
        elif parts[0] in ("search", "domain"):
            search.extend(parts[1:])
    return tuple(nameservers), tuple(search)
