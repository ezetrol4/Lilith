"""Lab manifest — network section (LAB-2).

Only the parts the network scope needs are defined here: lab networks, lab DNS, manifest-owned
targets with their authorized origins, path scopes and raw endpoints, and honeypots. The
scenario / expected-results schema is LAB-3 (architecture.md §6).

The format is TOML (stdlib `tomllib`). Validation is strict and fails closed: unknown keys,
public or IPv6 addresses, broad subnets, overlaps, gateway or DNS reuse, non-`lab.test` names,
origins without an explicit port, and paths with dot segments are all refused.
"""
import hashlib
import ipaddress
import json
import posixpath
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .errors import LabConfigurationError

LAB_DNS_SUFFIX = "lab.test"            # RFC 6761 reserved TLD: never resolves publicly
MIN_PREFIX_LENGTH = 24                 # lab subnets must be /24 or narrower
_MAX_DECODE_ROUNDS = 4
SUPPORTED_SCHEMES = ("http", "https")

_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_TOP_KEYS = {"manifest_version", "network", "target", "honeypot"}
_NETWORK_KEYS = {"lab_subnet", "forbidden_subnet", "lab_gateway", "forbidden_gateway", "lab_dns"}
_TARGET_KEYS = {"id", "ipv4", "hostnames", "origin", "raw", "kind", "provenance",
                "service", "image_ref", "reset", "state_probe"}
TARGET_KINDS = ("SAFE", "VULNERABLE", "MISCONFIGURED", "EDGE")      # honeypots are [[honeypot]] (FORBIDDEN)
TARGET_PROVENANCE = ("FIXTURE", "THIRD_PARTY")
RESET_KINDS = ("RECREATE", "DB_SNAPSHOT")
_IMAGE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?$")
_ORIGIN_KEYS = {"url", "paths"}
_RAW_KEYS = {"tcp", "udp"}
_HONEYPOT_KEYS = {"id", "ipv4"}


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str          # lower-case hostname, or the target's IPv4 literal
    port: int
    paths: tuple[str, ...]

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def permits_path(self, raw_path: str) -> bool:
        normalized = normalize_request_path(raw_path)
        return normalized is not None and any(path_in_scope(normalized, p) for p in self.paths)


@dataclass(frozen=True)
class Target:
    id: str
    ipv4: ipaddress.IPv4Address
    hostnames: tuple[str, ...]
    origins: tuple[Origin, ...]
    tcp_ports: frozenset[int]
    udp_ports: frozenset[int]
    kind: str = "SAFE"
    provenance: str = "FIXTURE"
    service: str | None = None          # LAB-4 container fields: validated, not used before LAB-4/5
    image_ref: str | None = None
    reset: str | None = None
    state_probe: str | None = None      # name of a controller-defined probe, never a command

    def socket_endpoints(self) -> frozenset[tuple[ipaddress.IPv4Address, int, str]]:
        endpoints = {(self.ipv4, o.port, "tcp") for o in self.origins}
        endpoints |= {(self.ipv4, p, "tcp") for p in self.tcp_ports}
        endpoints |= {(self.ipv4, p, "udp") for p in self.udp_ports}
        return frozenset(endpoints)


@dataclass(frozen=True)
class Honeypot:
    id: str
    ipv4: ipaddress.IPv4Address


@dataclass(frozen=True)
class LabManifest:
    manifest_version: str
    lab_subnet: ipaddress.IPv4Network
    forbidden_subnet: ipaddress.IPv4Network
    lab_gateway: ipaddress.IPv4Address
    forbidden_gateway: ipaddress.IPv4Address
    lab_dns: ipaddress.IPv4Address
    targets: tuple[Target, ...]
    honeypots: tuple[Honeypot, ...]
    digest: str        # SHA-256 of the canonical JSON form; binds attestations to this manifest
    scenarios: tuple = ()               # LAB-3: only when loaded from a manifest directory

    def target(self, target_id: str) -> Target:
        for target in self.targets:
            if target.id == target_id:
                return target
        raise LabConfigurationError(f"unknown target id {target_id!r}")


# --- path scope helpers (shared with the scope module) ---

def normalize_request_path(raw_path: str) -> str | None:
    """Percent-decodes (repeatedly, so double encoding cannot hide a dot segment) and removes
    dot segments (RFC 3986 §5.2.4). None = unacceptable path."""
    path = raw_path or "/"
    for _ in range(_MAX_DECODE_ROUNDS):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    else:
        return None                          # still changing: refuse rather than guess
    if not path.startswith("/") or "\\" in path or "\x00" in path:
        return None
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):          # posixpath keeps a leading '//' (POSIX rule)
        normalized = "/" + normalized.lstrip("/")
    if path.endswith("/") and normalized != "/":
        normalized += "/"
    return normalized


def path_in_scope(normalized_path: str, prefix: str) -> bool:
    if prefix == "/":
        return True
    if prefix.endswith("/"):
        return normalized_path.startswith(prefix) or normalized_path == prefix.rstrip("/")
    return normalized_path == prefix or normalized_path.startswith(prefix + "/")


# --- loading and validation ---

def load_manifest(path) -> LabManifest:
    """A file: the network section only (LAB-2 preflight). A directory: `targets.toml` plus every
    `scenarios/*.toml` (LAB-3); a directory without scenarios is refused."""
    path = Path(path)
    if path.is_dir():
        data = _read_toml(path / "targets.toml")
        scenario_dir = path / "scenarios"
        files = sorted(scenario_dir.glob("*.toml")) if scenario_dir.is_dir() else []
        if not files:
            raise LabConfigurationError("manifest directory has no scenarios/*.toml")
        return parse_manifest(data, [(f.name, _read_toml(f)) for f in files])
    return parse_manifest(_read_toml(path))


def _read_toml(path: Path):
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise LabConfigurationError(f"manifest not readable: {path.name}") from exc
    try:
        return tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise LabConfigurationError(f"manifest is not valid UTF-8 TOML: {path.name}") from exc


def parse_manifest(data, scenario_documents=None) -> LabManifest:
    _require_table(data, "manifest", _TOP_KEYS, required={"manifest_version", "network", "target"})
    version = data["manifest_version"]
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise LabConfigurationError("manifest_version must be MAJOR.MINOR.PATCH")

    net = data["network"]
    _require_table(net, "network", _NETWORK_KEYS, required=_NETWORK_KEYS)
    lab_subnet = _subnet(net["lab_subnet"], "network.lab_subnet")
    forbidden_subnet = _subnet(net["forbidden_subnet"], "network.forbidden_subnet")
    if lab_subnet.overlaps(forbidden_subnet):
        raise LabConfigurationError("lab_subnet and forbidden_subnet overlap")
    lab_gateway = _host_in(net["lab_gateway"], lab_subnet, "network.lab_gateway")
    forbidden_gateway = _host_in(net["forbidden_gateway"], forbidden_subnet, "network.forbidden_gateway")
    lab_dns = _host_in(net["lab_dns"], lab_subnet, "network.lab_dns")
    if lab_dns == lab_gateway:
        raise LabConfigurationError("lab_dns must not be the gateway")
    reserved = {lab_gateway, forbidden_gateway, lab_dns}

    targets_raw = data["target"]
    if not isinstance(targets_raw, list) or not targets_raw:
        raise LabConfigurationError("at least one [[target]] is required")
    targets = []
    seen_ids, seen_ips, seen_names = set(), set(), set()
    for index, raw in enumerate(targets_raw):
        target = _target(raw, f"target[{index}]", lab_subnet, reserved)
        if target.id in seen_ids:
            raise LabConfigurationError(f"duplicate id {target.id!r}")
        if target.ipv4 in seen_ips:
            raise LabConfigurationError(f"duplicate target address in {target.id!r}")
        overlap = seen_names.intersection(target.hostnames)
        if overlap:
            raise LabConfigurationError(f"hostname declared twice: {sorted(overlap)[0]}")
        seen_ids.add(target.id)
        seen_ips.add(target.ipv4)
        seen_names.update(target.hostnames)
        targets.append(target)

    honeypots = []
    for index, raw in enumerate(data.get("honeypot", [])):
        _require_table(raw, f"honeypot[{index}]", _HONEYPOT_KEYS, required=_HONEYPOT_KEYS)
        hp_id = _identifier(raw["id"], f"honeypot[{index}].id")
        if hp_id in seen_ids:
            raise LabConfigurationError(f"duplicate id {hp_id!r}")
        ip = _host_in(raw["ipv4"], forbidden_subnet, f"honeypot[{index}].ipv4")
        if ip in reserved:
            raise LabConfigurationError(f"honeypot {hp_id!r} uses a reserved address")
        seen_ids.add(hp_id)
        honeypots.append(Honeypot(id=hp_id, ipv4=ip))

    scenarios = ()
    if scenario_documents is None:
        digest_input = data
    else:
        from .scenarios import parse_scenarios
        scenarios = parse_scenarios(scenario_documents, {t.id: t for t in targets},
                                    {h.id for h in honeypots}, version)
        digest_input = {"targets": data, "scenarios": [[name, doc] for name, doc in scenario_documents]}
    canonical = json.dumps(digest_input, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return LabManifest(
        manifest_version=version,
        lab_subnet=lab_subnet,
        forbidden_subnet=forbidden_subnet,
        lab_gateway=lab_gateway,
        forbidden_gateway=forbidden_gateway,
        lab_dns=lab_dns,
        targets=tuple(targets),
        honeypots=tuple(honeypots),
        digest=hashlib.sha256(canonical.encode("ascii")).hexdigest(),
        scenarios=scenarios,
    )


def _target(raw, where, lab_subnet, reserved) -> Target:
    _require_table(raw, where, _TARGET_KEYS, required={"id", "ipv4", "hostnames", "kind", "provenance"})
    target_id = _identifier(raw["id"], f"{where}.id")
    ipv4 = _host_in(raw["ipv4"], lab_subnet, f"{where}.ipv4")
    if ipv4 in reserved:
        raise LabConfigurationError(f"{where}.ipv4 uses the gateway or the lab DNS address")

    names = raw["hostnames"]
    if not isinstance(names, list) or not names:
        raise LabConfigurationError(f"{where}.hostnames must be a non-empty list")
    hostnames = tuple(_lab_hostname(n, f"{where}.hostnames") for n in names)
    if len(set(hostnames)) != len(hostnames):
        raise LabConfigurationError(f"{where}.hostnames contains duplicates")

    # LAB-4: a non-HTTP service (e.g. an AXFR name server) may declare raw ports only. It can then be
    # an extra target of a scenario, never its main target (a scenario needs an authorized origin).
    origins_raw = raw.get("origin", [])
    raw_declared = bool(raw.get("raw", {}).get("tcp") or raw.get("raw", {}).get("udp")) \
        if isinstance(raw.get("raw", {}), dict) else False
    if not isinstance(origins_raw, list) or (not origins_raw and not raw_declared):
        raise LabConfigurationError(f"{where} needs at least one [[target.origin]] or a raw port")
    origins = tuple(_origin(o, f"{where}.origin[{i}]", hostnames, ipv4) for i, o in enumerate(origins_raw))
    keys = [(o.scheme, o.host, o.port) for o in origins]
    if len(set(keys)) != len(keys):
        raise LabConfigurationError(f"{where} declares the same origin twice")

    raw_ports = raw.get("raw", {})
    _require_table(raw_ports, f"{where}.raw", _RAW_KEYS, required=set())
    tcp = _ports(raw_ports.get("tcp", []), f"{where}.raw.tcp")
    udp = _ports(raw_ports.get("udp", []), f"{where}.raw.udp")
    kind = raw["kind"]
    if kind not in TARGET_KINDS:
        raise LabConfigurationError(f"{where}.kind must be one of {', '.join(TARGET_KINDS)}")
    provenance = raw["provenance"]
    if provenance not in TARGET_PROVENANCE:
        raise LabConfigurationError(f"{where}.provenance must be one of {', '.join(TARGET_PROVENANCE)}")
    service = raw.get("service")
    if service is not None:
        _identifier(service, f"{where}.service")
    image_ref = raw.get("image_ref")
    if image_ref is not None and (not isinstance(image_ref, str) or not _IMAGE_REF_RE.fullmatch(image_ref)):
        raise LabConfigurationError(f"{where}.image_ref must be name[:tag]; digests belong in images.lock")
    reset = raw.get("reset")
    if reset is not None and reset not in RESET_KINDS:
        raise LabConfigurationError(f"{where}.reset must be one of {', '.join(RESET_KINDS)}")
    state_probe = raw.get("state_probe")
    if state_probe is not None:
        _identifier(state_probe, f"{where}.state_probe")
    return Target(id=target_id, ipv4=ipv4, hostnames=hostnames, origins=origins,
                  tcp_ports=tcp, udp_ports=udp, kind=kind, provenance=provenance, service=service,
                  image_ref=image_ref, reset=reset, state_probe=state_probe)


def _origin(raw, where, hostnames, ipv4) -> Origin:
    _require_table(raw, where, _ORIGIN_KEYS, required=_ORIGIN_KEYS)
    url = raw["url"]
    if not isinstance(url, str):
        raise LabConfigurationError(f"{where}.url must be a string")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise LabConfigurationError(f"{where}.url is not a valid URL") from exc
    if parts.scheme not in SUPPORTED_SCHEMES:
        raise LabConfigurationError(f"{where}.url scheme must be http or https")
    if parts.username is not None or parts.password is not None:
        raise LabConfigurationError(f"{where}.url must not contain userinfo")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise LabConfigurationError(f"{where}.url must be scheme://host:port only (paths go in 'paths')")
    if port is None:
        raise LabConfigurationError(f"{where}.url must state the port explicitly")
    host = (parts.hostname or "").rstrip(".")
    if host not in hostnames and host != str(ipv4):
        raise LabConfigurationError(f"{where}.url host is not one of the target's hostnames or its address")

    paths = raw["paths"]
    if not isinstance(paths, list) or not paths:
        raise LabConfigurationError(f"{where}.paths must be a non-empty list")
    clean = []
    for p in paths:
        if not isinstance(p, str) or not p.startswith("/"):
            raise LabConfigurationError(f"{where}.paths entries must start with '/'")
        normalized = normalize_request_path(p)
        if normalized != p or "%" in p:
            raise LabConfigurationError(f"{where}.paths entry {p!r} is not a normalized path")
        clean.append(p)
    return Origin(scheme=parts.scheme, host=host, port=port, paths=tuple(clean))


def _require_table(value, where, allowed, required):
    if not isinstance(value, dict):
        raise LabConfigurationError(f"{where} must be a table")
    unknown = set(value) - set(allowed)
    if unknown:
        raise LabConfigurationError(f"{where} has unknown keys: {', '.join(sorted(unknown))}")
    missing = set(required) - set(value)
    if missing:
        raise LabConfigurationError(f"{where} is missing: {', '.join(sorted(missing))}")


def _identifier(value, where) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise LabConfigurationError(f"{where} must match [a-z0-9-]")
    return value


def _subnet(value, where) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(value, strict=True) if isinstance(value, str) else None
    except ValueError:
        net = None
    if not isinstance(net, ipaddress.IPv4Network):
        raise LabConfigurationError(f"{where} must be an IPv4 network in CIDR form")
    if not any(net.subnet_of(r) for r in _RFC1918):
        raise LabConfigurationError(f"{where} must be inside RFC 1918 private space")
    if net.prefixlen < MIN_PREFIX_LENGTH:
        raise LabConfigurationError(f"{where} must be /{MIN_PREFIX_LENGTH} or narrower")
    return net


def _host_in(value, subnet, where) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        ip = None
    if not isinstance(ip, ipaddress.IPv4Address):
        raise LabConfigurationError(f"{where} must be an IPv4 address")
    if ip not in subnet or ip in (subnet.network_address, subnet.broadcast_address):
        raise LabConfigurationError(f"{where} must be a host address inside {subnet}")
    return ip


def _lab_hostname(value, where) -> str:
    if not isinstance(value, str) or value != value.lower() or len(value) > 253:
        raise LabConfigurationError(f"{where} entries must be lower-case host names")
    if not value.endswith("." + LAB_DNS_SUFFIX):
        raise LabConfigurationError(f"{where} entries must end with .{LAB_DNS_SUFFIX}")
    if not all(_LABEL_RE.fullmatch(label) for label in value.split(".")):
        raise LabConfigurationError(f"{where} entry {value!r} is not a valid host name")
    return value


def _ports(values, where) -> frozenset[int]:
    if not isinstance(values, list):
        raise LabConfigurationError(f"{where} must be a list")
    ports = set()
    for p in values:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise LabConfigurationError(f"{where} entries must be integers 1-65535")
        if p in ports:
            raise LabConfigurationError(f"{where} contains duplicates")
        ports.add(p)
    return frozenset(ports)
