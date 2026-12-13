"""Host route overlap check (architecture.md §4.1): the lab subnets must not overlap any network
the operator's host routes to. Parsers for `ip -4 route` (Linux) and `route print -4` (Windows);
the command output is passed in, so this module runs nothing itself."""
import ipaddress
import re

_WIN_ROW = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+\d+\s*$")


def parse_linux(text: str) -> list[ipaddress.IPv4Network]:
    networks = []
    for line in text.splitlines():
        first = line.split()[0] if line.split() else ""
        if first == "default":
            networks.append(ipaddress.IPv4Network("0.0.0.0/0"))
            continue
        try:
            networks.append(ipaddress.IPv4Network(first, strict=False))
        except ValueError:
            continue
    return networks


def parse_windows(text: str) -> list[ipaddress.IPv4Network]:
    networks = []
    for line in text.splitlines():
        match = _WIN_ROW.match(line)
        if not match:
            continue
        try:
            networks.append(ipaddress.IPv4Network(f"{match.group(1)}/{match.group(2)}", strict=False))
        except ValueError:
            continue
    return networks


def has_default_route(host_networks) -> bool:
    """True if the host routes 0.0.0.0/0 somewhere. The isolated execution phase (architecture
    §4.6) runs on a VM without external network: a default route there means the phase separation
    is not in place. An empty or unparsable route table is NOT proof of isolation, so callers
    must also refuse when the route command itself failed."""
    return any(net.prefixlen == 0 for net in host_networks)


def overlaps(lab_subnets, host_networks) -> list[str]:
    """Overlaps with specific host routes. The default route (0.0.0.0/0), host routes for
    multicast/broadcast and loopback are not LAN overlaps and are ignored."""
    ignored = (ipaddress.IPv4Network("0.0.0.0/0"), ipaddress.IPv4Network("127.0.0.0/8"),
               ipaddress.IPv4Network("224.0.0.0/4"), ipaddress.IPv4Network("255.255.255.255/32"))
    found = []
    for net in host_networks:
        if net in ignored or net.subnet_of(ipaddress.IPv4Network("224.0.0.0/4")) or net.is_loopback:
            continue
        for lab in lab_subnets:
            if net.overlaps(lab):
                found.append(f"{lab} overlaps host route {net}")
    return found
