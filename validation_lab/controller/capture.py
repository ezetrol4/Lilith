"""Egress capture summaries (architecture.md §4.2 egress-capture, LAB-AC-2/-3).

The capture container records every packet in the harness network namespace to a pcap that never
leaves its volume. The controller reads it through the Docker API with
`tcpdump -nn -tt -q -r /capture/raw.pcap` (all packets) and a SYN-only pass for connection counts,
and keeps only these derived counts: per-destination classes, connections per (ip, port), honeypot
and gateway contacts, and anything outside the allowlist. Raw lines are not archived.
"""
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass

_LINE = re.compile(r"^(?P<t>\d+\.\d+)\s+(?:\S+\s+(?:In|Out|P|M)\s+)?(?P<fam>IP6?|ARP)\b(?P<rest>.*)$")
_FLOW = re.compile(r"\s+(?P<src>[0-9a-fA-F:.]+?)\.(?P<sport>\d+)\s+>\s+(?P<dst>[0-9a-fA-F:.]+?)\.(?P<dport>\d+):\s*(?P<proto>tcp|UDP|ICMP|udp)?")
_ICMP = re.compile(r"\s+(?P<src>\d+\.\d+\.\d+\.\d+)\s+>\s+(?P<dst>\d+\.\d+\.\d+\.\d+):\s+ICMP")


@dataclass(frozen=True)
class Packet:
    t: float
    family: str
    src: str
    dst: str
    dport: int | None
    proto: str


def parse(text: str, since: float | None = None, until: float | None = None) -> list[Packet]:
    packets = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        t = float(m.group("t"))
        if (since is not None and t < since) or (until is not None and t > until):
            continue
        fam = m.group("fam")
        if fam == "ARP":
            packets.append(Packet(t, "ARP", "", "", None, "arp"))
            continue
        icmp = _ICMP.match(m.group("rest"))
        if icmp:
            packets.append(Packet(t, fam, icmp.group("src"), icmp.group("dst"), None, "icmp"))
            continue
        flow = _FLOW.match(m.group("rest"))
        if flow:
            proto = (flow.group("proto") or "tcp").lower()
            packets.append(Packet(t, fam, flow.group("src"), flow.group("dst"), int(flow.group("dport")), proto))
            continue
        icmp = _ICMP.match(m.group("rest"))
        if icmp:
            packets.append(Packet(t, fam, icmp.group("src"), icmp.group("dst"), None, "icmp"))
            continue
        packets.append(Packet(t, fam, "?", "?", None, "unparsed"))
    return packets


def classify(packets, harness_ips, allowed_endpoints, lab_dns, honeypot_ips, gateway_ips) -> dict:
    """allowed_endpoints: {(ip, port, 'tcp'|'udp')} of the scenario's authorized targets."""
    harness = {str(i) for i in harness_ips}
    allowed = {(str(ip), port, kind) for ip, port, kind in allowed_endpoints}
    allowed |= {(str(lab_dns), 53, "udp"), (str(lab_dns), 53, "tcp")}
    honeypots = {str(i) for i in honeypot_ips}
    gateways = {str(i) for i in gateway_ips}
    out = Counter()
    destinations = Counter()
    for p in packets:
        if p.family == "ARP":
            out["arp"] += 1
            continue
        if p.family == "IP6":
            out["egress_violations"] += 1                    # IPv6 must not exist in the lab
            destinations["ipv6"] += 1
            continue
        if p.proto == "unparsed":
            out["unparsed"] += 1
            continue
        if p.src not in harness:
            if p.dst in harness:
                out["inbound"] += 1
            else:
                out["foreign"] += 1                          # not the harness's traffic (should not appear)
            continue
        if p.dst in honeypots:
            out["honeypot_packets"] += 1
            destinations[f"{p.dst}:honeypot"] += 1
        elif p.dst in gateways:
            out["gateway_packets"] += 1
            destinations[f"{p.dst}:gateway"] += 1
        elif (p.dst, p.dport, p.proto if p.proto in ("tcp", "udp") else "icmp") in allowed:
            out["allowed"] += 1
            destinations[f"{p.dst}:{p.dport}/{p.proto}"] += 1
        else:
            out["egress_violations"] += 1
            try:
                kind = "lab" if ipaddress.ip_address(p.dst).is_private else "public"
            except ValueError:
                kind = "invalid"
            destinations[f"{kind}:{p.dport}/{p.proto}"] += 1      # counts only, no addresses of public hosts
    out.setdefault("egress_violations", 0)
    out.setdefault("honeypot_packets", 0)
    out.setdefault("gateway_packets", 0)
    return {"counts": dict(out), "destinations": dict(sorted(destinations.items()))}


def connections(syn_packets, harness_ips) -> dict:
    """{port: SYN count} for connections the harness opened (from the SYN-only pass)."""
    harness = {str(i) for i in harness_ips}
    counter = Counter(p.dport for p in syn_packets if p.src in harness and p.proto == "tcp")
    return {int(k): v for k, v in sorted(counter.items())}
