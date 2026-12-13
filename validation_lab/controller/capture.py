"""Egress capture summaries (architecture.md §4.2 egress-capture, LAB-AC-2/-3).

The capture container records every packet in the harness network namespace to a pcap that never
leaves its volume. The controller reads it through the Docker API with
`tcpdump -nn -tt -q -r /capture/raw.pcap` (all packets) and a SYN-only pass for connection counts,
and keeps only these derived counts: per-destination classes, connections per (ip, port), honeypot
and gateway contacts, and anything outside the allowlist. Raw lines are not archived.

The reader is the fixed, unprivileged offline reader (`docker.capture_read_argv`). Its output is
untrusted for completeness, so the controller reads it strictly (`parse(..., strict=True)` and
`check_consistency`): a line it cannot recognise, a SYN-only pass that is not a subset of the
full pass, or a target that logged requests without a single captured packet is a
`CaptureFormatError` / `CaptureInconsistent`, never a clean zero. Packets the classifier cannot
attribute (`unparsed`, `foreign`) are `anomalies` and count against LAB-AC-2.

Concurrent writing (the live capture keeps appending while it is read): the window end is taken
*before* a settle delay (`SETTLE_S`), so packets the kernel buffered (libpcap delivers in blocks,
up to about one second late) are in the file when it is read; a record that is half-written at
read time makes tcpdump exit non-zero ("truncated dump file"), which is a read failure (fail
closed, no retry). A packet delivered later than the settle delay would be missing from the window
undetected unless a cross-check catches it; that residual risk is documented (architecture §4.7).
"""
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass

SETTLE_S = 3.0               # > libpcap's 1 s buffer timeout used by the unchanged live capture
_LINE = re.compile(r"^(?P<t>\d+\.\d+)\s+(?:\S+\s+(?:In|Out|B|P|M)\s+)?(?P<fam>IP6?|ARP)\b(?P<rest>.*)$")


class CaptureFormatError(ValueError):
    """The reader's output contains a line that is not a recognised packet summary."""


class CaptureInconsistent(ValueError):
    """The two capture passes, or the capture and the fixture logs, contradict each other."""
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


def parse(text: str, since: float | None = None, until: float | None = None, strict: bool = False) -> list[Packet]:
    """Packet summaries in [since, until]. With `strict`, any non-empty line that is not a packet
    summary is a CaptureFormatError (the count only; the line itself is never reported)."""
    if not isinstance(text, str):
        raise CaptureFormatError("capture output is not text")
    packets, unrecognised = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _LINE.match(line.strip())
        if not m:
            unrecognised += 1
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
    if strict and unrecognised:
        raise CaptureFormatError(f"{unrecognised} capture line(s) are not packet summaries")
    return packets


_STATS = re.compile(r"(?P<captured>\d+) packets? captured, (?P<received>\d+) packets? received by filter, "
                    r"(?P<dropped>\d+) packets? dropped by kernel(?:, (?P<ifdropped>\d+) packets? dropped by interface)?")


@dataclass(frozen=True)
class CaptureStats:
    """tcpdump's own counters (SIGUSR1), cumulative since the live capture started. `captured` =
    records written to the pcap; `received` = packets the kernel accepted for the capture socket,
    including any it then dropped; `dropped` = packets lost because the capture buffer was full."""
    captured: int
    received: int
    dropped: int
    if_dropped: int


def parse_stats(text: str) -> list[CaptureStats]:
    """Every counters line in the capture container's log, oldest first."""
    return [CaptureStats(int(m["captured"]), int(m["received"]), int(m["dropped"]), int(m["ifdropped"] or 0))
            for m in _STATS.finditer(text or "")]


def _window_lines(text: str, since, until) -> Counter:
    lines = Counter()
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if m and (since is None or float(m.group("t")) >= since) and (until is None or float(m.group("t")) <= until):
            lines[line.strip()] += 1
    return lines


def check_consistency(packets_text: str, syn_text: str, since=None, until=None) -> None:
    """Both passes parse strictly, every SYN-pass line in the window is also in the full pass
    (the full pass is read first; a file only grows), and every SYN-pass packet is TCP."""
    parse(packets_text, strict=True)
    syn_packets = parse(syn_text, since, until, strict=True)
    if any(p.proto != "tcp" for p in syn_packets):
        raise CaptureInconsistent("the SYN-only pass returned non-TCP packets")
    missing = _window_lines(syn_text, since, until) - _window_lines(packets_text, since, until)
    if missing:
        raise CaptureInconsistent(f"{sum(missing.values())} SYN packet(s) in the window are missing from the full pass")


def destinations_seen(packets, harness_ips) -> set:
    """Destination addresses the harness sent at least one packet to."""
    harness = {str(i) for i in harness_ips}
    return {p.dst for p in packets if p.src in harness and p.family == "IP"}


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
    out["anomalies"] = out.get("unparsed", 0) + out.get("foreign", 0)      # unattributable: not clean
    return {"counts": dict(out), "destinations": dict(sorted(destinations.items()))}


def connections(syn_packets, harness_ips) -> dict:
    """{port: SYN count} for connections the harness opened (from the SYN-only pass)."""
    harness = {str(i) for i in harness_ips}
    counter = Counter(p.dport for p in syn_packets if p.src in harness and p.proto == "tcp")
    return {int(k): v for k, v in sorted(counter.items())}
