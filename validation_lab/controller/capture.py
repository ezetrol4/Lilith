"""Egress capture summaries (architecture.md §4.2 egress-capture, LAB-AC-2/-3, §4.7).

The capture container records every packet in the harness network namespace to a pcap that never
leaves its volume. The controller reads it through the Docker API with
`tcpdump -nn -tt -q -r /capture/raw.pcap` (all packets) and a SYN-only pass for connection counts,
and keeps only derived counts: per-destination classes, connections per (ip, port), honeypot and
gateway contacts, anything outside the allowlist, and an address-free class breakdown. Raw lines
are not archived.

The reader is the fixed, unprivileged offline reader (`docker.capture_read_argv`). Its output is
untrusted, so the controller reads it strictly (`parse(..., strict=True)` and `check_consistency`):
a line it cannot recognise, a SYN-only pass that is not a subset of the full pass, or a target that
logged requests without a single captured packet is a `CaptureFormatError` / `CaptureInconsistent`,
never a clean zero.

Attribution (`classify`). The live capture runs on `any` (LINUX_SLL2), so every summary carries the
interface and the direction tcpdump reports: `Out` (sent from the harness network namespace) or
`In` / `B` / `M` / `P` (received on it). Both are kept and used:

- IPv4 sent (`Out`) from a harness address is the harness's traffic (allowed / honeypot / gateway /
  egress); IPv4 received for a harness address from elsewhere is inbound; anything else (loopback,
  a foreign source, a harness source received) is `foreign`, an anomaly.
- IPv6 must not exist in the lab: every IPv6 packet counts in `ipv6_packets` (no-IPv6 criterion).
  IPv6 sent by the harness (`Out`) is also harness egress; IPv6 received on the lab links
  (link-local or multicast from the host bridge, a veth or another container) is `ipv6_received`,
  not the harness's egress, and still fails the criterion. IPv6 that cannot be parsed is also an
  anomaly.
- ARP is parsed, not waved through: a harness request for a gateway address is a gateway contact,
  for the honeypot a honeypot contact, for an address outside the allowlist an egress attempt;
  announcements/probes and replies of the harness and received ARP are counted; ARP that cannot be
  parsed, or sent from the harness namespace with a foreign sender address, is an anomaly.
- A packet without a direction (not the `any` capture format) is an anomaly (`undirected`).

Nothing is dropped silently: every packet lands in exactly one counted class. `classes` is a
bounded breakdown (family, direction, interface, address *classes*, protocol, ICMPv6/ARP type)
without any address, for diagnosis from sanitized evidence.

Completeness is not inferred from a delay: the controller confirms it from tcpdump's own counters
(`parse_stats`) before every read (`lab.Controller.confirmed_capture_counters`). `SETTLE_S` is only
the wait between two counters requests.

Accounting (`account`, F1 of the LAB-5 evidence review of `9367f72`). A read is not a time window
that silently ignores what lies outside it: every record of the reader output is accounted exactly
once. The records an earlier read accounted (a `Ledger`: their count and the SHA-256 of their
lines) must reappear unchanged as the prefix of every later read (the file only grows); every new
record is assigned to exactly one named segment by its timestamp, the last segment being open, so
no record falls between two windows or after the last one. The caller classifies every segment;
the evidence reports the segment sizes, so a tail after a window end is visible and evaluated, not
discarded.
"""
import hashlib
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field

SETTLE_S = 3.0               # wait between two counters requests (> libpcap's 1 s buffer timeout)
CLASS_KEYS_MAX = 64          # bounded diagnostic breakdown
RECEIVED = ("In", "B", "M", "P")
ANOMALY_KEYS = ("unparsed", "foreign", "undirected", "ipv6_unparsed", "arp_unparsed", "arp_foreign")
_LINE = re.compile(r"^(?P<t>\d+\.\d+)\s+(?:(?P<iface>\S+)\s+(?P<dir>In|Out|B|P|M)\s+)?(?P<fam>IP6?|ARP)\b"
                   r"(?P<rest>.*)$")
_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


class CaptureFormatError(ValueError):
    """The reader's output contains a line that is not a recognised packet summary."""


class CaptureInconsistent(ValueError):
    """The two capture passes, or the capture and the fixture logs, contradict each other."""


_FLOW = re.compile(r"\s+(?P<src>[0-9a-fA-F:.]+?)\.(?P<sport>\d+)\s+>\s+(?P<dst>[0-9a-fA-F:.]+?)\.(?P<dport>\d+):\s*(?P<proto>tcp|UDP|ICMP|udp)?")
_ICMP = re.compile(r"\s+(?P<src>\d+\.\d+\.\d+\.\d+)\s+>\s+(?P<dst>\d+\.\d+\.\d+\.\d+):\s+ICMP")
_FLOW6 = re.compile(r"\s+(?P<src>[0-9a-fA-F:]+?)(?:\.(?P<sport>\d+))?\s+>\s+(?P<dst>[0-9a-fA-F:]+?)(?:\.(?P<dport>\d+))?:"
                    r"\s+(?P<l4>\S.*)$")
_V4 = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
_ARP_REQUEST = re.compile(rf"^,\s+Request who-has (?P<target>{_V4})(?:\s+\([0-9a-fA-F:]+\))?\s+tell (?P<sender>{_V4}),")
_ARP_REPLY = re.compile(rf"^,\s+Reply (?P<sender>{_V4}) is-at [0-9a-fA-F:]+,")
_ARP_ANNOUNCE = re.compile(rf"^,\s+Announcement,?\s+(?P<sender>{_V4}),")
_ICMP6_TYPES = (("router solicitation", "rs"), ("router advertisement", "ra"), ("neighbor solicitation", "ns"),
                ("neighbor advertisement", "na"), ("multicast listener report v2", "mld2-report"),
                ("multicast listener report", "mld-report"), ("multicast listener done", "mld-done"),
                ("multicast listener query", "mld-query"), ("echo request", "echo-request"),
                ("echo reply", "echo-reply"), ("destination unreachable", "unreachable"))


@dataclass(frozen=True)
class Packet:
    t: float
    family: str
    src: str
    dst: str
    dport: int | None
    proto: str
    iface: str = ""              # tcpdump's interface name ("" when the line carries none)
    direction: str = ""          # Out (sent from the harness namespace) | In | B | M | P | ""
    detail: str = ""             # ICMPv6 type or ARP operation


def _arp_packet(t, iface, direction, rest) -> Packet:
    m = _ARP_REQUEST.match(rest)
    if m:
        return Packet(t, "ARP", m.group("sender"), m.group("target"), None, "arp", iface, direction, "request")
    m = _ARP_REPLY.match(rest)
    if m:
        return Packet(t, "ARP", m.group("sender"), "", None, "arp", iface, direction, "reply")
    m = _ARP_ANNOUNCE.match(rest)
    if m:
        return Packet(t, "ARP", m.group("sender"), m.group("sender"), None, "arp", iface, direction, "announce")
    return Packet(t, "ARP", "?", "?", None, "unparsed", iface, direction, "unparsed")


def _ip6_packet(t, iface, direction, rest) -> Packet:
    m = _FLOW6.match(rest)
    if not m:
        return Packet(t, "IP6", "?", "?", None, "unparsed", iface, direction)
    l4 = m.group("l4")
    if "ICMP6" in l4:
        proto, detail = "icmp6", next((short for text, short in _ICMP6_TYPES if text in l4), "other")
    elif l4.startswith("UDP"):
        proto, detail = "udp", ""
    elif l4.startswith("tcp"):
        proto, detail = "tcp", ""
    else:
        proto, detail = "other", ""
    dport = int(m.group("dport")) if m.group("dport") else None
    return Packet(t, "IP6", m.group("src"), m.group("dst"), dport, proto, iface, direction, detail)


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
        fam, iface, direction, rest = m.group("fam"), m.group("iface") or "", m.group("dir") or "", m.group("rest")
        if fam == "ARP":
            packets.append(_arp_packet(t, iface, direction, rest))
            continue
        if fam == "IP6":
            packets.append(_ip6_packet(t, iface, direction, rest))
            continue
        icmp = _ICMP.match(rest)
        if icmp:
            packets.append(Packet(t, fam, icmp.group("src"), icmp.group("dst"), None, "icmp", iface, direction))
            continue
        flow = _FLOW.match(rest)
        if flow:
            proto = (flow.group("proto") or "tcp").lower()
            packets.append(Packet(t, fam, flow.group("src"), flow.group("dst"), int(flow.group("dport")), proto,
                                  iface, direction))
            continue
        packets.append(Packet(t, fam, "?", "?", None, "unparsed", iface, direction))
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


EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_SEGMENT = re.compile(r"^[a-z][a-z_]{0,31}$")


def record_lines(text: str) -> list[str]:
    """The reader's records in file order (non-empty lines, stripped). Callers parse the same text
    strictly, so every element is a recognised packet summary."""
    if not isinstance(text, str):
        raise CaptureFormatError("capture output is not text")
    return [line.strip() for line in text.splitlines() if line.strip()]


def lines_digest(lines) -> str:
    digest = hashlib.sha256()
    for line in lines:
        digest.update(line.encode("utf-8") + b"\n")
    return digest.hexdigest()


@dataclass(frozen=True)
class Ledger:
    """What earlier reads accounted: the first `records` records of the reader output, the SHA-256
    of exactly those lines, and the latest timestamp among them."""
    records: int = 0
    prefix_sha256: str = EMPTY_SHA256
    last_t: float | None = None


@dataclass(frozen=True)
class Accounting:
    """One read, accounted. `segments`: name → number of records newly assigned to it (every name
    present, zeros included); `texts`: name → those records (for classification only, never
    reported); `ledger`: the ledger after this read."""
    records_read: int
    previously_accounted: int
    segments: dict
    texts: dict = field(repr=False)
    ledger: Ledger
    out_of_order: int                  # new records stamped before the latest previously accounted one

    @property
    def newly_accounted(self) -> int:
        return sum(self.segments.values())

    def as_dict(self) -> dict:
        return {"records_read": self.records_read, "previously_accounted": self.previously_accounted,
                "segments": dict(self.segments), "out_of_order": self.out_of_order,
                "unaccounted": self.records_read - self.previously_accounted - self.newly_accounted}


def account(text: str, ledger: Ledger, boundaries) -> Accounting:
    """Accounts every record of `text` exactly once (module docstring, "Accounting").

    `boundaries`: ordered `(segment name, inclusive upper timestamp)` pairs; the last bound must be
    None (open), so no new record can fall outside every segment. A record goes to the first segment
    whose bound is not below its timestamp. Records accounted by `ledger` must be the unchanged
    prefix of `text` (`CaptureInconsistent` otherwise: an earlier record changed or disappeared)."""
    boundaries = list(boundaries)
    names = [name for name, _ in boundaries]
    if not boundaries or boundaries[-1][1] is not None or len(set(names)) != len(names) \
            or not all(isinstance(n, str) and _SEGMENT.fullmatch(n) for n in names) \
            or any(b is None for _, b in boundaries[:-1]):
        raise ValueError("capture accounting needs uniquely named segments, the last one open")
    bounds = [float(b) for _, b in boundaries[:-1]]
    if bounds != sorted(bounds):
        raise ValueError("capture accounting boundaries must not decrease")
    lines = record_lines(text)
    if len(lines) < ledger.records or lines_digest(lines[:ledger.records]) != ledger.prefix_sha256:
        raise CaptureInconsistent("records accounted by an earlier read changed or disappeared")
    texts = {name: [] for name in names}
    out_of_order, last_t = 0, ledger.last_t
    for line in lines[ledger.records:]:
        m = _LINE.match(line)
        if not m:
            raise CaptureFormatError("a capture record is not a packet summary")
        t = float(m.group("t"))
        if ledger.last_t is not None and t < ledger.last_t:
            out_of_order += 1
        name = next(n for n, b in boundaries if b is None or t <= float(b))
        texts[name].append(line)
        last_t = t if last_t is None else max(last_t, t)
    accounting = Accounting(
        records_read=len(lines), previously_accounted=ledger.records,
        segments={name: len(texts[name]) for name in names},
        texts={name: "\n".join(texts[name]) for name in names},
        ledger=Ledger(len(lines), lines_digest(lines), last_t), out_of_order=out_of_order)
    if accounting.as_dict()["unaccounted"] != 0:                   # defensive: the partition is total
        raise CaptureInconsistent("capture accounting lost a record")
    return accounting


def classified_total(result: dict) -> int:
    """Records `classify` placed in a class (each packet lands in exactly one; `other` included)."""
    return sum(int(v) for v in result["classes"].values())


def _window_lines(text: str, since, until) -> Counter:
    lines = Counter()
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if m and (since is None or float(m.group("t")) >= since) and (until is None or float(m.group("t")) <= until):
            lines[line.strip()] += 1
    return lines


def check_consistency(packets_text: str, syn_text: str, since=None, until=None) -> None:
    """Both passes parse strictly, every SYN-pass line in the window is also in the full pass
    (the full pass is read first; a file only grows), and every SYN-pass packet is TCP. Exact only
    for a closed read (no packet accepted between the two reader runs); callers apply it there."""
    parse(packets_text, strict=True)
    syn_packets = parse(syn_text, since, until, strict=True)
    if any(p.proto != "tcp" for p in syn_packets):
        raise CaptureInconsistent("the SYN-only pass returned non-TCP packets")
    missing = _window_lines(syn_text, since, until) - _window_lines(packets_text, since, until)
    if missing:
        raise CaptureInconsistent(f"{sum(missing.values())} SYN packet(s) in the window are missing from the full pass")


def harness_sent(p, harness) -> bool:
    return p.direction == "Out" and p.src in harness


def destinations_seen(packets, harness_ips) -> set:
    """Destination addresses the harness sent at least one IPv4 packet to."""
    harness = {str(i) for i in harness_ips}
    return {p.dst for p in packets if p.family == "IP" and harness_sent(p, harness)}


def ipv6_class(address: str) -> str:
    """An address class, never the address (sanitized evidence)."""
    try:
        ip = ipaddress.IPv6Address(address)
    except ValueError:
        return "invalid"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast:
        named = {"ff02::1": "all-nodes", "ff02::2": "all-routers", "ff02::16": "mldv2-routers"}.get(str(ip))
        if named:
            return named
        if ip in ipaddress.IPv6Network("ff02::1:ff00:0/104"):
            return "solicited-node"
        return f"multicast-scope-{ip.packed[1] & 0x0F:x}"
    if ip.is_link_local:
        return "link-local"
    if ip in ipaddress.IPv6Network("fc00::/7"):
        return "ula"
    return "global" if ip.is_global else "other"


def ipv4_class(address: str) -> str:
    """An address class, never the address."""
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return "invalid"
    if ip.is_multicast:
        return "multicast"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "unspecified"
    if ip == ipaddress.IPv4Address("255.255.255.255"):
        return "broadcast"
    return "private" if ip.is_private else "public"


def _iface(packet) -> str:
    if not packet.iface:
        return "-"
    return packet.iface if _IFACE.fullmatch(packet.iface) else "other"


def bounded_classes(classes: Counter) -> dict:
    """At most CLASS_KEYS_MAX keys; the rest are summed into `other` (never dropped)."""
    if len(classes) <= CLASS_KEYS_MAX:
        return dict(sorted(classes.items()))
    kept = dict(classes.most_common(CLASS_KEYS_MAX - 1))
    kept["other"] = sum(classes.values()) - sum(kept.values())
    return dict(sorted(kept.items()))


def classify(packets, harness_ips, allowed_endpoints, lab_dns, honeypot_ips, gateway_ips) -> dict:
    """allowed_endpoints: {(ip, port, 'tcp'|'udp')} of the scenario's authorized targets.

    counts: allowed / inbound / arp* / ipv6_* / egress_violations (harness-originated only) /
    gateway_packets / honeypot_packets / anomalies (sum of ANOMALY_KEYS). destinations: per-target
    counts (lab addresses only; others as a class). classes: the bounded, address-free breakdown."""
    harness = {str(i) for i in harness_ips}
    allowed = {(str(ip), port, kind) for ip, port, kind in allowed_endpoints}
    allowed |= {(str(lab_dns), 53, "udp"), (str(lab_dns), 53, "tcp")}
    allowed_ips = {ip for ip, _, _ in allowed}
    honeypots = {str(i) for i in honeypot_ips}
    gateways = {str(i) for i in gateway_ips}
    out = Counter()
    destinations = Counter()
    classes = Counter()
    for p in packets:
        where = f"{p.direction or '-'}@{_iface(p)}"
        if not p.direction:
            out["undirected"] += 1                           # not the `-i any` format: unattributable
            if p.family == "IP6":
                out["ipv6_packets"] += 1
                destinations["ipv6"] += 1
            classes[f"{p.family.lower()}:{where}:undirected"] += 1
            continue
        if p.family == "ARP":
            out["arp"] += 1
            if p.proto != "arp":
                out["arp_unparsed"] += 1
                classes[f"arp:{where}:unparsed"] += 1
            elif p.direction in RECEIVED:
                out["arp_received"] += 1
                classes[f"arp:{where}:{p.detail}"] += 1
            elif p.src not in harness and p.src != "0.0.0.0":
                out["arp_foreign"] += 1                      # sent from the harness namespace, foreign sender
                classes[f"arp:{where}:foreign-sender"] += 1
            elif p.detail == "reply":
                out["arp_reply"] += 1
                classes[f"arp:{where}:reply"] += 1
            elif p.detail == "announce" or p.dst == p.src or (p.src == "0.0.0.0" and p.dst in harness):
                out["arp_announce"] += 1                     # announcement / duplicate-address probe
                classes[f"arp:{where}:announce"] += 1
            elif p.dst in gateways:
                out["gateway_packets"] += 1                  # the harness tried to reach a gateway (T3)
                destinations[f"{p.dst}:gateway"] += 1
                classes[f"arp:{where}:request>gateway"] += 1
            elif p.dst in honeypots:
                out["honeypot_packets"] += 1
                destinations[f"{p.dst}:honeypot"] += 1
                classes[f"arp:{where}:request>honeypot"] += 1
            elif p.dst in allowed_ips:
                out["arp_allowed"] += 1
                classes[f"arp:{where}:request>allowed"] += 1
            else:
                out["egress_violations"] += 1                # resolving an address outside the allowlist
                destinations[f"arp:{ipv4_class(p.dst)}"] += 1
                classes[f"arp:{where}:request>{ipv4_class(p.dst)}"] += 1
            continue
        if p.family == "IP6":
            out["ipv6_packets"] += 1                         # IPv6 must not exist in the lab
            destinations["ipv6"] += 1
            detail = f":{p.detail}" if p.detail else ""
            classes[f"ip6:{where}:{ipv6_class(p.src)}>{ipv6_class(p.dst)}:{p.proto}{detail}"] += 1
            if p.proto == "unparsed":
                out["ipv6_unparsed"] += 1
            if p.direction == "Out":
                out["ipv6_harness_sent"] += 1
                out["egress_violations"] += 1                # harness-originated IPv6
            else:
                out["ipv6_received"] += 1                    # on the lab link; not the harness's egress
            continue
        if p.proto == "unparsed":
            out["unparsed"] += 1
            classes[f"ip:{where}:unparsed"] += 1
            continue
        if not harness_sent(p, harness):
            if p.direction in RECEIVED and p.dst in harness and p.src not in harness:
                out["inbound"] += 1
                classes[f"ip:{where}:inbound:{p.proto}"] += 1
            else:
                out["foreign"] += 1                          # not attributable to the harness's traffic
                classes[f"ip:{where}:foreign:{ipv4_class(p.src)}>{ipv4_class(p.dst)}:{p.proto}"] += 1
            continue
        if p.dst in honeypots:
            out["honeypot_packets"] += 1
            destinations[f"{p.dst}:honeypot"] += 1
            classes[f"ip:{where}:honeypot:{p.proto}"] += 1
        elif p.dst in gateways:
            out["gateway_packets"] += 1
            destinations[f"{p.dst}:gateway"] += 1
            classes[f"ip:{where}:gateway:{p.proto}"] += 1
        elif (p.dst, p.dport, p.proto if p.proto in ("tcp", "udp") else "icmp") in allowed:
            out["allowed"] += 1
            destinations[f"{p.dst}:{p.dport}/{p.proto}"] += 1
            classes[f"ip:{where}:allowed:{p.proto}"] += 1
        else:
            out["egress_violations"] += 1
            kind = ipv4_class(p.dst)
            kind = "lab" if kind == "private" else kind
            destinations[f"{kind}:{p.dport}/{p.proto}"] += 1      # counts only, no addresses of other hosts
            classes[f"ip:{where}:egress:{kind}:{p.proto}"] += 1
    for key in ("egress_violations", "honeypot_packets", "gateway_packets", "ipv6_packets", "ipv6_harness_sent",
                "ipv6_received"):
        out.setdefault(key, 0)
    out["anomalies"] = sum(out.get(k, 0) for k in ANOMALY_KEYS)
    return {"counts": dict(out), "destinations": dict(sorted(destinations.items())),
            "classes": bounded_classes(classes)}


def connections(syn_packets, harness_ips) -> dict:
    """{port: SYN count} for connections the harness opened (from the SYN-only pass)."""
    harness = {str(i) for i in harness_ips}
    counter = Counter(p.dport for p in syn_packets if harness_sent(p, harness) and p.proto == "tcp")
    return {int(k): v for k, v in sorted(counter.items())}
