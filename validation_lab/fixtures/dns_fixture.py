"""Lab DNS and NS fixtures (stdlib + the pinned dnspython; architecture.md §4.2, §5.4, T2).

    python -m validation_lab.fixtures.dns_fixture --zone <zone.toml> --state-dir <dir>

- Authoritative for `lab.test` only. Recursion is never offered (RA=0) and never performed:
  every name outside `lab.test` gets REFUSED and is logged (preflight probes `example.com`).
- Per-name behaviour from the zone file: records, NXDOMAIN, SERVFAIL, REFUSED, silent drop
  (timeout), and DNS rebinding sequences (answers rotate per query, TTL 0).
- AXFR (TCP) behaviour per server: refused, notauth, allow, empty, formerr, drop.
- Every query is logged (name, type, transport, rcode) through the chained fixture log.
- UDP answers never exceed the client's limit (512 bytes, or its EDNS payload clamped to
  512..UDP_PAYLOAD_MAX): an oversized answer is sent with TC set and empty answer/authority/
  additional sections, never cut mid-record, so the client retries over TCP.
"""
import argparse
import socket
import socketserver
import struct
import threading
import tomllib
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.rrset

from .common import FixtureError, FixtureState, write_ready

ZONE = dns.name.from_text("lab.test.")
RECORD_TYPES = ("A", "AAAA", "TXT", "NS", "CNAME", "MX")
BEHAVIOURS = ("nxdomain", "servfail", "refused", "drop")
AXFR_MODES = ("refused", "notauth", "allow", "empty", "formerr", "drop")
_ZONE_KEYS = {"server", "record", "behaviour", "rebind"}
UDP_PAYLOAD_MAX = 1232                      # DNS flag day 2020 value; larger EDNS offers are clamped
TCP_MESSAGE_MAX = 65535


def load_zone(path) -> dict:
    return validate_zone(tomllib.loads(Path(path).read_text(encoding="utf-8")), Path(path).name)


def _name(value, where):
    if not isinstance(value, str) or value != value.lower():
        raise FixtureError(f"{where}: names are lower-case strings")
    name = dns.name.from_text(value if value.endswith(".") else value + ".")
    if not name.is_subdomain(ZONE):
        raise FixtureError(f"{where}: {value} is outside lab.test")
    return name


def validate_zone(data, where="zone") -> dict:
    if set(data) - _ZONE_KEYS or "server" not in data:
        raise FixtureError(f"{where}: unknown keys or missing [server]")
    server = data["server"]
    if set(server) - {"name", "role", "axfr"} or server.get("role") not in ("lab-dns", "ns"):
        raise FixtureError(f"{where}.server: role must be lab-dns or ns")
    axfr = server.get("axfr", "refused")
    if axfr not in AXFR_MODES:
        raise FixtureError(f"{where}.server.axfr must be one of {AXFR_MODES}")
    records = {}
    for i, raw in enumerate(data.get("record", [])):
        w = f"{where}.record[{i}]"
        if set(raw) - {"name", "type", "value", "ttl"} or raw.get("type") not in RECORD_TYPES:
            raise FixtureError(f"{w}: name/type/value/ttl with type in {RECORD_TYPES}")
        name = _name(raw["name"], w)
        ttl = raw.get("ttl", 60)
        if not isinstance(ttl, int) or not 0 <= ttl <= 86400:
            raise FixtureError(f"{w}.ttl out of range")
        rrset = dns.rrset.from_text(name, ttl, "IN", raw["type"], raw["value"])   # validates the rdata
        key = (name, rrset.rdtype)
        if key in records:
            records[key].union_update(rrset)                 # one RRset per name and type
        else:
            records[key] = rrset
    behaviours = {}
    for i, raw in enumerate(data.get("behaviour", [])):
        w = f"{where}.behaviour[{i}]"
        if set(raw) - {"type"} != {"name", "mode"} or raw["mode"] not in BEHAVIOURS:
            raise FixtureError(f"{w}: name, mode in {BEHAVIOURS} and an optional type")
        rdtype = dns.rdatatype.from_text(raw["type"]) if "type" in raw else None
        behaviours[(_name(raw["name"], w), rdtype)] = raw["mode"]
    rebinds = {}
    for i, raw in enumerate(data.get("rebind", [])):
        w = f"{where}.rebind[{i}]"
        if set(raw) != {"name", "answers"} or not isinstance(raw["answers"], list) or len(raw["answers"]) < 2:
            raise FixtureError(f"{w}: name and at least two IPv4 answers")
        name = _name(raw["name"], w)
        rebinds[name] = [dns.rrset.from_text(name, 0, "IN", "A", a) for a in raw["answers"]]
    for name, rdtype in behaviours:
        if (rdtype is None and (any(n == name for n, _ in records) or name in rebinds)) or (name, rdtype) in records:
            raise FixtureError(f"{where}: {name} has both records and a behaviour for the same type")
    return {"name": server.get("name", where), "role": server["role"], "axfr": axfr, "records": records,
            "behaviours": behaviours, "rebinds": rebinds, "_rebind_counter": {}}


def answer(zone, wire: bytes, transport: str = "udp"):
    """Response wire bytes, or None for no response. Also returns the log record."""
    try:
        query = dns.message.from_wire(wire)
    except Exception:
        return None, {"proto": "dns", "transport": transport, "qname": "", "qtype": "", "rcode": "unparseable"}
    # A question RRset has no rdatas, so it is falsy: always test it with `is None`.
    question = query.question[0] if query.question else None
    response = dns.message.make_response(query)
    response.flags &= ~dns.flags.RA                              # never offers recursion
    record = {"proto": "dns", "transport": transport,
              "qname": question.name.to_text().lower()[:255] if question is not None else "",
              "qtype": dns.rdatatype.to_text(question.rdtype) if question is not None else ""}
    send, record = _answer(zone, query, question, response, transport, record)
    return (render(response, query, transport) if send else None), record


def _answer(zone, query, question, response, transport, record):
    """Fills in `response`; returns (send?, log record)."""
    if question is None or query.opcode() != dns.opcode.QUERY:
        response.set_rcode(dns.rcode.FORMERR)
        return True, {**record, "rcode": "FORMERR"}
    name = question.name.canonicalize()
    if not name.is_subdomain(ZONE):
        response.set_rcode(dns.rcode.REFUSED)
        return True, {**record, "rcode": "REFUSED"}
    response.flags |= dns.flags.AA
    if question.rdtype == dns.rdatatype.AXFR:
        return _axfr(zone, response, transport, record)
    mode = zone["behaviours"].get((name, question.rdtype)) or zone["behaviours"].get((name, None))
    if mode == "drop":
        return False, {**record, "rcode": "drop"}
    if mode:
        response.set_rcode({"nxdomain": dns.rcode.NXDOMAIN, "servfail": dns.rcode.SERVFAIL,
                            "refused": dns.rcode.REFUSED}[mode])
        return True, {**record, "rcode": mode.upper()}
    if name in zone["rebinds"] and question.rdtype == dns.rdatatype.A:
        counter = zone["_rebind_counter"]
        index = counter.get(name, 0)
        counter[name] = index + 1
        answers = zone["rebinds"][name]
        response.answer.append(answers[min(index, len(answers) - 1)])
        return True, {**record, "rcode": "NOERROR"}
    found = zone["records"].get((name, question.rdtype))
    if found:
        response.answer.append(found)
    elif not any(n == name for n, _ in zone["records"]) and name not in zone["rebinds"] \
            and not any(n == name for n, _ in zone["behaviours"]):
        response.set_rcode(dns.rcode.NXDOMAIN)
        return True, {**record, "rcode": "NXDOMAIN"}
    return True, {**record, "rcode": "NOERROR"}


def _axfr(zone, response, transport, record):
    mode = zone["axfr"]
    if transport != "tcp" or mode == "refused":
        response.set_rcode(dns.rcode.REFUSED)
        return True, {**record, "rcode": "REFUSED"}
    if mode == "drop":
        return False, {**record, "rcode": "drop"}
    if mode == "notauth":
        response.flags &= ~dns.flags.AA
        response.set_rcode(dns.rcode.NOTAUTH)
        return True, {**record, "rcode": "NOTAUTH"}
    if mode == "formerr":
        response.set_rcode(dns.rcode.FORMERR)
        return True, {**record, "rcode": "FORMERR"}
    soa = dns.rrset.from_text(ZONE, 60, "IN", "SOA", "ns1.lab.test. hostmaster.lab.test. 1 60 60 60 60")
    if mode == "empty":
        response.answer.append(soa)                         # a lone SOA: an incomplete transfer
        return True, {**record, "rcode": "NOERROR", "axfr": "empty"}
    response.answer.append(soa)
    for rrset in zone["records"].values():
        response.answer.append(rrset)
    response.answer.append(soa)
    return True, {**record, "rcode": "NOERROR", "axfr": "allow"}


def udp_limit(query) -> int:
    """The client's UDP size limit: 512 without EDNS, else its payload clamped to 512..UDP_PAYLOAD_MAX."""
    if query.edns < 0:
        return 512
    return max(512, min(int(query.payload), UDP_PAYLOAD_MAX))


def render(response, query, transport: str) -> bytes:
    """Wire bytes within the transport's limit. Over UDP an answer that does not fit is sent with
    TC set and empty answer/authority/additional sections (EDNS OPT kept), never cut mid-record."""
    if transport != "udp":
        return response.to_wire(max_size=TCP_MESSAGE_MAX)
    limit = udp_limit(query)
    try:
        return response.to_wire(max_size=limit)
    except dns.exception.TooBig:
        response.answer, response.authority, response.additional = [], [], []
        response.flags |= dns.flags.TC
        return response.to_wire(max_size=limit)


def serve(zone, state: FixtureState, bind="0.0.0.0", port=53):
    lock = threading.Lock()

    def handle(wire, transport):
        gate = state.admit()
        if gate != "served":
            state.log(proto="dns", transport=transport, gate=gate)
            return None
        with lock:
            out, record = answer(zone, wire, transport)
        state.log(**record, gate=gate)
        return out

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            out = handle(data, "udp")
            if out is not None:
                sock.sendto(out, self.client_address)             # answer() already fits UDP

    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            header = self.request.recv(2)
            if len(header) < 2:
                return
            (length,) = struct.unpack("!H", header)
            data = b""
            while len(data) < length:
                chunk = self.request.recv(length - len(data))
                if not chunk:
                    return
                data += chunk
            out = handle(data, "tcp")
            if out is not None:
                self.request.sendall(struct.pack("!H", len(out)) + out)

    udp = socketserver.ThreadingUDPServer((bind, port), UDP)
    tcp = socketserver.ThreadingTCPServer((bind, port), TCP)
    for server in (udp, tcp):
        server.daemon_threads = True
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (udp, tcp)]
    for t in threads:
        t.start()
    write_ready(state.dir, [("udp", port), ("tcp", port)])
    for t in threads:
        t.join()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dns_fixture")
    parser.add_argument("--zone", required=True)
    parser.add_argument("--state-dir", required=True)
    args = parser.parse_args(argv)
    serve(load_zone(args.zone), FixtureState(args.state_dir))


if __name__ == "__main__":
    socket.setdefaulttimeout(10)
    main()
