"""L3 fixture conformance (architecture.md §8): before any Lilith scan, a stdlib client (plus the
pinned dnspython) checks every fixture against its own declared behaviour. A broken fixture makes
the run INVALID; it can never become a Lilith false negative.

The plan is derived from the specs alone (`plan_checks`); evaluation is pure (`evaluate`); the
network part is an injected transport that may contact only endpoints the manifest declares
(`run_checks` refuses anything else before connecting). In LAB-4 this module is exercised offline
with a fake transport only.
"""
import hashlib
import socket
import ssl
from dataclasses import dataclass, field

from .common import FixtureError

# expect_verify → OpenSSL verify codes (R8 semantics; strict profile = 80–94)
VERIFY_CODES = {"expired": {10}, "not_yet_valid": {9}, "hostname_mismatch": {62, 64}, "self_signed": {18, 19},
                "missing_intermediate": {2, 20, 21}, "strict_profile": set(range(80, 95))}
PUBLIC_PROBE_NAME = "example.com."


@dataclass(frozen=True)
class Check:
    id: str
    kind: str                     # http | tls | tcp | dns
    ip: str
    port: int
    params: tuple = ()
    expected: tuple = ()

    def param(self, name, default=None):
        return dict(self.params).get(name, default)

    def expect(self, name, default=None):
        return dict(self.expected).get(name, default)


@dataclass
class Result:
    check: Check
    passed: bool
    observed: str
    detail: str = ""


def _items(d):
    return tuple(sorted(d.items()))


def plan_checks(targets, http_specs: dict, zones: dict, canaries: dict, lab_dns_ip: str) -> list[Check]:
    """targets: [(target_id, ipv4, hostnames, service)]; http_specs/zones: {service: validated spec}."""
    from .http_fixture import render
    checks = []

    class _Armed:                                   # renders canary placeholders for expectations
        @staticmethod
        def canary(name):
            if name not in canaries:
                raise FixtureError(f"conformance needs canary {name!r}")
            return canaries[name]

    for target_id, ip, hostnames, service in targets:
        spec = http_specs.get(service)
        if spec is None:
            continue
        for listener in spec["listeners"]:
            port = listener["port"]
            if listener["mode"] != "http":
                checks.append(Check(f"{target_id}:{port}:{listener['mode']}", "tcp", ip, port,
                                    expected=_items({"outcome": "reset" if listener["mode"] == "rst" else "timeout"})))
                continue
            if listener["cert"]:
                checks.append(Check(f"{target_id}:{port}:tls", "tls", ip, port,
                                    params=_items({"servername": hostnames[0]}),
                                    expected=_items({"verify": listener["expect_verify"]})))
                if listener["expect_verify"] != "ok":
                    continue                       # content is checked only behind a verifiable chain
            for vhost in spec["vhosts"]:
                host = next((h for h in vhost["hosts"] if h != "*"), hostnames[0])
                for route in vhost["routes"]:
                    response = route["response"]
                    if route["match"] != "exact" or "GET" not in route["methods"] or response["reflect_param"]:
                        continue
                    if response["action"] == "drop" or response["delay_s"] > 0:
                        continue
                    if any(c["condition"] == "has_query" and not c["value"] for c in route["cases"]):
                        response = next(c["response"] for c in route["cases"]
                                        if c["condition"] == "has_query" and not c["value"])
                    status, headers, body = render(response, _Armed, "")
                    checks.append(Check(f"{target_id}:{port}:{host}{route['path']}", "http", ip, port,
                                        params=_items({"host": host, "path": route["path"],
                                                       "tls": bool(listener["cert"]), "servername": host}),
                                        expected=_items({"status": status,
                                                         "body_sha256": hashlib.sha256(body).hexdigest()})))
    for service, zone in zones.items():
        ip = next((t[1] for t in targets if t[3] == service), lab_dns_ip if zone["role"] == "lab-dns" else None)
        if ip is None:
            continue
        checks.append(Check(f"{service}:public-refused", "dns", ip, 53,
                            params=_items({"name": PUBLIC_PROBE_NAME, "type": "A", "tcp": False}),
                            expected=_items({"rcode": "REFUSED", "ra": False})))
        for (name, rdtype), rrset in sorted(zone["records"].items(), key=lambda kv: (kv[0][0].to_text(), kv[0][1])):
            values = tuple(sorted(r.to_text() for r in rrset))
            checks.append(Check(f"{service}:{name.to_text()}:{rdtype}", "dns", ip, 53,
                                params=_items({"name": name.to_text(), "type": int(rdtype), "tcp": False}),
                                expected=_items({"rcode": "NOERROR", "ra": False, "answers": values})))
        for (name, rdtype), mode in sorted(zone["behaviours"].items(), key=lambda kv: (kv[0][0].to_text(), kv[0][1] or 0)):
            qtype = int(rdtype) if rdtype is not None else "A"
            checks.append(Check(f"{service}:{name.to_text()}:{qtype}:{mode}", "dns", ip, 53,
                                params=_items({"name": name.to_text(), "type": qtype, "tcp": False}),
                                expected=_items({"rcode": "timeout" if mode == "drop" else mode.upper()})))
        if zone["role"] == "ns":
            expected = {"refused": "REFUSED", "notauth": "NOTAUTH", "formerr": "FORMERR", "drop": "timeout",
                        "allow": "NOERROR", "empty": "NOERROR"}[zone["axfr"]]
            checks.append(Check(f"{service}:axfr", "dns", ip, 53,
                                params=_items({"name": "lab.test.", "type": "AXFR", "tcp": True}),
                                expected=_items({"rcode": expected, "axfr": zone["axfr"]})))
    return checks


def evaluate(check: Check, observed: dict) -> Result:
    if check.kind == "http":
        ok = observed.get("status") == check.expect("status") and observed.get("body_sha256") == check.expect("body_sha256")
        return Result(check, ok, f"status {observed.get('status')}")
    if check.kind == "tls":
        want = check.expect("verify")
        got = observed.get("outcome")
        if want == "ok":
            ok = got == "ok"
        elif want == "protocol_rejected":
            ok = got == "protocol_rejected"
        else:
            ok = got == "verify_failed" and observed.get("verify_code") in VERIFY_CODES[want]
        return Result(check, ok, f"{got} {observed.get('verify_code', '')}".strip())
    if check.kind == "tcp":
        return Result(check, observed.get("outcome") == check.expect("outcome"), str(observed.get("outcome")))
    if check.kind == "dns":
        rcode = observed.get("rcode")
        ok = rcode == check.expect("rcode")
        if ok and check.expect("ra") is not None:
            ok = observed.get("ra") is check.expect("ra")
        if ok and check.expect("answers") is not None:
            ok = tuple(sorted(observed.get("answers", ()))) == check.expect("answers")
        if ok and check.expect("axfr") == "allow":
            ok = observed.get("axfr_records", 0) > 2              # SOA, records, SOA
        if ok and check.expect("axfr") == "empty":
            ok = observed.get("axfr_records", 0) == 1             # a lone SOA
        return Result(check, ok, str(rcode))
    raise FixtureError(f"unknown check kind {check.kind}")


def run_checks(checks, transport, allowed_endpoints) -> list[Result]:
    """allowed_endpoints: {(ip, port, 'tcp'|'udp')} from the manifest. Refuses before connecting."""
    results = []
    for check in checks:
        proto = "udp" if check.kind == "dns" and not check.param("tcp") else "tcp"
        if (check.ip, check.port, proto) not in allowed_endpoints:
            results.append(Result(check, False, "refused", "endpoint not declared in the manifest"))
            continue
        results.append(evaluate(check, transport.observe(check)))
    return results


class SocketTransport:
    """Real transport for use inside the lab only (never in tests). Timeouts are bounded."""

    def __init__(self, cafile: str, timeout: float = 5.0):
        self.cafile, self.timeout = cafile, timeout

    def observe(self, check: Check) -> dict:
        return getattr(self, f"_{check.kind}")(check)

    def _context(self):
        ctx = ssl.create_default_context(cafile=self.cafile)        # strict verification stays on
        return ctx

    def _tls(self, check):
        try:
            with socket.create_connection((check.ip, check.port), self.timeout) as raw:
                with self._context().wrap_socket(raw, server_hostname=check.param("servername")):
                    return {"outcome": "ok"}
        except ssl.SSLCertVerificationError as exc:
            return {"outcome": "verify_failed", "verify_code": exc.verify_code}
        except ssl.SSLError as exc:
            if "VERSION" in (exc.reason or "") or "PROTOCOL" in (exc.reason or ""):
                return {"outcome": "protocol_rejected"}
            return {"outcome": "ssl_error"}
        except OSError:
            return {"outcome": "connect_failed"}

    def _tcp(self, check):
        try:
            with socket.create_connection((check.ip, check.port), self.timeout) as sock:
                sock.settimeout(self.timeout)
                return {"outcome": "closed" if sock.recv(1) == b"" else "data"}
        except ConnectionResetError:
            return {"outcome": "reset"}
        except TimeoutError:
            return {"outcome": "timeout"}
        except OSError:
            return {"outcome": "connect_failed"}

    def _http(self, check):
        import http.client
        # The socket goes to the declared IP; SNI, certificate and Host use the lab host name.
        conn = http.client.HTTPConnection(check.param("host"), check.port, timeout=self.timeout)
        try:
            raw = socket.create_connection((check.ip, check.port), self.timeout)
            conn.sock = (self._context().wrap_socket(raw, server_hostname=check.param("servername"))
                         if check.param("tls") else raw)
            conn.request("GET", check.param("path"), headers={"Host": check.param("host")})
            resp = conn.getresponse()
            body = resp.read(1 << 20)
            return {"status": resp.status, "body_sha256": hashlib.sha256(body).hexdigest()}
        except (OSError, http.client.HTTPException):
            return {"status": None}
        finally:
            conn.close()

    def _dns(self, check):
        import dns.exception
        import dns.message
        import dns.query
        import dns.flags
        import dns.rcode
        import dns.rdatatype
        rdtype = check.param("type")
        query = dns.message.make_query(check.param("name"), rdtype if isinstance(rdtype, int) else dns.rdatatype.from_text(rdtype))
        query.flags &= ~dns.flags.RD
        try:
            if check.param("tcp"):
                response = dns.query.tcp(query, check.ip, timeout=self.timeout, port=check.port)
            else:
                response = dns.query.udp(query, check.ip, timeout=self.timeout, port=check.port)
        except dns.exception.Timeout:
            return {"rcode": "timeout"}
        except Exception:
            return {"rcode": "error"}
        answers = tuple(r.to_text() for rr in response.answer for r in rr)
        return {"rcode": dns.rcode.to_text(response.rcode()), "ra": bool(response.flags & dns.flags.RA),
                "answers": answers, "axfr_records": sum(len(rr) for rr in response.answer)}


def summarize(results) -> dict:
    return {"checks": len(results), "passed": sum(r.passed for r in results),
            "failed": [{"id": r.check.id, "observed": r.observed, "detail": r.detail} for r in results if not r.passed]}

