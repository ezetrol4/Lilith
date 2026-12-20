"""Declarative HTTP / TLS fixture (stdlib only).

    python -m validation_lab.fixtures.http_fixture --spec <spec.toml> --state-dir <dir> [--certs <dir>]

Every response comes from the spec. A request selects a declared route by host, method and path,
and optionally a declared case by a literal substring of the query or body. The only request data
that can reach a response body is `reflect_param` (one query parameter, length-capped, inserted
verbatim): that is how a reflection fixture is built, and it is still never executed or parsed.
"""
import argparse
import hashlib
import socket
import socketserver
import ssl
import struct
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .common import FixtureError, FixtureState, write_ready

PAGES_DIR = Path(__file__).resolve().parent / "pages"
MAX_BODY = 1 << 20
MAX_DELAY_S = 30.0
MAX_REFLECT = 256
LISTENER_MODES = ("http", "rst", "silent")
TLS_VERSIONS = {"TLSv1": ssl.TLSVersion.TLSv1, "TLSv1_1": ssl.TLSVersion.TLSv1_1,
                "TLSv1_2": ssl.TLSVersion.TLSv1_2, "TLSv1_3": ssl.TLSVersion.TLSv1_3}
EXPECT_VERIFY = ("ok", "expired", "not_yet_valid", "hostname_mismatch", "self_signed",
                 "missing_intermediate", "strict_profile", "protocol_rejected", "none")
_SPEC_KEYS = {"fixture", "listener", "vhost"}
_LISTENER_KEYS = {"port", "mode", "cert", "send_chain", "min_version", "max_version", "ciphers", "expect_verify"}
_VHOST_KEYS = {"hosts", "route"}
_ROUTE_KEYS = {"match", "path", "methods", "response", "case", "record_submission"}
_CASE_KEYS = {"query_contains", "body_contains", "has_query", "has_body", "response"}
_RESPONSE_KEYS = {"status", "headers", "body", "body_file", "delay_s", "action", "reflect_param"}
_ACTIONS = ("respond", "drop")
_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}


def _keys(table, where, allowed, required=()):
    if not isinstance(table, dict):
        raise FixtureError(f"{where} must be a table")
    unknown = set(table) - set(allowed)
    missing = set(required) - set(table)
    if unknown or missing:
        raise FixtureError(f"{where}: unknown {sorted(unknown)} / missing {sorted(missing)}")


def _response(raw, where):
    _keys(raw, where, _RESPONSE_KEYS)
    action = raw.get("action", "respond")
    if action not in _ACTIONS:
        raise FixtureError(f"{where}.action must be one of {_ACTIONS}")
    status = raw.get("status", 200)
    if action == "respond" and (not isinstance(status, int) or not 100 <= status <= 599):
        raise FixtureError(f"{where}.status must be an HTTP status")
    headers = raw.get("headers", {})
    if not isinstance(headers, dict) or not all(isinstance(k, str) and isinstance(v, str) and "\n" not in v + k
                                                for k, v in headers.items()):
        raise FixtureError(f"{where}.headers must map names to single-line strings")
    if "body" in raw and "body_file" in raw:
        raise FixtureError(f"{where}: body and body_file are exclusive")
    body = raw.get("body", "")
    if "body_file" in raw:
        name = raw["body_file"]
        if not isinstance(name, str) or "/" in name or "\\" in name or name.startswith("."):
            raise FixtureError(f"{where}.body_file must be a plain file name under fixtures/pages")
        body = (PAGES_DIR / name).read_text(encoding="utf-8")
    delay = raw.get("delay_s", 0)
    if not isinstance(delay, (int, float)) or isinstance(delay, bool) or not 0 <= delay <= MAX_DELAY_S:
        raise FixtureError(f"{where}.delay_s must be within 0..{MAX_DELAY_S}")
    reflect = raw.get("reflect_param")
    if reflect is not None and (not isinstance(reflect, str) or not reflect.isidentifier()):
        raise FixtureError(f"{where}.reflect_param must be a parameter name")
    if ("{{reflect}}" in body) != (reflect is not None):
        raise FixtureError(f"{where}: {{{{reflect}}}} and reflect_param go together")
    return {"status": status, "headers": dict(headers), "body": body, "delay_s": float(delay),
            "action": action, "reflect_param": reflect}


def load_spec(path) -> dict:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    return validate_spec(data, Path(path).name)


def validate_spec(data, name="spec") -> dict:
    _keys(data, name, _SPEC_KEYS, required={"fixture", "listener", "vhost"})
    _keys(data["fixture"], f"{name}.fixture", {"name", "kind"}, required={"name", "kind"})
    if data["fixture"]["kind"] != "http":
        raise FixtureError(f"{name}: fixture.kind must be 'http'")
    listeners, ports = [], set()
    for i, raw in enumerate(data["listener"]):
        w = f"{name}.listener[{i}]"
        _keys(raw, w, _LISTENER_KEYS, required={"port"})
        port = raw["port"]
        if not isinstance(port, int) or not 1 <= port <= 65535 or port in ports:
            raise FixtureError(f"{w}.port must be a unique TCP port")
        ports.add(port)
        mode = raw.get("mode", "http")
        if mode not in LISTENER_MODES:
            raise FixtureError(f"{w}.mode must be one of {LISTENER_MODES}")
        for key in ("min_version", "max_version"):
            if key in raw and raw[key] not in TLS_VERSIONS:
                raise FixtureError(f"{w}.{key} must be one of {sorted(TLS_VERSIONS)}")
        if ("cert" in raw) != ("expect_verify" in raw):
            raise FixtureError(f"{w}: a TLS listener declares cert and expect_verify together")
        if raw.get("expect_verify", "none") not in EXPECT_VERIFY:
            raise FixtureError(f"{w}.expect_verify must be one of {EXPECT_VERIFY}")
        if "cert" in raw and (not isinstance(raw["cert"], str) or not raw["cert"].replace("-", "").isalnum()):
            raise FixtureError(f"{w}.cert must be a certgen leaf name")
        listeners.append({"port": port, "mode": mode, "cert": raw.get("cert"), "send_chain": raw.get("send_chain", True),
                          "min_version": raw.get("min_version"), "max_version": raw.get("max_version"),
                          "ciphers": raw.get("ciphers"), "expect_verify": raw.get("expect_verify", "none")})
    vhosts = []
    for i, raw in enumerate(data["vhost"]):
        w = f"{name}.vhost[{i}]"
        _keys(raw, w, _VHOST_KEYS, required={"hosts", "route"})
        hosts = raw["hosts"]
        if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h == h.lower() for h in hosts):
            raise FixtureError(f"{w}.hosts must be lower-case host names or '*'")
        routes = []
        for j, route in enumerate(raw["route"]):
            rw = f"{w}.route[{j}]"
            _keys(route, rw, _ROUTE_KEYS, required={"match", "response"})
            match = route["match"]
            if match not in ("exact", "prefix", "any"):
                raise FixtureError(f"{rw}.match must be exact / prefix / any")
            path = route.get("path")
            if (match == "any") != (path is None) or (path is not None and not path.startswith("/")):
                raise FixtureError(f"{rw}.path is required (starting with '/') unless match = 'any'")
            methods = route.get("methods", ["GET", "HEAD"])
            if not isinstance(methods, list) or not set(methods) <= _METHODS or not methods:
                raise FixtureError(f"{rw}.methods must be HTTP methods")
            cases = []
            for k, case in enumerate(route.get("case", [])):
                cw = f"{rw}.case[{k}]"
                _keys(case, cw, _CASE_KEYS, required={"response"})
                conditions = set(case) - {"response"}
                if len(conditions) != 1:
                    raise FixtureError(f"{cw} needs exactly one condition")
                cases.append({"condition": conditions.pop(), "value": case[next(iter(set(case) - {"response"}))],
                              "response": _response(case["response"], f"{cw}.response")})
            record = route.get("record_submission", False)
            if record and not set(methods) - {"GET", "HEAD", "OPTIONS", "TRACE"}:
                raise FixtureError(f"{rw}: record_submission only on state-changing methods")
            routes.append({"match": match, "path": path, "methods": set(methods), "cases": cases,
                           "response": _response(route["response"], f"{rw}.response"), "record_submission": bool(record)})
        vhosts.append({"hosts": hosts, "routes": routes})
    return {"name": data["fixture"]["name"], "listeners": listeners, "vhosts": vhosts}


def select(spec, method, host, path, query, body):
    """The declared (route, response) for a request, or (None, None) → 404 from the catch-all rule."""
    host = (host or "").split(":", 1)[0].lower()
    vhost = next((v for v in spec["vhosts"] if host in v["hosts"]), None) \
        or next((v for v in spec["vhosts"] if "*" in v["hosts"]), None)
    if vhost is None:
        return None, None
    for route in vhost["routes"]:
        if method not in route["methods"]:
            continue
        if route["match"] == "exact" and path != route["path"]:
            continue
        if route["match"] == "prefix" and not path.startswith(route["path"]):
            continue
        for case in route["cases"]:
            if _case_applies(case, query, body):
                return route, case["response"]
        return route, route["response"]
    return None, None


def _case_applies(case, query: str, body: bytes) -> bool:
    cond, value = case["condition"], case["value"]
    if cond == "has_query":
        return bool(query) is bool(value)
    if cond == "has_body":
        return bool(body) is bool(value)
    if cond == "query_contains":
        return isinstance(value, str) and value in query
    if cond == "body_contains":
        return isinstance(value, str) and value.encode("utf-8") in body
    return False


def render(response, state, query: str) -> tuple[int, dict, bytes]:
    def fill(text: str) -> str:
        while "{{canary:" in text:
            start = text.index("{{canary:")
            end = text.index("}}", start)
            text = text[:start] + state.canary(text[start + 9:end]) + text[end + 2:]
        return text

    body = fill(response["body"])
    if response["reflect_param"]:
        values = parse_qs(query, keep_blank_values=True).get(response["reflect_param"], [""])
        body = body.replace("{{reflect}}", values[0][:MAX_REFLECT])
    headers = {k: fill(v) for k, v in response["headers"].items()}
    return response["status"], headers, body.encode("utf-8")


def make_handler(spec, state: FixtureState, listener_port: int):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "lab-fixture"
        sys_version = ""

        def log_message(self, *args):          # the chained log is the only log
            pass

        def _handle(self):
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(length, MAX_BODY)) if length > 0 else b""
            record = {"proto": "http", "port": listener_port, "method": self.command,
                      "host": (self.headers.get("Host") or "")[:255], "path": parts.path[:2048],
                      "query_sha256": hashlib.sha256(parts.query.encode()).hexdigest() if parts.query else "",
                      "body_bytes": length, "body_sha256": hashlib.sha256(body).hexdigest() if body else ""}
            gate = state.admit()
            if gate != "served":
                state.log(**record, gate=gate, status=None)
                self.close_connection = True
                return
            route, response = select(spec, self.command, self.headers.get("Host"), parts.path, parts.query, body)
            if response is None:
                status, headers, payload = 404, {"Content-Type": "text/plain"}, b"not found"
            elif response["action"] == "drop":
                state.log(**record, gate=gate, status="drop")
                self.close_connection = True
                return
            else:
                if response["delay_s"]:
                    time.sleep(response["delay_s"])
                status, headers, payload = render(response, state, parts.query)
                if route["record_submission"] and self.command not in ("GET", "HEAD", "OPTIONS", "TRACE"):
                    state.record_submission(record["body_sha256"] or "empty")
            state.log(**record, gate=gate, status=status)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = _handle

    return Handler


def tls_context(listener, certs_dir) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    base = Path(certs_dir) / listener["cert"]
    chain = base.with_suffix(".fullchain.pem") if listener["send_chain"] else base.with_suffix(".crt.pem")
    ctx.load_cert_chain(chain, base.with_suffix(".key.pem"))
    if listener["min_version"]:
        ctx.minimum_version = TLS_VERSIONS[listener["min_version"]]
    if listener["max_version"]:
        ctx.maximum_version = TLS_VERSIONS[listener["max_version"]]
    if listener["ciphers"]:
        ctx.set_ciphers(listener["ciphers"])
    return ctx


class _RawListener(socketserver.ThreadingTCPServer):
    """`rst`: accept, then reset (SO_LINGER 0). `silent`: accept and never answer (bounded)."""
    daemon_threads = True
    allow_reuse_address = True


def _raw_handler(mode, state, port):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            state.log(proto="tcp", port=port, mode=mode, gate=state.admit())
            if mode == "rst":
                self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            else:
                self.request.settimeout(MAX_DELAY_S)
                try:
                    self.request.recv(1)
                except OSError:
                    pass
    return Handler


def serve(spec, state, certs_dir, bind="0.0.0.0"):
    servers = []
    for listener in spec["listeners"]:
        if listener["mode"] == "http":
            server = ThreadingHTTPServer((bind, listener["port"]), make_handler(spec, state, listener["port"]))
            server.daemon_threads = True
            if listener["cert"]:
                server.socket = tls_context(listener, certs_dir).wrap_socket(server.socket, server_side=True)
        else:
            server = _RawListener((bind, listener["port"]), _raw_handler(listener["mode"], state, listener["port"]))
        servers.append(server)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()
    write_ready(state.dir, expected_listeners(spec))       # every socket is bound and served
    for t in threads:
        t.join()


def expected_listeners(spec) -> list[tuple[str, int]]:
    return sorted(("tcp", listener["port"]) for listener in spec["listeners"])


def main(argv=None):
    parser = argparse.ArgumentParser(prog="http_fixture")
    parser.add_argument("--spec", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--certs", default="/certs")
    args = parser.parse_args(argv)
    serve(load_spec(args.spec), FixtureState(args.state_dir), args.certs)


if __name__ == "__main__":
    main()
