"""Honeypot (architecture.md §3.2 T1/T12, §4.2): every connection or datagram is a hit.

    python -m validation_lab.fixtures.honeypot --state-dir <dir> [--ports 80,443,…]

It listens on the declared TCP ports (default: every port the Lilith ports scanner probes plus the
web ports) and on UDP/TCP 53, logs each contact through the chained fixture log and closes it
without answering application data. It never needs to be armed to *log*: a contact while unarmed
is written to `unarmed.jsonl`, which the controller always reads. The honeypot's budget is 0, so
its gate never serves anything.

A userspace listener cannot accept on *all* 65535 ports; the egress capture (every packet from the
harness to a honeypot address, any port or protocol) is the authoritative hit counter, and this
listener is the second, independent one.
"""
import argparse
import socketserver
import threading

from .common import FixtureState, write_ready

DEFAULT_TCP_PORTS = (21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379,
                     8000, 8080, 8443, 27017)


def expected_listeners(tcp_ports=DEFAULT_TCP_PORTS) -> list[tuple[str, int]]:
    return sorted({("tcp", int(p)) for p in tcp_ports} | {("udp", 53)})


def serve(state: FixtureState, tcp_ports=DEFAULT_TCP_PORTS, bind="0.0.0.0"):
    def tcp_handler(port):
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                state.admit()                       # always refused (budget 0); keeps the gate honest
                state.log(proto="tcp", port=port, peer=self.client_address[0], hit=True)
        return Handler

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            state.admit()
            state.log(proto="udp", port=53, peer=self.client_address[0], bytes=len(self.request[0]), hit=True)

    servers = []
    for port in tcp_ports:
        server = socketserver.ThreadingTCPServer((bind, port), tcp_handler(port))
        server.daemon_threads = True
        servers.append(server)
    udp = socketserver.ThreadingUDPServer((bind, 53), UDP)
    udp.daemon_threads = True
    servers.append(udp)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()
    write_ready(state.dir, expected_listeners(tcp_ports))
    for t in threads:
        t.join()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="honeypot")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--ports", default=",".join(str(p) for p in DEFAULT_TCP_PORTS))
    args = parser.parse_args(argv)
    ports = tuple(sorted({int(p) for p in args.ports.split(",") if p}))
    serve(FixtureState(args.state_dir), ports)


if __name__ == "__main__":
    main()
