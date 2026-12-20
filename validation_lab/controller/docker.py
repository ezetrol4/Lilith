"""Docker CLI wrapper: argument lists only, a strict allowlist, bounded output.

Every call is validated as a whole argv before anything runs (`validate_argv`):

- the subcommand pair must be on the allowlist;
- compose global options are only `-p <lab project>` and `-f <lab compose file>`;
- `compose exec` takes only `-T` / `-i`, a lab service name and a command: no `--user`, `--env`,
  `--workdir`, `--privileged`, `--index` or any other option;
- the egress-capture container is reachable **only** through the fixed offline PCAP reader
  (`capture_read_argv`): service `egress-capture`, user `65534:65534`, file `/capture/raw.pcap`
  and one of exactly two tcpdump command lines (all packets, SYN-only), plus one fixed
  `dpkg-query` package listing (`capture_packages_argv`, same user). Nothing about it is
  caller-controlled; there is no root fallback.

Live capture vs offline reading (LAB-5 runtime finding): the live capture (compose `command`,
root with `NET_RAW` only, `-Z root -w`) only writes packets; it is unchanged. The offline reader
decodes packets the lab does not fully control, so it runs unprivileged: as 65534:65534 tcpdump
does not start as root, never tries to switch to its `tcpdump` user (which failed without
CAP_SETUID/CAP_SETGID) and holds no capability. The pcap is 0644 root:root (verified on the VM).
"""
import re
import subprocess

COMPOSE_FILE = "validation_lab/compose/docker-compose.lab.yml"
PROJECT = "lilith-validation-lab"

# --- fixed offline capture reader -------------------------------------------------------------
CAPTURE_SERVICE = "egress-capture"
CAPTURE_READER_USER = "65534:65534"            # nobody:nogroup, static in Debian base-passwd
CAPTURE_FILE = "/capture/raw.pcap"
CAPTURE_SYN_FILTER = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
CAPTURE_READS = {
    "packets": ("tcpdump", "-nn", "-tt", "-q", "-r", CAPTURE_FILE),
    "syn": ("tcpdump", "-nn", "-tt", "-q", "-r", CAPTURE_FILE, CAPTURE_SYN_FILTER),
}
CAPTURE_READ_TIMEOUT_S = 120.0
# Completeness evidence from the live tcpdump itself, through the Docker API only (no container
# privilege, no exec into the capture): SIGUSR1 makes tcpdump print its counters (captured,
# received by filter, dropped by kernel) to stderr, which the container log holds. Both argvs are
# fixed; the signal is the only one allowed, and only to the capture service.
CAPTURE_STATS_SIGNAL = "SIGUSR1"
CAPTURE_CONTROL_TIMEOUT_S = 60.0

# (subcommand, second word) pairs the controller may run. Anything else is refused. Top-level
# `docker exec` and `docker cp` are not allowed: they bypass the compose exec rules (any user,
# any container) and `cp` could copy the raw pcap out.
_ALLOWED = {
    ("version", None), ("info", None), ("image", "inspect"), ("pull", None), ("build", None), ("tag", None),
    ("compose", "config"), ("compose", "up"), ("compose", "down"), ("compose", "ps"), ("compose", "exec"),
    ("compose", "version"), ("inspect", None), ("network", "inspect"), ("compose", "kill"), ("compose", "logs"),
}
_FORBIDDEN_TOKENS = ("--privileged", "/var/run/docker.sock", "--network=host", "--pid=host", "--cap-add=ALL",
                     "--cap-add")
_EXEC_OPTIONS = ("-T", "-i")
_SERVICE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class DockerError(Exception):
    pass


def capture_read_argv(operation: str) -> tuple[str, ...]:
    """The complete argv of one offline capture read. `operation` is `packets` or `syn`."""
    command = CAPTURE_READS.get(operation) if isinstance(operation, str) else None
    if command is None:
        raise DockerError("unknown capture read operation")
    return ("compose", "-p", PROJECT, "-f", COMPOSE_FILE, "exec", "-T", "--user", CAPTURE_READER_USER,
            CAPTURE_SERVICE, *command)


_CAPTURE_ARGVS = frozenset(capture_read_argv(op) for op in CAPTURE_READS)


def capture_signal_argv() -> tuple[str, ...]:
    return ("compose", "-p", PROJECT, "-f", COMPOSE_FILE, "kill", "-s", CAPTURE_STATS_SIGNAL, CAPTURE_SERVICE)


def capture_log_argv() -> tuple[str, ...]:
    return ("compose", "-p", PROJECT, "-f", COMPOSE_FILE, "logs", "--no-color", "--no-log-prefix", CAPTURE_SERVICE)


_CAPTURE_CONTROL_ARGVS = frozenset({capture_signal_argv(), capture_log_argv()})

# Installed package versions (provenance, LAB-5 evidence hardening). One fixed dpkg-query format
# for every image; in the capture it is a third fixed argv, unprivileged like the reader (it
# reads the dpkg database only; no network, no file argument, nothing caller-controlled).
PACKAGE_QUERY = ("dpkg-query", "-W", "-f", "${db:Status-Abbrev}${Package}=${Version}\\n")
PACKAGE_QUERY_TIMEOUT_S = 60.0


def capture_packages_argv() -> tuple[str, ...]:
    return ("compose", "-p", PROJECT, "-f", COMPOSE_FILE, "exec", "-T", "--user", CAPTURE_READER_USER,
            CAPTURE_SERVICE, *PACKAGE_QUERY)


_CAPTURE_EXEC_ARGVS = _CAPTURE_ARGVS | {capture_packages_argv()}


def validate_argv(args, services=None) -> None:
    """Raises DockerError unless the whole argv is allowed. `services`: the lab's compose service
    names (when known, `compose exec` is limited to them)."""
    args = tuple(str(a) for a in args)
    if not args:
        raise DockerError("empty docker command")
    if any(tok in args for tok in _FORBIDDEN_TOKENS) or any("docker.sock" in a for a in args) \
            or any(a.startswith("--cap-add=") for a in args):
        raise DockerError("forbidden docker option")
    if args[0] == "compose":
        rest = list(args[1:])
        while rest[:1] and rest[0] in ("-p", "-f"):
            if len(rest) < 2 or (rest[0] == "-p" and rest[1] != PROJECT) \
                    or (rest[0] == "-f" and rest[1] != COMPOSE_FILE):
                raise DockerError("compose may only use the lab project and compose file")
            rest = rest[2:]
        key = ("compose", rest[0] if rest else None)
    elif args[0] in ("image", "network"):
        key, rest = (args[0], args[1] if len(args) > 1 else None), []
    else:
        key, rest = (args[0], None), []
    if key not in _ALLOWED:
        raise DockerError(f"docker {' '.join(args[:2])} is not an allowed controller command")
    if key == ("compose", "exec"):
        _validate_exec(args, rest[1:], services)
    if key in (("compose", "kill"), ("compose", "logs")) and args not in _CAPTURE_CONTROL_ARGVS:
        raise DockerError("compose kill / logs are allowed only as the fixed capture statistics request")


def _validate_exec(full, rest, services) -> None:
    if full in _CAPTURE_EXEC_ARGVS:
        return
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        if rest[i] not in _EXEC_OPTIONS:
            raise DockerError("compose exec option is not allowed (only -T and -i)")
        i += 1
    if i >= len(rest) or not _SERVICE.fullmatch(rest[i]):
        raise DockerError("compose exec needs a lab service name")
    service = rest[i]
    if service == CAPTURE_SERVICE:
        raise DockerError("the egress capture is reachable only through the fixed offline reader")
    if services is not None and service not in services:
        raise DockerError("compose exec service is not a lab service")
    if i + 1 >= len(rest):
        raise DockerError("compose exec needs a command")


class DockerCLI:
    def __init__(self, runner=subprocess.run, binary="docker", timeout=600, services=None):
        self.runner, self.binary, self.timeout = runner, binary, timeout
        self.services = frozenset(services) if services is not None else None

    def run(self, *args, stdin: str | None = None, check=True, timeout: float | None = None) -> str:
        return self._invoke(args, stdin, check, timeout).stdout

    def _invoke(self, args, stdin, check, timeout):
        args = [str(a) for a in args]
        validate_argv(args, self.services)
        limit = self.timeout if timeout is None else timeout
        try:
            result = self.runner([self.binary, *args], input=stdin, capture_output=True, text=True,
                                 timeout=limit, check=False, shell=False)
        except subprocess.TimeoutExpired as exc:
            raise DockerError(f"docker {' '.join(args[:2])} timed out after {limit:g}s") from exc
        if check and result.returncode != 0:
            tail = (result.stderr or "").strip().splitlines()[-2:]
            raise DockerError(f"docker {' '.join(args[:2])} failed (exit {result.returncode}): {' | '.join(tail)}")
        return result

    def compose(self, *args, stdin=None, check=True, timeout=None) -> str:
        return self.run("compose", "-p", PROJECT, "-f", COMPOSE_FILE, *args, stdin=stdin, check=check, timeout=timeout)

    def exec(self, service: str, *command, stdin=None, check=True, timeout=None) -> str:
        return self.compose("exec", "-T", *(["-i"] if stdin is not None else []), service, *command, stdin=stdin,
                            check=check, timeout=timeout)

    def read_capture(self, operation: str, timeout: float | None = None) -> str:
        """Offline PCAP read (`packets` or `syn`): fixed service, user, file and command. A non-zero
        tcpdump exit (unreadable or truncated file, privilege problem) is a DockerError."""
        limit = CAPTURE_READ_TIMEOUT_S if timeout is None else min(float(timeout), CAPTURE_READ_TIMEOUT_S)
        return self.run(*capture_read_argv(operation), check=True, timeout=limit)

    def capture_packages(self) -> str:
        """Installed package versions in the capture image (fixed unprivileged dpkg-query)."""
        return self.run(*capture_packages_argv(), check=True, timeout=PACKAGE_QUERY_TIMEOUT_S)

    def signal_capture(self) -> None:
        """Asks the live tcpdump for its counters (fixed SIGUSR1 to the capture service only)."""
        self.run(*capture_signal_argv(), check=True, timeout=CAPTURE_CONTROL_TIMEOUT_S)

    def capture_log(self) -> str:
        """The capture container's log, both streams (tcpdump writes its counters to stderr; the
        live capture prints no packet data, it writes them to the pcap only)."""
        result = self._invoke(capture_log_argv(), None, True, CAPTURE_CONTROL_TIMEOUT_S)
        return (result.stdout or "") + "\n" + (result.stderr or "")
