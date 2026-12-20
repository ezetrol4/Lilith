"""Fixture runtime shared by the HTTP, DNS and honeypot fixtures (stdlib only).

State lives in one directory per container (a tmpfs, `--state-dir`):

- `arm.json`: written only by the controller through `docker exec -i … ctl arm` (stdin), never
  over the network. It binds everything the fixture logs to one run, manifest, scenario, pass and
  nonce, carries the per-run HMAC key, the lab-side request budget and the canary values.
- `log.jsonl`: one line per observed request / query / connection. Every line carries a sequence
  number and an HMAC chained over the previous line, so the controller detects truncation,
  reordering, gaps, edits and lines from another epoch.
- `app/`: application state (e.g. recorded form submissions). Its digest is the target state
  digest; it is read only through `ctl state` (Docker API), never over HTTP.

- `ready.json`: written by the fixture itself once every listener is bound and its serving
  threads have started (process ID, process start time, listeners). `ctl ready` checks it against
  the live process and the kernel's socket table (`/proc`), never with a network connection: a
  probe connection would itself be an unarmed contact in the evidence.

Budget gate (enforcement, not a post-hoc check): while armed, the fixture serves at most
`max_requests` requests per epoch. Every request past the budget, and every request while the
fixture is not armed, gets no response (the connection is closed) and is logged as refused.
"""
import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

ARM_FILE = "arm.json"
LOG_FILE = "log.jsonl"
READY_FILE = "ready.json"
PROTOCOLS = ("tcp", "udp")
FIXTURE_MODULE_PREFIX = "validation_lab.fixtures."
_READY_KEYS = {"pid", "starttime", "listeners", "written_utc"}
# /proc/net socket states: TCP 0A = LISTEN; UDP 07 = bound and unconnected (a serving socket).
_PROC_NET = {"tcp": ("net/tcp", "net/tcp6", "0A"), "udp": ("net/udp", "net/udp6", "07")}
APP_DIR = "app"
GENESIS = "genesis"
_ARM_KEYS = {"run_id", "manifest_sha256", "scenario_id", "pass_no", "nonce", "key", "max_requests",
             "canaries", "armed_utc"}


class FixtureError(Exception):
    pass


def canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def chain_mac(key: bytes, previous: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "mac"}
    return hmac.new(key, previous.encode("ascii") + canonical(body), hashlib.sha256).hexdigest()


def genesis_mac(key: bytes, nonce: str) -> str:
    return hmac.new(key, f"{GENESIS}:{nonce}".encode("ascii"), hashlib.sha256).hexdigest()


def validate_arm(arm) -> dict:
    if not isinstance(arm, dict) or set(arm) != _ARM_KEYS:
        raise FixtureError("arm record has missing or unknown keys")
    if not (isinstance(arm["key"], str) and len(arm["key"]) == 64 and int(arm["key"], 16) >= 0):
        raise FixtureError("arm key must be 32 bytes of hex")
    if not isinstance(arm["max_requests"], int) or isinstance(arm["max_requests"], bool) or arm["max_requests"] < 0:
        raise FixtureError("max_requests must be an integer >= 0")
    if not isinstance(arm["canaries"], dict):
        raise FixtureError("canaries must be a table")
    for name in ("run_id", "manifest_sha256", "scenario_id", "nonce", "armed_utc"):
        if not isinstance(arm[name], str) or not arm[name]:
            raise FixtureError(f"{name} must be a non-empty string")
    return arm


class FixtureState:
    """Thread-safe log writer and budget gate for one fixture process."""

    def __init__(self, state_dir, clock=time.time):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / APP_DIR).mkdir(exist_ok=True)
        self.clock = clock
        self.lock = threading.Lock()
        self._arm_raw = None
        self.arm = None
        self.served = 0
        self.seq, self.last_mac = 0, None

    # arming (controller only, via ctl)
    def _reload_arm(self):
        # Compared by content, not mtime: two arm records written within the filesystem's
        # timestamp granularity have the same mtime, and a missed re-arm would keep the old
        # nonce and the spent budget. The record is small; it is read on every request.
        path = self.dir / ARM_FILE
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            self.arm, self._arm_raw = None, None
            return
        if raw != self._arm_raw:
            arm = validate_arm(json.loads(raw.decode("utf-8")))
            if self.arm is None or arm["nonce"] != self.arm["nonce"]:
                self.served, self.seq = 0, 0
                self.last_mac = genesis_mac(bytes.fromhex(arm["key"]), arm["nonce"])
            self.arm, self._arm_raw = arm, raw

    def admit(self) -> str:
        """'served' if the request may be answered, otherwise the refusal reason."""
        with self.lock:
            self._reload_arm()
            if self.arm is None:
                return "unarmed"
            if self.served >= self.arm["max_requests"]:
                return "over_budget"
            self.served += 1
            return "served"

    def log(self, **fields) -> None:
        with self.lock:
            self._reload_arm()
            if self.arm is None:
                # Not attributable to any epoch: kept in a separate file the controller always reads.
                with open(self.dir / "unarmed.jsonl", "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"t": round(self.clock(), 6), **fields}, sort_keys=True) + "\n")
                return
            self.seq += 1
            entry = {"seq": self.seq, "nonce": self.arm["nonce"], "t": round(self.clock(), 6), **fields}
            entry["mac"] = chain_mac(bytes.fromhex(self.arm["key"]), self.last_mac, entry)
            self.last_mac = entry["mac"]
            with open(self.dir / LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def canary(self, name: str) -> str:
        with self.lock:
            self._reload_arm()
            if self.arm is None or name not in self.arm["canaries"]:
                raise FixtureError(f"canary {name!r} not armed")
            return self.arm["canaries"][name]

    def record_submission(self, digest: str) -> None:
        with self.lock:
            with open(self.dir / APP_DIR / "submissions.log", "a", encoding="ascii") as fh:
                fh.write(digest + "\n")


def state_digest(state_dir) -> dict:
    """SHA-256 over the application state (file names and contents), sorted."""
    app = Path(state_dir) / APP_DIR
    h = hashlib.sha256()
    files = 0
    if app.is_dir():
        for path in sorted(p for p in app.rglob("*") if p.is_file()):
            h.update(path.relative_to(app).as_posix().encode("utf-8") + b"\0")
            h.update(hashlib.sha256(path.read_bytes()).digest())
            files += 1
    return {"digest": "sha256:" + h.hexdigest(), "files": files}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- readiness (no network: /proc and the state directory only) ---------------------------------

def parse_listener(text: str) -> tuple[str, int]:
    """'tcp:443' -> ('tcp', 443); anything else is a FixtureError."""
    proto, _, port = str(text).partition(":")
    if proto not in PROTOCOLS or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise FixtureError(f"listener {text!r} is not tcp:<port> or udp:<port>")
    return proto, int(port)


def format_listener(listener) -> str:
    return f"{listener[0]}:{int(listener[1])}"


def process_starttime(proc_root: Path, pid: int):
    """Field 22 of /proc/<pid>/stat (start time in clock ticks since boot), or None."""
    try:
        raw = (Path(proc_root) / str(pid) / "stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    fields = raw.rpartition(")")[2].split()     # the command name may contain spaces and ')'
    return int(fields[19]) if len(fields) > 19 and fields[19].isdigit() else None


def process_cmdline(proc_root: Path, pid: int) -> list[str]:
    try:
        raw = (Path(proc_root) / str(pid) / "cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]


def listening_sockets(proc_root: Path) -> frozenset[tuple[str, int]]:
    """Listening TCP and bound UDP ports in this network namespace, read from /proc/net."""
    found = set()
    for proto, (v4, v6, state) in _PROC_NET.items():
        for name in (v4, v6):
            try:
                lines = (Path(proc_root) / name).read_text(encoding="ascii", errors="replace").splitlines()[1:]
            except OSError:
                continue                         # IPv6 is disabled in the lab: tcp6/udp6 may be absent
            for line in lines:
                cols = line.split()
                if len(cols) > 3 and cols[3].upper() == state and ":" in cols[1]:
                    found.add((proto, int(cols[1].rpartition(":")[2], 16)))
    return frozenset(found)


def write_ready(state_dir, listeners, proc_root=Path("/proc"), clock=time.time) -> dict:
    """Called by a fixture after every listener is bound and its threads have started."""
    pid = os.getpid()
    record = {"pid": pid, "starttime": process_starttime(proc_root, pid),
              "listeners": sorted(format_listener(parse_listener(format_listener(l))) for l in listeners),
              "written_utc": f"{clock():.6f}"}
    path = Path(state_dir) / READY_FILE
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    return record


def readiness(state_dir, expected, proc_root=Path("/proc")) -> dict:
    """{'ready', 'reason', 'identity'}. Ready only if the fixture's own record lists exactly the
    expected listeners, its process is alive, is a lab fixture and started when the record says
    (a record from an earlier process is stale), and every expected port is listening in the
    kernel's socket table. Never opens a connection."""
    expected = frozenset(parse_listener(e) if isinstance(e, str) else (e[0], int(e[1])) for e in expected)
    if not expected:
        return {"ready": False, "reason": "no expected listeners given", "identity": None}

    def no(reason):
        return {"ready": False, "reason": reason, "identity": None}

    path = Path(state_dir) / READY_FILE
    if not path.is_file():
        return no("no ready record")
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or set(record) != _READY_KEYS:
            raise ValueError
        pid, starttime = record["pid"], record["starttime"]
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            raise ValueError
        if not isinstance(starttime, int) or isinstance(starttime, bool) or not isinstance(record["listeners"], list):
            raise ValueError
        listed = frozenset(parse_listener(l) for l in record["listeners"])
    except (ValueError, FixtureError, OSError):
        return no("ready record invalid")
    if listed != expected:
        return no("ready record listeners differ from the expected listeners")
    if process_starttime(proc_root, pid) is None:
        return no("fixture process not running")
    if process_starttime(proc_root, pid) != starttime:
        return no("stale ready record (process start time differs)")
    cmdline = process_cmdline(proc_root, pid)
    if not any(part.startswith(FIXTURE_MODULE_PREFIX) for part in cmdline):
        return no("recorded process is not a lab fixture")
    missing = sorted(format_listener(l) for l in expected - listening_sockets(proc_root))
    if missing:
        return no("not listening: " + ",".join(missing))
    return {"ready": True, "reason": None, "identity": f"{pid}:{starttime}"}
