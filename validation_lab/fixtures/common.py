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

Budget gate (enforcement, not a post-hoc check): while armed, the fixture serves at most
`max_requests` requests per epoch. Every request past the budget, and every request while the
fixture is not armed, gets no response (the connection is closed) and is logged as refused.
"""
import hashlib
import hmac
import json
import threading
import time
from pathlib import Path

ARM_FILE = "arm.json"
LOG_FILE = "log.jsonl"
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
        self._arm_mtime = None
        self.arm = None
        self.served = 0
        self.seq, self.last_mac = 0, None

    # arming (controller only, via ctl)
    def _reload_arm(self):
        path = self.dir / ARM_FILE
        try:
            mtime = path.stat().st_mtime_ns
        except FileNotFoundError:
            self.arm, self._arm_mtime = None, None
            return
        if mtime != self._arm_mtime:
            arm = validate_arm(json.loads(path.read_text(encoding="utf-8")))
            if self.arm is None or arm["nonce"] != self.arm["nonce"]:
                self.served, self.seq = 0, 0
                self.last_mac = genesis_mac(bytes.fromhex(arm["key"]), arm["nonce"])
            self.arm, self._arm_mtime = arm, mtime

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
