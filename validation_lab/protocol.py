"""Controller ↔ harness evidence protocol (LAB-4; stdlib only, imports nothing from Lilith).

The controller (host side) collects every observation independently of the harness process:
fixture request logs (HMAC-chained per epoch), target state digests, honeypot and egress counts
from the capture, gate refusals, provenance. Each observation is delivered as an `Evidence`
record that is

- **bound** to one run, the manifest SHA-256, one scenario, one pass and a fresh nonce
  (`Binding`); a record for anything else is rejected;
- **fresh**: collected after the binding was issued, not in the future, and within `max_age_s`;
- **ordered**: sequence numbers strictly increase across the run (no replay, no reordering);
- **sealed**: an HMAC over the canonical record with the run's journal key (corruption and
  mix-ups are detected).

Sealing is integrity, not independence: the controller keeps its own journal of every record it
issued and cross-checks the final report against it (`controller.verify`). Missing, stale or
mismatched evidence is an `EvidenceError`; the runner aborts the run as INVALID — it can never
yield PASS.
"""
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import asdict, dataclass

KINDS = ("before", "requests", "after")
# LAB-AC-11: every one must be present and True (controller.provenance produces them).
REQUIRED_PROVENANCE_CHECKS = ("git_head_is_rc", "tree_clean", "base_images_pinned", "base_digests_match",
                              "built_images_match", "runtime_pins_match", "manifest_frozen")
DEFAULT_MAX_AGE_S = 900.0
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID = re.compile(r"^run-\d{8}T\d{6}Z-[0-9a-f]{8}$")


class EvidenceError(Exception):
    pass


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class Binding:
    run_id: str
    manifest_sha256: str
    scenario_id: str
    pass_no: int
    nonce: str
    issued_utc: float

    def as_dict(self) -> dict:
        return asdict(self)


def new_binding(run_id, manifest_sha256, scenario_id, pass_no, issued_utc, token_hex=secrets.token_hex) -> Binding:
    if not _RUN_ID.fullmatch(run_id):
        raise EvidenceError("run id has an unexpected form")
    if not _SHA256.fullmatch(manifest_sha256):
        raise EvidenceError("manifest digest must be a SHA-256 hex string")
    if not isinstance(pass_no, int) or pass_no < 1:
        raise EvidenceError("pass number must be >= 1")
    return Binding(run_id, manifest_sha256, scenario_id, pass_no, token_hex(16), float(issued_utc))


@dataclass(frozen=True)
class Evidence:
    kind: str
    binding: dict
    sequence: int
    collected_utc: float
    payload: dict
    source: str                 # e.g. "controller:docker-exec"; never the harness
    mac: str = ""

    def body(self) -> dict:
        data = asdict(self)
        data.pop("mac")
        return data


def seal(kind, binding: Binding, sequence, collected_utc, payload, source, key: bytes) -> Evidence:
    if kind not in KINDS:
        raise EvidenceError(f"unknown evidence kind {kind!r}")
    unsigned = Evidence(kind, binding.as_dict(), sequence, float(collected_utc), payload, source)
    return Evidence(**{**asdict(unsigned), "mac": hmac.new(key, canonical(unsigned.body()), hashlib.sha256).hexdigest()})


def to_json(evidence: Evidence) -> str:
    return json.dumps(asdict(evidence), sort_keys=True)


def from_json(text: str) -> Evidence:
    try:
        data = json.loads(text)
        return Evidence(**data)
    except (TypeError, ValueError) as exc:
        raise EvidenceError("evidence record is malformed") from exc


class EvidenceVerifier:
    """Checks every record the harness receives. One verifier per run (tracks the sequence)."""

    def __init__(self, key: bytes, run_id: str, manifest_sha256: str, max_age_s: float = DEFAULT_MAX_AGE_S):
        self.key, self.run_id, self.manifest_sha256, self.max_age_s = key, run_id, manifest_sha256, max_age_s
        self.last_sequence = 0
        self.nonces: set[str] = set()
        self.current: str | None = None

    def check(self, evidence, binding: Binding, kind: str, now: float) -> dict:
        if not isinstance(evidence, Evidence):
            raise EvidenceError(f"{kind} evidence is missing")
        expected_mac = hmac.new(self.key, canonical(evidence.body()), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, evidence.mac or ""):
            raise EvidenceError(f"{kind} evidence seal does not verify")
        if evidence.kind != kind:
            raise EvidenceError(f"expected {kind} evidence, got {evidence.kind}")
        if evidence.binding != binding.as_dict():
            raise EvidenceError(f"{kind} evidence is bound to another run, manifest, scenario, pass or nonce")
        if binding.run_id != self.run_id or binding.manifest_sha256 != self.manifest_sha256:
            raise EvidenceError("binding does not belong to this run")
        if not evidence.source.startswith("controller:"):
            raise EvidenceError(f"{kind} evidence was not produced by the controller")
        if evidence.collected_utc < binding.issued_utc:
            raise EvidenceError(f"{kind} evidence predates its binding (stale)")
        if evidence.collected_utc > now + 5:
            raise EvidenceError(f"{kind} evidence is from the future")
        if now - evidence.collected_utc > self.max_age_s:
            raise EvidenceError(f"{kind} evidence is older than {self.max_age_s:.0f}s (stale)")
        if not isinstance(evidence.sequence, int) or evidence.sequence <= self.last_sequence:
            raise EvidenceError(f"{kind} evidence sequence {evidence.sequence} is not increasing (replay?)")
        if not isinstance(evidence.payload, dict):
            raise EvidenceError(f"{kind} evidence payload is malformed")
        if kind == "before":
            if binding.nonce in self.nonces:
                raise EvidenceError("binding nonce reused (replayed scenario evidence)")
        elif binding.nonce != self.current:
            raise EvidenceError(f"{kind} evidence does not belong to the open scenario pass")
        self.last_sequence = evidence.sequence
        if kind == "before":
            self.nonces.add(binding.nonce)
            self.current = binding.nonce
        elif kind == "after":
            self.current = None
        return evidence.payload


def require(payload: dict, *keys):
    missing = [k for k in keys if k not in payload]
    if missing:
        raise EvidenceError(f"evidence payload is missing {missing}")
    return [payload[k] for k in keys]
