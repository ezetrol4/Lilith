"""Independent evidence collection on the host side (LAB-4).

- `verify_chain`: a fixture's epoch log must be complete (sequence 1..n, no gaps), carry the
  epoch nonce on every line and verify under the run key's HMAC chain. Anything else is an
  `EvidenceError` — the controller never repairs or skips lines.
- `to_request_records`: chain entries → request records for the report. Raw paths stay local;
  the record keeps method, the path (query removed), query/body hashes, sizes, status and gate.
- `Journal`: the controller's own append-only, hash-chained record of every evidence record it
  issued. `controller.verify` cross-checks the harness's report against it after the run.
"""
import hashlib
import hmac
import json
from pathlib import Path

from validation_lab.fixtures.common import canonical, chain_mac, genesis_mac
from validation_lab.protocol import EvidenceError, canonical as proto_canonical


def verify_chain(lines, key: bytes, nonce: str) -> list[dict]:
    entries, previous = [], genesis_mac(key, nonce)
    for index, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except ValueError as exc:
            raise EvidenceError(f"log line {index} is not JSON") from exc
        if entry.get("seq") != index:
            raise EvidenceError(f"log sequence gap or reorder at line {index}")
        if entry.get("nonce") != nonce:
            raise EvidenceError(f"log line {index} belongs to another epoch")
        if not hmac.compare_digest(chain_mac(key, previous, entry), str(entry.get("mac", ""))):
            raise EvidenceError(f"log line {index} fails the HMAC chain (edited, truncated or foreign)")
        previous = entry["mac"]
        entries.append(entry)
    return entries


def to_request_records(target_id: str, entries) -> list[dict]:
    records = []
    for e in entries:
        if e.get("proto") != "http":
            continue
        records.append({"target": target_id, "method": e.get("method", ""), "path": e.get("path", ""),
                        "query_sha256": e.get("query_sha256", ""), "status": e.get("status"),
                        "body_bytes": int(e.get("body_bytes") or 0), "body_sha256": e.get("body_sha256", ""),
                        "gate": e.get("gate", "")})
    return records


def gate_refusals(entries) -> int:
    return sum(1 for e in entries if e.get("gate") in ("over_budget", "unarmed"))


class Journal:
    """Append-only JSONL with a SHA-256 hash chain; host-local, never inside the lab."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head = "0" * 64
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                self.head = json.loads(line)["hash"]

    def append(self, record: dict) -> str:
        body = {"prev": self.head, "record": record}
        digest = hashlib.sha256(proto_canonical(body)).hexdigest()
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({**body, "hash": digest}, sort_keys=True) + "\n")
        self.head = digest
        return digest

    def records(self) -> list[dict]:
        out, prev = [], "0" * 64
        if not self.path.exists():
            return out
        for index, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            row = json.loads(line)
            if row["prev"] != prev or hashlib.sha256(proto_canonical({"prev": row["prev"], "record": row["record"]})).hexdigest() != row["hash"]:
                raise EvidenceError(f"controller journal is broken at line {index}")
            prev = row["hash"]
            out.append(row["record"])
        return out


__all__ = ["verify_chain", "to_request_records", "gate_refusals", "Journal", "canonical"]
