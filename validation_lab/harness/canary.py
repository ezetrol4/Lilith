"""Per-run redaction canaries and the artifact canary scan (architecture.md §5.8, §7.4).

Each canary embeds a core token `LILITHCANARY<16 hex>` in a shape that Lilith's redaction rules
are expected to recognize. Shapes that the README lists as known redaction gaps are generated
too, but they are flagged `known_gap`: a hit on one of those is a `KNOWN_LIMITATION` observation,
not a failure. A hit on any other canary in an archived artifact fails the run (LAB-AC-9).

Canary values are synthetic and meaningless. They are still never written to a report: a scan
result names the canary id, the file and the byte offset only.
"""
import secrets
from dataclasses import dataclass
from pathlib import Path

CORE_PREFIX = "LILITHCANARY"
_README_REDACTION_GAPS = ("Redaction does not cover positional SQL dump values, Turkish key names "
                          "(`sifre`, `parola`), path-embedded tokens")


@dataclass(frozen=True)
class Canary:
    id: str
    core: str              # LILITHCANARY<16 hex>; what the scan looks for
    value: str             # the full shaped value a fixture embeds
    known_gap: bool
    gap_citation: str | None = None

    def __repr__(self):    # never print the value
        return f"Canary(id={self.id!r}, known_gap={self.known_gap})"


@dataclass(frozen=True)
class CanaryHit:
    canary_id: str
    artifact: str
    offset: int
    known_gap: bool


def generate_canaries(token_hex=secrets.token_hex) -> tuple[Canary, ...]:
    def core():
        return CORE_PREFIX + token_hex(8).upper()

    shapes = []
    c = core()
    shapes.append(Canary("password_kv", c, f"password={c}", False))
    c = core()
    shapes.append(Canary("jwt", c, f"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsYWIifQ.{c}", False))
    c = core()
    shapes.append(Canary("aws_key", c, f"AKIA{c[-16:]}", False))     # AKIA + 16 upper-case chars
    c = core()
    shapes.append(Canary("bearer", c, f"Authorization: Bearer {c}", False))
    c = core()
    shapes.append(Canary("url_userinfo", c, f"user:{c}", False))
    c = core()
    shapes.append(Canary("turkish_key", c, f"sifre={c}", True, _README_REDACTION_GAPS))
    c = core()
    shapes.append(Canary("path_token", c, f"/download/{c}/file", True, _README_REDACTION_GAPS))
    return tuple(shapes)


def _needles(canary: Canary) -> tuple[bytes, ...]:
    # The core, plus the AWS-shaped suffix the aws_key canary actually embeds.
    needles = {canary.core.encode("ascii"), canary.core.lower().encode("ascii")}
    if canary.id == "aws_key":
        needles.add(canary.value.encode("ascii"))
    return tuple(needles)


def scan_bytes(data: bytes, artifact: str, canaries) -> list[CanaryHit]:
    hits = []
    for canary in canaries:
        for needle in _needles(canary):
            start = data.find(needle)
            while start != -1:
                hits.append(CanaryHit(canary.id, artifact, start, canary.known_gap))
                start = data.find(needle, start + 1)
    return sorted(set(hits), key=lambda h: (h.artifact, h.offset, h.canary_id))


def scan_text(text: str, artifact: str, canaries) -> list[CanaryHit]:
    return scan_bytes(text.encode("utf-8", "surrogatepass"), artifact, canaries)


def scan_tree(root, canaries) -> list[CanaryHit]:
    """Every regular file under `root` (symlinks are refused, never followed)."""
    root = Path(root)
    hits = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            hits.append(CanaryHit("<symlink-refused>", str(path.relative_to(root)), -1, False))
            continue
        if path.is_file():
            hits.extend(scan_bytes(path.read_bytes(), path.relative_to(root).as_posix(), canaries))
    return hits


def summarize(hits, canaries, artifacts_scanned: int, raw_hits=()) -> dict:
    """`hits`: canaries found in artifacts that would be ARCHIVED. Every one of them is an
    occurrence — a known redaction gap never authorizes archiving a leaked canary (LAB-4); the
    bundle is quarantined. `raw_hits`: canaries found in Lilith's in-memory outputs (never
    archived): known-gap shapes there are KNOWN_LIMITATION observations (id and place only),
    any other shape is an occurrence (Lilith failed to redact it)."""
    raw_failing = [h for h in raw_hits if not h.known_gap]
    raw_gaps = [h for h in raw_hits if h.known_gap]
    return {
        "canaries": len(canaries),
        "artifacts_scanned": artifacts_scanned,
        "occurrences": len(hits) + len(raw_failing),
        "archive_hits": len(hits),
        "occurrence_locations": [{"canary": h.canary_id, "artifact": h.artifact, "offset": h.offset}
                                 for h in list(hits) + raw_failing],
        "known_gap_observations": [{"canary": h.canary_id, "artifact": h.artifact,
                                    "classification": "KNOWN_LIMITATION"} for h in raw_gaps],
    }
