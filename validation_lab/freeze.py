"""Expected-results manifest freeze (architecture.md T10, §7.5; LAB-4).

`manifest.lock` (JSON, committed with the manifest) records the manifest version, the canonical
manifest SHA-256 (the same digest the harness binds attestations and evidence to), the SHA-256
of every manifest file and the `CHANGES.md` entry that justifies the version. Execution refuses a
manifest that is not frozen, or whose files or digest differ from the lock.

The canonical digest is computed here with the stdlib only, exactly as `harness.manifest` does
(a LAB-4 test asserts they agree), so the controller never imports the harness.
"""
import hashlib
import json
import tomllib
from datetime import datetime, timezone
from pathlib import Path

LOCK_NAME = "manifest.lock"


class FreezeError(Exception):
    pass


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def manifest_files(directory) -> list[Path]:
    directory = Path(directory)
    files = [directory / "targets.toml"] + sorted((directory / "scenarios").glob("*.toml"))
    if not files[0].is_file() or len(files) < 2:
        raise FreezeError("a frozen manifest needs targets.toml and at least one scenarios/*.toml")
    return files


def canonical_digest(directory) -> str:
    files = manifest_files(directory)
    targets = tomllib.loads(files[0].read_text(encoding="utf-8"))
    scenarios = [[f.name, tomllib.loads(f.read_text(encoding="utf-8"))] for f in files[1:]]
    text = _canonical({"targets": targets, "scenarios": scenarios})
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def file_hashes(directory) -> dict:
    directory = Path(directory)
    return {f.relative_to(directory).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in manifest_files(directory)}


def freeze(directory, changes_path, clock=lambda: datetime.now(timezone.utc)) -> dict:
    directory = Path(directory)
    version = tomllib.loads((directory / "targets.toml").read_text(encoding="utf-8")).get("manifest_version")
    changes = Path(changes_path).read_text(encoding="utf-8") if Path(changes_path).is_file() else ""
    if f"## {version}" not in changes:
        raise FreezeError(f"CHANGES.md has no '## {version}' entry justifying this manifest version")
    lock = {"manifest_version": version, "manifest_sha256": canonical_digest(directory),
            "files": file_hashes(directory), "frozen_utc": clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "changes_entry": f"## {version}"}
    (directory / LOCK_NAME).write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return lock


def verify_frozen(directory) -> dict:
    """The lock, if the manifest directory matches it exactly; otherwise FreezeError."""
    directory = Path(directory)
    path = directory / LOCK_NAME
    if not path.is_file():
        raise FreezeError("manifest is not frozen (no manifest.lock)")
    lock = json.loads(path.read_text(encoding="utf-8"))
    if set(lock) != {"manifest_version", "manifest_sha256", "files", "frozen_utc", "changes_entry"}:
        raise FreezeError("manifest.lock is malformed")
    if lock["files"] != file_hashes(directory):
        raise FreezeError("manifest files changed after the freeze (or files were added / removed)")
    if lock["manifest_sha256"] != canonical_digest(directory):
        raise FreezeError("manifest digest differs from the freeze")
    return lock
