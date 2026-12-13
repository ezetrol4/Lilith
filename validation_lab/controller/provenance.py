"""Runtime and image provenance (architecture.md §7.2 `provenance`, LAB-AC-11).

Every check is explicit; a check that could not be evaluated is False, never omitted, so a run
without full provenance cannot pass LAB-AC-11. Runtime pins (Python, Django, OpenSSL, urllib3,
requests, dnspython inside the harness image) are reported by the in-lab preflight (LAB-5) and
compared here against `.python-version` / `requirements.txt`.
"""
import hashlib
import json
import re
import subprocess
from pathlib import Path

from validation_lab.protocol import REQUIRED_PROVENANCE_CHECKS as REQUIRED_CHECKS
_PINNED_PACKAGES = ("Django", "urllib3", "requests", "dnspython")


def sha256_file(path) -> str | None:
    p = Path(path)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None


def git(repo_root, *args, runner=subprocess.run) -> str:
    result = runner(["git", "-C", str(repo_root), *args], capture_output=True, text=True, check=False, shell=False)
    if result.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed")
    return result.stdout.strip()


def expected_runtime(repo_root) -> dict:
    root = Path(repo_root)
    pins = {"python": (root / ".python-version").read_text(encoding="utf-8").strip()}
    for line in (root / "requirements.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;#]+)", line.strip())
        if m and m.group(1).lower() in {p.lower() for p in _PINNED_PACKAGES}:
            pins[next(p for p in _PINNED_PACKAGES if p.lower() == m.group(1).lower())] = m.group(2)
    return pins


def runtime_matches(expected: dict, reported: dict | None) -> bool:
    if not reported:
        return False
    return all(str(reported.get(k)) == str(v) for k, v in expected.items())


def collect(repo_root, rc_sha, lock_images, base_digest_results: dict, built_image_results: dict, reported_runtime: dict | None,
            manifest_lock: dict | None, git_runner=subprocess.run) -> dict:
    root = Path(repo_root)
    try:
        head = git(root, "rev-parse", "HEAD", runner=git_runner)
        dirty = git(root, "status", "--porcelain", runner=git_runner)
    except RuntimeError:
        head, dirty = None, "unknown"
    expected = expected_runtime(root)
    checks = {
        "git_head_is_rc": bool(rc_sha) and head == rc_sha,
        "tree_clean": dirty == "",
        "base_images_pinned": bool(lock_images) and all(i.pinned for i in lock_images),
        "base_digests_match": bool(base_digest_results) and all(v is True for v in base_digest_results.values()),
        "built_images_match": bool(built_image_results) and all(v is True for v in built_image_results.values()),
        "runtime_pins_match": runtime_matches(expected, reported_runtime),
        "manifest_frozen": bool(manifest_lock),
    }
    return {
        "git_sha": head, "rc_sha": rc_sha, "tree_clean": dirty == "",
        "requirements_sha256": sha256_file(root / "requirements.txt"),
        "python_version_file_sha256": sha256_file(root / ".python-version"),
        "compose_sha256": sha256_file(root / "validation_lab" / "compose" / "docker-compose.lab.yml"),
        "images_lock_sha256": sha256_file(root / "validation_lab" / "compose" / "images.lock"),
        "manifest_sha256": (manifest_lock or {}).get("manifest_sha256"),
        "expected_runtime": expected, "reported_runtime": reported_runtime or {},
        "checks": {name: bool(checks.get(name)) for name in REQUIRED_CHECKS},
    }


def summarize_for_report(provenance: dict) -> str:
    return json.dumps(provenance["checks"], sort_keys=True)
