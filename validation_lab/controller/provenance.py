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
from dataclasses import dataclass
from pathlib import Path

from validation_lab.protocol import REQUIRED_PROVENANCE_CHECKS as REQUIRED_CHECKS
_PINNED_PACKAGES = ("Django", "urllib3", "requests", "dnspython")


def sha256_file(path) -> str | None:
    p = Path(path)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None


GIT_TIMEOUT_S = 30


class GitError(RuntimeError):
    """A git command did not give a usable answer; `kind` says why (see `GitState`)."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def _git_failure(args, result) -> GitError:
    err = (result.stderr or "").lower()
    if "dubious ownership" in err:
        return GitError("ownership_refused", f"git {args[0]}: repository ownership refused (dubious ownership)")
    if "not a git repository" in err:
        return GitError("not_a_repository", f"git {args[0]}: not a git repository")
    return GitError("git_failed", f"git {args[0]} failed (exit {result.returncode})")


def git(repo_root, *args, runner=subprocess.run) -> str:
    """stdout of one local git command. Git's own safety checks (repository ownership, ...) stay
    in force: nothing here sets safe.directory, changes ownership or overrides configuration."""
    try:
        result = runner(["git", "-C", str(repo_root), *args], capture_output=True, text=True, check=False,
                        shell=False, timeout=GIT_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitError("git_unavailable", f"git {args[0]} could not be run ({type(exc).__name__})") from None
    if result.returncode != 0:
        raise _git_failure(args, result)
    return result.stdout.strip()


_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
GIT_HINTS = {
    "ownership_refused": "git refused the repository because it is owned by another user. Run the controller "
                         "from the repository owner's account as `sudo python3 -m validation_lab.controller ...` "
                         "(git trusts root only through the owner's SUDO_UID; nested sudo or `su` loses it). "
                         "Do not add safe.directory or change ownership.",
    "not_a_repository": "the controller is not running inside a git checkout; transfer the reviewed commit with "
                        "a git bundle and run from its clone",
    "no_commit": "the repository has no commit at HEAD; check out the reviewed commit",
    "dirty": "the working tree has uncommitted or untracked changes; evidence could not be attributed to a "
             "reviewed commit (commit nothing on the VM: re-clone the reviewed commit)",
    "git_unavailable": "git is not installed or could not be run",
    "git_failed": "a git command failed; check `git status` as the repository owner",
}


@dataclass(frozen=True)
class GitState:
    """The checkout's provenance. status: clean | dirty | no_commit | ownership_refused |
    not_a_repository | git_unavailable | git_failed (only `clean` attributes evidence to a commit)."""
    status: str
    head: str | None = None
    changed_entries: int | None = None

    @property
    def clean(self) -> bool:
        return self.status == "clean"

    def problem(self) -> str | None:
        if self.clean:
            return None
        detail = f" ({self.changed_entries} changed entr{'y' if self.changed_entries == 1 else 'ies'})" \
            if self.status == "dirty" else ""
        return f"git provenance: {self.status}{detail}: {GIT_HINTS[self.status]}"

    def as_dict(self) -> dict:
        return {"status": self.status, "head": self.head, "changed_entries": self.changed_entries}


def git_state(repo_root, runner=subprocess.run) -> GitState:
    """Read-only: HEAD commit and working-tree state, each failure kept distinct."""
    try:
        result = runner(["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
                        capture_output=True, text=True, check=False, shell=False, timeout=GIT_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return GitState("git_unavailable")
    if result.returncode != 0:
        if result.returncode == 1 and not (result.stderr or "").strip():
            return GitState("no_commit")                         # --verify --quiet: no HEAD commit
        return GitState(_git_failure(("rev-parse",), result).kind)
    head = (result.stdout or "").strip()
    if not _SHA.fullmatch(head):
        return GitState("git_failed")
    try:
        status = git(repo_root, "status", "--porcelain", "--untracked-files=normal", runner=runner)
    except GitError as exc:
        return GitState(exc.kind, head)
    changed = len([line for line in status.splitlines() if line.strip()])
    return GitState("dirty" if changed else "clean", head, changed)


def expected_runtime(repo_root) -> dict:
    root = Path(repo_root)
    pins = {"python": (root / ".python-version").read_text(encoding="utf-8").strip()}
    for line in (root / "requirements.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;#]+)", line.strip())
        if m and m.group(1).lower() in {p.lower() for p in _PINNED_PACKAGES}:
            pins[next(p for p in _PINNED_PACKAGES if p.lower() == m.group(1).lower())] = m.group(2)
    return pins


def canonical_distribution(name: str) -> str:
    """PEP 503 normalised distribution name (`Django` → `django`, `typing_extensions` →
    `typing-extensions`)."""
    return re.sub(r"[-_.]+", "-", str(name)).lower()


# The environment the harness image installs requirements.txt in (python:3.15.2-slim, Debian, on
# the Linux lab VM). Fixed, never taken from the host running the controller or the tests, so a
# Windows development host evaluates `tzdata ; sys_platform == "win32"` exactly as the VM does.
TARGET_ENVIRONMENT = {"sys_platform": "linux"}
_PIN_LINE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)==(?P<version>[A-Za-z0-9][A-Za-z0-9_.+!-]*)"
                       r"\s*(?:;\s*(?P<marker>[^#]*?))?\s*(?:#.*)?$")
_MARKER = re.compile(r"""^(?P<var>[a-z_]+)\s*(?P<op>==|!=)\s*(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)')$""")


class RequirementsError(ValueError):
    """requirements.txt holds a line or condition the provenance check cannot evaluate exactly."""


def marker_applies(marker: str, environment: dict) -> bool:
    """Evaluates one environment marker. Supported: exactly `sys_platform == "<v>"` or `!= "<v>"`.
    Anything else (other variables, `and`/`or`, version comparisons, malformed text) is a
    RequirementsError: never guessed, so it can never count as a successful verification."""
    m = _MARKER.match(str(marker).strip())
    if not m or m["var"] not in environment or m["var"] != "sys_platform":
        raise RequirementsError("unsupported or malformed environment marker")
    value = m["dq"] if m["dq"] is not None else m["sq"]
    return (environment[m["var"]] == value) == (m["op"] == "==")


def parse_requirement_pins(text: str, environment=None) -> dict:
    """{canonical name: version} of every exact pin that applies in `environment` (default: the
    Linux harness target). Blank and comment lines are skipped; any other line must be
    `name==version [; marker] [# comment]`, else RequirementsError (no ranges, options, includes,
    hashes or duplicates)."""
    environment = TARGET_ENVIRONMENT if environment is None else environment
    pins = {}
    for line in str(text).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PIN_LINE.match(line)
        if not m:
            raise RequirementsError("requirements.txt line is not an exact pin")
        name = canonical_distribution(m["name"])
        if name in pins:
            raise RequirementsError("requirements.txt pins a distribution twice")
        marker = m["marker"]
        if marker is not None and not marker.strip():
            raise RequirementsError("empty environment marker")
        if marker is None or marker_applies(marker, environment):
            pins[name] = m["version"]
    return pins


def requirement_pins(repo_root, environment=None) -> dict | None:
    """Every pin of requirements.txt that applies in the Linux harness image (transitive
    dependencies included), or None when the file is missing or holds anything the check cannot
    evaluate exactly; the caller then leaves `provenance_recorded` NOT_MEASURED."""
    try:
        return parse_requirement_pins((Path(repo_root) / "requirements.txt").read_text(encoding="utf-8"),
                                      environment) or None
    except (OSError, UnicodeDecodeError, RequirementsError):
        return None


def distribution_problems(pins: dict, installed: dict) -> dict:
    """Compares the harness's installed distributions with every pin. `mismatched` / `missing`
    fail provenance; `unpinned` (installed but not in requirements.txt, e.g. the base image's pip)
    is reported, not failed."""
    installed = {canonical_distribution(k): str(v) for k, v in installed.items()}
    return {"mismatched": sorted(n for n, v in pins.items() if n in installed and installed[n] != v),
            "missing": sorted(n for n in pins if n not in installed),
            "unpinned": sorted(n for n in installed if n not in pins)}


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
