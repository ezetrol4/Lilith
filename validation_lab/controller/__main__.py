"""Host-side controller CLI (LAB-4).

    python -m validation_lab.controller check                    # static; no Docker, no network
    python -m validation_lab.controller render-compose           # regenerate compose from targets.toml
    python -m validation_lab.controller freeze <manifest-dir>    # write manifest.lock (CHANGES.md entry required)
    python -m validation_lab.controller prepare                  # acquisition/build phase (refused while unpinned)
    python -m validation_lab.controller up | down                # LAB-5 isolation dry run only (no scans);
                                                                 # `up` waits for every fixture to be ready, else tears down
    python -m validation_lab.controller lab5 --evidence <dir>     # LAB-5 isolation dry run (no scans):
                                                                 # up → isolation → detectors → conformance → down
    python -m validation_lab.controller run ...                  # refused until LAB-5 sign-off

Exit codes: 0 ok, 2 refused / problems found, 3 not ready (e.g. images unpinned).
`lab5`: 0 PASS, 2 FAIL (or cleanup failed), 3 INCOMPLETE.
"""
import argparse
import json
import platform
import subprocess
import sys
from pathlib import Path

from validation_lab import protocol
from validation_lab.freeze import FreezeError, freeze, verify_frozen
from validation_lab.harness.errors import LabError
from validation_lab.harness.manifest import load_manifest
from . import compose as compose_mod
from . import hostroutes
from .docker import DockerCLI, DockerError
from . import lab5 as lab5_mod
from . import provenance as provenance_mod
from .lab import LAB5_ISOLATION_VERIFIED, Controller, ControllerRefused
from .lock import LockError, load_lock, unpinned, verify_local

LAB_DIR = compose_mod.LAB_DIR
TARGETS = LAB_DIR / "manifests" / "targets.toml"
LOCK = LAB_DIR / "compose" / "images.lock"
LOCAL = LAB_DIR / ".local"
EXIT_OK, EXIT_REFUSED, EXIT_NOT_READY = 0, 2, 3


def static_problems() -> list[str]:
    manifest = load_manifest(TARGETS)
    rendered = compose_mod.render(manifest)
    problems = compose_mod.static_check(rendered, manifest)
    if not compose_mod.COMPOSE_PATH.is_file():
        problems.append("compose file missing (run render-compose)")
    elif compose_mod.COMPOSE_PATH.read_text(encoding="utf-8") != compose_mod.dumps(rendered):
        problems.append("compose file drifted from targets.toml (run render-compose and review)")
    else:
        problems += compose_mod.static_check(compose_mod.loads(compose_mod.COMPOSE_PATH.read_text(encoding="utf-8")),
                                             manifest)
    return problems


def host_routes(runner=subprocess.run) -> list | None:
    """The host's IPv4 routes, or None if the route command failed (treated as not isolated)."""
    try:
        if platform.system() == "Windows":
            result = runner(["route", "print", "-4"], capture_output=True, text=True, check=False, shell=False,
                            timeout=30)
            return hostroutes.parse_windows(result.stdout) if result.returncode == 0 else None
        result = runner(["ip", "-4", "route"], capture_output=True, text=True, check=False, shell=False, timeout=30)
        return hostroutes.parse_linux(result.stdout) if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def host_ipv6_default_route(runner=subprocess.run) -> bool:
    """True if the host has an IPv6 default route, or if that cannot be shown (fail closed)."""
    if platform.system() != "Linux":
        return True
    try:
        result = runner(["ip", "-6", "route"], capture_output=True, text=True, check=False, shell=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return True
    if result.returncode != 0:
        return True
    return any(line.split()[:1] in (["default"], ["::/0"]) for line in result.stdout.splitlines())


PREPARED_SOURCE = "prepared-source.json"


def prepared_source_problems(local=None) -> list[str]:
    """The lab images must have been prepared from exactly the current working tree's image source
    set (`protocol.source_digest`); otherwise a stale image could pass for the reviewed code."""
    path = (local or LOCAL) / PREPARED_SOURCE
    try:
        recorded = json.loads(path.read_text(encoding="utf-8")).get("source_sha256")
    except (OSError, ValueError, AttributeError):
        recorded = None
    if recorded != protocol.source_digest(compose_mod.REPO_ROOT):
        return ["lab images were not prepared from this source tree (stale or unrecorded build): "
                "run `controller prepare` on this commit (acquisition phase)"]
    return []


def up_problems(controller, docker, images) -> list[str]:
    """The `up` pre-checks (architecture §4.4 step 1, §4.6): static compose, pins, prepared image
    IDs unchanged and built from this source tree, no route overlap, no IPv4 default route."""
    manifest = controller.manifest
    prepared = json.loads((LOCAL / "prepared.json").read_text(encoding="utf-8")) \
        if (LOCAL / "prepared.json").is_file() else {}
    current = {name: docker.run("image", "inspect", "--format", "{{.Id}}", f"lilith-lab/{name}:lab4",
                                check=False).strip() for name in prepared}
    routes = host_routes()
    return controller.precheck(
        lock_images=images, static_problems=static_problems() + prepared_source_problems(),
        route_overlaps=hostroutes.overlaps([manifest.lab_subnet, manifest.forbidden_subnet], routes or []),
        prepared_ok=bool(prepared) and current == prepared,
        host_default_route=routes is None or hostroutes.has_default_route(routes))


def run_lab5(controller, docker, images, evidence_dir) -> int:
    manifest = controller.manifest
    repo = compose_mod.REPO_ROOT

    def git(*args):
        try:
            return provenance_mod.git(repo, *args)
        except RuntimeError:
            return None
    provenance = {
        "git_sha": git("rev-parse", "HEAD"), "tree_clean": git("status", "--porcelain") == "",
        "source_sha256": protocol.source_digest(repo),
        "compose_sha256": provenance_mod.sha256_file(compose_mod.COMPOSE_PATH),
        "images_lock_sha256": provenance_mod.sha256_file(LOCK),
        "requirements_sha256": provenance_mod.sha256_file(repo / "requirements.txt"),
        "base_digests_match": verify_local(images, docker),
        "docker_server": docker.run("version", "--format", "{{.Server.Version}}", check=False).strip()[:40],
        "compose_version": docker.compose("version", "--short", check=False).strip()[:40],
        "host": lab5_mod.host_os(),
    }
    def host_problems():
        problems = up_problems(controller, docker, images)
        if not provenance["base_digests_match"] or not all(provenance["base_digests_match"].values()):
            problems.append("a locally present base image does not carry the locked registry digest")
        if not provenance["git_sha"] or not provenance["tree_clean"]:
            problems.append("the working tree is not a clean checkout of a commit: the evidence could not be "
                            "attributed to reviewed code")
        return problems

    run = lab5_mod.Lab5Run(controller, docker, doc=compose_mod.render(manifest), host_problems=host_problems,
                           host_ipv6_default_route=host_ipv6_default_route,
                           expected_runtime=provenance_mod.expected_runtime(repo), local_dir=LOCAL,
                           provenance=provenance, source_sha256=provenance["source_sha256"])
    run.execute()
    path, verdict = run.write_bundle(evidence_dir)
    print(f"LAB-5 {run.session_id}: {verdict}; evidence {path}")
    if run.results["cleanup"]["status"] != lab5_mod.PASSED:
        print("CLEANUP FAILED: run `python -m validation_lab.controller down` and check `docker compose ps -a`",
              file=sys.stderr)
        return EXIT_REFUSED
    return {"PASS": EXIT_OK, "INCOMPLETE": EXIT_NOT_READY}.get(verdict, EXIT_REFUSED)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m validation_lab.controller")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    sub.add_parser("render-compose")
    fr = sub.add_parser("freeze")
    fr.add_argument("manifest_dir")
    sub.add_parser("prepare")
    sub.add_parser("up")
    sub.add_parser("down")
    l5 = sub.add_parser("lab5")
    l5.add_argument("--evidence", required=True, help="directory for the sanitized evidence bundle (outside git)")
    rn = sub.add_parser("run")
    rn.add_argument("manifest_dir", nargs="?")
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            problems = static_problems()
            images = load_lock(LOCK)
            print(json.dumps({"static_problems": problems, "unpinned_images": unpinned(images),
                              "lab5_isolation_verified": LAB5_ISOLATION_VERIFIED}, indent=2))
            if problems:
                return EXIT_REFUSED
            return EXIT_NOT_READY if unpinned(images) else EXIT_OK
        if args.command == "render-compose":
            manifest = load_manifest(TARGETS)
            doc = compose_mod.render(manifest)
            problems = compose_mod.static_check(doc, manifest)
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return EXIT_REFUSED
            compose_mod.COMPOSE_PATH.write_text(compose_mod.dumps(doc), encoding="utf-8", newline="\n")
            print(f"wrote {compose_mod.COMPOSE_PATH.relative_to(compose_mod.REPO_ROOT).as_posix()}")
            return EXIT_OK
        if args.command == "freeze":
            directory = Path(args.manifest_dir)
            lock = freeze(directory, directory / "CHANGES.md")
            print(f"frozen {lock['manifest_version']} sha256 {lock['manifest_sha256']}")
            return EXIT_OK
        if args.command == "run":
            if args.manifest_dir:
                verify_frozen(args.manifest_dir)
            raise ControllerRefused("scans are refused until LAB-5 has verified isolation (architecture §11)")

        images = load_lock(LOCK)
        if unpinned(images) and args.command in ("prepare", "up", "lab5"):
            raise ControllerRefused(f"images.lock has unpinned images {unpinned(images)}; acquire and pin them "
                                    "first (validation_lab/README.md)")
        manifest = load_manifest(TARGETS)
        docker = DockerCLI(services=compose_mod.render(manifest)["services"])
        controller = Controller(manifest, docker, local_dir=LOCAL)
        try:
            docker.run("version", "--format", "{{.Server.Version}}")
        except (DockerError, OSError) as exc:
            raise ControllerRefused("Docker Engine is not available on this host") from exc
        if args.command == "prepare":
            controller.execute(controller.prepare_plan(images))
            ids = {name: docker.run("image", "inspect", "--format", "{{.Id}}", f"lilith-lab/{name}:lab4").strip()
                   for name in ("certgen", "fixture", "harness", "capture")}
            LOCAL.mkdir(exist_ok=True)
            (LOCAL / "prepared.json").write_text(json.dumps(ids, indent=2, sort_keys=True), encoding="utf-8")
            try:
                git_sha = provenance_mod.git(compose_mod.REPO_ROOT, "rev-parse", "HEAD")
            except RuntimeError:
                git_sha = None
            source = {"source_sha256": protocol.source_digest(compose_mod.REPO_ROOT), "git_sha": git_sha}
            (LOCAL / PREPARED_SOURCE).write_text(json.dumps(source, indent=2, sort_keys=True), encoding="utf-8")
            return EXIT_OK
        if args.command == "up":
            controller.bring_up(up_problems(controller, docker, images))   # waits for readiness; tears down otherwise
            return EXIT_OK
        if args.command == "lab5":
            return run_lab5(controller, docker, images, args.evidence)
        controller.execute(controller.down_plan())
        return EXIT_OK
    except (ControllerRefused, LockError, FreezeError, compose_mod.ComposeError, DockerError, LabError) as exc:
        print(f"CONTROLLER REFUSED: {exc}", file=sys.stderr)
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main())
