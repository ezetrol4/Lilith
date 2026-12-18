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


IPV6_CONF = Path("/proc/sys/net/ipv6/conf")
IPV6_PREREQUISITE = "net.ipv6.conf.default.disable_ipv6=1"


def host_ipv6_prerequisites(conf=None, system=platform.system) -> tuple[list[str], dict]:
    """(problems, observed): read-only check of the host IPv6 prerequisite (architecture §4.6).
    Docker creates the lab bridges and the host ends of the veths at `up`; they inherit
    `net.ipv6.conf.default`, so with default.disable_ipv6=0 they get link-local addresses and
    emit Router Solicitations and MLD reports onto the lab links. The operator applies the
    setting (temporary, per boot); this never writes a host setting."""
    conf = Path(conf or IPV6_CONF)
    if system() != "Linux":
        return ["host IPv6 prerequisite cannot be verified on a non-Linux host"], {"verifiable": False}
    if not conf.is_dir():
        return [], {"kernel_ipv6": False}                     # IPv6 not in the kernel at all
    observed = {"kernel_ipv6": True}
    for scope in ("default", "all"):
        try:
            observed[f"{scope}.disable_ipv6"] = (conf / scope / "disable_ipv6").read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            observed[f"{scope}.disable_ipv6"] = None
    value = observed["default.disable_ipv6"]
    if value == "1":
        return [], observed
    state = "unreadable" if value is None else f"is {value}"
    return [f"host IPv6 prerequisite missing: net.ipv6.conf.default.disable_ipv6 {state}. Docker's lab bridges "
            "and veths would get IPv6 link-local addresses and send Router Solicitations / MLD onto the lab "
            f"links. As the operator, apply it for this boot only: `sudo sysctl -w {IPV6_PREREQUISITE}` (not "
            "persistent; restore the VM snapshot after the run). The controller never changes host settings."], \
        observed


PREPARED_SOURCE = "prepared-source.json"


def prepared_source(local=None) -> dict:
    path = (local or LOCAL) / PREPARED_SOURCE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def prepared_source_problems(local=None) -> list[str]:
    """The lab images must have been prepared from exactly the current working tree's image source
    set (`protocol.source_digest`); otherwise a stale image could pass for the reviewed code."""
    recorded = prepared_source(local)
    if not recorded.get("source_sha256"):
        return ["provenance: no record of `controller prepare` on this host (prepared-source.json missing or "
                "unreadable): run `controller prepare` on this commit (acquisition phase)"]
    if recorded["source_sha256"] != protocol.source_digest(compose_mod.REPO_ROOT):
        commit = str(recorded.get("git_sha") or "an unrecorded commit")[:40]
        return [f"provenance mismatch: the lab images were prepared from another source tree ({commit}); the "
                "checkout differs from it (stale images): run `controller prepare` on this commit "
                "(acquisition phase)"]
    return []


def prepared_images(local=None) -> dict:
    """The image IDs `controller prepare` recorded (Phase A, host-local `prepared.json`): a prepare
    record, not a measurement of this run. Unreadable → {} (every consumer then fails closed)."""
    path = Path(local or LOCAL) / "prepared.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (OSError, ValueError):
        return {}
    return {str(k)[:40]: str(v)[:80] for k, v in data.items()} if isinstance(data, dict) else {}


def observed_images(docker, names) -> dict:
    """The image IDs the local Docker daemon holds now for the prepared tags (measured)."""
    return {name: docker.run("image", "inspect", "--format", "{{.Id}}", f"lilith-lab/{name}:lab4",
                             check=False).strip()[:80] for name in names}


def up_problems(controller, docker, images) -> list[str]:
    """The `up` pre-checks (architecture §4.4 step 1, §4.6): static compose, pins, prepared image
    IDs unchanged and built from this source tree, host IPv6 prerequisite, no route overlap, no
    IPv4 default route."""
    manifest = controller.manifest
    prepared = prepared_images()
    current = observed_images(docker, prepared)
    routes = host_routes()
    return controller.precheck(
        lock_images=images,
        static_problems=static_problems() + prepared_source_problems() + host_ipv6_prerequisites()[0],
        route_overlaps=hostroutes.overlaps([manifest.lab_subnet, manifest.forbidden_subnet], routes or []),
        prepared_ok=bool(prepared) and current == prepared,
        host_default_route=routes is None or hostroutes.has_default_route(routes))


def run_lab5(controller, docker, images, evidence_dir) -> int:
    manifest = controller.manifest
    repo = compose_mod.REPO_ROOT

    git_state = provenance_mod.git_state(repo)
    _, ipv6_observed = host_ipv6_prerequisites()
    prepared = prepared_source()
    images_prepared = prepared_images()
    provenance = {
        "git_sha": git_state.head, "tree_clean": git_state.clean, "git": git_state.as_dict(),
        "source_sha256": protocol.source_digest(repo),
        "prepared_source_sha256": str(prepared.get("source_sha256"))[:64] if prepared else None,
        "prepared_git_sha": str(prepared.get("git_sha"))[:64] if prepared.get("git_sha") else None,
        "host_ipv6": ipv6_observed,
        "compose_sha256": provenance_mod.sha256_file(compose_mod.COMPOSE_PATH),
        "images_lock_sha256": provenance_mod.sha256_file(LOCK),
        "requirements_sha256": provenance_mod.sha256_file(repo / "requirements.txt"),
        "base_digests_match": verify_local(images, docker),
        "docker_server": docker.run("version", "--format", "{{.Server.Version}}", check=False).strip()[:40],
        "compose_version": docker.compose("version", "--short", check=False).strip()[:40],
        "host": lab5_mod.host_os(),
        "images": {"prepared": images_prepared, "observed": observed_images(docker, images_prepared)},
    }
    def host_problems():
        problems = up_problems(controller, docker, images)
        if not provenance["base_digests_match"] or not all(provenance["base_digests_match"].values()):
            problems.append("a locally present base image does not carry the locked registry digest")
        if git_state.problem():
            problems.append(git_state.problem())
        return problems

    run = lab5_mod.Lab5Run(controller, docker, doc=compose_mod.render(manifest), host_problems=host_problems,
                           host_ipv6_default_route=host_ipv6_default_route,
                           expected_runtime=provenance_mod.expected_runtime(repo), local_dir=LOCAL,
                           provenance=provenance, source_sha256=provenance["source_sha256"],
                           prepared_images=images_prepared, expected_pins=provenance_mod.requirement_pins(repo))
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
            state = provenance_mod.git_state(compose_mod.REPO_ROOT)
            if state.problem():
                print(f"WARNING: {state.problem()}", file=sys.stderr)      # recorded; `lab5` refuses it later
            source = {"source_sha256": protocol.source_digest(compose_mod.REPO_ROOT), "git_sha": state.head,
                      "git_status": state.status}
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
