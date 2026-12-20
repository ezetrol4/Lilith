"""Dedicated lab process entry point.

    python -m validation_lab preflight <manifest> <target-id>...
    python -m validation_lab validate  <manifest-dir>
    python -m validation_lab run       <manifest-dir> [--scenario ID ...] --evidence <dir>
    python -m validation_lab lab5-probe {isolation,detector,conformance}

- `preflight` (LAB-2): manifest validation → isolation verification → enter and leave the lab
  network scope (seam check and self-test). Scans nothing.
- `validate` (LAB-3): validates a manifest directory (`targets.toml` + `scenarios/*.toml`) and
  prints a summary. Opens no socket.
- `lab5-probe` (LAB-5): one phase of the isolation dry run, run by the host-side controller
  (`python -m validation_lab.controller lab5`) through `docker compose exec`. No scan; prints one
  JSON object (`validation_lab.harness.lab5`).
- `run`: refused (exit 2) before any scan until LAB-5 has verified isolation. The runner needs the
  LAB-4 controller's sealed evidence (mailbox observers) and a frozen manifest. Every failure exits
  non-zero (fail closed).

Exit codes: 0 passed, 2 refused, 3 aborted.
"""
import argparse
import sys

EXIT_OK, EXIT_REFUSED, EXIT_ABORT = 0, 2, 3


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m validation_lab")
    sub = parser.add_subparsers(dest="command", required=True)
    pre = sub.add_parser("preflight", help="verify manifest, isolation and the lab network scope; scan nothing")
    pre.add_argument("manifest")
    pre.add_argument("targets", nargs="+", metavar="target-id")
    val = sub.add_parser("validate", help="validate a manifest directory; scan nothing")
    val.add_argument("manifest_dir")
    run = sub.add_parser("run", help="run scenarios (refused until LAB-5 has verified isolation)")
    run.add_argument("manifest_dir")
    run.add_argument("--scenario", action="append", default=[])
    run.add_argument("--evidence", required=True)
    probe = sub.add_parser("lab5-probe", help="LAB-5 isolation dry-run probe (no scan); run by the controller")
    probe.add_argument("phase", choices=("isolation", "detector", "conformance"))
    args = parser.parse_args(argv)

    if args.command == "lab5-probe":
        from .harness import lab5
        return lab5.main(args.phase, sys.stdin, sys.stdout)

    from .harness.errors import LabAbort, LabError
    from .harness.manifest import load_manifest
    try:
        if args.command == "preflight":
            from .harness.isolation import verify_isolation
            manifest = load_manifest(args.manifest)
            attestation = verify_isolation(manifest)
            from .harness.scope import LabNetworkScope
            with LabNetworkScope(manifest, attestation, args.targets):
                pass
            print("preflight passed: manifest valid, isolation verified, lab scope self-test passed")
        elif args.command == "validate":
            manifest = _load_directory(args.manifest_dir, load_manifest)
            modes = {}
            for scenario in manifest.scenarios:
                modes[scenario.mode] = modes.get(scenario.mode, 0) + 1
            print(f"manifest {manifest.manifest_version} valid: {len(manifest.targets)} targets, "
                  f"{len(manifest.scenarios)} scenarios {dict(sorted(modes.items()))}, sha256 {manifest.digest}")
        else:
            from .harness.errors import LabConfigurationError
            _load_directory(args.manifest_dir, load_manifest)
            # Scans need the host-side controller (mailbox observers, sealed evidence) and an
            # isolation dry run verified in LAB-5; until then this command refuses before any scan.
            raise LabConfigurationError("scans are refused until LAB-5 has verified isolation; runs are "
                                        "driven by the host-side controller (python -m validation_lab.controller)")
    except LabAbort as exc:
        print(f"LAB ABORT: {exc}", file=sys.stderr)
        return EXIT_ABORT
    except LabError as exc:
        print(f"LAB REFUSED: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    return EXIT_OK


def _load_directory(path, load_manifest):
    from pathlib import Path
    from .harness.errors import LabConfigurationError
    if not Path(path).is_dir():
        raise LabConfigurationError("a manifest directory (targets.toml + scenarios/*.toml) is required")
    return load_manifest(path)


if __name__ == "__main__":
    sys.exit(main())
