"""Dedicated lab process entry point: `python -m validation_lab preflight <manifest.toml> <target-id>...`

LAB-2 provides only the preflight: manifest validation → isolation verification → entering and
leaving the lab network scope (seam integrity + self-test). No scan, scenario or probe is run;
scenario execution arrives with LAB-3. Every failure exits non-zero (fail closed).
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
    args = parser.parse_args(argv)

    from .harness.errors import LabAbort, LabError
    from .harness.isolation import verify_isolation
    from .harness.manifest import load_manifest
    try:
        manifest = load_manifest(args.manifest)
        attestation = verify_isolation(manifest)
        from .harness.scope import LabNetworkScope
        with LabNetworkScope(manifest, attestation, args.targets):
            pass
    except LabAbort as exc:
        print(f"LAB ABORT: {exc}", file=sys.stderr)
        return EXIT_ABORT
    except LabError as exc:
        print(f"LAB REFUSED: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    print("preflight passed: manifest valid, isolation verified, lab scope self-test passed")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
