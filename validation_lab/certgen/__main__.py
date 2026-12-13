import argparse
import sys
import tempfile

from . import CertgenError, build_plan, execute, load_spec


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m validation_lab.certgen")
    parser.add_argument("--spec", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        spec = load_spec(args.spec)
        with tempfile.TemporaryDirectory() as work:
            execute(build_plan(spec, args.out, work))
    except CertgenError as exc:
        print(f"certgen refused: {exc}", file=sys.stderr)
        return 2
    print("certgen done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
