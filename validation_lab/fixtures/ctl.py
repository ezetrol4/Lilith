"""In-container control commands, run by the controller only through the Docker API
(`docker exec -i <container> python -m validation_lab.fixtures.ctl …`). There is no network
control channel: fixtures serve lab traffic only.

    ctl arm    --state-dir D   < arm.json     (binds the log to run/manifest/scenario/pass/nonce)
    ctl disarm --state-dir D                  (every further request is refused and logged unarmed)
    ctl drain  --state-dir D                  (prints log.jsonl and unarmed.jsonl as one JSON object)
    ctl state  --state-dir D                  (prints the application state digest)
    ctl ready  --state-dir D --expect tcp:80 [--expect udp:53 …]
                                              (readiness from ready.json + /proc; no connection)
"""
import argparse
import json
import os
import sys
from pathlib import Path

from .common import APP_DIR, ARM_FILE, LOG_FILE, FixtureError, readiness, state_digest, validate_arm


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def arm(state_dir: Path, raw: str) -> dict:
    record = validate_arm(json.loads(raw))
    (state_dir / APP_DIR).mkdir(parents=True, exist_ok=True)
    for name in (LOG_FILE, "unarmed.jsonl"):
        path = state_dir / name
        if path.exists():
            path.unlink()                # each epoch starts an empty chain; the controller drained it
    _atomic_write(state_dir / ARM_FILE, json.dumps(record, sort_keys=True))
    return {"armed": record["nonce"]}


def disarm(state_dir: Path) -> dict:
    path = state_dir / ARM_FILE
    if path.exists():
        path.unlink()
    return {"armed": None}


def drain(state_dir: Path) -> dict:
    def lines(name):
        path = state_dir / name
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return {"log": lines(LOG_FILE), "unarmed": lines("unarmed.jsonl")}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ctl")
    parser.add_argument("command", choices=("arm", "disarm", "drain", "state", "ready"))
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--expect", action="append", default=[])
    args = parser.parse_args(argv)
    state_dir = Path(args.state_dir)
    try:
        if args.command == "arm":
            result = arm(state_dir, sys.stdin.read())
        elif args.command == "disarm":
            result = disarm(state_dir)
        elif args.command == "drain":
            result = drain(state_dir)
        elif args.command == "ready":
            result = readiness(state_dir, args.expect)
        else:
            result = state_digest(state_dir)
    except (FixtureError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
