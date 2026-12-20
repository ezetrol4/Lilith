"""Harness side of the controller channel (LAB-4): `MailboxObservers`.

There is no network path between the harness and the controller. The harness writes numbered
request files into its private `mailbox` volume and waits for the matching response file; the
host-side controller reaches the volume only through the Docker API (`docker compose exec harness
python -m validation_lab.harness.mailbox take|give <n>`). Responses carry sealed
`protocol.Evidence`, which the runner verifies; a missing or late response is an `EvidenceError`
(the run aborts INVALID).

Imports nothing from Lilith; the `take`/`give` helpers open no sockets.
"""
import argparse
import json
import sys
import time
from pathlib import Path

from validation_lab.protocol import EvidenceError, from_json, to_json

DEFAULT_DIR = "/lab-io/mailbox"
DEFAULT_TIMEOUT_S = 900.0


def _write_atomic(path: Path, text: str) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _poll(path: Path, timeout_s: float, sleep=time.sleep, clock=time.monotonic) -> str | None:
    deadline = clock() + timeout_s
    while clock() < deadline:
        if path.is_file():
            return path.read_text(encoding="utf-8")
        sleep(0.2)
    return None


class MailboxObservers:
    def __init__(self, directory=DEFAULT_DIR, timeout_s=DEFAULT_TIMEOUT_S, wait=_poll):
        self.directory, self.timeout_s, self.wait = Path(directory), timeout_s, wait
        self.seq = 0

    def _call(self, op: str, **args):
        self.seq += 1
        _write_atomic(self.directory / f"req-{self.seq:06d}.json", json.dumps({"seq": self.seq, "op": op, "args": args},
                                                                              sort_keys=True))
        text = self.wait(self.directory / f"resp-{self.seq:06d}.json", self.timeout_s)
        if text is None:
            raise EvidenceError(f"controller did not answer {op} in time")
        try:
            response = json.loads(text)
        except ValueError as exc:
            raise EvidenceError(f"controller answer to {op} is malformed") from exc
        if response.get("seq") != self.seq or response.get("ok") is not True:
            raise EvidenceError(f"controller refused {op}")
        return response.get("result")

    def prepare_run(self, run_id, manifest_sha256, canaries) -> bytes:
        key = self._call("prepare_run", run_id=run_id, manifest_sha256=manifest_sha256, canaries=canaries)
        try:
            return bytes.fromhex(key)
        except (TypeError, ValueError) as exc:
            raise EvidenceError("controller returned no evidence key") from exc

    def before_scenario(self, scenario_id, pass_no):
        return from_json(self._call("before_scenario", scenario_id=scenario_id, pass_no=pass_no))

    def drain_requests(self, binding, scanner):
        return from_json(self._call("drain_requests", binding=binding.as_dict(), scanner=scanner))

    def after_scenario(self, binding):
        return from_json(self._call("after_scenario", binding=binding.as_dict()))


def main(argv=None) -> int:
    """`take <n>`: print request n (controller reads it via docker exec). `give <n>`: store the
    response for request n from stdin."""
    parser = argparse.ArgumentParser(prog="validation_lab.harness.mailbox")
    parser.add_argument("action", choices=("take", "give"))
    parser.add_argument("seq", type=int)
    parser.add_argument("--dir", default=DEFAULT_DIR)
    args = parser.parse_args(argv)
    directory = Path(args.dir)
    if args.action == "take":
        path = directory / f"req-{args.seq:06d}.json"
        if not path.is_file():
            print(json.dumps({"pending": True}))
            return 3
        sys.stdout.write(path.read_text(encoding="utf-8"))
        return 0
    text = sys.stdin.read()
    json.loads(text)
    _write_atomic(directory / f"resp-{args.seq:06d}.json", text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["MailboxObservers", "to_json"]
