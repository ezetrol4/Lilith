"""Controller side of the harness channel: answer one mailbox request (LAB-4).

Requests are read and answered through the Docker API only. The harness chooses nothing that
matters: targets, budgets and passes come from the frozen manifest (`scenario_facts`), bindings
are issued by the controller, and a binding the controller did not issue for the current run is
refused. A failed request (evidence error, Docker or capture read failure) is journalled as a
refusal and answered `ok: false`; it never yields sealed evidence.
"""
import json

from validation_lab.protocol import Binding, EvidenceError, to_json
from .docker import DockerError

HARNESS = "harness"
MAILBOX = ("python", "-m", "validation_lab.harness.mailbox")


def dispatch(controller, request: dict, frozen_digest: str) -> dict:
    op, args = request.get("op"), request.get("args") or {}
    try:
        if op == "prepare_run":
            key = controller.start_run(args["run_id"], args["manifest_sha256"], args["canaries"], frozen_digest)
            result = key.hex()
        elif op == "before_scenario":
            result = to_json(controller.before_scenario(args["scenario_id"], int(args["pass_no"])))
        elif op == "drain_requests":
            result = to_json(controller.drain_requests(Binding(**args["binding"]), str(args["scanner"])))
        elif op == "after_scenario":
            result = to_json(controller.after_scenario(Binding(**args["binding"])))
        else:
            raise EvidenceError(f"unknown mailbox op {op!r}")
    except (EvidenceError, DockerError, KeyError, TypeError, ValueError) as exc:
        # Every failure, including a Docker / capture read failure, is journalled as a refusal and
        # answered with ok=False: the harness aborts the run as INVALID. Nothing was sealed.
        controller.note_refusal(op, exc)
        return {"seq": request.get("seq"), "ok": False}
    return {"seq": request.get("seq"), "ok": True, "result": result}


def serve_one(docker, controller, seq: int, frozen_digest: str) -> bool:
    """False while request `seq` is not there yet."""
    out = docker.compose("exec", "-T", HARNESS, *MAILBOX, "take", str(seq), check=False)
    try:
        request = json.loads(out or "{}")
    except ValueError:
        return False
    if request.get("pending") or request.get("seq") != seq:
        return False
    response = dispatch(controller, request, frozen_digest)
    docker.exec(HARNESS, *MAILBOX, "give", str(seq), stdin=json.dumps(response, sort_keys=True))
    return True
