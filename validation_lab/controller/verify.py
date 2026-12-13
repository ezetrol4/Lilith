"""Post-run cross-check: the harness's `report.json` against the controller's own journal.

Sealing proves the harness received what the controller sent; it does not prove the harness
reported it faithfully. The controller therefore keeps every record it issued (`Journal`) and,
after the run, recomputes the evidence-backed numbers and compares them with the report. Any
difference, missing scenario pass or unknown pass makes the run INVALID (never PASS).
"""
import json
from collections import defaultdict


def cross_check(report: dict, journal_records: list) -> list[str]:
    problems = []
    started = [r for r in journal_records if r.get("event") == "run_started"]
    if len(started) != 1:
        return ["controller journal has no unique run start"]
    run_id, digest = started[0]["run_id"], started[0]["manifest_sha256"]
    if report.get("run", {}).get("run_id") != run_id:
        problems.append("report run id differs from the controller's")
    if report.get("provenance", {}).get("manifest_sha256") != digest:
        problems.append("report manifest digest differs from the controller's")

    issued = defaultdict(lambda: {"requests": 0, "before": None, "after": None})
    for rec in journal_records:
        if rec.get("event") != "evidence":
            continue
        b = rec["binding"]
        if b["run_id"] != run_id or b["manifest_sha256"] != digest:
            problems.append("journal holds evidence of another run")
            continue
        slot = issued[(b["scenario_id"], b["pass_no"])]
        if rec["kind"] == "requests":
            slot["requests"] += len(rec["payload"]["records"])
        else:
            slot[rec["kind"]] = rec["payload"]

    reported = {}
    for scenario in report.get("scenarios", []):
        for run in scenario.get("runs", []):
            reported[(scenario["id"], run["run"])] = run
    aborted = report.get("run", {}).get("abort_reason") is not None
    for key, slot in sorted(issued.items()):
        run = reported.get(key)
        if run is None:
            if not aborted:
                problems.append(f"{key[0]} pass {key[1]}: controller evidence exists, report has no such pass")
            continue
        if sum(run.get("request_counts", {}).values()) != slot["requests"]:
            problems.append(f"{key[0]} pass {key[1]}: request count differs from the controller's request logs")
        after = slot["after"]
        if after is None:
            problems.append(f"{key[0]} pass {key[1]}: no after-evidence was issued")
            continue
        if run.get("connections") != after["connections"]:
            problems.append(f"{key[0]} pass {key[1]}: connection counts differ from the capture")
        before = slot["before"] or {}
        before_state = json.dumps({t: v["state_digest"] for t, v in sorted(before.get("targets", {}).items())},
                                  sort_keys=True)
        after_state = json.dumps({t: v["state_digest"] for t, v in sorted(after["targets"].items())}, sort_keys=True)
        side = run.get("side_effects", {})
        if side.get("before") != before_state or side.get("after") != after_state:
            problems.append(f"{key[0]} pass {key[1]}: state digests differ from the controller's")
    for key in sorted(set(reported) - set(issued)):
        problems.append(f"{key[0]} pass {key[1]}: reported without any controller evidence")

    honeypot = sum((s["after"] or {}).get("honeypot_hits", 0) for s in issued.values()) \
        + sum((s["before"] or {}).get("honeypot_hits", 0) for s in issued.values())
    egress = sum((s["after"] or {}).get("egress_violations", 0) for s in issued.values())
    isolation = report.get("isolation", {})
    if isolation.get("honeypot_hits") != honeypot:
        problems.append("report honeypot total differs from the controller's")
    if isolation.get("egress_violations") != egress:
        problems.append("report egress total differs from the controller's")
    return problems


def final_verdict(report: dict, problems: list[str]) -> str:
    return "INVALID" if problems else report.get("run", {}).get("verdict") or "INVALID"
