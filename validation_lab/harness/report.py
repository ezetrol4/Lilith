"""Evidence report (architecture.md §7): `report.json` (normative), `report.md`, `requests/*.tsv`,
`SHA256SUMS`, then the canary scan over the bundle.

Verdict (fail closed):
- `INVALID` if the run aborted, if LAB-AC-1, -2, -3 or -9 failed (§9: stop, block release), or if
  any acceptance criterion was not measured (evidence incomplete). LAB-3 cannot measure the
  isolation criteria, so a LAB-3 report is never PASS without controller evidence (LAB-4/5).
- `FAIL` if any other criterion failed.
- `PASS` only if all thirteen criteria were measured and passed.

The report carries no evidence strings and no request bodies; findings appear only as their
normalized comparison tuples. No coverage percentage or OWASP score is computed.
"""
import hashlib
import json
from pathlib import Path

from .canary import scan_tree, summarize

ACCEPTANCE_IDS = tuple(f"LAB-AC-{n}" for n in range(1, 14))
STOP_CRITERIA = frozenset({"LAB-AC-1", "LAB-AC-2", "LAB-AC-3", "LAB-AC-9"})
VERDICTS = ("PASS", "FAIL", "INVALID")
TOP_LEVEL_KEYS = ("run", "provenance", "images", "environment_deltas", "preflight", "isolation",
                  "scenarios", "metrics", "reproducibility", "redaction", "acceptance")
PASSED, FAILED, NOT_MEASURED = "PASS", "FAIL", "NOT_MEASURED"
# Raw packet captures, response/request bodies, credentials and database dumps never enter a report.
_RAW_MATERIAL_KEYS = frozenset({"evidence", "body", "request_body", "response_body", "pcap", "raw_pcap", "packets",
                                "dump", "db_dump", "database_dump", "password", "passwords", "credential",
                                "credentials", "cookie", "cookies", "authorization", "secret", "token", "key"})


class ReportError(ValueError):
    pass


def compute_verdict(acceptance: list[dict], abort_reason: str | None) -> str:
    by_id = {a["id"]: a["result"] for a in acceptance}
    if abort_reason:
        return "INVALID"
    if set(by_id) != set(ACCEPTANCE_IDS) or any(r == NOT_MEASURED for r in by_id.values()):
        return "INVALID"
    if any(by_id[i] == FAILED for i in STOP_CRITERIA):
        return "INVALID"
    return "FAIL" if any(r == FAILED for r in by_id.values()) else "PASS"


def build_report(*, run: dict, provenance: dict, images: list, environment_deltas: list, preflight: list,
                 isolation: dict, scenarios: list, metrics: dict, reproducibility: dict, redaction: dict,
                 acceptance: list) -> dict:
    report = {
        "run": dict(run),
        "provenance": provenance, "images": images, "environment_deltas": environment_deltas,
        "preflight": preflight, "isolation": isolation, "scenarios": scenarios, "metrics": metrics,
        "reproducibility": reproducibility, "redaction": redaction, "acceptance": acceptance,
    }
    report["run"]["verdict"] = compute_verdict(acceptance, run.get("abort_reason"))
    validate_report(report)
    return report


def validate_report(report: dict) -> None:
    if not isinstance(report, dict) or tuple(report) != TOP_LEVEL_KEYS:
        raise ReportError(f"report keys must be exactly {TOP_LEVEL_KEYS}")
    run = report["run"]
    for key in ("run_id", "started_utc", "ended_utc", "verdict", "abort_reason"):
        if key not in run:
            raise ReportError(f"run.{key} is missing")
    if run["verdict"] not in VERDICTS:
        raise ReportError("run.verdict is not PASS / FAIL / INVALID")
    ids = [a.get("id") for a in report["acceptance"]]
    if ids != list(ACCEPTANCE_IDS):
        raise ReportError("acceptance must list LAB-AC-1 … LAB-AC-13 in order")
    for a in report["acceptance"]:
        if a.get("result") not in (PASSED, FAILED, NOT_MEASURED):
            raise ReportError(f"{a['id']}: result must be PASS / FAIL / NOT_MEASURED")
    if run["verdict"] != compute_verdict(report["acceptance"], run["abort_reason"]):
        raise ReportError("run.verdict does not follow from the acceptance results")
    for section in ("assessed_scope", "separate"):
        if section not in report["metrics"]:
            raise ReportError(f"metrics.{section} is missing")
    for key in _all_keys(report):
        lowered = key.lower()
        if lowered in _RAW_MATERIAL_KEYS or lowered.endswith(("_pcap", "_dump", "_body")):
            raise ReportError(f"the report must not carry {key} (raw material stays out of reports)")
        if "percent" in lowered or "owasp_score" in lowered or lowered == "coverage":
            raise ReportError("the report must not compute coverage percentages or OWASP scores")


def _all_keys(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _all_keys(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _all_keys(item)


def render_markdown(report: dict) -> str:
    run = report["run"]
    lines = [f"# Lilith Validation Lab report — {run['run_id']}", "",
             f"- Verdict: **{run['verdict']}**",
             f"- Started / ended (UTC): {run['started_utc']} / {run['ended_utc']}"]
    if run.get("abort_reason"):
        lines.append(f"- Abort reason: {run['abort_reason']}")
    lines += ["", "This report states what was validated within coverage matrix §2.1 only. It makes no "
              "OWASP coverage percentage or full-coverage claim.", "", "## Acceptance", "",
              "| Criterion | Result | Measured |", "|---|---|---|"]
    for a in report["acceptance"]:
        lines.append(f"| {a['id']} | {a['result']} | {_cell(a.get('measured', ''))} |")
    lines += ["", "## Metrics (assessed scope)", "", "| Class | Count |", "|---|---|"]
    for name, count in report["metrics"]["assessed_scope"].items():
        lines.append(f"| {name} | {count} |")
    lines += ["", "## Reported separately", "", "| Class | Count |", "|---|---|"]
    for name, count in report["metrics"]["separate"].items():
        lines.append(f"| {name} | {count} |")
    lines += ["", "## Scenarios", "", "| Scenario | Mode | Verdict |", "|---|---|---|"]
    for s in report["scenarios"]:
        lines.append(f"| {s['id']} | {s['mode']} | {s['verdict']} |")
    lines.append("")
    return "\n".join(lines)


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _tsv_field(value) -> str:
    return str(value if value is not None else "").replace("\t", " ").replace("\r", " ").replace("\n", " ")


def write_bundle(report: dict, evidence_root, request_logs: dict, canaries) -> tuple[Path, dict]:
    """Writes the bundle, then scans it for canaries. A failing hit quarantines the bundle (the
    directory is renamed `<run-id>.QUARANTINED`); the caller must treat the run as failed (AC-9).
    Returns (bundle path, redaction summary)."""
    validate_report(report)
    bundle = Path(evidence_root) / report["run"]["run_id"]
    bundle.mkdir(parents=True, exist_ok=False)     # never overwrite an earlier bundle
    (bundle / "requests").mkdir()
    for name, records in sorted(request_logs.items()):
        rows = ["method\turl\tstatus\tbody_bytes\tbody_sha256"]
        rows += ["\t".join(_tsv_field(v) for v in (r.method, r.url, r.status, r.body_bytes, r.body_sha256))
                 for r in records]
        (bundle / "requests" / f"{name}.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (bundle / "report.json").write_text(json.dumps(report, indent=2, sort_keys=False, ensure_ascii=False) + "\n",
                                        encoding="utf-8")
    (bundle / "report.md").write_text(render_markdown(report), encoding="utf-8")
    sums = []
    for path in sorted(p for p in bundle.rglob("*") if p.is_file()):
        sums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(bundle).as_posix()}")
    (bundle / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")

    hits = scan_tree(bundle, canaries)
    artifacts = sum(1 for p in bundle.rglob("*") if p.is_file())
    summary = summarize(hits, canaries, artifacts)
    if summary["archive_hits"]:
        quarantined = bundle.with_name(bundle.name + ".QUARANTINED")
        bundle.rename(quarantined)
        bundle = quarantined
        (bundle / "QUARANTINE_REASON").write_text(
            "Canary occurrence(s) found in archived artifacts (LAB-AC-9). Do not distribute.\n"
            + "".join(f"{loc['canary']} in {loc['artifact']} at {loc['offset']}\n"
                      for loc in summary["occurrence_locations"]), encoding="utf-8")
    return bundle, summary
