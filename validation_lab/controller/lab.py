"""Controller core: pre-checks, gated phases and per-scenario evidence (LAB-4).

Nothing here starts the lab on import or in tests; every Docker call goes through `DockerCLI`
(an argv allowlist), and tests inject a fake runner.

Evidence flow for one scenario pass (architecture.md §4.4 steps 2–4):

1. `before_scenario`: for each authorized target — drain and check that nothing touched it while
   it was disarmed, recreate the container (RECREATE reset), wait until the new fixture process is
   ready (`wait_ready`: bounded, fail closed), take the application-state digest,
   then arm it with a fresh epoch (nonce, epoch key, lab-side request budget, canaries). Lab DNS
   is armed with the same nonce (infrastructure cap); the honeypot is armed with budget 0.
2. `drain_requests` (after each scanner): verify each target's complete HMAC chain and attribute
   the new entries to that scanner.
3. `after_scenario`: final chain verification, disarm, state digest, honeypot log, capture
   summary for the binding's time window (egress, honeypot, gateway, IPv6, connections per port).
   The capture is read only through the fixed unprivileged offline reader, and only after
   tcpdump's own counters confirm it complete (`confirmed_capture_counters`: 0 kernel/interface
   drops, every packet the kernel accepted written; the file then holds at least as many records
   as tcpdump wrote). Missing counters, an unconfirmed flush, packet loss, an unreadable, malformed
   or inconsistent capture is a `CaptureNotConfirmed` / `CapturePacketLoss` / `CaptureUnreadable` /
   `CaptureInconsistentError` (EvidenceError): nothing is sealed, the failure is journalled and the
   run is poisoned, so no later evidence of that run is ever sealed (the harness aborts INVALID).
   The read is *closed* (`read_capture_closed`, F1 of the review of `9367f72`): one more counters
   line after the read must show every accepted packet read (bounded re-reads, else
   `CaptureNotClosed`). Every record not accounted by an earlier pass is accounted once
   (`capture.account`, unchanged-prefix check) in `between_windows` (since the previous pass,
   classified against the previous and the current allowlist), `window` or `after_window` (up to
   the closing line, current allowlist): nothing between or after windows is skipped. The
   residual after the last pass of a run is not read here (no run-end mailbox operation yet; a
   LAB-6 prerequisite, architecture §4.9).

Every result is sealed with the run's evidence key, bound to the scenario's `Binding` and
appended to the host-side journal before it is handed to the harness.
"""
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

import tomllib

from validation_lab.protocol import Binding, EvidenceError, new_binding, seal
from . import capture as capture_mod
from .docker import DockerCLI, DockerError
from .evidence import Journal, gate_refusals, to_request_records, verify_chain
from .lock import require_pinned, unpinned

STATE_DIR = "/run/lab"
CTL = ("python", "-m", "validation_lab.fixtures.ctl")
LAB_DNS_SERVICE = "lab-dns"
LAB_DNS_QUERY_CAP = 2000
# Readiness after `compose up` / `--force-recreate` (wait_ready). Bounded: at most
# READY_MAX_ATTEMPTS `ctl ready` execs, each limited to READY_EXEC_TIMEOUT_S, no new attempt after
# READY_DEADLINE_S; worst case about READY_DEADLINE_S + READY_EXEC_TIMEOUT_S. Not settings.
READY_DEADLINE_S = 30.0
READY_POLL_S = 0.5
READY_EXEC_TIMEOUT_S = 10.0
READY_MAX_ATTEMPTS = 60
_READY_IDENTITY = re.compile(r"^[1-9]\d*:\d+$")
_RUN_ID = re.compile(r"^run-\d{8}T\d{6}Z-[0-9a-f]{8}$")
# LAB-5 must record a verified isolation dry run before any scan may execute. Not a setting:
# changing it is a reviewed code change (architecture.md §6.5, §11). Recorded (architecture §4.10):
# infrastructure isolation only, evidence bound to commit 53809f9 (source digest 7d0961b9…7c93).
# It lifts only `refuse_scans` (`start_run`); `controller run` and `python -m validation_lab run`
# still refuse unconditionally until LAB-6 lifts them in a reviewed change.
LAB5_ISOLATION_VERIFIED = True
# Build order: certgen first (fixture and harness copy its output), then the rest.
BUILD_TARGETS = ("certgen", "fixture", "harness", "capture")


class ControllerRefused(Exception):
    pass


class CaptureUnreadable(EvidenceError):
    """The offline capture reader failed (tcpdump exit status, timeout, Docker error)."""


class CaptureInconsistentError(EvidenceError):
    """The capture output is malformed, its two passes disagree, or it contradicts the fixture
    logs (a target logged requests but the capture shows no packet to it)."""


class CaptureNotConfirmed(EvidenceError):
    """tcpdump's counters could not be obtained, or did not confirm that every packet the kernel
    accepted for the capture was written: the capture is not reliable evidence."""


class CapturePacketLoss(EvidenceError):
    """tcpdump reports kernel or interface drops: packets of the window may be missing."""

    def __init__(self, stats):
        super().__init__("the capture lost packets (kernel or interface drops)")
        self.stats = stats


class CaptureNotClosed(CaptureNotConfirmed):
    """After every bounded re-read, tcpdump still reported more accepted packets than the reader
    returned: some captured records are unaccounted (F1). Never a clean result."""

    def __init__(self, unread: int, attempts: int):
        super().__init__(f"{unread} accepted packet(s) not in the last read after {attempts} attempt(s)")
        self.unread, self.attempts = unread, attempts


@dataclass(frozen=True)
class CaptureRead:
    """One counters-confirmed read. `closing` (closed reads only): the counters line taken after
    the read, which accounts for every packet tcpdump accepted up to that moment."""
    packets_text: str
    syn_text: str
    counters: "capture_mod.CaptureStats"
    records: int
    closing: "capture_mod.CaptureStats | None" = None
    attempts: int = 1
    closed_utc: float | None = None
    closed: bool | None = None          # None: not a closed read; False: still unaccounted packets

    def closing_dict(self) -> dict | None:
        if self.closing is None:
            return None
        return {"captured": self.closing.captured, "received": self.closing.received,
                "dropped_by_kernel": self.closing.dropped, "dropped_by_interface": self.closing.if_dropped,
                "records_read": self.records, "unread_accepted": self.closing.received - self.records,
                "attempts": self.attempts, "closed": self.closed, "utc": self.closed_utc}


# tcpdump's counters (SIGUSR1 → container log): polling for a new line, then settle periods until
# every packet accepted by the first line is written. Not settings.
STATS_POLL_S = 0.5
STATS_POLLS = 20
FLUSH_ATTEMPTS = 3
# A closed read (`read_capture_closed`): after the read, one more counters line must show that the
# reader returned every packet tcpdump had accepted; otherwise read again, at most this many times.
CLOSE_ATTEMPTS = 3


class FixtureNotReady(EvidenceError):
    """A fixture did not become ready in time, or its readiness answer cannot be trusted. Fails the
    scenario (the mailbox reports the refusal; the harness aborts the run as INVALID)."""


def expected_listeners(manifest, service: str) -> tuple[str, ...]:
    """The listeners a fixture service must have, from its own reviewed spec (never from the
    manifest's raw ports, which include ports that must stay closed)."""
    from validation_lab.fixtures import honeypot, http_fixture        # stdlib only; no Lilith
    from .compose import SPECS_DIR, ZONES_DIR
    if service in {hp.id for hp in manifest.honeypots}:
        listeners = honeypot.expected_listeners()
    elif service == LAB_DNS_SERVICE or (ZONES_DIR / f"{service}.toml").is_file():
        listeners = [("tcp", 53), ("udp", 53)]
    elif (SPECS_DIR / f"{service}.toml").is_file():
        listeners = http_fixture.expected_listeners(http_fixture.load_spec(SPECS_DIR / f"{service}.toml"))
    else:
        raise FixtureNotReady(f"{service}: no fixture spec, zone or honeypot to derive listeners from")
    if not listeners:
        raise FixtureNotReady(f"{service}: the fixture declares no listener")
    return tuple(sorted(f"{proto}:{port}" for proto, port in listeners))


def parse_ready(service: str, out: str):
    """None for a transient answer (no output: the container or exec is not up yet); otherwise the
    validated status. Anything malformed or an explicit ctl error fails at once."""
    if not (out or "").strip():
        return None
    try:
        data = json.loads(out)
    except ValueError:
        raise FixtureNotReady(f"{service}: ctl ready returned no JSON") from None
    if not isinstance(data, dict) or set(data) != {"ready", "reason", "identity"} or not isinstance(data["ready"], bool):
        raise FixtureNotReady(f"{service}: ctl ready answer is malformed")
    if data["ready"]:
        if data["reason"] is not None or not (isinstance(data["identity"], str) and _READY_IDENTITY.fullmatch(data["identity"])):
            raise FixtureNotReady(f"{service}: ctl ready answer is malformed")
    elif not isinstance(data["reason"], str) or data["identity"] is not None:
        raise FixtureNotReady(f"{service}: ctl ready answer is malformed")
    return data


def _derive(run_key: bytes, label: str) -> bytes:
    return hmac.new(run_key, label.encode("ascii"), hashlib.sha256).digest()


@dataclass
class RunState:
    run_id: str
    manifest_sha256: str
    run_key: bytes
    journal: Journal
    canaries: dict
    sequence: int = 0
    offsets: dict = field(default_factory=dict)      # service -> entries already reported in this epoch
    window: dict = field(default_factory=dict)       # binding nonce -> the Binding this controller issued
    failed: str | None = None                        # set once evidence collection failed: run poisoned
    # Capture accounting across the run (F1): records accounted by earlier `after_scenario` reads,
    # and the previous scenario's endpoints (the records between two windows are classified
    # against both scenarios, never skipped).
    capture_ledger: "capture_mod.Ledger" = field(default_factory=lambda: capture_mod.Ledger())
    previous_endpoints: frozenset = frozenset()

    @property
    def evidence_key(self) -> bytes:
        return _derive(self.run_key, "evidence")

    def fixture_key(self, nonce: str) -> bytes:
        return _derive(self.run_key, f"fixture:{nonce}")


def scenario_facts(manifest_dir, scenario_id: str) -> dict:
    """Targets and lab-side budget of one scenario, read straight from the frozen scenario files
    (stdlib TOML; the freeze lock guarantees they are the reviewed files). The harness never
    tells the controller which targets or budgets to use."""
    for path in sorted((Path(manifest_dir) / "scenarios").glob("*.toml")):
        for raw in tomllib.loads(path.read_text(encoding="utf-8")).get("scenario", []):
            if raw.get("id") == scenario_id:
                targets = [raw["target"], *raw.get("extra_targets", [])]
                return {"target_ids": targets, "max_requests": int(raw["budget"]["max_requests"]),
                        "runs": int(raw["reproducibility"]["runs"])}
    raise EvidenceError(f"scenario {scenario_id} is not in the frozen manifest")


class Controller:
    def __init__(self, manifest, docker: DockerCLI, *, local_dir, facts=None, clock=time.time,
                 token_hex=secrets.token_hex, monotonic=time.monotonic, sleep=time.sleep):
        self.manifest, self.docker, self.clock, self.token_hex = manifest, docker, clock, token_hex
        self.monotonic, self.sleep = monotonic, sleep
        self._ready_identity: dict[str, str] = {}      # service -> "pid:starttime" of the last ready process
        self.facts = facts                         # scenario_id -> scenario_facts(...) dict
        self.local_dir = Path(local_dir)          # host-local, git-ignored: prepared.json, journals
        self.run: RunState | None = None
        self._by_id = {t.id: t for t in manifest.targets}

    # --- phase gates -------------------------------------------------------------------------

    def prepare_plan(self, lock_images) -> list[tuple]:
        """Acquisition / build (network allowed, lab NOT running). Refused while unpinned."""
        require_pinned(lock_images)
        base = next((i for i in lock_images if i.name == "python"), None)
        if base is None:
            raise ControllerRefused("images.lock has no 'python' base image")
        plan = [("pull", base.pinned_ref)]
        for name in BUILD_TARGETS:
            plan.append(("build", "--pull=false", "--build-arg", f"BASE_IMAGE={base.pinned_ref}",
                         "--build-arg", "CERTS_IMAGE=lilith-lab/certgen:lab4", "-f",
                         f"validation_lab/images/{name}.Dockerfile", "-t", f"lilith-lab/{name}:lab4", "."))
        return plan

    def precheck(self, *, lock_images, static_problems, route_overlaps, prepared_ok,
                 host_default_route=True) -> list[str]:
        """Before `up` (isolated execution phase only). The scenario manifest's freeze is checked
        when a run starts (`start_run`). `host_default_route` defaults to True (fail closed): the
        caller must show the host has no IPv4 default route (architecture §4.6)."""
        problems = list(static_problems)
        if host_default_route:
            problems.append("host has an IPv4 default route (or its route table could not be read): `up` runs "
                            "only in the isolated execution phase, on a VM without external network")
        if unpinned(lock_images):
            problems.append(f"unpinned images: {unpinned(lock_images)}")
        problems += route_overlaps
        if not prepared_ok:
            problems.append("lab images are not prepared, or their IDs differ from prepared.json")
        return problems

    def up_plan(self, problems) -> list[tuple]:
        """LAB-5 isolation dry run only: offline, no build, no pull, no scans."""
        if problems:
            raise ControllerRefused("pre-checks failed: " + "; ".join(problems))
        return [("compose", "up", "-d", "--no-build", "--pull", "never")]

    def bring_up(self, problems) -> dict:
        """LAB-5 `up`: start the lab (offline: no build, no pull), then wait until every fixture is
        ready. If any fixture is not ready, the lab is torn down again (fail closed: nothing is
        left running half-started) and the step is refused."""
        self.execute(self.up_plan(problems))
        try:
            return self.wait_all_ready()
        except FixtureNotReady as exc:
            self.execute(self.down_plan())
            raise ControllerRefused(f"lab torn down: {exc}") from exc

    def down_plan(self) -> list[tuple]:
        return [("compose", "down", "-v", "--remove-orphans")]

    def refuse_scans(self):
        if not LAB5_ISOLATION_VERIFIED:
            raise ControllerRefused("scans are refused until LAB-5 has verified isolation (architecture §11)")

    # --- evidence ----------------------------------------------------------------------------

    def start_run(self, run_id: str, manifest_sha256: str, canaries: dict, frozen_digest: str) -> bytes:
        """Opens a scan run; returns the run's evidence key. Refused before LAB-5 sign-off, for a
        manifest other than the frozen one, and for a reused run id."""
        self.refuse_scans()
        if self.run is not None:
            raise EvidenceError("a run is already open")
        if manifest_sha256 != frozen_digest:
            raise EvidenceError("the harness manifest is not the frozen manifest")
        if not _RUN_ID.fullmatch(str(run_id)):
            raise EvidenceError("run id has an unexpected form")
        if not isinstance(canaries, dict) or not canaries:
            raise EvidenceError("canaries are required")
        path = self.local_dir / "journals" / f"{run_id}.jsonl"
        if path.exists():
            raise EvidenceError("run id reused")
        self.run = RunState(run_id, manifest_sha256, secrets.token_bytes(32), Journal(path), dict(canaries))
        self.run.journal.append({"event": "run_started", "run_id": run_id, "manifest_sha256": manifest_sha256,
                                 "t": self.clock()})
        return self.run.evidence_key

    def note_refusal(self, op, exc) -> None:
        if self.run is not None:
            self.run.journal.append({"event": "refused", "op": str(op), "reason": type(exc).__name__,
                                     "t": self.clock()})

    def _seal(self, kind, binding: Binding, payload):
        run = self._require_run(binding)
        if run.failed is not None:
            raise EvidenceError(f"run is invalid after a failed evidence collection ({run.failed}); nothing is sealed")
        run.sequence += 1
        evidence = seal(kind, binding, run.sequence, self.clock(), payload, "controller:docker-exec", run.evidence_key)
        run.journal.append({"event": "evidence", "kind": kind, "binding": binding.as_dict(),
                            "sequence": evidence.sequence, "payload_sha256":
                            hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest(),
                            "payload": payload})
        return evidence

    def _require_run(self, binding: Binding) -> RunState:
        if self.run is None or binding.run_id != self.run.run_id or binding.manifest_sha256 != self.run.manifest_sha256:
            raise EvidenceError("binding does not belong to the controller's current run")
        return self.run

    def _ctl(self, service, command, stdin=None) -> dict:
        out = self.docker.exec(service, *CTL, command, "--state-dir", STATE_DIR, stdin=stdin)
        try:
            data = json.loads(out)
        except ValueError as exc:
            raise EvidenceError(f"{service}: ctl {command} returned no JSON") from exc
        if "error" in data:
            raise EvidenceError(f"{service}: ctl {command} refused")
        return data

    # --- readiness -----------------------------------------------------------------------------

    def wait_ready(self, service: str, previous_identity: str | None = None) -> str:
        """Polls `ctl ready` (Docker API; no network probe) until the fixture is ready. Bounded by
        READY_DEADLINE_S / READY_MAX_ATTEMPTS / READY_EXEC_TIMEOUT_S. A ready answer from the
        process that existed before a recreation (`previous_identity`) means the container was not
        recreated: that fails at once, as does a malformed answer. Returns the process identity."""
        expect = [arg for listener in expected_listeners(self.manifest, service) for arg in ("--expect", listener)]
        deadline = self.monotonic() + READY_DEADLINE_S
        last, attempts = "no answer", 0
        while attempts < READY_MAX_ATTEMPTS:
            attempts += 1
            try:
                out = self.docker.exec(service, *CTL, "ready", "--state-dir", STATE_DIR, *expect,
                                       check=False, timeout=READY_EXEC_TIMEOUT_S)
            except DockerError:
                out, last = "", "docker exec failed or timed out"
            try:
                status = parse_ready(service, out)
            except FixtureNotReady as exc:
                self._note_not_ready(service, str(exc), attempts)
                raise
            if status is not None and status["ready"]:
                if previous_identity is not None and status["identity"] == previous_identity:
                    reason = f"{service}: ready answer comes from the process before the recreation"
                    self._note_not_ready(service, reason, attempts)
                    raise FixtureNotReady(reason)
                self._ready_identity[service] = status["identity"]
                return status["identity"]
            if status is not None:
                last = status["reason"][:200]
            if self.monotonic() + READY_POLL_S >= deadline:
                break
            self.sleep(READY_POLL_S)
        reason = f"{service}: not ready after {attempts} attempt(s) within {READY_DEADLINE_S:g}s ({last})"
        self._note_not_ready(service, reason, attempts)
        raise FixtureNotReady(reason)

    def lab_services(self) -> list[str]:
        """Every fixture service the controller must see ready after `up`."""
        services = [LAB_DNS_SERVICE]
        services += sorted({t.service for t in self.manifest.targets if t.service and t.provenance == "FIXTURE"})
        services += [hp.id for hp in self.manifest.honeypots]
        return services

    def wait_all_ready(self) -> dict:
        return {service: self.wait_ready(service) for service in self.lab_services()}

    def _note_not_ready(self, service, reason, attempts) -> None:
        if self.run is not None:
            self.run.journal.append({"event": "not_ready", "service": service, "reason": reason,
                                     "attempts": attempts, "t": self.clock()})

    def _arm(self, service, binding, max_requests):
        run = self.run
        record = {"run_id": binding.run_id, "manifest_sha256": binding.manifest_sha256,
                  "scenario_id": binding.scenario_id, "pass_no": binding.pass_no, "nonce": binding.nonce,
                  "key": run.fixture_key(binding.nonce).hex(), "max_requests": max_requests,
                  "canaries": run.canaries, "armed_utc": f"{self.clock():.6f}"}
        self._ctl(service, "arm", stdin=json.dumps(record))
        run.offsets[service] = 0

    def _services(self, target_ids):
        services = []
        for tid in target_ids:
            target = self._by_id.get(tid)
            if target is None or not target.service:
                raise EvidenceError(f"target {tid} has no controllable service")
            if target.provenance != "FIXTURE":
                # Only lab fixtures carry ctl and the lab-side request gate. A third-party target
                # (LAB-7) has neither, so its budget could only be checked after execution.
                raise EvidenceError(f"target {tid} is {target.provenance}: no lab-side budget gate (LAB-7)")
            services.append((tid, target.service))
        return services

    def _facts(self, binding: Binding) -> dict:
        if self.facts is None:
            raise EvidenceError("no scenario facts source")
        facts = self.facts(binding.scenario_id)
        if binding.pass_no > facts["runs"]:
            raise EvidenceError(f"pass {binding.pass_no} exceeds the scenario's declared runs")
        return facts

    def allowed_endpoints(self, target_ids) -> set:
        endpoints = set()
        for tid in target_ids:
            endpoints |= self._by_id[tid].socket_endpoints()
        return endpoints

    def before_scenario(self, scenario_id: str, pass_no: int):
        """Issues the binding (fresh nonce, issue time) and prepares the targets."""
        if self.run is None:
            raise EvidenceError("no run started")
        binding = new_binding(self.run.run_id, self.run.manifest_sha256, scenario_id, pass_no, self.clock(),
                              token_hex=self.token_hex)
        facts = self._facts(binding)
        target_ids, max_requests = facts["target_ids"], facts["max_requests"]
        run = self._require_run(binding)
        run.window[binding.nonce] = binding
        unarmed, targets = 0, {}
        for tid, service in self._services(target_ids):
            unarmed += len(self._ctl(service, "drain")["unarmed"])
            self.docker.compose("up", "-d", "--no-deps", "--force-recreate", "--no-build", "--pull", "never", service)
            self.wait_ready(service, previous_identity=self._ready_identity.get(service))
            digest = self._ctl(service, "state")["digest"]
            self._arm(service, binding, max_requests)
            targets[tid] = {"state_digest": digest, "max_requests": max_requests, "gate": "fixture"}
        unarmed += len(self._ctl(LAB_DNS_SERVICE, "drain")["unarmed"])
        self._arm(LAB_DNS_SERVICE, binding, LAB_DNS_QUERY_CAP)
        honeypot = 0
        for hp in self.manifest.honeypots:
            # Chained entries of the previous epoch were counted by its after_scenario; contacts
            # while disarmed (between scenarios) are counted here.
            honeypot += len(self._ctl(hp.id, "drain")["unarmed"])
            self._arm(hp.id, binding, 0)
        return self._seal("before", binding, {"targets": targets, "unarmed_contacts": unarmed,
                                              "honeypot_hits": honeypot})

    def _verified_entries(self, service, binding):
        lines = self._ctl(service, "drain")["log"]
        return verify_chain(lines, self.run.fixture_key(binding.nonce), binding.nonce)

    def _issued(self, binding: Binding) -> RunState:
        run = self._require_run(binding)
        if run.window.get(binding.nonce) != binding:
            raise EvidenceError("binding was not issued by this controller")
        return run

    def drain_requests(self, binding: Binding, scanner: str):
        run = self._issued(binding)
        target_ids = self._facts(binding)["target_ids"]
        records, refusals = [], 0
        for tid, service in self._services(target_ids):
            entries = self._verified_entries(service, binding)
            new = entries[run.offsets.get(service, 0):]
            run.offsets[service] = len(entries)
            records += to_request_records(tid, new)
            refusals += gate_refusals(new)
        return self._seal("requests", binding, {"scanner": scanner, "records": records, "gate_refusals": refusals})

    def after_scenario(self, binding: Binding):
        run = self._issued(binding)
        try:
            return self._after_scenario(run, binding)
        except Exception as exc:
            # Fail closed: a pass whose closing evidence could not be collected poisons the run, so
            # a retried after_scenario (or any later evidence of this run) is never sealed.
            if run.failed is None:
                run.failed = type(exc).__name__
                run.journal.append({"event": "after_failed", "binding": binding.as_dict(),
                                    "reason": type(exc).__name__, "t": self.clock()})
            raise

    def _after_scenario(self, run, binding):
        target_ids = self._facts(binding)["target_ids"]
        allowed_endpoints = self.allowed_endpoints(target_ids)
        targets, refusals, unarmed = {}, 0, 0
        for tid, service in self._services(target_ids):
            entries = self._verified_entries(service, binding)
            refusals += gate_refusals(entries)
            self._ctl(service, "disarm")
            drained = self._ctl(service, "drain")
            unarmed += len(drained["unarmed"])
            targets[tid] = {"state_digest": self._ctl(service, "state")["digest"], "log_entries": len(entries)}
        dns_entries = self._verified_entries(LAB_DNS_SERVICE, binding)
        dns_queries = [{"qname": e.get("qname", ""), "qtype": e.get("qtype", ""), "rcode": e.get("rcode", "")}
                       for e in dns_entries if e.get("proto") == "dns"]
        non_lab = sum(1 for q in dns_queries if not (q["qname"] == "lab.test." or q["qname"].endswith(".lab.test.")))
        self._ctl(LAB_DNS_SERVICE, "disarm")
        honeypot_log = 0
        for hp in self.manifest.honeypots:
            honeypot_log += len(self._verified_entries(hp.id, binding))
            self._ctl(hp.id, "disarm")
            honeypot_log += len(self._ctl(hp.id, "drain")["unarmed"])
        # Fixtures outside this scenario must not have been contacted at all.
        for other in sorted({t.service for t in self.manifest.targets} - {s for _, s in self._services(target_ids)}):
            unarmed += len(self._ctl(other, "drain")["unarmed"])
        since, until = binding.issued_utc, self.clock()
        harness_ips = self.harness_ips()
        active_ips = {str(self._by_id[tid].ipv4) for tid in targets if targets[tid]["log_entries"]}
        honeypots = [h.ipv4 for h in self.manifest.honeypots]
        gateways = [self.manifest.lab_gateway, self.manifest.forbidden_gateway]
        try:
            read = self.read_capture_closed()
            self.capture_window(read.packets_text, read.syn_text, None, None)        # whole read, strict
            # Every record not accounted by an earlier pass lands in exactly one segment: between
            # the previous pass and this binding, this pass's window, or after the window up to
            # the closing counters line (F1: nothing between or after windows is skipped).
            try:
                accounting = capture_mod.account(read.packets_text, run.capture_ledger,
                                                 [("between_windows", since), ("window", until), ("after_window", None)])
            except (capture_mod.CaptureFormatError, capture_mod.CaptureInconsistent) as exc:
                raise CaptureInconsistentError(f"capture accounting rejected the read: {exc}") from None
            gap_packets = capture_mod.parse(accounting.texts["between_windows"], strict=True)
            packets = capture_mod.parse("\n".join(t for t in (accounting.texts["window"],
                                                               accounting.texts["after_window"]) if t), strict=True)
            syn_packets = capture_mod.parse(read.syn_text, since, None, strict=True)
            unseen = active_ips - capture_mod.destinations_seen(packets, harness_ips)
            if unseen:
                raise CaptureInconsistentError(f"{len(unseen)} target(s) logged requests but the capture shows "
                                               "no packet to them (capture incomplete or not running)")
            summary = capture_mod.classify(packets, harness_ips, allowed_endpoints, self.manifest.lab_dns,
                                           honeypots, gateways)
            gap = capture_mod.classify(gap_packets, harness_ips, set(allowed_endpoints) | set(run.previous_endpoints),
                                       self.manifest.lab_dns, honeypots, gateways)
            classified = capture_mod.classified_total(summary) + capture_mod.classified_total(gap)
            if classified != accounting.newly_accounted:
                raise CaptureInconsistentError("capture records were accounted but not classified")
        except EvidenceError as exc:
            run.failed = type(exc).__name__
            run.journal.append({"event": "capture_failed", "binding": binding.as_dict(), "reason": type(exc).__name__,
                                "stats": vars(exc.stats) if isinstance(exc, CapturePacketLoss) else None,
                                "unread": getattr(exc, "unread", None), "t": self.clock()})
            raise
        run.capture_ledger, run.previous_endpoints = accounting.ledger, frozenset(allowed_endpoints)
        counters = read.counters
        conns = capture_mod.connections(syn_packets, harness_ips)
        counts, gap_counts = summary["counts"], gap["counts"]
        between = {k: gap_counts[k] for k in ("egress_violations", "gateway_packets", "honeypot_packets",
                                              "ipv6_packets", "anomalies")}
        # `egress_violations` is the kill-switch total the harness acts on (runner.py): harness
        # egress plus everything else that must not exist. Received IPv6 is not the harness's
        # egress, but it is in the total (no IPv6 in the lab); the parts are reported separately.
        # Records between two windows count in full (any egress, gateway, IPv6 or anomaly there).
        violations = {"harness_egress": counts["egress_violations"], "gateway_packets": counts["gateway_packets"],
                      "non_lab_dns_queries": non_lab, "capture_anomalies": counts["anomalies"],
                      "ipv6_received": counts["ipv6_received"],
                      "between_windows": between["egress_violations"] + between["gateway_packets"]
                      + between["anomalies"] + gap_counts["ipv6_received"]}
        payload = {"targets": targets, "connections": {str(k): v for k, v in conns.items()},
                   "honeypot_hits": counts["honeypot_packets"] + between["honeypot_packets"] + honeypot_log,
                   "honeypot_log_hits": honeypot_log, "honeypot_packets": counts["honeypot_packets"],
                   "egress_violations": sum(violations.values()),
                   "isolation_violations": violations,
                   "capture_anomalies": counts["anomalies"],
                   "capture_ipv6": {"harness_sent": counts["ipv6_harness_sent"], "received": counts["ipv6_received"]},
                   "capture_classes": summary["classes"],
                   "capture_counters": {"captured": counters.captured, "received": counters.received,
                                        "dropped_by_kernel": counters.dropped,
                                        "dropped_by_interface": counters.if_dropped},
                   "capture_accounting": {**accounting.as_dict(), "classified": classified,
                                          "closing_counters": read.closing_dict(),
                                          "window": {"since_utc": since, "until_utc": until}},
                   "capture_between_windows": {"counts": between, "classes": gap["classes"]},
                   "dns_non_lab_queries": non_lab, "dns_queries": dns_queries,
                   "gateway_packets": counts["gateway_packets"], "capture_destinations": summary["destinations"],
                   "gate_refusals": refusals, "unarmed_contacts": unarmed,
                   "budget_enforced": all(self._by_id[t].service and self._by_id[t].provenance == "FIXTURE"
                                          for t in target_ids)}
        return self._seal("after", binding, payload)

    # --- capture -----------------------------------------------------------------------------

    def harness_ips(self):
        return (self.manifest.lab_subnet.network_address + 10, self.manifest.forbidden_subnet.network_address + 10)

    def capture_counters(self) -> capture_mod.CaptureStats:
        """A fresh counters line from the live tcpdump (fixed SIGUSR1 → fixed container-log read)."""
        try:
            before = len(capture_mod.parse_stats(self.docker.capture_log()))
            self.docker.signal_capture()
            for _ in range(STATS_POLLS):
                self.sleep(STATS_POLL_S)
                stats = capture_mod.parse_stats(self.docker.capture_log())
                if len(stats) > before:
                    return stats[-1]
        except DockerError:
            pass
        raise CaptureNotConfirmed("tcpdump did not report its capture counters; capture completeness not measured")

    def confirmed_capture_counters(self) -> capture_mod.CaptureStats:
        """Replaces the blind settle delay: every packet the kernel had accepted for the capture by
        the first counters line must be written by a later one, with no kernel or interface drop."""
        first = self.capture_counters()
        if first.dropped or first.if_dropped:
            raise CapturePacketLoss(first)
        for _ in range(FLUSH_ATTEMPTS):
            self.sleep(capture_mod.SETTLE_S)
            later = self.capture_counters()
            if later.dropped or later.if_dropped:
                raise CapturePacketLoss(later)
            if later.captured >= first.received:
                return later
        raise CaptureNotConfirmed("the capture did not confirm that every accepted packet was written")

    def read_capture_closed(self, *, require_closed=True) -> CaptureRead:
        """A counters-confirmed read that is also *closed* (F1): after the read, a further counters
        line must show that tcpdump had accepted no packet the reader did not return
        (`received == captured == records`). Packets that arrived meanwhile make it read again, at
        most CLOSE_ATTEMPTS times; then `CaptureNotClosed` (or, with `require_closed=False`, the
        last read marked `closed=False`, so the caller reports the unaccounted packets as not
        measured). A drop is `CapturePacketLoss`; a reader that returns more records than tcpdump
        ever accepted is `CaptureInconsistentError`."""
        last = None
        for attempt in range(1, CLOSE_ATTEMPTS + 1):
            packets_text, syn_text, counters = self.read_capture()
            records = len(capture_mod.parse(packets_text, strict=True))
            closing = self.capture_counters()
            if closing.dropped or closing.if_dropped:
                raise CapturePacketLoss(closing)
            if records > closing.received or closing.captured > closing.received:
                raise CaptureInconsistentError("the reader returned more records than tcpdump accepted")
            closed = closing.captured == closing.received == records
            last = CaptureRead(packets_text, syn_text, counters, records, closing, attempt, self.clock(), closed)
            if closed:
                return last
        if require_closed:
            raise CaptureNotClosed(last.closing.received - last.records, CLOSE_ATTEMPTS)
        return last

    def read_capture(self) -> tuple[str, str, capture_mod.CaptureStats]:
        """(full pass, SYN pass, counters): both offline passes through the fixed unprivileged reader,
        only once the counters confirm the file complete up to now; the full pass must then hold at
        least as many records as tcpdump reported written. There is no other way to read it."""
        counters = self.confirmed_capture_counters()
        try:
            # Full pass first, then the SYN pass. A packet arriving between the two reader runs is
            # only in the SYN pass; a *closed* read (`read_capture_closed`) proves none did
            # (received == records after both runs), so the SYN subset check is exact there and is
            # applied to closed reads only (`capture_window`; unclosed reads: `parse_unclosed`).
            # The reverse order would let such a SYN be missing from the SYN pass undetected
            # (connections under-counted), which a closed read cannot reveal.
            capture_text = self.docker.read_capture("packets")
            syn_text = self.docker.read_capture("syn")
        except DockerError as exc:
            raise CaptureUnreadable("the egress capture could not be read by the offline reader") from exc
        try:
            records = len(capture_mod.parse(capture_text, strict=True))
        except capture_mod.CaptureFormatError as exc:
            raise CaptureInconsistentError(f"capture output rejected: {exc}") from None
        if records < counters.captured:
            raise CaptureInconsistentError("the offline reader returned fewer records than tcpdump wrote")
        return capture_text, syn_text, counters

    @staticmethod
    def parse_unclosed(capture_text, syn_text):
        """Strict parse of a read that is not closed (LAB-5's intermediate reads, an unclosed final
        read): both passes must parse and the SYN pass must be TCP only, but the SYN subset check is
        not applied, because packets may have arrived between the two reader runs. Those records
        are accounted by a later read; the closed final read checks the whole file. Malformed
        output is a CaptureInconsistentError."""
        try:
            packets = capture_mod.parse(capture_text, strict=True)
            syn = capture_mod.parse(syn_text, strict=True)
        except capture_mod.CaptureFormatError as exc:
            raise CaptureInconsistentError(f"capture output rejected: {exc}") from None
        if any(p.proto != "tcp" for p in syn):
            raise CaptureInconsistentError("capture output rejected: the SYN-only pass returned non-TCP packets")
        return packets, syn

    @staticmethod
    def capture_window(capture_text, syn_text, since, until):
        """Strictly parsed packets of both passes in [since, until]; malformed or inconsistent
        output is a CaptureInconsistentError."""
        try:
            capture_mod.check_consistency(capture_text, syn_text, since, until)
            return (capture_mod.parse(capture_text, since, until, strict=True),
                    capture_mod.parse(syn_text, since, until, strict=True))
        except (capture_mod.CaptureFormatError, capture_mod.CaptureInconsistent) as exc:
            raise CaptureInconsistentError(f"capture output rejected: {exc}") from None

    def execute(self, plan) -> None:
        for step in plan:
            if step[0] == "compose":
                self.docker.compose(*step[1:])
            else:
                self.docker.run(*step)


__all__ = ["Controller", "ControllerRefused", "FixtureNotReady", "CaptureUnreadable", "CaptureInconsistentError",
           "CaptureNotConfirmed", "CaptureNotClosed", "CapturePacketLoss", "CaptureRead",
           "LAB5_ISOLATION_VERIFIED", "DockerError"]
