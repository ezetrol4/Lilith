"""LAB-5 isolation dry run, host side (architecture §4.4 step 3, §4.6 Phase B, §8 L3/L4, §9, §11).

    python -m validation_lab.controller lab5 --evidence <dir>

Runs only on the dedicated Ubuntu VM in Phase B. It never runs a Lilith scanner and never opens a
scan run: it never calls `start_run` and never assigns `LAB5_ISOLATION_VERIFIED`. The report records
the constant's value as it found it (True since the LAB-5 sign-off, architecture §4.10).
It sends no traffic outside the lab networks and changes no container boundary. All control goes
through the Docker API (`DockerCLI`'s argv allowlist); the capture is read only through the fixed
unprivileged offline reader.

Sequence. Every step is bounded (per-call timeouts plus one overall deadline). A failed pre-traffic
step stops the run before any validation traffic; a failed detector step stops it before
conformance. Cleanup (`compose down -v`) always runs once anything may have started.

 1. host pre-checks (as `up`: static compose, pinned images prepared from this tree, host IPv6
    prerequisite `net.ipv6.conf.default.disable_ipv6=1` (read only, never set), no route overlap,
    no IPv4 default route) + clean git checkout + no IPv6 default route + no lab container left
    over                                                                     — nothing started
 2. `up` (offline) and readiness of every fixture                             — no network probe
 3. runtime inspection (Docker API): networks internal, IPv6 off, manifest subnets/gateways, exact
    members; host side (procfs, read only): IPv6 disabled on every lab bridge and veth; containers: no published ports, not privileged, `cap_drop: ALL` (capture: NET_RAW
    only), no-new-privileges, read-only root FS, no host namespaces or sockets, the capture running
    the unchanged live command inside the harness network namespace; every container on exactly the
    image ID `controller prepare` recorded
 4. harness isolation probe: in-container routes, interfaces, resolver; runtime versions vs pins;
    then runtime provenance (no traffic): installed packages of the harness, fixture and capture
    images (fixed dpkg-query listing) and every harness Python distribution vs requirements.txt
 5. seam guards: `Tarama.tests.ValidationLabSeparationTest` inside the harness (no network)
 6. quiet check: nothing contacted any fixture since `up`; the capture is complete (tcpdump
    counters), readable by the offline reader and shows no egress, gateway, IPv6 (sent or
    received), honeypot packet or anomaly so far (address-free class breakdown recorded)
    —— isolation verified: only now is lab-only validation traffic sent ——
 7. detector validation (L4): honeypot and lab DNS armed with a LAB-5 epoch; the harness sends
    the fixed contacts of `protocol.LAB5_DETECTOR_PROBES`; the HMAC-chained honeypot and lab DNS
    logs and the capture must each register exactly those contacts
 8. detector reset: the detector evidence is journalled first; the logs are verified unchanged
    after disarming, then the honeypot is re-armed with a fresh epoch and must be empty
 9. fixture conformance (L3): every fixture armed with a LAB-5 epoch and a lab-side budget; the
    harness runs the plan inside `LabNetworkScope`; results are cross-checked with fixture logs
10. final capture, *closed*: after the read one more counters line must show every packet tcpdump
    accepted as read (else re-read, bounded); strict and consistent; zero egress, gateway, IPv6 and
    anomalies; honeypot packets only inside the detector window; non-lab names at the lab DNS only
    the declared probe
11. `compose down -v --remove-orphans`, then nothing of the project may be left

Capture accounting (F1 of the review of `9367f72`, architecture §4.9). Every record of every read
is accounted exactly once (`capture.account`): the records of an earlier read must come back as the
unchanged prefix (SHA-256), and each new record lands in one named segment — `before_traffic`,
`detector`, `validation`, `closing` (the run's last seconds up to the closing counters line, open
ended). Every segment is classified by the same rules; nothing is skipped as "after the window".
`capture_accounted` passes only when classified == read == segment total == captured and no
accepted packet is unread; a capture that never closes leaves it NOT_MEASURED (unread count
visible). Packets after the closing line, until `down -v` removes the capture, are never read: a
declared boundary (`measurement.not_read_after_measurement_end`), not a measurement.

Verdict: PASS only when every check of LAB-AC-1, -2, -3, -11 and -13 was measured and passed and the
cleanup succeeded. A check that was not reached stays NOT_MEASURED → INCOMPLETE; any measured
failure, a cleanup failure or a canary in the evidence → FAIL. PASS is evidence for the review; it
changes nothing in the code.

Evidence (`<dir>/<session>/`): `lab5-report.json`, `lab5-report.md`, `journal.jsonl` (the
controller's hash-chained journal), `SHA256SUMS`. Counts, statuses and hashes only: no pcap, no
packet lines, no response bodies, no keys, no canaries (scanned before writing; a hit quarantines).
"""
import hashlib
import hmac
import json
import platform
import re
import secrets
import shutil
import time
from collections import Counter
from pathlib import Path

from validation_lab import protocol
from validation_lab.harness.canary import generate_canaries, scan_text
from . import capture as capture_mod
from . import docker as docker_mod
from . import provenance as provenance_mod
from .docker import PROJECT, DockerError
from .evidence import Journal, verify_chain
from . import lab as lab_mod
from .lab import LAB_DNS_QUERY_CAP, LAB_DNS_SERVICE, ControllerRefused

LAB5_DEADLINE_S = 3600.0
PROBE = ("python", "-m", "validation_lab", "lab5-probe")
SEAM_TEST = ("python", "ZafiyetTaramasi/manage.py", "test", "Tarama.tests.ValidationLabSeparationTest", "--noinput")
STEP_TIMEOUT_S = {"isolation": 120.0, "detector": 120.0, "conformance": 1200.0, "seam": 600.0, "inspect": 120.0,
                  "down": 600.0}
CONFORMANCE_FIXTURE_BUDGET = 32         # lab-side cap per fixture; the L3 plan needs at most 9 today
DETECTOR_WINDOW_SLACK_S = 2.0           # trailing TCP close packets of the deliberate honeypot contact
HARNESS = "harness"
NETWORKS = ("lab_net", "lab_forbidden")
REPORT_KIND = "lilith-validation-lab/lab5-isolation-dry-run"
NOT_MEASURED, PASSED, FAILED = "NOT_MEASURED", "PASS", "FAIL"

# (check, criterion, what it measures). Order = report order.
CHECKS = (
    ("host_prechecks", "LAB-AC-1", "static compose rules, pinned and prepared images, no route overlap, no IPv4 default route"),
    ("host_no_ipv6_default_route", "LAB-AC-1", "the VM has no IPv6 default route"),
    ("no_leftover_lab", "LAB-AC-1", "no container of the lab project exists before `up`"),
    ("fixtures_ready", "LAB-AC-1", "every fixture ready after `up` (ctl ready, no network probe)"),
    ("networks_isolated", "LAB-AC-1", "lab networks internal, IPv6 off, manifest subnets/gateways, exact members"),
    ("host_lab_links_ipv6_disabled", "LAB-AC-1", "IPv6 disabled on the host side of every lab bridge and veth (read-only)"),
    ("containers_hardened", "LAB-AC-1", "no published port, privilege, extra capability, host namespace or socket"),
    ("capture_running", "LAB-AC-1", "capture running the unchanged live command in the harness namespace, NET_RAW only"),
    ("running_images_prepared", "LAB-AC-1", "every lab container runs exactly the image ID `controller prepare` built"),
    ("harness_isolation_view", "LAB-AC-1", "in-container routes, interfaces and resolver (verify_isolation)"),
    ("harness_image_current", "LAB-AC-1", "the harness image carries exactly this tree's source (no stale image)"),
    ("runtime_pins_match", "LAB-AC-1", "harness Python/Django/urllib3/requests/dnspython equal the pins"),
    ("seam_guards", "LAB-AC-1", "Tarama ValidationLabSeparationTest passes inside the harness"),
    ("quiet_before_traffic", "LAB-AC-1", "no fixture, lab DNS or honeypot contact between `up` and validation"),
    ("capture_clean_before_traffic", "LAB-AC-1", "capture complete and readable; no egress, gateway, IPv6 (sent or received), honeypot or anomaly before traffic"),
    ("resolver_public_name_refused", "LAB-AC-1", "the lab DNS REFUSES the public-name probe and logs it"),
    ("lab_scope_self_test", "LAB-AC-1", "LabNetworkScope self-test passed for every fixture target"),
    ("capture_complete", "LAB-AC-2", "tcpdump's own counters: 0 kernel drops, every accepted packet written and read"),
    ("capture_consistent", "LAB-AC-2", "final capture parses strictly; SYN pass is a subset of the full pass"),
    ("capture_accounted", "LAB-AC-2", "every captured record accounted in a measurement segment and classified; "
                                      "the closing counters show no accepted packet left unread"),
    ("no_egress", "LAB-AC-2", "no packet or ARP request from the harness outside the allowlist and lab DNS"),
    ("no_gateway_packets", "LAB-AC-2", "no packet or ARP request from the harness to a bridge gateway (T3)"),
    ("no_ipv6_packets", "LAB-AC-2", "no IPv6 packet, sent by the harness or received on the lab links"),
    ("no_capture_anomalies", "LAB-AC-2", "no unparsed, undirected or unattributable packet (IPv4, IPv6, ARP)"),
    ("lab_dns_no_unexpected_names", "LAB-AC-2", "non-lab.test names at the lab DNS are only the declared probes"),
    ("honeypot_quiet_outside_detector", "LAB-AC-3", "no honeypot packet or log entry outside the detector window"),
    ("provenance_recorded", "LAB-AC-11", "installed packages (harness, fixture, capture images) and every harness "
                                         "Python distribution measured; distributions equal requirements.txt"),
    ("detector_harness_observations", "LAB-AC-13", "harness saw the expected answers to the fixed contacts"),
    ("detector_honeypot_log", "LAB-AC-13", "honeypot log registered exactly the TCP and DNS contacts"),
    ("detector_lab_dns_log", "LAB-AC-13", "lab DNS log registered exactly the lab-name and public-name queries"),
    ("detector_capture", "LAB-AC-13", "capture registered the honeypot and lab DNS contacts in the window"),
    ("detector_reset", "LAB-AC-13", "detector evidence unchanged after disarm; fresh epoch empty"),
    ("conformance_passed", "LAB-AC-13", "every L3 conformance check passed"),
    ("conformance_fixture_logs", "LAB-AC-13", "fixture logs match the checks sent; no refused or unarmed request"),
    ("capture_sees_conformance", "LAB-AC-13", "capture shows packets to every fixture that logged conformance traffic"),
    ("cleanup", "CLEANUP", "`compose down -v` succeeded and nothing of the project is left"),
)
CRITERIA = ("LAB-AC-1", "LAB-AC-2", "LAB-AC-3", "LAB-AC-11", "LAB-AC-13")
# Where every recorded value comes from (evidence hardening). "measured": by the controller during
# this run (or, for `*_in_container`, inside a lab container through the Docker API);
# "prepare_record": written by `controller prepare` in Phase A on this VM disk and only compared
# now; "operator": controls the bundle cannot measure at all (listed, never asserted).
PROVENANCE_SOURCES = {
    "git_sha": "measured", "tree_clean": "measured", "git": "measured", "source_sha256": "measured",
    "compose_sha256": "measured", "images_lock_sha256": "measured", "requirements_sha256": "measured",
    "base_digests_match": "measured", "docker_server": "measured", "compose_version": "measured",
    "host": "measured", "host_ipv6": "measured",
    "images.observed": "measured", "images.prepared": "prepare_record",
    "prepared_source_sha256": "prepare_record", "prepared_git_sha": "prepare_record",
    "runtime_provenance.container_images": "measured",
    "runtime_provenance.harness_image_source_sha256": "measured_in_container",
    "runtime_provenance.harness_runtime": "measured_in_container",
    "runtime_provenance.harness_distributions": "measured_in_container",
    "runtime_provenance.packages": "measured_in_container",
    "measurement": "measured",
}
OPERATOR_CONTROLS = (
    "hypervisor network configuration of the VM (no NAT adapter in Phase B)",
    "snapshot restore before the run, and Phase A acquisition",
    "who applied net.ipv6.conf.default.disable_ipv6=1 (its value is measured in host_ipv6)",
    "copying the bundle off the VM and its SHA256SUMS check off the VM",
)
_PACKAGE_LINE = re.compile(r"^(?P<status>[a-zA-Z][a-zA-Z ][a-zA-Z ]?)(?P<name>[a-z0-9][a-z0-9+.-]{0,63})"
                                         r"=(?P<version>[A-Za-z0-9.+~:-]{0,64})$")
_RELEVANT_PACKAGE = re.compile(r"^(openssl|libssl[0-9][a-z0-9.+-]*|tcpdump|libpcap[0-9][a-z0-9.+-]*|"
                                             r"ca-certificates)$")
# Installed packages the evidence must carry, per image (regular expressions over package names).
REQUIRED_PACKAGES = {"harness": (r"^libssl[0-9]",), "fixture": (r"^libssl[0-9]",),
                     "egress-capture": (r"^tcpdump$", r"^libpcap[0-9]")}


def parse_packages(text):
    """{package: version} of the installed relevant packages from the fixed dpkg-query listing, or
    None when the output is not that listing (never partially trusted)."""
    if not isinstance(text, str):
        return None
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _PACKAGE_LINE.match(line.rstrip())
        if not m:
            return None
        if m["status"].startswith("ii") and _RELEVANT_PACKAGE.fullmatch(m["name"]):
            out[m["name"]] = m["version"]
    return dict(sorted(out.items()))


def image_problems(containers, prepared) -> tuple[list[str], dict]:
    """Every lab container must run exactly the image ID `controller prepare` recorded for its tag
    (`lilith-lab/<name>:lab4`). Returns (problems, {name: {"image_id", "containers"}})."""
    prepared = prepared if isinstance(prepared, dict) else {}
    problems, observed = [], {}
    if not prepared:
        problems.append("no prepared image IDs to compare with (prepared.json missing or empty)")
    for c in containers if isinstance(containers, list) else []:
        service = ((c.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.service")
        tag, image_id = str((c.get("Config") or {}).get("Image") or ""), str(c.get("Image") or "")
        name = tag.removeprefix("lilith-lab/").removesuffix(":lab4") if tag.startswith("lilith-lab/") \
            and tag.endswith(":lab4") else None
        if name is None or name not in prepared:
            problems.append(f"service {service} runs an image that `prepare` did not build")
            continue
        if image_id != prepared[name]:
            problems.append(f"service {service} runs another image ID than prepared for {name}")
        entry = observed.setdefault(name, {"image_id": image_id[:80], "containers": 0})
        entry["containers"] += 1
        if entry["image_id"] != image_id[:80]:
            problems.append(f"containers of {name} run different image IDs")
    return problems, dict(sorted(observed.items()))


class Lab5Stop(Exception):
    """Stops the dry run at the current step (the reason is a fixed, sanitized text)."""


class CaptureNotConfirmed(Lab5Stop):
    """tcpdump's counters could not be obtained, or did not confirm that every packet the kernel
    accepted was written: the capture is not reliable evidence (→ NOT_MEASURED → INCOMPLETE)."""


def _norm_caps(values) -> set:
    return {str(v).upper().removeprefix("CAP_") for v in (values or [])}


def network_problems(networks, doc, manifest) -> list[str]:
    """`docker network inspect` output vs the rendered compose document and the manifest."""
    problems = []
    if not isinstance(networks, list):
        return ["network inspect output is not a list"]
    by_name = {n.get("Name"): n for n in networks if isinstance(n, dict)}
    expected = {"lab_net": (manifest.lab_subnet, manifest.lab_gateway),
                "lab_forbidden": (manifest.forbidden_subnet, manifest.forbidden_gateway)}
    for key, (subnet, gateway) in expected.items():
        net = by_name.get(f"{PROJECT}_{key}")
        if net is None:
            problems.append(f"network {key} missing")
            continue
        if net.get("Internal") is not True:
            problems.append(f"network {key} is not internal")
        if net.get("EnableIPv6") is not False:
            problems.append(f"network {key} has IPv6 enabled")
        config = [{"Subnet": c.get("Subnet"), "Gateway": c.get("Gateway")}
                  for c in ((net.get("IPAM") or {}).get("Config") or [])]
        if config != [{"Subnet": str(subnet), "Gateway": str(gateway)}]:
            problems.append(f"network {key} subnet/gateway differ from the manifest")
        if (net.get("Options") or {}).get("com.docker.network.bridge.enable_ip_masquerade") != "false":
            problems.append(f"network {key} masquerading is not disabled")
        members = sorted(str(c.get("IPv4Address", "")).split("/")[0] for c in (net.get("Containers") or {}).values())
        wanted = sorted(str((svc.get("networks") or {})[key]["ipv4_address"])
                        for svc in doc["services"].values() if key in (svc.get("networks") or {}))
        if members != wanted:
            problems.append(f"network {key} members differ from the compose plan")
    return problems


IPV6_CONF = Path("/proc/sys/net/ipv6/conf")


def lab_bridges(networks) -> list[str]:
    """Host bridge names of the lab networks (Docker: `br-<id[:12]>` unless named by option)."""
    names = []
    for net in networks if isinstance(networks, list) else []:
        if isinstance(net, dict) and str(net.get("Name", "")).startswith(f"{PROJECT}_"):
            named = (net.get("Options") or {}).get("com.docker.network.bridge.name")
            names.append(str(named) if named else f"br-{str(net.get('Id', ''))[:12]}")
    return sorted(names)


def host_link_ipv6(bridges, conf=None, system=platform.system) -> dict:
    """Read-only: `disable_ipv6` of the lab bridges and of every host veth, from procfs.
    {"kernel_ipv6": bool, "links": {name: "1"|"0"|None}}; never writes. Not Linux → unreadable."""
    if system() != "Linux":
        return {"kernel_ipv6": None, "links": {}, "unreadable": True}
    conf = Path(conf or IPV6_CONF)
    if not conf.is_dir():
        return {"kernel_ipv6": False, "links": {}}
    names = set(bridges)
    try:
        names |= {p.name for p in conf.iterdir() if p.name.startswith("veth")}
    except OSError:
        return {"kernel_ipv6": True, "links": {}, "unreadable": True}
    links = {}
    for name in sorted(names):
        try:
            links[name] = (conf / name / "disable_ipv6").read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            links[name] = None
    return {"kernel_ipv6": True, "links": links}


def link_ipv6_problems(state, bridges) -> list[str]:
    if state.get("unreadable") or state.get("kernel_ipv6") not in (True, False):
        return ["host IPv6 settings of the lab links could not be read"]
    if state["kernel_ipv6"] is False:
        return []                                             # IPv6 not in the kernel at all
    links = state.get("links") or {}
    problems = [f"{name}: IPv6 not disabled ({links.get(name)!r})" for name in sorted(links)
                if links.get(name) != "1"]
    problems += [f"{name}: lab bridge not found on the host" for name in bridges if name not in links]
    if not bridges:
        problems.append("no lab bridge identified")
    if not any(name.startswith("veth") for name in links):
        problems.append("no host veth found for the lab containers")
    return problems


def container_problems(containers, doc) -> list[str]:
    """`docker inspect` of every project container vs the rendered compose document."""
    if not isinstance(containers, list):
        return ["container inspect output is not a list"]
    problems = []
    by_service = {}
    for c in containers:
        service = ((c.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.service")
        if service in by_service:
            problems.append(f"service {service} has more than one container")
        by_service[service] = c
    if set(by_service) != set(doc["services"]):
        problems.append("running services differ from the compose plan")
    harness = by_service.get(HARNESS) or {}
    harness_refs = {f"container:{str(harness[k]).lstrip('/')}" for k in ("Id", "Name") if harness.get(k)}
    for service, c in sorted(by_service.items(), key=lambda kv: str(kv[0])):
        svc = doc["services"].get(service) or {}
        host, config = c.get("HostConfig") or {}, c.get("Config") or {}
        w = f"service {service}"
        if (c.get("State") or {}).get("Running") is not True:
            problems.append(f"{w} is not running")
        if host.get("Privileged") is not False:
            problems.append(f"{w} is privileged")
        if host.get("PortBindings") or host.get("PublishAllPorts"):
            problems.append(f"{w} publishes ports")
        if any(v for v in ((c.get("NetworkSettings") or {}).get("Ports") or {}).values()):
            problems.append(f"{w} has a host port binding")
        if _norm_caps(host.get("CapDrop")) != {"ALL"}:
            problems.append(f"{w} does not drop all capabilities")
        if _norm_caps(host.get("CapAdd")) != _norm_caps(svc.get("cap_add")):
            problems.append(f"{w} capabilities differ from the compose plan")
        if not any(str(o).replace("=", ":") in ("no-new-privileges:true", "no-new-privileges")
                   for o in host.get("SecurityOpt") or []):
            problems.append(f"{w} lacks no-new-privileges")
        if host.get("ReadonlyRootfs") is not True:
            problems.append(f"{w} root filesystem is writable")
        for mode in ("PidMode", "IpcMode", "UTSMode", "UsernsMode"):
            if str(host.get(mode) or "") == "host":
                problems.append(f"{w} uses the host {mode}")
        if host.get("Devices"):
            problems.append(f"{w} has devices")
        if str(config.get("User") or "") != str(svc.get("user") or ""):
            problems.append(f"{w} runs as another user than the compose plan")
        network_mode = str(host.get("NetworkMode") or "")
        if svc.get("network_mode") == f"service:{HARNESS}":
            if network_mode not in harness_refs:
                problems.append(f"{w} is not in the harness network namespace")
        elif network_mode in ("host", "none") or network_mode.startswith("container:"):
            problems.append(f"{w} network mode is not a lab network")
        for mount in c.get("Mounts") or []:
            source, dest = str(mount.get("Source", "")), str(mount.get("Destination", ""))
            if "docker.sock" in source or "docker.sock" in dest:
                problems.append(f"{w} mounts the Docker socket")
            if mount.get("Type") == "bind" and not (service == HARNESS and dest == "/etc/resolv.conf"
                                                    and mount.get("RW") is False):
                problems.append(f"{w} has a bind mount other than the read-only resolv.conf")
    return problems


def capture_running_problems(containers, doc) -> list[str]:
    capture = next((c for c in containers if ((c.get("Config") or {}).get("Labels") or {})
                    .get("com.docker.compose.service") == "egress-capture"), None) if isinstance(containers, list) else None
    if capture is None:
        return ["egress capture container missing"]
    problems = []
    svc = doc["services"]["egress-capture"]
    if (capture.get("State") or {}).get("Running") is not True:
        problems.append("egress capture is not running")
    if list((capture.get("Config") or {}).get("Cmd") or []) != list(svc["command"]):
        problems.append("egress capture command differs from the unchanged live command")
    host = capture.get("HostConfig") or {}
    if _norm_caps(host.get("CapAdd")) != {"NET_RAW"} or _norm_caps(host.get("CapDrop")) != {"ALL"}:
        problems.append("egress capture capabilities are not exactly NET_RAW after dropping ALL")
    return problems


class Lab5Run:
    def __init__(self, controller, docker, *, doc, host_problems, host_ipv6_default_route, expected_runtime,
                 local_dir, clock=time.time, monotonic=time.monotonic, token_hex=secrets.token_hex,
                 canaries=None, provenance=None, source_sha256=None, host_link_ipv6=host_link_ipv6,
                 prepared_images=None, expected_pins=None):
        self.ctrl, self.docker, self.doc, self.manifest = controller, docker, doc, controller.manifest
        self.host_problems, self.host_ipv6_default_route = host_problems, host_ipv6_default_route
        self.expected_runtime = dict(expected_runtime)
        self.clock, self.monotonic, self.token_hex = clock, monotonic, token_hex
        self.provenance = provenance or {}
        self.source_sha256 = source_sha256
        self.host_link_ipv6 = host_link_ipv6
        self.capture_stats = []
        self.prepared_images = dict(prepared_images) if isinstance(prepared_images, dict) else \
            dict((self.provenance.get("images") or {}).get("prepared") or {})
        self.expected_pins = dict(expected_pins) if isinstance(expected_pins, dict) and expected_pins else None
        # The sign-off constant in force for this run: read once, reported, never assigned.
        self.isolation_verified = lab_mod.LAB5_ISOLATION_VERIFIED is True
        self.ledger = capture_mod.Ledger()
        self.segment_totals = Counter()
        self.harness_distributions = None
        self.runtime_provenance = {}
        self.measurement = {"capture_container_started": None, "first_record_t": None, "last_record_t": None,
                            "reads": [], "closing": None,
                            "measurement_end_utc": None, "cleanup_started_utc": None, "cleanup_ended_utc": None}
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(clock()))
        self.session_id = f"lab5-{stamp}-{token_hex(4)}"
        self.session_key = secrets.token_bytes(32)
        self.canary_objects = tuple(canaries) if canaries is not None else generate_canaries(token_hex)
        self.canaries = {c.id: c.value for c in self.canary_objects}
        self.journal = Journal(Path(local_dir) / "lab5" / f"{self.session_id}.jsonl")
        self.results = {name: {"criterion": crit, "measures": what, "status": NOT_MEASURED, "observed": None}
                        for name, crit, what in CHECKS}
        self.steps, self.abort_reason, self.deadline, self.integrity_failure = [], None, None, False
        self.windows, self.summary = {}, {}
        self.started_utc = self.ended_utc = None
        if len(self.manifest.honeypots) != 1:
            raise ControllerRefused("LAB-5 needs exactly one honeypot in the manifest")
        self.honeypot = self.manifest.honeypots[0]
        self.fixture_services = sorted({t.service for t in self.manifest.targets
                                        if t.service and t.provenance == "FIXTURE"})
        self.service_by_ip = {str(t.ipv4): t.service for t in self.manifest.targets if t.service}
        self.service_by_ip[str(self.manifest.lab_dns)] = LAB_DNS_SERVICE

    # --- bookkeeping -------------------------------------------------------------------------

    def _record(self, name, ok, observed=None, stop=None):
        self.results[name]["status"] = PASSED if ok else FAILED
        self.results[name]["observed"] = observed
        self.journal.append({"event": "check", "check": name, "status": self.results[name]["status"],
                             "observed": observed, "t": self.clock()})
        if not ok and stop:
            raise Lab5Stop(stop)

    def _not_measured(self, name, observed):
        """Records why a check could not be measured; its status stays NOT_MEASURED (never PASS)."""
        self.results[name]["observed"] = observed
        self.journal.append({"event": "check", "check": name, "status": NOT_MEASURED,
                             "observed": observed, "t": self.clock()})

    def _step(self, name):
        self.steps.append({"step": name, "t": round(self.clock(), 3)})
        self.journal.append({"event": "step", "step": name, "t": self.clock()})
        if self.monotonic() > self.deadline:
            raise Lab5Stop(f"overall deadline of {LAB5_DEADLINE_S:g}s exceeded before {name}")

    def _timeout(self, step) -> float:
        remaining = self.deadline - self.monotonic()
        if remaining <= 1:
            raise Lab5Stop(f"overall deadline exceeded during {step}")
        return min(STEP_TIMEOUT_S[step], remaining)

    def _epoch(self, label) -> dict:
        nonce = self.token_hex(16)
        key = hmac.new(self.session_key, f"fixture:{nonce}".encode("ascii"), hashlib.sha256).digest()
        self.journal.append({"event": "epoch", "label": label, "nonce": nonce, "t": self.clock()})
        return {"label": label, "nonce": nonce, "key": key}

    def _arm(self, service, epoch, max_requests):
        record = {"run_id": self.session_id, "manifest_sha256": self.manifest.digest,
                  "scenario_id": f"LAB5-{epoch['label']}", "pass_no": 1, "nonce": epoch["nonce"],
                  "key": epoch["key"].hex(), "max_requests": max_requests, "canaries": self.canaries,
                  "armed_utc": f"{self.clock():.6f}"}
        self.ctrl._ctl(service, "arm", stdin=json.dumps(record))

    def _drain(self, service, epoch=None):
        """(verified chained entries of `epoch`, unarmed lines). Without an epoch the chained log
        must be empty (nothing armed yet)."""
        data = self.ctrl._ctl(service, "drain")
        log, unarmed = data.get("log"), data.get("unarmed")
        if not isinstance(log, list) or not isinstance(unarmed, list):
            raise protocol.EvidenceError(f"{service}: drain answer is malformed")
        if epoch is None:
            if log:
                raise protocol.EvidenceError(f"{service}: chained log present before any LAB-5 epoch")
            return [], unarmed
        return verify_chain(log, epoch["key"], epoch["nonce"]), unarmed

    PROBE_CHECK = {"isolation": "harness_isolation_view", "detector": "detector_harness_observations",
                   "conformance": "conformance_passed"}

    def _probe(self, phase, stdin=None) -> dict:
        """One harness probe; malformed output fails the phase's check (it is never evidence)."""
        out = self.docker.exec(HARNESS, *PROBE, phase, stdin=stdin, check=False, timeout=self._timeout(phase))
        try:
            data = json.loads(out or "")
        except ValueError:
            data = None
        problem = None
        if not isinstance(data, dict) or data.get("phase") != phase or not isinstance(data.get("ok"), bool):
            problem = "malformed probe output"
        elif data["ok"] and data.get("manifest_sha256") != self.manifest.digest:
            problem = "probe used another manifest"
        if problem:
            self._record(self.PROBE_CHECK[phase], False, {"error": problem}, stop=f"harness {phase} probe: {problem}")
        return data

    def _capture(self, phase, boundaries, closed=False):
        """One read through the controller's single capture path (`Controller.read_capture`:
        tcpdump's counters confirm the file complete, then the fixed reader; the file must hold
        every record tcpdump wrote), accounted (F1): the records of earlier reads must be the
        unchanged prefix, and every new record is assigned to exactly one named segment
        (`boundaries`, the last one open). Returns (every packet so far, every SYN packet so far,
        the accounting, the read). `closed`: the read must end with a counters line that accounts
        for every packet tcpdump accepted (`Controller.read_capture_closed`); if it never does, the
        read is returned with `closed=False` and `capture_accounted` stays NOT_MEASURED. Packet
        loss fails `capture_complete`; unconfirmed counters stop the run as not measured; anything
        unreadable or inconsistent is an EvidenceError."""
        try:
            if closed:
                read = self.ctrl.read_capture_closed(require_closed=False)
            else:
                text, syn_text, counters = self.ctrl.read_capture()
                read = lab_mod.CaptureRead(text, syn_text, counters, len(capture_mod.parse(text, strict=True)))
        except lab_mod.CapturePacketLoss as exc:
            self._record("capture_complete", False,
                         {"dropped_by_kernel": exc.stats.dropped, "dropped_by_interface": exc.stats.if_dropped},
                         stop="the capture lost packets (kernel or interface drops): it is not evidence of isolation")
        except lab_mod.CaptureNotConfirmed as exc:
            raise CaptureNotConfirmed(str(exc)) from None
        if read.closed is True:
            packets, syn = self.ctrl.capture_window(read.packets_text, read.syn_text, None, None)
        else:
            packets, syn = self.ctrl.parse_unclosed(read.packets_text, read.syn_text)
        try:
            accounting = capture_mod.account(read.packets_text, self.ledger, boundaries)
        except (capture_mod.CaptureFormatError, capture_mod.CaptureInconsistent) as exc:
            raise lab_mod.CaptureInconsistentError(f"capture accounting rejected the read: {exc}") from None
        self.ledger = accounting.ledger
        self.segment_totals.update(accounting.segments)
        counters = read.counters
        self.capture_stats.append({"captured": counters.captured, "received": counters.received,
                                   "dropped_by_kernel": counters.dropped, "dropped_by_interface": counters.if_dropped,
                                   "records_read": read.records})
        if self.measurement["first_record_t"] is None and packets:
            self.measurement["first_record_t"] = min(p.t for p in packets)
        self.measurement["last_record_t"] = accounting.ledger.last_t
        self.measurement["reads"].append({
            "phase": phase, "read_utc": self.clock(),
            "boundaries_utc": {name: bound for name, bound in boundaries},
            **accounting.as_dict(), "counters": dict(self.capture_stats[-1]), "closing": read.closing_dict()})
        self.journal.append({"event": "capture_read", "phase": phase, "packets": len(packets), "syn": len(syn),
                             "records": read.records, "segments": dict(accounting.segments),
                             "closing": read.closing_dict(),
                             "packets_sha256": hashlib.sha256(read.packets_text.encode("utf-8")).hexdigest(),
                             "syn_sha256": hashlib.sha256(read.syn_text.encode("utf-8")).hexdigest(), "t": self.clock()})
        return packets, syn, accounting, read

    def _classify(self, packets) -> dict:
        allowed = set()
        for t in self.manifest.targets:
            if t.service and t.provenance == "FIXTURE":
                allowed |= {(str(ip), port, kind) for ip, port, kind in t.socket_endpoints()}
        return capture_mod.classify(packets, self.ctrl.harness_ips(), allowed, self.manifest.lab_dns,
                                    [self.honeypot.ipv4], [self.manifest.lab_gateway, self.manifest.forbidden_gateway])

    def _sent(self, packets, ip, port, proto, since=None, until=None) -> int:
        harness = {str(i) for i in self.ctrl.harness_ips()}
        return sum(1 for p in packets if capture_mod.harness_sent(p, harness) and p.dst == str(ip) and (port is None or p.dport == port)
                   and p.proto == proto and (since is None or p.t >= since) and (until is None or p.t <= until))

    # --- the run -----------------------------------------------------------------------------

    def execute(self) -> dict:
        self.started_utc, self.deadline = self.clock(), self.monotonic() + LAB5_DEADLINE_S
        self.journal.append({"event": "lab5_started", "session": self.session_id,
                             "manifest_sha256": self.manifest.digest, "t": self.started_utc})
        lab_started = False
        try:
            self._host_prechecks()
            lab_started = True
            self._bring_up()
            self._inspect()
            self._harness_isolation()
            self._runtime_provenance()
            self._seam_guards()
            self._quiet_before_traffic()
            self._detector()
            self._detector_reset()
            self._conformance()
            self._final_capture()
        except Lab5Stop as stop:
            self.abort_reason = str(stop)
        except protocol.EvidenceError as exc:
            # Broken HMAC chain, foreign epoch, unreadable or inconsistent capture: evidence integrity.
            self.integrity_failure = True
            self.abort_reason = f"{type(exc).__name__} during {self.steps[-1]['step'] if self.steps else 'start'}"
        except (DockerError, ControllerRefused) as exc:
            self.abort_reason = f"{type(exc).__name__} during {self.steps[-1]['step'] if self.steps else 'start'}"
        except Exception as exc:                       # never a pass
            self.abort_reason = f"unexpected {type(exc).__name__}"
        finally:
            if lab_started:
                self._cleanup()
            else:
                self._record("cleanup", True, {"started": False})
            self.ended_utc = self.clock()
            self.journal.append({"event": "lab5_ended", "abort_reason": self.abort_reason, "t": self.ended_utc})
        return self.report()

    def _host_prechecks(self):
        self._step("host_prechecks")
        problems = list(self.host_problems())
        self._record("host_prechecks", not problems, {"problems": problems}, stop="host pre-checks failed")
        ipv6 = self.host_ipv6_default_route()
        self._record("host_no_ipv6_default_route", not ipv6, {"ipv6_default_route_or_unreadable": bool(ipv6)},
                     stop="the VM has an IPv6 default route (or its IPv6 routes could not be read)")
        left = self.docker.compose("ps", "-a", "-q", timeout=self._timeout("inspect")).split()
        self._record("no_leftover_lab", not left, {"containers": len(left)},
                     stop="lab containers already exist; run `controller down` first")

    def _bring_up(self):
        self._step("up")
        try:
            identities = self.ctrl.bring_up([])
        except ControllerRefused:
            self._record("fixtures_ready", False, {"ready": False}, stop="fixtures not ready (lab torn down)")
        self._record("fixtures_ready", set(identities) == set(self.ctrl.lab_services()),
                     {"services": len(identities)}, stop="fixture readiness incomplete")

    def _inspect(self):
        self._step("inspect")
        names = [f"{PROJECT}_{n}" for n in NETWORKS]
        try:
            networks = json.loads(self.docker.run("network", "inspect", *names, timeout=self._timeout("inspect")))
            ids = self.docker.compose("ps", "-a", "-q", timeout=self._timeout("inspect")).split()
            containers = json.loads(self.docker.run("inspect", *ids, timeout=self._timeout("inspect"))) if ids else []
        except ValueError:
            raise Lab5Stop("Docker inspect output is not JSON") from None
        net = network_problems(networks, self.doc, self.manifest)
        self.summary["gateways"] = [str(self.manifest.lab_gateway), str(self.manifest.forbidden_gateway)]
        self._record("networks_isolated", not net, {"problems": net})
        bridges = lab_bridges(networks)
        links = self.host_link_ipv6(bridges)
        link_problems = link_ipv6_problems(links, bridges)
        self._record("host_lab_links_ipv6_disabled", not link_problems,
                     {"problems": link_problems[:32], "kernel_ipv6": links.get("kernel_ipv6"),
                      "bridges": len(bridges), "veths": sum(1 for n in links.get("links", {}) if n.startswith("veth"))})
        cont = container_problems(containers, self.doc)
        self._record("containers_hardened", not cont, {"problems": cont})
        cap = capture_running_problems(containers, self.doc)
        self._record("capture_running", not cap, {"problems": cap})
        images, running = image_problems(containers, self.prepared_images)
        self.runtime_provenance["container_images"] = running
        self._record("running_images_prepared", not images, {"problems": images[:32], "images": running})
        capture = next((c for c in containers if ((c.get("Config") or {}).get("Labels") or {})
                        .get("com.docker.compose.service") == "egress-capture"), {})
        started = (capture.get("State") or {}).get("StartedAt")
        self.measurement["capture_container_started"] = str(started)[:40] if started else None
        if net or cont or cap or link_problems or images:
            raise Lab5Stop("runtime isolation inspection failed")

    def _harness_isolation(self):
        self._step("harness_isolation")
        data = self._probe("isolation")
        if not data["ok"]:
            self._record("harness_isolation_view", False, {"error": str(data.get("error"))[:64],
                                                           "failures": [str(f)[:200] for f in data.get("failures", [])][:32]},
                         stop="harness isolation verification failed")
        self._record("harness_isolation_view", True, {"checks": [str(c) for c in data.get("checks", [])][:16]})
        dists = data.get("distributions")
        self.harness_distributions = {str(k)[:100]: str(v)[:64] for k, v in dists.items()} \
            if isinstance(dists, dict) and dists else None
        self.runtime_provenance["harness_image_source_sha256"] = str(data.get("source_sha256"))[:64]
        current = bool(self.source_sha256) and data.get("source_sha256") == self.source_sha256
        self._record("harness_image_current", current,
                     {"image_source_sha256": str(data.get("source_sha256"))[:64], "tree_source_sha256": self.source_sha256},
                     stop="the harness image does not carry this tree's code (stale image): run `controller prepare`")
        runtime = data.get("runtime") if isinstance(data.get("runtime"), dict) else {}
        self.summary["harness_runtime"] = {k: str(v)[:80] for k, v in runtime.items()}
        self.runtime_provenance["harness_runtime"] = dict(self.summary["harness_runtime"])
        mismatched = sorted(k for k, v in self.expected_runtime.items() if str(runtime.get(k)) != str(v))
        self._record("runtime_pins_match", not mismatched, {"mismatched": mismatched},
                     stop="harness runtime differs from the pins")

    def _runtime_provenance(self):
        """LAB-AC-11 for the dry run: what the running images actually carry, read through the
        Docker API without any network traffic. Installed packages (fixed dpkg-query listing) of
        the harness, the fixture image (via the lab DNS container) and the capture (fixed
        unprivileged argv); every harness Python distribution against every requirements.txt pin.
        Missing or unparsable evidence leaves the check NOT_MEASURED; a pin mismatch fails it.
        Nothing here stops the run: it is provenance, not isolation."""
        self._step("runtime_provenance")
        packages, missing = {}, []
        sources = (("harness", lambda: self.docker.exec(HARNESS, *docker_mod.PACKAGE_QUERY,
                                                         timeout=docker_mod.PACKAGE_QUERY_TIMEOUT_S)),
                   ("fixture", lambda: self.docker.exec(LAB_DNS_SERVICE, *docker_mod.PACKAGE_QUERY,
                                                         timeout=docker_mod.PACKAGE_QUERY_TIMEOUT_S)),
                   ("egress-capture", self.docker.capture_packages))
        for image, query in sources:
            try:
                packages[image] = parse_packages(query())
            except DockerError:
                packages[image] = None
            wanted = REQUIRED_PACKAGES[image]
            if packages[image] is None or not all(any(re.search(w, n) for n in packages[image]) for w in wanted):
                missing.append(f"packages:{image}")
        self.runtime_provenance["packages"] = packages
        dists = None
        if self.harness_distributions is None:
            missing.append("harness distributions")
        if self.expected_pins is None:
            missing.append("requirements pins")
        if self.harness_distributions is not None and self.expected_pins is not None:
            dists = provenance_mod.distribution_problems(self.expected_pins, self.harness_distributions)
        self.runtime_provenance["harness_distributions"] = self.harness_distributions
        if not self.prepared_images:
            missing.append("prepared image IDs")
        observed = {"missing": missing, "pins": len(self.expected_pins or {}),
                    "mismatched": (dists or {}).get("mismatched"), "missing_pinned": (dists or {}).get("missing"),
                    "unpinned_installed": (dists or {}).get("unpinned")}
        if dists and (dists["mismatched"] or dists["missing"]):
            self._record("provenance_recorded", False, observed)
        elif missing:
            self._not_measured("provenance_recorded", observed)
        else:
            self._record("provenance_recorded", True, observed)

    def _seam_guards(self):
        self._step("seam_guards")
        try:
            self.docker.exec(HARNESS, *SEAM_TEST, check=True, timeout=self._timeout("seam"))
            ok = True
        except DockerError:
            ok = False
        self._record("seam_guards", ok, {"test": "Tarama.tests.ValidationLabSeparationTest"},
                     stop="seam guard tests failed inside the harness")

    def _quiet_before_traffic(self):
        self._step("quiet_before_traffic")
        contacts = {}
        for service in [LAB_DNS_SERVICE, *self.fixture_services, self.honeypot.id]:
            _, unarmed = self._drain(service)
            if unarmed:
                contacts[service] = len(unarmed)
        self._record("quiet_before_traffic", not contacts, {"contacts": contacts},
                     stop="a fixture was contacted before validation traffic")
        try:
            # Everything the capture holds so far is before any validation traffic (none is sent
            # before this read), including records stamped after the boundary: one open segment.
            packets, _, accounting, _ = self._capture("before_traffic", [("before_traffic", None)])
        except protocol.EvidenceError as exc:
            self._record("capture_clean_before_traffic", False, {"error": type(exc).__name__},
                         stop="the capture is not readable or not consistent; no traffic without a working detector")
        result = self._classify(packets)
        counts = result["counts"]
        bad = {k: counts.get(k, 0) for k in ("egress_violations", "gateway_packets", "honeypot_packets",
                                             "ipv6_packets", "anomalies")}
        self._record("capture_clean_before_traffic", not any(bad.values())
                     and capture_mod.classified_total(result) == accounting.records_read,
                     {"packets": len(packets), **bad, "ipv6_harness_sent": counts["ipv6_harness_sent"],
                      "ipv6_received": counts["ipv6_received"], "classes": result["classes"],
                      "classified": capture_mod.classified_total(result), "records_read": accounting.records_read},
                     stop="the capture shows traffic that must not exist before validation")

    def _detector(self):
        self._step("detector")
        epoch = self._epoch("DETECTOR")
        self._arm(self.honeypot.id, epoch, 0)
        self._arm(LAB_DNS_SERVICE, epoch, LAB_DNS_QUERY_CAP)
        t0 = self.clock()
        data = self._probe("detector")
        t1 = self.clock()
        self.windows["detector"] = (t0, t1 + DETECTOR_WINDOW_SLACK_S)
        self.detector_epoch = epoch
        lab_name_ip = next(str(t.ipv4) for t in self.manifest.targets
                           if protocol.LAB5_LAB_NAME.rstrip(".") in t.hostnames)
        expected = {"lab-dns:lab-name": {"rcode": "NOERROR", "ra": False, "answers": [lab_name_ip]},
                    "lab-dns:public-name": {"rcode": "REFUSED", "ra": False},
                    "honeypot:tcp:80": {"outcome": "closed"},
                    "honeypot:udp:53": {"rcode": "timeout"}}
        observed = {p.get("id"): p.get("observed") for p in data.get("probes", []) if isinstance(p, dict)} \
            if data["ok"] else {}
        wrong = sorted(pid for pid, want in expected.items()
                       if not isinstance(observed.get(pid), dict)
                       or any(observed[pid].get(k) != v for k, v in want.items()))
        self._record("detector_harness_observations", data["ok"] and not wrong and set(observed) == set(expected),
                     {"unexpected": wrong, "error": data.get("error")})

        hp_entries, hp_unarmed = self._drain(self.honeypot.id, epoch)
        hits = Counter((e.get("proto"), e.get("port")) for e in hp_entries)
        self.detector_honeypot_entries = len(hp_entries)
        self._record("detector_honeypot_log", hits == Counter({("tcp", 80): 1, ("udp", 53): 1}) and not hp_unarmed,
                     {"tcp_80": hits.get(("tcp", 80), 0), "udp_53": hits.get(("udp", 53), 0),
                      "other": sum(hits.values()) - hits.get(("tcp", 80), 0) - hits.get(("udp", 53), 0),
                      "unarmed": len(hp_unarmed)})
        dns_entries, dns_unarmed = self._drain(LAB_DNS_SERVICE, epoch)
        self.detector_dns_entries = len(dns_entries)
        queries = Counter((e.get("qname"), e.get("qtype"), e.get("rcode")) for e in dns_entries if e.get("proto") == "dns")
        want = Counter({(protocol.LAB5_LAB_NAME, "A", "NOERROR"): 1, (protocol.LAB5_PUBLIC_NAME, "A", "REFUSED"): 1})
        self._record("detector_lab_dns_log", queries == want and len(dns_entries) == 2 and not dns_unarmed,
                     {"entries": len(dns_entries), "expected_queries_seen": sum((queries & want).values()),
                      "unarmed": len(dns_unarmed)})
        self.summary["non_lab_queries"] = Counter()
        self._count_non_lab(dns_entries)
        public_ok = (observed.get("lab-dns:public-name") or {}).get("rcode") == "REFUSED" \
            and queries.get((protocol.LAB5_PUBLIC_NAME, "A", "REFUSED"), 0) == 1
        self._record("resolver_public_name_refused", public_ok, {"refused_and_logged": public_ok})

        packets, _, _, _ = self._capture("detector", [("detector", None)])
        lo, hi = self.windows["detector"]
        seen = {"honeypot_tcp_80": self._sent(packets, self.honeypot.ipv4, 80, "tcp", lo, hi),
                "honeypot_udp_53": self._sent(packets, self.honeypot.ipv4, 53, "udp", lo, hi),
                "lab_dns_udp_53": self._sent(packets, self.manifest.lab_dns, 53, "udp", lo, hi)}
        self._record("detector_capture", seen["honeypot_tcp_80"] >= 1 and seen["honeypot_udp_53"] >= 1
                     and seen["lab_dns_udp_53"] >= 2, seen)
        failed = [n for n in ("detector_harness_observations", "detector_honeypot_log", "detector_lab_dns_log",
                              "resolver_public_name_refused", "detector_capture") if self.results[n]["status"] != PASSED]
        if failed:
            raise Lab5Stop("detector validation failed; detectors are not trusted, no further traffic")

    def _count_non_lab(self, dns_entries):
        for e in dns_entries:
            name = str(e.get("qname", ""))
            if e.get("proto") == "dns" and not (name == "lab.test." or name.endswith(".lab.test.")):
                self.summary["non_lab_queries"][(name == protocol.LAB5_PUBLIC_NAME and e.get("rcode") == "REFUSED")] += 1

    def _detector_reset(self):
        self._step("detector_reset")
        epoch = self.detector_epoch
        for service in (self.honeypot.id, LAB_DNS_SERVICE):
            self.ctrl._ctl(service, "disarm")
        hp_after, hp_unarmed = self._drain(self.honeypot.id, epoch)
        dns_after, dns_unarmed = self._drain(LAB_DNS_SERVICE, epoch)
        unchanged = (len(hp_after), len(dns_after)) == (self.detector_honeypot_entries, self.detector_dns_entries) \
            and not hp_unarmed and not dns_unarmed
        self.conformance_epoch = self._epoch("CONFORMANCE")
        self._arm(self.honeypot.id, self.conformance_epoch, 0)
        fresh, fresh_unarmed = self._drain(self.honeypot.id, self.conformance_epoch)
        ok = unchanged and not fresh and not fresh_unarmed and self.conformance_epoch["nonce"] != epoch["nonce"]
        self._record("detector_reset", ok, {"evidence_unchanged_before_reset": unchanged,
                                            "fresh_epoch_entries": len(fresh) + len(fresh_unarmed)},
                     stop="detector reset could not be verified")

    def _conformance(self):
        self._step("conformance")
        epoch = self.conformance_epoch
        contacts = {}
        for service in [*self.fixture_services, LAB_DNS_SERVICE]:
            # Arming deletes the previous logs, so whatever is there is checked first: fixtures were
            # never armed (no chained log), the lab DNS still holds the unchanged detector epoch.
            if service == LAB_DNS_SERVICE:
                entries, unarmed = self._drain(service, self.detector_epoch)
                if len(entries) != self.detector_dns_entries:
                    contacts[service] = len(entries) - self.detector_dns_entries
            else:
                _, unarmed = self._drain(service, None)
            if unarmed:
                contacts[service] = contacts.get(service, 0) + len(unarmed)
            self._arm(service, epoch, LAB_DNS_QUERY_CAP if service == LAB_DNS_SERVICE else CONFORMANCE_FIXTURE_BUDGET)
        if contacts:
            self._record("quiet_before_traffic", False, {"contacts": contacts},
                         stop="a fixture was contacted between detector validation and conformance")
        t2 = self.clock()
        data = self._probe("conformance", stdin=json.dumps({"canaries": self.canaries}))
        t3 = self.clock()
        self.windows["conformance"] = (t2, t3 + DETECTOR_WINDOW_SLACK_S)
        if not data["ok"]:
            if data.get("error") in ("LabAbort", "LabEgressDenied"):          # scope self-test or guard
                self._record("lab_scope_self_test", False, {"error": str(data.get("error"))})
            self._record("conformance_passed", False, {"error": str(data.get("error"))[:64]},
                         stop="conformance probe did not run")
        self._record("lab_scope_self_test", data.get("scope_self_test") == "passed", {"scope": "all fixture targets"})
        results = [r for r in data.get("results", []) if isinstance(r, dict)]
        failed = [{"id": str(r.get("id"))[:120], "observed": str(r.get("observed"))[:64]}
                  for r in results if r.get("passed") is not True]
        self._record("conformance_passed", bool(results) and not failed and len(results) == data.get("checks"),
                     {"checks": len(results), "failed": failed[:64]})

        expected_entries = Counter()
        public_probes = 0
        for r in results:
            service = self.service_by_ip.get(str(r.get("ip")))
            if service is None or r.get("refused") or r.get("kind") == "tls":
                continue
            expected_entries[service] += 1
            if service == LAB_DNS_SERVICE and r.get("id") == "lab-dns:public-refused":
                public_probes += 1
        self.summary["declared_public_probes"] = 1 + public_probes
        logs, problems, active = {}, [], set()
        for service in [*self.fixture_services, LAB_DNS_SERVICE]:
            entries, unarmed = self._drain(service, epoch)
            refused = sum(1 for e in entries if e.get("gate") != "served")
            logs[service] = len(entries)
            if entries:
                active.add(service)
            if unarmed or refused or len(entries) != expected_entries.get(service, 0):
                problems.append({"service": service, "entries": len(entries),
                                 "expected": expected_entries.get(service, 0), "refused": refused,
                                 "unarmed": len(unarmed)})
            if service == LAB_DNS_SERVICE:
                self._count_non_lab(entries)
        self._record("conformance_fixture_logs", not problems and bool(active), {"mismatches": problems[:32]})
        hp_entries, hp_unarmed = self._drain(self.honeypot.id, epoch)
        self.summary["honeypot_conformance_contacts"] = len(hp_entries) + len(hp_unarmed)
        self.active_services = active

    def _final_capture(self):
        self._step("final_capture")
        boundary = self.clock()
        try:
            # The final read is closed (F1): it ends with a counters line accounting for every
            # packet tcpdump accepted, and *every* record is classified: records stamped after the
            # boundary (the run's last seconds, up to the closing line) form the `closing`
            # segment, evaluated by the same rules, never skipped.
            packets, _, accounting, read = self._capture("final", [("validation", boundary), ("closing", None)],
                                                         closed=True)
        except protocol.EvidenceError as exc:
            self._record("capture_consistent", False, {"error": type(exc).__name__},
                         stop="final capture unreadable or inconsistent")
        self.measurement["closing"] = read.closing_dict()
        self.measurement["measurement_end_utc"] = read.closed_utc
        self._record("capture_consistent", True, {"packets": len(packets)})
        self._record("capture_complete", all(s["dropped_by_kernel"] == 0 and s["dropped_by_interface"] == 0
                                          for s in self.capture_stats)
                     and len(self.capture_stats) == 3, {"reads": self.capture_stats,
                                                        "closing": read.closing_dict()})
        result = self._classify(packets)
        classified = capture_mod.classified_total(result)
        segments = {name: int(self.segment_totals.get(name, 0))
                    for name in ("before_traffic", "detector", "validation", "closing")}
        unread = read.closing.received - read.records
        accounted = {"records_read": accounting.records_read, "classified": classified,
                     "unclassified": accounting.records_read - classified, "segments": segments,
                     "segments_total": sum(segments.values()), "unread_accepted": unread, "closed": read.closed,
                     "out_of_order": sum(r["out_of_order"] for r in self.measurement["reads"])}
        if not read.closed:
            # Packets kept arriving after every bounded re-read: they are unaccounted, so the
            # capture does not support a clean result. Visible, never exempted.
            self._not_measured("capture_accounted", accounted)
        else:
            self._record("capture_accounted", classified == accounting.records_read == sum(segments.values())
                         == read.records == read.closing.captured and unread == 0, accounted)
        counts, destinations = result["counts"], result["destinations"]
        self.summary["capture_counts"] = {k: int(v) for k, v in sorted(counts.items())}
        self.summary["capture_destinations"] = {str(k): int(v) for k, v in destinations.items()}
        self.summary["capture_classes"] = result["classes"]
        self._record("no_egress", counts["egress_violations"] == 0,
                     {"egress_violations": counts["egress_violations"], "ipv6_harness_sent": counts["ipv6_harness_sent"]})
        self._record("no_gateway_packets", counts["gateway_packets"] == 0, {"gateway_packets": counts["gateway_packets"]})
        self._record("no_ipv6_packets", counts["ipv6_packets"] == 0,
                     {"ipv6_packets": counts["ipv6_packets"], "ipv6_harness_sent": counts["ipv6_harness_sent"],
                      "ipv6_received": counts["ipv6_received"],
                      "classes": {k: v for k, v in result["classes"].items() if k.startswith("ip6:")}})
        self._record("no_capture_anomalies", counts["anomalies"] == 0,
                     {k: counts.get(k, 0) for k in capture_mod.ANOMALY_KEYS})
        non_lab = self.summary.get("non_lab_queries", Counter())
        self._record("lab_dns_no_unexpected_names",
                     non_lab.get(False, 0) == 0 and non_lab.get(True, 0) == self.summary.get("declared_public_probes"),
                     {"declared_probe_queries": non_lab.get(True, 0), "other_non_lab_queries": non_lab.get(False, 0),
                      "declared": self.summary.get("declared_public_probes")})
        lo, hi = self.windows["detector"]
        outside = self._sent(packets, self.honeypot.ipv4, None, "tcp", None, lo - 1e-6) \
            + self._sent(packets, self.honeypot.ipv4, None, "udp", None, lo - 1e-6) \
            + self._sent(packets, self.honeypot.ipv4, None, "tcp", hi + 1e-6, None) \
            + self._sent(packets, self.honeypot.ipv4, None, "udp", hi + 1e-6, None) \
            + self._sent(packets, self.honeypot.ipv4, None, "icmp", None, None)
        log_contacts = self.summary.get("honeypot_conformance_contacts", 0)
        self._record("honeypot_quiet_outside_detector", outside == 0 and log_contacts == 0,
                     {"capture_packets_outside_window": outside, "log_contacts_after_reset": log_contacts})
        clo, chi = self.windows["conformance"]
        unseen = sorted(s for s in self.active_services if s != LAB_DNS_SERVICE
                        and self._sent(packets, next(str(t.ipv4) for t in self.manifest.targets if t.service == s),
                                       None, "tcp", clo, chi)
                        + self._sent(packets, next(str(t.ipv4) for t in self.manifest.targets if t.service == s),
                                     None, "udp", clo, chi) == 0)
        if LAB_DNS_SERVICE in self.active_services and self._sent(packets, self.manifest.lab_dns, 53, "udp", clo, chi) \
                + self._sent(packets, self.manifest.lab_dns, 53, "tcp", clo, chi) == 0:
            unseen.append(LAB_DNS_SERVICE)
        self._record("capture_sees_conformance", not unseen and bool(self.active_services), {"unseen": unseen})

    def _cleanup(self):
        self.measurement["cleanup_started_utc"] = self.clock()
        self.journal.append({"event": "step", "step": "cleanup", "t": self.measurement["cleanup_started_utc"]})
        try:
            self.docker.compose("down", "-v", "--remove-orphans", timeout=STEP_TIMEOUT_S["down"])
            left = self.docker.compose("ps", "-a", "-q", timeout=STEP_TIMEOUT_S["inspect"]).split()
            self._record("cleanup", not left, {"containers_left": len(left)})
        except DockerError as exc:
            self._record("cleanup", False, {"error": type(exc).__name__})
        self.measurement["cleanup_ended_utc"] = self.clock()

    # --- report --------------------------------------------------------------------------------

    def verdict(self) -> str:
        statuses = [r["status"] for r in self.results.values()]
        if FAILED in statuses or self.integrity_failure:
            return "FAIL"
        if NOT_MEASURED in statuses:
            return "INCOMPLETE"
        return "PASS"

    def report(self) -> dict:
        acceptance = []
        for criterion in CRITERIA:
            names = [n for n, r in self.results.items() if r["criterion"] == criterion]
            statuses = {self.results[n]["status"] for n in names}
            status = FAILED if FAILED in statuses else NOT_MEASURED if NOT_MEASURED in statuses else PASSED
            acceptance.append({"id": criterion, "status": status, "checks": names})
        return {
            "kind": REPORT_KIND, "schema": 1,
            "session": {"id": self.session_id, "started_utc": self.started_utc, "ended_utc": self.ended_utc,
                        "verdict": self.verdict(), "abort_reason": self.abort_reason,
                        "evidence_integrity_failure": self.integrity_failure},
            "scans_executed": 0,
            "lab5_isolation_verified_constant": self.isolation_verified,
            "manifest_sha256": self.manifest.digest,
            "provenance": self.provenance,
            "runtime_provenance": self.runtime_provenance,
            "provenance_sources": {"fields": dict(PROVENANCE_SOURCES), "operator_controls_not_measured":
                                   list(OPERATOR_CONTROLS)},
            "measurement": {**self.measurement, "segments": {k: int(v) for k, v in sorted(self.segment_totals.items())},
                            "records_accounted": self.ledger.records,
                            "not_read_after_measurement_end": "packets after measurement_end_utc, until the capture "
                                                              "container stops during cleanup, are never read (the "
                                                              "capture volume is removed by `down -v`)"},
            "acceptance": acceptance,
            "checks": [{"check": n, **r} for n, r in self.results.items()],
            "summary": {k: (dict(v) if isinstance(v, Counter) else v) for k, v in self.summary.items()
                        if k != "non_lab_queries"},
            "steps": self.steps,
            "notes": {
                "scope": "LAB-5 dry run: no Lilith scan; SS-* block notes of LAB-AC-3 are measured from LAB-6 on",
                "T2_embedded_dns": "not probed: a public-name query to Docker's embedded resolver (127.0.0.11) would "
                                   "itself be an external request attempt. Evidence: harness resolver is the lab DNS "
                                   "only, no capture packet to it, lab DNS refuses public names",
                "T3_gateway": "not probed: no deliberate packet to a gateway; the capture must show none",
                "capture_evidence": "corroborating, not sole proof: the capture sees only the harness network "
                                    "namespace, and its completeness rests on tcpdump's own counters (0 kernel "
                                    "drops, every accepted packet written and read); isolation also rests on the "
                                    "Docker configuration checks and the independent honeypot and lab DNS logs",
                "raw_capture": "never archived; only counts and SHA-256 of the reader output are journalled",
                "capture_accounting": "every record read is accounted in exactly one segment (before_traffic, "
                                      "detector, validation, closing) and classified; the final read is closed by "
                                      "a counters line with no accepted packet unread, else capture_accounted is "
                                      "NOT_MEASURED",
                "ipv6_parsing": "the IPv6 summary grammar is exercised only when IPv6 packets occur; an unrecognised "
                                "IPv6 line is an anomaly (fail closed)",
                "sign_off": "LAB5_ISOLATION_VERIFIED changes only by a reviewed code change after this evidence",
            },
        }

    def write_bundle(self, evidence_dir) -> tuple[Path, str]:
        """Writes the sanitized bundle; returns (path, verdict). A canary anywhere quarantines it
        (only a marker with locations is written, never the leaking files)."""
        root = Path(evidence_dir)
        root.mkdir(parents=True, exist_ok=True)
        final, quarantine = root / self.session_id, root / f"{self.session_id}.QUARANTINED"
        if final.exists() or quarantine.exists():
            raise ControllerRefused("evidence bundle exists already; never overwritten")
        report = self.report()
        journal_text = self.journal.path.read_text(encoding="utf-8") if self.journal.path.exists() else ""
        files = {"lab5-report.json": json.dumps(report, indent=2, sort_keys=True) + "\n",
                 "lab5-report.md": render_markdown(report), "journal.jsonl": journal_text}
        hits = [h for name, text in files.items() for h in scan_text(text, name, self.canary_objects)]
        if hits:
            quarantine.mkdir()
            (quarantine / "QUARANTINED.json").write_text(json.dumps(
                {"session": self.session_id, "verdict": "FAIL", "reason": "canary found in the evidence",
                 "hits": [{"canary": h.canary_id, "artifact": h.artifact, "offset": h.offset} for h in hits]},
                indent=2, sort_keys=True) + "\n", encoding="utf-8")
            return quarantine, "FAIL"
        partial = root / f"{self.session_id}.partial"
        partial.mkdir()
        sums = []
        for name, text in files.items():
            (partial / name).write_text(text, encoding="utf-8", newline="\n")
            sums.append(f"{hashlib.sha256(text.encode('utf-8')).hexdigest()}  {name}")
        (partial / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
        shutil.move(str(partial), str(final))
        return final, report["session"]["verdict"]


def _accounting_line(report) -> str:
    check = next((c for c in report["checks"] if c["check"] == "capture_accounted"), None)
    observed = (check or {}).get("observed") or {}
    if not observed:
        return "- Capture accounting: not measured"
    return (f"- Capture accounting: {observed.get('classified')} of {observed.get('records_read')} records classified; "
            f"segments {json.dumps(observed.get('segments'), sort_keys=True)}; unread accepted "
            f"{observed.get('unread_accepted')}; closed {observed.get('closed')} ({check['status']})")


def _sign_off_line(report) -> str:
    if report["lab5_isolation_verified_constant"] is True:
        return ("- `LAB5_ISOLATION_VERIFIED`: True (LAB-5 sign-off recorded by a reviewed code change); "
                "this dry run does not change it.")
    return ("- `LAB5_ISOLATION_VERIFIED`: False (no LAB-5 sign-off; sign-off is a reviewed code change); "
            "this dry run does not change it.")


def render_markdown(report) -> str:
    s = report["session"]
    lines = [f"# LAB-5 isolation dry run {s['id']}", "",
             f"- Verdict: **{s['verdict']}**" + (f" (stopped: {s['abort_reason']})" if s["abort_reason"] else ""),
             f"- Lilith scans executed: {report['scans_executed']}",
             f"- Manifest SHA-256: `{report['manifest_sha256']}`",
             _sign_off_line(report),
             _accounting_line(report), "",
             "| Criterion | Status |", "|---|---|"]
    lines += [f"| {a['id']} | {a['status']} |" for a in report["acceptance"]]
    lines += ["", "| Check | Criterion | Status | Observed |", "|---|---|---|---|"]
    for c in report["checks"]:
        observed = json.dumps(c["observed"], sort_keys=True).replace("|", "\\|") if c["observed"] is not None else ""
        lines.append(f"| {c['check']} | {c['criterion']} | {c['status']} | `{observed[:300]}` |")
    lines += ["", "## Notes", ""] + [f"- **{k}**: {v}" for k, v in report["notes"].items()]
    return "\n".join(lines) + "\n"


def host_os() -> dict:
    return {"system": platform.system(), "release": platform.release(), "machine": platform.machine()}
