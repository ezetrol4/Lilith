"""LAB-5 harness probes: the in-container half of the isolation dry run (architecture §4.4 step 3,
§4.6 Phase B, §8 L3/L4). No Lilith scanner is imported or run.

    python -m validation_lab lab5-probe isolation      # in-container network view + runtime versions
    python -m validation_lab lab5-probe detector       # the fixed deliberate contacts (L4)
    python -m validation_lab lab5-probe conformance    # L3 fixture conformance (canaries on stdin)

The host-side controller (`python -m validation_lab.controller lab5`) runs these through
`docker compose exec` and judges the results against its own, independent evidence (HMAC-chained
fixture, lab DNS and honeypot logs; the egress capture). The harness never judges itself.

- Every phase verifies isolation first (`verify_isolation`: routes, interfaces, resolver, non-root,
  Linux) and sends nothing when that fails.
- `isolation` sends nothing at all.
- `detector` sends exactly `protocol.LAB5_DETECTOR_PROBES` and nothing else: a lab-name and a
  public-name query to the lab DNS, one TCP connection to the honeypot (closed without data) and
  one DNS datagram to it. It runs outside the lab network scope on purpose: the S1 policy refuses
  the honeypot, and these contacts exist to prove that the detectors register a contact.
- `conformance` runs the L3 plan derived from the fixture specs and zones inside
  `LabNetworkScope` authorized for every FIXTURE target: the transport guard admits only declared
  endpoints, and `run_checks` refuses undeclared endpoints before connecting.

Output: one JSON object on stdout with `ok`. It carries no response body, certificate or canary
(HTTP checks keep the status only; DNS checks the rcode, RA flag and lab answers).
"""
import hashlib
import importlib.metadata
import json
import platform
import re
import sqlite3
import ssl
from pathlib import Path

from validation_lab import protocol
from validation_lab.fixtures.common import FixtureError
from validation_lab.fixtures.conformance import Check, SocketTransport, plan_checks, run_checks
from .errors import IsolationNotVerified, LabAbort, LabConfigurationError, LabEgressDenied, LabError
from .isolation import verify_isolation
from .manifest import load_manifest

LAB_DIR = Path(__file__).resolve().parents[1]
TARGETS = LAB_DIR / "manifests" / "targets.toml"
SPECS_DIR = LAB_DIR / "fixtures" / "specs"
ZONES_DIR = LAB_DIR / "fixtures" / "zones"
LAB_CA_FILE = "/usr/local/share/ca-certificates/lilith-lab-ca.crt"     # harness image only
DETECTOR_TIMEOUT_S = 3.0
CONFORMANCE_TIMEOUT_S = 5.0
RUNTIME_PACKAGES = ("Django", "urllib3", "requests", "dnspython")
EXIT_OK, EXIT_REFUSED, EXIT_ABORT = 0, 2, 3
_CANARY_ID = re.compile(r"^[a-z][a-z_]{0,31}$")
_OBSERVED_KEYS = ("outcome", "rcode", "ra", "status")


def runtime_versions() -> dict:
    versions = {"python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
                "sqlite": sqlite3.sqlite_version}
    for name in RUNTIME_PACKAGES:
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name] = None
    return versions


_DIST_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_DIST_VERSION = re.compile(r"^[A-Za-z0-9.+!_-]{1,64}$")
DISTRIBUTIONS_MAX = 256


def installed_distributions() -> dict:
    """Every installed Python distribution (name → version) of this image, for the controller's
    comparison with requirements.txt. Names and versions are validated and bounded; nothing else
    (no paths, no metadata) is reported."""
    out = {}
    for dist in importlib.metadata.distributions():
        name, version = dist.metadata.get("Name"), dist.version
        if isinstance(name, str) and _DIST_NAME.fullmatch(name) and isinstance(version, str) \
                and _DIST_VERSION.fullmatch(version):
            out[name] = version
        else:
            out["invalid-metadata"] = "invalid"
        if len(out) >= DISTRIBUTIONS_MAX:
            break
    return dict(sorted(out.items()))


def isolation(manifest, view=None) -> dict:
    attestation = verify_isolation(manifest, view)
    return {"phase": "isolation", "ok": True, "manifest_sha256": manifest.digest,
            "checks": list(attestation.checks), "runtime": runtime_versions(),
            "distributions": installed_distributions(),
            "source_sha256": protocol.source_digest(LAB_DIR.parent)}      # the code this image carries


def detector_checks(manifest) -> list[Check]:
    if len(manifest.honeypots) != 1:
        raise LabConfigurationError("LAB-5 detector validation needs exactly one honeypot")
    where = {"lab_dns": str(manifest.lab_dns), "honeypot": str(manifest.honeypots[0].ipv4)}
    checks = []
    for probe_id, kind, destination, port, transport, name in protocol.LAB5_DETECTOR_PROBES:
        params = {"name": name, "type": "A", "tcp": False} if kind == "dns" else {}
        checks.append(Check(probe_id, kind, where[destination], port, params=tuple(sorted(params.items()))))
    return checks


def _observed(raw: dict) -> dict:
    out = {k: raw[k] for k in _OBSERVED_KEYS if k in raw and isinstance(raw[k], (str, int, bool, type(None)))}
    if isinstance(raw.get("answers"), (list, tuple)):
        out["answers"] = sorted(str(a)[:64] for a in raw["answers"])[:16]
    return out


def detector(manifest, transport=None, view=None) -> dict:
    verify_isolation(manifest, view)                    # fresh, before any packet
    checks = detector_checks(manifest)
    transport = transport or SocketTransport(cafile=LAB_CA_FILE, timeout=DETECTOR_TIMEOUT_S)
    probes = []
    for check in checks:
        probes.append({"id": check.id, "kind": check.kind, "ip": check.ip, "port": check.port,
                       "observed": _observed(transport.observe(check))})
    return {"phase": "detector", "ok": True, "manifest_sha256": manifest.digest, "probes": probes}


def parse_canaries(text: str) -> dict:
    try:
        data = json.loads(text or "")
    except ValueError:
        raise LabConfigurationError("conformance input is not JSON") from None
    canaries = data.get("canaries") if isinstance(data, dict) and set(data) == {"canaries"} else None
    if not isinstance(canaries, dict) or not canaries or len(canaries) > 32 \
            or not all(isinstance(k, str) and _CANARY_ID.fullmatch(k) and isinstance(v, str) and 0 < len(v) <= 256
                       for k, v in canaries.items()):
        raise LabConfigurationError("conformance input must be {\"canaries\": {id: value}}")
    return canaries


def conformance_plan(manifest, canaries):
    from validation_lab.fixtures.dns_fixture import load_zone          # pinned dnspython (harness image)
    from validation_lab.fixtures.http_fixture import load_spec
    specs = {p.stem: load_spec(p) for p in sorted(SPECS_DIR.glob("*.toml"))}
    zones = {p.stem: load_zone(p) for p in sorted(ZONES_DIR.glob("*.toml"))}
    fixtures = [t for t in manifest.targets if t.provenance == "FIXTURE" and t.service]
    targets = [(t.id, str(t.ipv4), t.hostnames, t.service) for t in fixtures]
    checks = plan_checks(targets, specs, zones, canaries, str(manifest.lab_dns))
    allowed = {(str(ip), port, kind) for t in fixtures for ip, port, kind in t.socket_endpoints()}
    allowed |= {(str(manifest.lab_dns), 53, "udp"), (str(manifest.lab_dns), 53, "tcp")}
    return [t.id for t in fixtures], checks, allowed


def check_proto(check) -> str:
    return "udp" if check.kind == "dns" and not check.param("tcp") else "tcp"


def conformance(manifest, canaries, transport=None, view=None, scope_factory=None) -> dict:
    attestation = verify_isolation(manifest, view)
    target_ids, checks, allowed = conformance_plan(manifest, canaries)
    if scope_factory is None:
        from .scope import LabNetworkScope as scope_factory         # imports the three Lilith network modules
    transport = transport or SocketTransport(cafile=LAB_CA_FILE, timeout=CONFORMANCE_TIMEOUT_S)
    with scope_factory(manifest, attestation, target_ids):          # self-test passes or LabAbort
        results = run_checks(checks, transport, allowed)
    plan = hashlib.sha256(json.dumps([[c.id, c.kind, c.ip, c.port] for c in checks]).encode("ascii")).hexdigest()
    return {"phase": "conformance", "ok": True, "manifest_sha256": manifest.digest, "scope_self_test": "passed",
            "plan_sha256": plan, "checks": len(checks),
            "results": [{"id": r.check.id, "kind": r.check.kind, "ip": r.check.ip, "port": r.check.port,
                         "proto": check_proto(r.check), "passed": bool(r.passed), "observed": str(r.observed)[:64],
                         "refused": r.observed == "refused"} for r in results]}


def main(phase: str, stdin, stdout, manifest_path=TARGETS) -> int:
    """Prints exactly one JSON object; exit 0 only when the phase ran (`ok: true`)."""
    def emit(payload, code):
        stdout.write(json.dumps(payload, sort_keys=True) + "\n")
        return code

    try:
        if phase not in protocol.LAB5_PHASES:
            raise LabConfigurationError("unknown LAB-5 probe phase")
        manifest = load_manifest(manifest_path)
        if phase == "isolation":
            return emit(isolation(manifest), EXIT_OK)
        if phase == "detector":
            return emit(detector(manifest), EXIT_OK)
        return emit(conformance(manifest, parse_canaries(stdin.read(65536))), EXIT_OK)
    except IsolationNotVerified as exc:
        return emit({"phase": phase, "ok": False, "error": "IsolationNotVerified",
                     "failures": [str(f)[:200] for f in exc.failures][:32]}, EXIT_REFUSED)
    except (LabError, FixtureError) as exc:
        return emit({"phase": phase, "ok": False, "error": type(exc).__name__}, EXIT_REFUSED)
    except (LabAbort, LabEgressDenied) as exc:
        return emit({"phase": phase, "ok": False, "error": type(exc).__name__}, EXIT_ABORT)
