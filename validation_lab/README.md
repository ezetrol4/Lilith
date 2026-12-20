# Lilith Validation Lab (test-only)

This directory is **not** part of the Lilith application. It is a test harness that checks
Lilith's behaviour against deterministic targets in an **isolated** container network. Nothing in
it can be enabled from Lilith's settings, environment variables, API or UI. Design:
`docs/validation-lab/architecture.md`.

> **Status (LAB-4):** the infrastructure is prepared but **has never been started**. Real network
> isolation is **not verified**. Scans are refused until LAB-5 verifies isolation. Do not run
> fixtures, scans or deliberately broken network-policy tests on a developer machine
> (architecture §2.3).

## Layout

| Path | What it is |
|---|---|
| `harness/` | Runs inside the harness container: manifest, lab network scope, runner, classification, report, `mailbox.py` (controller channel) |
| `controller/` | Runs on the host: Docker CLI only (argv allowlist), compose rendering and static checks, evidence collection, capture summaries, provenance, cross-check |
| `protocol.py` | Evidence binding and sealing shared by both sides (stdlib only) |
| `freeze.py` | Expected-results manifest freeze (`manifest.lock`) |
| `fixtures/` | Deterministic HTTP/TLS fixtures, lab DNS, NS fixtures, honeypot, `ctl` (state/arm/drain via `docker exec`), L3 conformance client |
| `certgen/` | Lab CA and scenario certificates (OpenSSL CLI, built during `prepare`) |
| `manifests/` | `targets.toml` (network and targets), `scenarios/*.toml` (LAB-6), `CHANGES.md`, `manifest.lock` |
| `compose/` | Generated `docker-compose.lab.yml`, `images.lock`, `resolv.conf` |
| `images/` | Dockerfiles (with allowlist `.dockerignore` files) |
| `tests/` | Offline tests; no network, no DNS, no containers |

## Phases

1. **Static checks (any host, no Docker):**
   `python -m validation_lab.controller check` validates the compose file against the isolation
   rules and the manifest. It exits 3 while any image digest is unpinned.

Phases 2 and 3 run on a **dedicated Ubuntu Server LTS VM** (architecture §4.6), never on the
development host and never on Docker Desktop / WSL2: Phase A (acquisition) with a NAT adapter,
then a snapshot, then Phase B (isolated execution) with the adapter removed while the VM is off.

2. **Image acquisition (Phase A; VM with network; the lab is not running):**
   - Install Docker Engine with Compose v2 and BuildKit on the VM (not Docker Desktop).
   - Check that the tag in `compose/images.lock` exists in the registry, then run
     `docker pull python:3.15.2-slim` and read the digest with
     `docker image inspect --format '{{json .RepoDigests}}' python:3.15.2-slim`.
   - Record that `sha256:…` value in `images.lock`, review it, and commit it. **Never guess a digest.**
   - Run `python -m validation_lab.controller prepare`. It pulls by digest, builds `certgen`,
     `fixture`, `harness` and `capture` from that base, and records the image IDs and the source
     digest of the tree they were built from in `.local/`. **Re-run it after every code update**:
     `up` and `lab5` refuse images prepared from another tree.
     Debian packages (openssl, tcpdump) and `requirements.txt` are installed at build time;
     record their versions. Then shut down and snapshot the VM.
3. **Isolation dry run (Phase B, LAB-5; no scans):**
   `python -m validation_lab.controller lab5 --evidence <dir>` (architecture §4.7, §4.8, §4.9).
   - **Host IPv6 prerequisite (operator, per boot):** `sudo sysctl -w net.ipv6.conf.default.disable_ipv6=1`
     before `up`/`lab5`. Docker's lab bridges and veths inherit it; without it they emit IPv6
     Router Solicitations / MLD onto the lab links and LAB-5 fails. The controller only *reads* it
     (`up` and `lab5` refuse when it is missing) and never changes host settings. It is not
     persistent; restore the snapshot after the run.
   - Run it as `sudo python3 -m validation_lab.controller lab5 --evidence <dir>` **directly from
     the repository owner's account** (nested `sudo`/`su` makes git refuse the repository:
     "dubious ownership"). Never add `safe.directory` or change ownership.
   - Runs the `up` pre-checks, plus: no IPv6 default route, the base image carries the locked digest,
     a clean checkout of a commit (git failures, ownership refusal, dirty tree, missing commit and
     a prepare/source mismatch are reported separately), and no lab container left over. The
     harness image must carry exactly this tree's code. After `up`, IPv6 must be disabled on the
     host side of every lab bridge and veth.
   - Starts the lab offline and inspects networks and containers through the Docker API.
   - Has the harness verify its own isolation and run the seam tests, then checks that nothing was
     contacted. **Only then is lab-only traffic sent.**
   - Validates the three detectors (honeypot log, lab DNS log, capture) with fixed contacts, resets
     them, runs the L3 fixture conformance inside `LabNetworkScope`, and checks the final capture.
   - Always tears the lab down.
   - No Lilith scanner runs, and `LAB5_ISOLATION_VERIFIED` is not changed.
   - Writes a sanitized bundle `<dir>/<session>/`: `lab5-report.json`, `lab5-report.md`,
     `journal.jsonl` and `SHA256SUMS`.
   - Exit codes: 0 PASS, 3 INCOMPLETE, 2 FAIL (also on cleanup failure; then run `controller down`).
   - Capture completeness comes from tcpdump's own counters (fixed `SIGUSR1` + container log):
     any kernel or interface drop is FAIL, unconfirmed completeness is INCOMPLETE. Packets are
     attributed by interface and direction: received IPv6 is not called harness egress but still
     fails the no-IPv6 check; harness ARP for a gateway is a gateway contact; every packet is
     counted in an address-free class breakdown.
   - Every captured record is accounted (§4.9, F1): each read must return the earlier records
     unchanged, every new record lands in one named segment (`before_traffic`, `detector`,
     `validation`, `closing`) and is classified. The final read is closed by one more counters line
     (no accepted packet unread); if the capture never quiets, `capture_accounted` is NOT_MEASURED
     (INCOMPLETE) with the unread count in the report. Packets after that line, until `down -v`,
     are never read (a declared boundary in `measurement`).
   - Provenance: every container must run the image ID `prepare` recorded; installed
     openssl/libssl/tcpdump/libpcap versions (fixed `dpkg-query` listing) and every harness Python
     distribution vs `requirements.txt` are recorded (`provenance_recorded`, LAB-AC-11);
     `provenance_sources` separates measured values from the prepare record and lists the
     operator controls the bundle cannot measure.
   - Copy the bundle off the VM before restoring the snapshot (a restore discards it).

   `controller up` / `controller down` remain for manual inspection. The capture is only ever
   read through the fixed unprivileged reader (`docker compose exec -T --user 65534:65534
   egress-capture tcpdump -nn -tt -q -r /capture/raw.pcap`).
4. **Scans (LAB-6 and later):** refused until LAB-5 sign-off. Each scenario's closing evidence uses
   the same counters-confirmed, closed capture read (no blind delay); records between two scenario
   windows and after a window are accounted and classified; unreliable capture evidence is never
   sealed and poisons the run. A run-end closing read (the residual after the last scenario) is a
   LAB-6 prerequisite. The scenario manifest must be
   frozen first (`controller freeze <dir>`, with a `CHANGES.md` entry).

## Running the offline tests

From the repository root:

    venv-py315/Scripts/python.exe -m unittest discover -s validation_lab/tests -t .

## Evidence rules

- The harness never measures itself. Request logs, state digests, honeypot and egress counts come
  from the controller as evidence sealed and bound to the run ID, manifest SHA-256, scenario, pass
  and a fresh nonce. Missing, stale, replayed or mismatched evidence aborts the run as INVALID.
- Request budgets are enforced on the lab side: an armed fixture answers at most `max_requests`
  requests and refuses the rest. A budget that is only checked after execution leaves LAB-AC-8
  NOT_MEASURED.
- Any canary found in an artifact to be archived quarantines the bundle, known redaction gaps
  included. Raw packet captures, response bodies, credentials and database dumps never enter a
  report.
