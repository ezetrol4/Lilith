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
     `fixture`, `harness` and `capture` from that base, and records the image IDs in `.local/`.
     Debian packages (openssl, tcpdump) and `requirements.txt` are installed at build time;
     record their versions. Then shut down and snapshot the VM.
3. **Isolation dry run (Phase B, LAB-5; no scans):** `controller up` runs only after every
   pre-check passes: static checks, all digests pinned, prepared image IDs unchanged, no lab
   subnet overlapping a host route, and **no IPv4 default route on the host**. After `up`, every
   fixture must report ready (`ctl ready`, read through `docker exec`, no network probe) within a
   bounded time; otherwise the lab is torn down and `up` is refused. `controller down` removes
   containers, networks and volumes.
4. **Scans (LAB-6 and later):** refused until LAB-5 sign-off. The scenario manifest must be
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
