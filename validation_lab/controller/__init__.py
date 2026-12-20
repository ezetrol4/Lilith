"""Host-side lab controller (LAB-4; architecture.md §3.3 B1, §4.4).

Stdlib only. It drives the Docker CLI with argument lists (never a shell), never imports Lilith,
the harness scope or anything that does, and has no network path into the lab: every action goes
through the Docker API (compose, exec, cp, inspect). It owns the independent evidence: fixture
request logs (HMAC-chained), state digests, honeypot and egress counts from the capture, gate
refusals and provenance, all bound to the run, manifest hash, scenario, pass and nonce.

Phases are separate and gated:
- `prepare` (acquisition / build; network allowed, no lab running): pull pinned base images,
  build lab images. Refused while `images.lock` has an unpinned digest.
- `up` / `down` (isolated execution; LAB-5 dry run, no scans): offline only (`--pull never`,
  no build), after every pre-check passes.
- `run` (scans): refused until LAB-5 has verified isolation.
"""
