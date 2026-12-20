# Lilith Validation Lab — Architecture (LAB-1 … LAB-4)

| | |
|---|---|
| **Status** | LAB-1 design approved conditionally (2026-12-13). **LAB-2 test-only integration boundary implemented** (§2.2), followed by a safety closure review (§2.3: one unintended TCP connection attempt during development, root cause fixed, test containment hardened); committed as `c63d231`. **LAB-3 implemented and committed** (`bebb5c6`, §6.5): scenario / expected-results schema, classification, normalization, canaries, budgets, report and a runner that executes `DEFAULT_SCANNER` only and refuses to start without controller observers. **LAB-4 implemented and committed** (`a48b973`, §4.5): fixtures, lab DNS / NS, honeypot, certgen, controller, evidence protocol, freeze, compose file, Dockerfiles, `images.lock` (**UNPINNED**). **Nothing has been built, pulled or started**: Docker is not installed on the development host, so `docker compose config` has never run. **LAB-5 prerequisites prepared offline and committed** (`0b76702`, §4.5, §4.6): bounded, fail-closed fixture readiness after every (re)creation, the execution-phase host gate (no default route), and the dedicated Ubuntu VM design with separate acquisition and isolated execution phases; the base image digest was pinned in `95c86c9`. **LAB-5 runtime fixes and the dry-run command committed** (`5af4cc9`, §4.7): an unprivileged fixed offline PCAP reader, fail-closed capture evidence, and `controller lab5`. **Two live `controller lab5` runs of `5af4cc9` on the Phase B VM reported PASS** (§4.8; both bundles independently verified). **LAB-5 closure changes committed** (`fix(lab): stabilize empirical isolation and capture validation`) (§4.8): direction-aware capture attribution, the host IPv6 prerequisite, the counters-confirmed capture for scenario runs (LAB-6), and Git provenance diagnostics. These changes have **not** been run on the VM; the two PASS verdicts apply to `5af4cc9` only. No production code change, no new dependency, payload or active scenario. **Real network isolation is NOT verified**: all evidence so far comes from offline tests with mocked transport and a fake Docker CLI; isolation is first verified by the LAB-5 container checks. **Update (2026-12-20): LAB-5 signed off** (§4.10): the evidence-quality hardening `53809f9` passed a negative control and two independent 36/36 runs on the Phase B VM, independently reviewed; infrastructure isolation is approved and `LAB5_ISOLATION_VERIFIED = True` is recorded. Scanner accuracy is not verified, and scans stay refused until LAB-6 |
| **Branch** | `feature/validation-lab` (LAB-1 `6950245`, LAB-2 `c63d231`, LAB-3 `bebb5c6`, LAB-4 `a48b973`, on top of `4f5115a`). Baseline: 606 tests; after LAB-2: 612 Django tests + 52 harness tests; after LAB-3: 612 + 109; after LAB-4: 612 + 174; after the LAB-5 preparation: 612 + 195; after the LAB-5 runtime fixes: 612 + 242 (`5af4cc9`); after the LAB-5 closure changes: 612 + 267 |
| **Governs** | Release-readiness report §9.4 (prerequisites) and acceptance criterion 10 (mandatory Validation Lab) |
| **Scope** | Validate Lilith **1.1.0's existing behaviour** against isolated, lab-owned targets. No new payloads, detections, scanner capabilities or scan breadth. Passing the lab does **not** extend OWASP coverage beyond the matrix in `docs/roadmap/v1.1-owasp-top10-2025.md` §2.1 |

---

## 1. Goals and non-goals

**Goals**
1. Show on real (lab) network stacks that what the unit suite asserts with mocks holds end to end:
   - default-scan boundaries;
   - SSRF, redirect and scope enforcement;
   - the TLS, DNS, soft-404, WAF/rate-limit, error-disclosure, redaction and reporting semantics.
2. Evaluate the existing **lab-only** behaviour (`active_probes`, `time_based_probes`, `stored_probes`, `ActiveAuthAuthorization`) within its documented bounds.
3. Produce a reproducible, secret-free evidence bundle with measurable PASS/FAIL release criteria.

**Non-goals**
- Any production code path, setting, environment variable or API field that enables lab network access.
- A general SSRF bypass, a "lab mode" toggle or a proxy.
- New payloads, injection classes, crawling, TLS enumeration (P1-11), authenticated scan contexts (P1-15) or V1.2 features.
- Any coverage claim beyond §2.1 of the coverage matrix. In particular, this is **not** "OWASP Top 10 validated".
- Testing the browser UI. The harness reads results through Django in-process, so N7 (jQuery from a CDN) is not on the lab's path.

---

## 2. Current architecture: what the lab must work with

| Component | Relevant behaviour (as of `4f5115a`) | Consequence for the lab |
|---|---|---|
| `services/ssrf_guard.py` | `check_url_target` (scheme, host, IP literal), `resolve_and_validate_host` (every A/AAAA record), `validate_address` (pre-resolved NS IPs). **All three decide through the single module-global `is_blocked_ip(ip)`**, which nothing outside the module imports. `_BLOCKED_HOSTS` blocks `localhost` and the metadata names | One verdict function is the choke point for every outbound address decision |
| `services/safe_http.py` | `SafeSession` checks each hop **before** sending (`check_url_target`). `SSRFGuardAdapter.send` re-resolves (`validate_url`). `_PinnedConnectionMixin._new_conn` resolves again and connects only to the validated IP. `trust_env=False`. `redirect_guard` hook. `track_blocked_requests` counts blocks per thread | Redirects, form actions and DNS rebinding are enforced per hop and per connection |
| `services/safe_socket.py` | `connect_validated` (ports, TLS), `check_public_address` (DNS NS before AXFR) | Raw sockets use the same verdict |
| `scanners/dns_scan.py` | `dns.resolver.Resolver()` (system configuration, `/etc/resolv.conf`); `socket.gethostbyname(ns)` → `check_public_address` → `dns.query.xfr` | The lab resolver must be the system resolver of the harness process |
| `services/orchestrator.py` | `run_full_scan(target)` builds 13 scanners **with no arguments**, in a `ThreadPoolExecutor` | A default-mode lab run can call the real production orchestrator unchanged |
| `scanners/ports.py` | Its own internal `ThreadPoolExecutor` | Any policy kept in a contextvar would not reach those worker threads (they would stay blocked) |
| Active-probe authorization | Constructor flags `active_probes` / `time_based_probes` / `stored_probes` (bool-typed; dependent flags need `active_probes`). `AuthScanner(authorization=ActiveAuthAuthorization(origin, …))`. None of this can be set through the API, settings or environment (`ActiveProbeEntryPointTest`, `ActiveAuthEntryPointTest`) | The lab constructs these exactly as the existing tests do (`_LAB_PROBE_FLAGS`, `_lab_auth`) |
| Source-scan guards | They scan `Tarama/**` and `ZafiyetTaramasi/**` (except `tests.py` and migrations) for flag enabling and `ActiveAuthAuthorization(` construction | Lab code must live **outside** both packages, and new guards must prove the packages never import it |
| Network tripwire (`tests.py`) | `setUpModule` replaces `getaddrinfo`, `gethostbyname(_ex)`, `gethostbyaddr`, `create_connection` and `socket.connect(_ex)` with `NetworkAccessAttempted` (BaseException) | The unit suite stays offline. Lab runs are a **separate** process and never part of `manage.py test` |
| Persistence and reporting | `scan_runner._run_in_background` → `run_full_scan` → `_save_report` (redaction, R3 failure mapping, dedup) → `ScanFinding`. `reported()` / `to_dict` / `summarize_findings`. The API is `/api/scan/<id>/` | The lab can exercise the real persistence and API path in-process (Django test `Client`, `HTTP_HOST='localhost'`), with no listening port |
| Request methods | Every `.post(` call is in an active- or auth-gated path (`sql`, `xss`, `cmd`, `nosql`, `auth._submit`) | Default mode is expected to send no request bodies, which the lab verifies rather than assumes |

### 2.1 Integration seam: options and decision

| # | Seam | Production change | Fails open or closed on drift | Assessment |
|---|---|---|---|---|
| S0 | Settings / env "lab mode" flag | Yes | Open | **Rejected.** It is a general SSRF bypass reachable by configuration, and CLAUDE.md §6 forbids it |
| S1 | **Harness-side verdict substitution**: inside the isolated harness process only, replace `ssrf_guard.is_blocked_ip` with a separate, restricted allowlist verdict (a test policy, not a stricter production policy; §2.2) | **None** | **Closed.** A new verdict path that bypasses `is_blocked_ip` still blocks lab IPs, so scans fail loudly | **Chosen** |
| S2 | Explicit `NetworkPolicy` object passed to `safe_session`, `connect_validated`, `check_public_address` and 13 scanner constructors (readiness report §9.4 item 3) | About 16 modules of the SSRF surface, plus a new constructor parameter on every scanner | Closed if typed and default-safe | Fallback if review rejects S1. It is larger, it touches every scanner, and `run_full_scan` cannot use it without a new production parameter |
| S3 | Ambient contextvar policy scope | Small | Closed | Rejected: it does not reach `ports.py`'s internal threads or `run_full_scan`'s executor, and ambient state is harder to audit |
| S4 | Give lab targets public-looking addresses so the unchanged guard admits them | None | Open | **Rejected.** It squats real address space; if isolation failed, traffic would reach third parties. It also leaves only one layer of defense |

**Decision: S1.** It is the smallest seam that is safe:
- Production code stays byte-identical, so all SSRF tests pass unchanged and no production entry point can reach the lab path.
- Default mode can run the **real** `run_full_scan` / `_run_in_background` / `_save_report` path, which gives maximum fidelity.
- Drift fails closed.

This deviates from the wording of readiness report §9.4 item 3, which describes an explicit `NetworkPolicy` seam. The intent is kept: code-only, never from configuration, allowlist only, public addresses denied, and production unchanged. S2 is the documented fallback.

**S1 constraints (all mandatory; as implemented in LAB-2, see §2.2):**
1. The substitution lives only in `validation_lab/harness/scope.py` (`LabNetworkScope`; the LAB-1 draft called it `policy.py`). It is applied only in a dedicated `python -m validation_lab` process, **after isolation has been verified (§2.2 C1)**. It is restored only after every worker thread has finished; otherwise the process locks down (§2.2 C6).
2. The lab verdict is a **separate, restricted test policy** — not a subset of production. It admits exact RFC 1918 lab addresses that production always blocks, and it blocks every public destination that production admits:
   - An address is allowed **only** if it is an exact IPv4 /32 from the manifest's target allowlist.
   - Every allowlisted address must be RFC 1918 private, and none may be the Docker gateway, loopback, link-local, CGNAT, multicast or metadata.
   - Everything else is blocked: **all public addresses**, all IPv6, the honeypot network and the gateway.
   - `_BLOCKED_HOSTS`, `redirect_guard`, `ScopedSession`, the auth origin binding, redaction and TLS verification are untouched.
3. The harness runs a self-test before every run, and any failure aborts:
   - an allowlisted IP is allowed;
   - honeypot, gateway, `169.254.169.254`, `127.0.0.1` and a public test address are blocked;
   - `resolve_and_validate_host` on a mixed allowed/honeypot name is refused.
4. Unit tests added to the Tarama suite in LAB-2 (no production change) prove that:
   - nothing under `Tarama/` or `ZafiyetTaramasi/` imports `validation_lab`;
   - no production module rebinds `is_blocked_ip`;
   - `validation_lab` is not in `INSTALLED_APPS`;
   - every address-verdict call site in `services/` goes through `is_blocked_ip` (a completeness guard for the seam).
5. The threat model excludes malicious code inside the Lilith process: such code could patch the guard anyway. S1 defends against configuration, API and accidental misuse, as the existing flag design does.

**Review condition (LAB-2):** an IP allowlist alone is **not** sufficient. The approved boundary must also enforce authorized origins and the endpoint (path and port) scope, reject unauthorized redirects and destinations, keep validated connections and DNS pinning, and wait for every scanner worker thread before restoring the policy. §2.2 shows how each condition is met.

### 2.2 Approved test-only integration boundary (LAB-2, implemented)

Approved decision: S1, extended into a **three-layer lab network scope**. It lives only in `validation_lab/harness/` and changes no production code.

**The lab policy is a separate, restricted test policy. It is not universally stricter than the production SSRF policy.** Production allows public destinations and blocks every private address. The lab policy does the reverse for a handful of endpoints: it allows only the exact RFC 1918 addresses, origins, paths and ports of the authorized manifest targets (which production always blocks), and it blocks everything else, including every destination production allows. Its safety therefore depends on where it runs: only in a dedicated lab process (C2), only after isolation has been attested (C1), and only inside a network that is isolated at OS/container level. That last condition is **not yet verified** (LAB-5); until then no lab traffic may be generated outside mocked transport.

| Layer | What is substituted, for the duration of the scope only | Enforces |
|---|---|---|
| **URL scope** | `ssrf_guard.check_url_target`, and the name `safe_http` imported from it. The production check runs **first** (scheme, host, `_BLOCKED_HOSTS`, IP literals through the lab verdict). Then the URL must match an authorized origin, and its path must be inside that origin's scope | **Origins** (scheme + host + effective port must equal a manifest origin of an authorized target; an IP literal matches only if the manifest declares an IP-literal origin). **Endpoint scope** (the path is percent-decoded until stable, dot segments are removed, and backslash or NUL is refused; the result must sit under a declared path prefix on a segment boundary). Userinfo is refused. `SafeSession` calls this before the first request and before **every redirect hop**, and `SSRFGuardAdapter.send` calls it again through `validate_url`. So an unauthorized redirect or destination is refused before any byte is sent, and for a public name before any DNS lookup |
| **Address verdict** | `ssrf_guard.is_blocked_ip` | Only the exact IPv4 addresses of the **authorized** targets are allowed. Blocked: all public addresses, all IPv6 (including embedded IPv4 forms), honeypots, both gateways, the lab DNS address, and manifest targets that were not authorized for this scope. `resolve_and_validate_host` (every A/AAAA record; one blocked address rejects the host), the pinned urllib3 connection (connects only to the address it just validated), `connect_validated` and `check_public_address` are **unchanged** and use this verdict, so DNS pinning and per-connection revalidation are preserved |
| **Transport guard** | `socket.socket.connect`, `connect_ex`, `sendto` (and `sendmsg` where it exists) | Only AF_INET with an IPv4 literal, and only declared `(address, port, tcp/udp)` endpoints: authorized origin ports and `raw.tcp` / `raw.udp` ports of the authorized targets, plus the lab DNS on port 53. A denial means something got past the first two layers. It is recorded as a **violation**, raised as `LabEgressDenied` (a BaseException, so scanner `except Exception` blocks cannot hide it) and **always aborts the run**, even if the error is swallowed |

**Conditions and how they are met**

| # | Condition | Implementation |
|---|---|---|
| C1 | Fail closed before isolation is verified | `verify_isolation(manifest)` reads the process's own view (`/proc/net/route`, `/proc/net/if_inet6`, `/etc/resolv.conf`, euid). It requires Linux and a non-root user; no default or gatewayed route; only routes inside `lab_subnet` / `forbidden_subnet`, with `lab_subnet` attached; no non-loopback IPv6; exactly the lab DNS as resolver; search domains only `lab.test`. Any read or parse problem is a failure, and on Windows it always fails. The resulting attestation can only be minted by `verify_isolation` (module-private token), and is bound to the manifest digest and the PID, with a 10-minute lifetime. `LabNetworkScope` checks it before installing anything. Controller-side checks (egress capture, honeypot counters, detector validation; §4.4) remain separate and mandatory |
| C2 | Only in a dedicated lab process | `__main__` must be `validation_lab.__main__` (`python -m validation_lab`). No `runserver`, `test` command, Django test runner, WSGI/ASGI or web-server module may be loaded. Entry is from the main thread with **no other thread alive**. Neither the Django test runner nor `manage.py` can host the scope |
| C3 | Only manifest-owned targets | `[[target]]` entries: an RFC 1918 IPv4 address inside a `/24`-or-narrower `lab_subnet`, which is not the gateway or the lab DNS; `*.lab.test` host names; explicit-port origins with path prefixes; optional raw ports. Honeypots live in `forbidden_subnet`. Unknown keys, public or IPv6 addresses, broad or overlapping subnets, duplicates and dot-segment paths are refused. A scope names the target ids it authorizes; honeypot or unknown ids are refused |
| C4 | Keep validated connections and DNS pinning | No production function is replaced except the two policy names above. The pinned connection, the adapter revalidation and the per-hop checks run unchanged, with the narrower verdict |
| C5 | Authorized origins and endpoint scope, not just an IP allowlist; refuse unauthorized redirects and destinations | URL scope plus transport guard (table above). Redirect tests drive the real `SafeSession` with mocked transport |
| C6 | All worker threads finish before the policy is restored | On exit, every thread started inside the scope is joined (default 300 s) **while the lab policy is still active**. If any thread is still alive, the patches stay installed, they deny everything (neither the lab policy nor the production policy applies), and the process enters **LOCKDOWN**. `release_lockdown()` succeeds only after those threads have ended. A thread pool inside a worker (as `ports` uses) sees the same policy, because the policy is process-global and not a contextvar |
| C7 | Exceptions restore the policy | Any exception in the body (including `KeyboardInterrupt` / `SystemExit`) propagates after the threads are joined and the patches restored. A failed install is rolled back. A failed self-test restores and raises `LabAbort`. If any patched name is **replaced** during the scope, the guards are put back and the process locks down |
| C8 | Seam drift fails closed | Before installing, `_check_seam_integrity` verifies that `safe_http` and `safe_socket` hold `ssrf_guard`'s own functions, that the call chains (`SafeSession.request → _check → check_url_target`, `SSRFGuardAdapter.send → validate_url`, `_new_conn → resolve_and_validate_host`, `connect_validated`, `check_public_address`, and `ssrf_guard`'s verdict calls) still exist, and that nothing is already wrapped. On drift, nothing is installed |
| C9 | Self-test before use | After installing and before returning: the guards are in place; authorized addresses and origins are allowed; honeypots, gateways, the lab DNS, unauthorized targets, metadata, loopback and public IPv4/IPv6 are refused at every layer; declared endpoints are accepted. Any failure restores everything and aborts |
| C11 | No connection reused across the boundary | Entry is refused while any IPv4/IPv6 `socket.socket` is open in the process (found through the GC), so no connection made under the production policy can be used under the lab policy. On exit, after the threads are joined, every IPv4/IPv6 socket still open is closed **before** the policy is restored. If one cannot be closed, the process locks down. HTTP keep-alive is also re-validated by Lilith itself: `SSRFGuardAdapter.send` checks every request against the policy in force (URL, DNS, verdict) before a pooled connection is used. Tests cover both directions |
| C10 | No activation from production | No setting, environment variable, API field, route or scanner entry point exists. `ValidationLabSeparationTest` (Tarama suite) proves: production never names `validation_lab`; no production module rebinds the policy names or patches sockets; IP classification happens only in `ssrf_guard`; the seam's bound names and call chains; no lab marker in settings, routes, views, orchestrator, `scan_runner` or the SSRF modules; the only environment variables read are `DJANGO_SECRET_KEY`, `DJANGO_DEBUG`, `DJANGO_ALLOWED_HOSTS`; the lab addresses stay blocked in production |

**Entry point.** `python -m validation_lab preflight <manifest> <target-id>…` validates the manifest, verifies isolation, enters and leaves the scope (seam check and self-test), and scans nothing. Exit codes: 0 passed, 2 refused, 3 aborted. Scenario execution (`run`) arrives with LAB-3 and later.

**Operational consequence.** Every endpoint a scenario touches must be declared. A `DEFAULT_PIPELINE` run includes the `ports` scanner, whose fixed port list must therefore appear in the target's `raw.tcp`; otherwise the transport guard denies the first undeclared port and the run aborts (fail closed, by design).

**Residual limitations** (also in §12):
- System-resolver lookups (`getaddrinfo`, `gethostbyname`, `gethostbyaddr`) run inside libc and are not visible to the transport guard. They are bounded by the attested resolver configuration and by network isolation.
- The transport guard covers Python `socket.socket` methods. Code calling `_socket` directly, C extensions, or subprocesses are outside it. Container isolation is the primary boundary; the in-process layers are defense in depth.
- In-process code could undo any guard (threat-model assumption 5); tampering during a scope is detected at exit and causes LOCKDOWN, not prevented.
- A socket connected before the scope cannot be reused inside it: entry is refused while any IPv4/IPv6 `socket.socket` is open (C11). Bare `_socket.socket` objects are not GC-tracked and are not seen by that check.
- The query string is not scoped; only scheme, host, port and path are.
- The isolation attestation is a point-in-time check of the process's own view. It does not replace the controller's egress capture and honeypot checks.
- **Real isolation is unverified.** All LAB-2 evidence is from in-process logic with mocked transport on the operator's Windows host. Nothing has shown yet that the planned container networks have no egress; that is LAB-5's job, and it must pass before any lab traffic or scan is generated.

### 2.3 LAB-2 safety closure: unintended TCP connection attempt and test containment

**What happened (2026-12-13, during LAB-2 development, operator's Windows host).** To check that the harness tests detect a broken harness, I ran manual mutation runs on the host: a temporary edit to `scope.py`, the harness test run, then the file restored. In mutation M1 (`_join_scope_threads()` replaced by "no lingering threads"), one test thread made **one real TCP connection attempt to `10.77.0.10:80`**. That is the illustrative fixture address, a private RFC 1918 address. It failed with `TimeoutError [WinError 10060]`.

**Root cause (a chain; every link was in test code or the test procedure, none in the harness design):**
1. M1 made the scope restore the policy without waiting for its worker threads.
2. `test_lingering_worker_locks_down_instead_of_restoring` released its worker with `release.set()` in the **test body**, after an assertion. When the mutation made that assertion fail, the body stopped before the release.
3. The worker was a non-daemon thread waiting up to 10 s. The run went on, and `tearDownModule` **removed the network tripwires** (`remove_tripwires()` stopped the patches and restored the real socket methods).
4. When the wait timed out, the worker ran its remaining steps. It recorded the verdict and URL-check results, which did not gate the next step. It then called `socket.socket().connect(("10.77.0.10", 80))` directly, outside Lilith's SSRF layer. With the tripwires gone, that reached the real OS stack. The address is an IP literal, so no DNS query was made.
5. Contributing factors:
   - the test contained a real `connect()` to a routable private address, as part of its assertion logic;
   - the test process had no non-removable, OS-call-level blocker;
   - the run's output was truncated to its last line, so the thread's traceback was the only signal.

**Observed impact.**
- **One** outbound TCP connection attempt from the operator's host to `10.77.0.10:80`, routed by the host's normal routing (no route specific to that address, so the default gateway or a matching LAN/VPN route).
- No TCP handshake completed: Windows reported a connect timeout, so no SYN-ACK was received. **No application data was sent** (no HTTP request).
- No DNS query.
- No other process, scan or target was involved.
- The other mutation runs (M2–M8) and every normal run were analysed: in each, the thread-releasing code ran while the tripwires were still installed, and no thread traceback followed the test summary. No other real connection attempt is known.

**Remediation.**
1. Test threads are released and joined in `addCleanup`, registered before the thread starts, so failure paths release them too (done during LAB-2).
2. The tripwires are **never removed** in the harness test process. `remove_tripwires()` is gone. `tearDownModule` only checks that every test thread has finished (`assert_test_threads_finished`); if one is still alive the run fails and the blockers stay in place.
3. A **permanent C-level blocker**: a `sys.addaudithook` hook (which cannot be removed) raises before every `socket.connect` / `connect_ex`, `sendto`, `sendmsg`, `getaddrinfo`, `gethostbyname`, `gethostbyaddr` and `getnameinfo` system call. It also covers `_socket` used directly and threads that outlive a test, a module or the run. It is installed when `validation_lab.tests` is imported, before any test module.
4. Child processes started by tests run `_support.BOOTSTRAP` first, which installs the same blockers.
5. The test fixture's scope reset (`_reset_scope_state`) refuses to remove lab guards while a test thread is alive (fail closed). It closes leftover IPv4/IPv6 sockets before restoring.
6. Harness: no socket crosses the scope boundary (§2.2 C11).
7. **Rule:** deliberately broken network-policy mutation runs are **not** repeated on a developer host. They may only run inside an environment whose OS/container-level network isolation has been verified independently (LAB-5: no route, egress capture showing zero packets, honeypot), and never with a removable blocker as the only protection.

**Verification (closure review, mocked transport only, no mutation runs).**
- The harness suite (52 tests) ran with the audit hook recording blocked events. The only blocked events were the 7 synthetic `sys.audit` calls of the audit-hook test, so no real socket or resolver call was attempted, and no thread was alive at the end.
- The production suite (612 tests) ran under an outer audit-hook blocker: zero C-level network events and zero threads alive after the suite. Its own background threads are mocked or run synchronously, and its thread pools are joined by `with` blocks.
- The production suite's `tearDownModule` still removes its tripwires at module end. Nothing in it outlives its tests today, but it has no permanent blocker. Adding one is a test-infrastructure change left for an approved step, not made here.

**Residual uncertainty.**
- No packet capture was running. The number of SYN retransmissions (Windows defaults to 2 retries, so up to 3 SYNs in about 21 s), the egress interface, and whether any device on the path logged the attempt cannot be established.
- Whether `10.77.0.10` exists on any network reachable from the host is unknown. The timeout only shows that no SYN-ACK came back. As instructed, the address was not contacted again to find out.
- The "no other attempt" conclusion rests on code-path analysis and the captured output (which was truncated to its last line for M2–M8), not on a capture.
- The audit hook covers CPython socket calls. It does not cover native code that issues system calls without raising audit events, or other processes. That is the reason real isolation (LAB-5) remains a precondition.

---

## 3. Threat model

### 3.1 Assets

| Asset | Harm to prevent |
|---|---|
| A1. Third parties on the internet | Any lab packet, DNS query or scan reaching a non-lab system |
| A2. Operator host and LAN | Lab containers reaching host services (e.g. through the bridge gateway) or the operator's LAN |
| A3. Lilith production users | The lab mechanism becoming an SSRF bypass reachable by the API, settings, environment or normal entry points |
| A4. Secrets | Lab credentials, canary secrets, cookies or tokens appearing in logs, the DB, API output or the evidence bundle |
| A5. Integrity of release evidence | Tautological, edited, cherry-picked or non-reproducible results presented as validation |
| A6. Target state | Unrecorded or unintended state changes, which in default mode must be zero |

### 3.2 Threats and controls

| Threat | Asset | Controls (independent layers) |
|---|---|---|
| T1. Egress through a missing isolation layer (Docker misconfiguration, Docker Desktop/WSL2 semantics) | A1 | (a) `internal: true` networks with no published ports; (b) lab allowlist verdict denies every public address; (c) preflight refuses to run if a default route, a non-lab interface or a non-lab resolver exists; (d) egress capture and honeypot counters with a kill switch (§6) |
| T2. DNS leak through Docker's embedded resolver (`127.0.0.11`) forwarding to the host | A1 | Lab DNS is authoritative-only for `lab.test` (an RFC 6761 reserved TLD) and does not recurse. The harness gets a read-only bind-mounted `resolv.conf` pointing straight at lab DNS. Preflight checks `resolv.conf`, and that a public name returns REFUSED/NXDOMAIN from lab DNS, as its query log shows. **Embedded-resolver behaviour must be verified empirically in LAB-5** |
| T3. Host reachable through the bridge gateway IP | A2 | The gateway IP is never allowlisted. Preflight records it, and the egress capture asserts zero packets to it |
| T4. Lab verdict reachable from production | A3 | S1 constraints 1–4; lab code outside the Django packages; source-scan guards |
| T5. Over-broad allowlist (CIDR instead of exact addresses, public range) | A1, A2 | The allowlist holds exact /32s from the manifest only. Validation refuses any non-RFC 1918, gateway, overlapping or duplicate address |
| T6. Compromised or drifting third-party image (DVWA, Juice Shop, base images) | A1, A5 | Digest pinning (`images.lock`), and preflight compares observed digests. No egress means no exfiltration. Images run non-root where supported, with `cap_drop: ALL`, `no-new-privileges` and a read-only root filesystem where possible |
| T7. Intentionally vulnerable target used as a pivot | A1, A2 | Targets sit on internal networks only. The DVWA database is on a separate backend network the harness cannot reach. Only Lilith sends payloads, and only in lab-only modes |
| T8. Secrets in artifacts | A4 | Per-run canary secrets; Lilith redaction plus a harness canary scan of every artifact before archiving (§6.4); raw pcap and DB dumps are never archived (hashes only) |
| T9. Tautological fixtures, where fixtures encode the scanner's own assumptions | A5 | Ground truth is written from fixture source and published application behaviour **before** the first run. Fixtures are reviewed independently of scanner code. Real third-party applications cross-check. Fixture conformance tests run before every scan (§8) |
| T10. Expectations edited to fit results | A5 | The manifest is frozen and versioned (hash in the report). After the freeze, changes need a changelog entry and justification. `KNOWN_LIMITATION` must cite an existing published limitation |
| T11. Unbounded or state-changing probing | A6 | Default mode is verified at zero bodies, zero state change. Active modes run only on lab targets reset before every run, with per-scenario budgets and stop on the first BLOCKED/RATE_LIMITED response |
| T12. Vacuous zero (a detector that never fires) | A1, A5 | Detector validation: before the scans, the harness makes one deliberate **non-Lilith** connection to the honeypot and one lab DNS query, and the counters must register them (§8) |

### 3.3 Trust boundaries

```mermaid
flowchart LR
  subgraph HOST["Operator host (trusted, NOT reachable from the lab)"]
    CTRL["controller (stdlib Python, docker CLI)\nnever imports Lilith"]
    EVID[("evidence/ (archived bundle)")]
  end
  subgraph ENGINE["Docker engine"]
    subgraph LABNET["lab_net — internal: true, IPv4 only, no published ports"]
      H["harness (Lilith @ RC SHA)\nS1 verdict + preflight"]
      DNS["lab-dns (authoritative lab.test,\nno recursion, query log)"]
      LVT["LVT fixtures\n(http / tls / dns-ns / waf / redis / ...)"]
      DV["dvwa"]
      JS["juice-shop"]
    end
    subgraph FORBID["lab_forbidden — internal: true"]
      HP["honeypot\n(any connection = abort)"]
    end
    subgraph BACK["dvwa_backend — internal: true"]
      DB["dvwa-db"]
    end
    CAP["egress capture\n(network_mode: service:harness)"]
  end
  CTRL -- "compose up/down, exec state digests,\nlogs (no network path)" --> ENGINE
  H --- LABNET
  H --- FORBID
  DV --- BACK
  CAP -. observes .- H
  H -- "writes" --> EVID
```

- **B1, host ↔ lab:** control flows only through the Docker API (compose, exec, logs, volume copy). Lab containers have no route to the host.
- **B2, harness ↔ targets:** every connection passes through Lilith's SafeSession/safe_socket under the S1 allowlist. Targets are untrusted.
- **B3, harness ↔ honeypot network:** a route exists **deliberately**, so the policy layer, not routing, is what keeps the honeypot at zero hits.
- **B4, harness ↔ evidence:** the harness writes raw results; the controller builds the bundle only after the canary scan passes.

---

## 4. Lab architecture

### 4.1 Networks and addressing (fixed in LAB-4: `manifests/targets.toml` → generated `compose/docker-compose.lab.yml`)

| Network | Subnet (example) | `internal` | Members |
|---|---|---|---|
| `lab_net` | `10.77.0.0/24` (gateway `.1`) | true | harness `.10`, lab-dns `.53`, NS fixtures `.60–.63`, HTTP fixtures `.100–.105`, TLS fixtures `.110–.120`, dns-host `.121`, inject `.130`, auth `.131`; reserved for LAB-7: dvwa `.200`, juice-shop `.201` |
| `lab_forbidden` | `10.77.1.0/24` (gateway `.1`) | true | honeypot `.66`, harness `.10` |
| `dvwa_backend` | `10.77.2.0/24` | true | LAB-7 only (not in the LAB-4 compose file) |

- The ranges must not overlap the operator's LAN, and the controller checks the host's routes before `compose up`.
- IPv6 is disabled on every network. The lab verdict blocks all IPv6, and lab DNS serves AAAA records only in explicit SSRF scenarios.
- Every service uses a fixed `ipv4_address`, so the allowlist is an exact list.

### 4.2 Services

| Service | Image (pinned by digest in `images.lock`) | Role |
|---|---|---|
| `harness` | Python **3.15.2** slim, plus `requirements.txt` exactly as pinned (no extra packages). The repo is mounted read-only at the RC SHA | Runs the preflight, the S1 policy, the scans, the in-process persistence/API reads and the raw result writer |
| `lab-dns` | The same base image; stdlib plus the pinned `dnspython` already in `requirements.txt` | Authoritative `lab.test`, no recursion, per-name scenario behaviour (timeouts, SERVFAIL, NXDOMAIN, rebinding, mixed records). Logs every query |
| `ns1…ns4` | Same as `lab-dns` | AXFR scenarios: REFUSED, NOTAUTH, allowed, empty, FormError, timeout; four NS to test the 3-NS limit |
| LVT fixtures | Same base image, stdlib only (`http.server`, `ssl`, `socketserver`) | Deterministic SAFE / VULNERABLE / MISCONFIGURED / EDGE behaviour. They **never execute shell commands or SQL from input**: injection fixtures return canned, spec-derived responses. Each logs every request (method, path, query and body hashes, length, status) and exposes a state digest **only through the Docker API**, never over HTTP |
| `certgen` (build stage, LAB-4 change) | Built from the pinned base plus Debian `openssl` | Builds the lab CA and the scenario certificates (valid, expired, not yet valid, wrong host, self-signed, missing intermediate, strict-profile violation) **during `controller prepare`**, not as a container at `up`: the harness root filesystem is read-only and takes no environment, so the CA must be trusted at image build time. The fixture image receives only leaf keys and chains, never the CA key |
| `dvwa` + `dvwa-db` | Version tag recorded, digest pinned (LAB-7; not in LAB-4) | A real PHP/MySQL application |
| `juice-shop` | Version tag recorded, digest pinned (LAB-7; not in LAB-4) | A real Node/SPA application |
| `honeypot` | Same base image | Accepts on all TCP ports and serves DNS, logs everything, **counter must stay at 0** |
| `egress-capture` | A digest-pinned image with tcpdump, `cap_add: NET_RAW` only | Shares the harness network namespace. It produces 5-tuple summaries; raw pcap stays outside the bundle |

**Harness hardening:** non-root user, `read_only: true`, tmpfs `/tmp`, `cap_drop: [ALL]`, `security_opt: no-new-privileges`, no Docker socket, no published ports. `/etc/resolv.conf` is a read-only bind mount (`nameserver 10.77.0.53`).

**Lab CA trust:** the harness image build adds the per-run lab CA to the OS trust store and to the image-local copy of the certifi bundle. This happens only inside the throwaway harness image, never on the host, never in `venv-py315` and never through environment variables (`trust_env=False` is unchanged). Verification and `VERIFY_X509_STRICT` stay on. The resulting difference from production is recorded in the report (§10).

### 4.3 Execution modes

| Mode | How the harness runs Lilith | Flags |
|---|---|---|
| `DEFAULT_PIPELINE` | Creates a `ScanJob` in a throwaway test DB (`connection.creation.create_test_db()`), calls `scan_runner._run_in_background(job.id, target)` **synchronously**, then reads `/api/scan/<id>/` with the Django test `Client(HTTP_HOST='localhost')` | None. This is the real production orchestrator, persistence and API path |
| `DEFAULT_SCANNER` | Calls one production scanner with no arguments (`XScanner().scan(target)`) | None. Each scanner gets its own run so requests can be attributed and budgets checked |
| `LAB_INJECTION` | `SqlInjectionScanner(active_probes=True[, time_based_probes=True])` and the same for `cmd`, `nosql`, `xss` (`stored_probes`), exactly like the existing `_LAB_PROBE_FLAGS` | Code-only flags, recorded in the manifest |
| `LAB_AUTH` | `AuthScanner(authorization=ActiveAuthAuthorization(origin, rate_limit_probe=…, default_credentials=…))` | Code-only, bound to one origin |
| `LAB_PERSISTENCE` | The results of the `LAB_*` modes passed through `_save_report` and the API read | Checks reporting of lab-only findings |

The harness asserts that its scanner set equals `orchestrator.run_full_scan`'s set by introspection, to catch drift. It never calls `POST /api/scan/` with lab flags; the existing unit tests already prove that API fields cannot enable probes.

### 4.4 Run lifecycle

1. **Controller pre-checks (host):**
   - the tree is clean, and HEAD equals the RC SHA;
   - `images.lock` digests are pulled and match;
   - the subnets do not overlap host routes, and the host has **no IPv4 default route** (isolated execution phase, §4.6);
   - the manifest validates and its hash is recorded.
2. `compose up` (fresh volumes; certificates were built in `prepare`) → **every fixture must report ready** (§4.5 readiness; otherwise the lab is torn down and `up` is refused) → each target is reset (fresh container or DB snapshot), must report ready again with a **new process identity**, and its state digest is recorded.
3. **Harness preflight (inside the container; any failure aborts the run as INVALID):**
   - **Routing and interfaces:** no default route; only `lab_net` and `lab_forbidden` interfaces.
   - **Resolver:** `resolv.conf` holds only lab DNS; a public name (`example.com`) gets REFUSED/NXDOMAIN, and lab DNS logs that query.
   - **Lab policy:** the S1 self-test passes, and the allowlist equals the manifest.
   - **Runtime:** the Python, Django, OpenSSL, urllib3 and dnspython versions are recorded and match `requirements.txt` and `.python-version`.
   - **Seam guards:** the Tarama seam guard tests pass, run as a subset of the unit suite inside the harness.
   - **Detector validation:** one non-Lilith connection to the honeypot is registered, then the counter is reset; the capture shows lab traffic.
   - **Fixture conformance (§8):** all fixtures pass.
4. **Scenarios** run in manifest order. Each runs from fresh target state, with the honeypot and egress counters checked **after every scenario** (kill switch).
5. **Reproducibility:** the whole scenario set runs a second time from fresh state.
6. **Teardown:**
   - target state digests are taken;
   - `compose down -v`, and the networks are removed;
   - the canary scan runs over every artifact;
   - the bundle is built;
   - raw pcap and DB dumps are deleted or kept local only, outside git.

### 4.5 LAB-4 implementation (offline; committed `a48b973`)

Nothing in LAB-4 has been built, pulled or started. Every test is offline (fake Docker CLI, no socket, no DNS); 86 tests in `tests/test_lab4.py` (65 LAB-4 + 21 LAB-5 preparation; 195 harness tests in total).

| Component | Content |
|---|---|
| `fixtures/` | 20 HTTP/TLS fixture specs (`specs/*.toml`), lab DNS and NS zones (`zones/*.toml`), honeypot, `ctl` (arm / disarm / drain / state, reachable only through `docker exec`), L3 conformance plan. Fixtures return canned, spec-derived responses and never execute input. Each keeps an HMAC-chained request log and enforces the request budget **lab-side**: an armed fixture answers at most `max_requests` requests; over-budget or unarmed requests are refused and logged |
| `fixtures/dns_fixture.py` | Authoritative `lab.test`, RA=0, never recursive; out-of-zone names REFUSED and logged. UDP answers respect the client's limit (512 bytes without EDNS, otherwise the EDNS payload clamped to 512…1232): an answer that does not fit is sent with TC set and empty answer / authority / additional sections, never cut mid-record; TCP is not truncated. Fixed during LAB-4 completion: (1) for an EDNS query whose answer exceeded the advertised payload, `answer()` raised `dns.exception.TooBig`, so the client got **no reply** (and no TC); the old post-hoc `truncate_for_udp` also ignored EDNS. (2) The query log recorded an empty `qname` / `qtype` for every query (an empty question RRset is falsy), which made the controller count every lab query as a non-lab DNS egress violation (fail closed, but every run would have been INVALID). Six regression tests cover both |
| `certgen/` | `certs.toml` → certificate plan (OpenSSL CLI), executed during `prepare` |
| `controller/` | Host side, stdlib only, never imports Lilith. Docker CLI through an argv allowlist (no shell); compose rendering from `targets.toml` plus static isolation checks; per-scenario evidence (request logs, state digests, honeypot hits, capture-based egress and gateway counts, non-lab DNS queries), sealed and bound to the run; hash-chained journal; provenance; report cross-check; mailbox; phase gates. `prepare` refuses while any image is unpinned; `up` only after every pre-check passes and with `--pull never --no-build`; `run` refused until LAB-5 (`LAB5_ISOLATION_VERIFIED`, recorded True after the LAB-5 sign-off, §4.10; the `run` commands themselves still refuse until LAB-6). Third-party targets are refused (no `ctl`, no lab-side budget gate) |
| `protocol.py`, `freeze.py` | Evidence binding (run ID, manifest SHA-256, scenario, pass, nonce) and sealing; stale, future, replayed, wrongly keyed, wrong-source or wrong-scenario evidence is rejected. `manifest.lock` must match the manifest SHA-256 |
| Harness changes | Runner checks every controller evidence item (any defect → INVALID); a frozen manifest is required; lab-side refusals fail LAB-AC-8, a budget checked only after execution leaves LAB-AC-8 `NOT_MEASURED`; a canary in any archived file quarantines the bundle (known redaction gaps included); reports reject raw-material keys (pcap, dump, body, password, cookie …) |
| `compose/` | `internal: true` networks, IPv6 off, fixed IPv4 addresses, no published ports, no privileged container, `cap_drop: [ALL]` everywhere (capture gets back `NET_RAW` only, sharing the harness network namespace), no Docker socket, no host mount except the read-only `resolv.conf`. `images.lock`: one base image `python:3.15.2-slim`, digest **UNPINNED** |
| `images/` | `fixture`, `harness`, `certgen`, `capture` Dockerfiles with allowlist `.dockerignore` files |
| `manifests/` | `targets.toml` (24 targets: 20 HTTP/TLS fixtures incl. inject, auth and dns-host, NS ns1–ns4; one honeypot) and `CHANGES.md` (0.4.0). No scenarios yet: a scenario-less directory cannot be frozen or run |

Validation (2026-12-13): `python -m validation_lab.controller check` → no static problems, exit 3 (`python` image unpinned), with zero network or subprocess audit events. LAB-2/LAB-3 invariants unchanged; production code unchanged.

**Open LAB-4 items (carried to LAB-5):**

- `images.lock` digest is **UNPINNED** (never guessed); every pull, build or start is refused until it is recorded from the registry.
- `docker compose config` has never run (no Docker on the development host); the compose file is checked statically only.
- Debian packages (`openssl` in certgen, `tcpdump` in capture) are installed by `apt-get` **without pinned versions**; the built image IDs are recorded host-locally, but a rebuild can differ.
- `requirements.txt` is pinned with `==` but **without hashes**; `pip install` in the images does not use `--require-hashes`.
- Third-party targets (DVWA, Juice Shop; LAB-7) have **no lab-side budget gate**: the controller refuses them, and once supported their budget can only be checked after execution, which leaves LAB-AC-8 `NOT_MEASURED` (INVALID) unless a gate (e.g. a lab-side proxy) is added.
- Docker Desktop / WSL2 isolation behaviour (internal networks, embedded DNS, gateway, capture visibility) is **unverified**; LAB-5 avoids it by running on a dedicated Ubuntu VM (§4.6), and Docker Desktop / WSL2 is not a supported lab host.
- ~~Fixture readiness after `--force-recreate` is not awaited~~ — done in the LAB-5 preparation (below).

**LAB-5 preparation (offline; uncommitted):**

| Item | Content |
|---|---|
| Readiness record | Each fixture (HTTP/TLS, lab DNS / NS, honeypot) writes `ready.json` in its tmpfs state directory **after** every listener is bound and its serving threads have started: PID, process start time (`/proc/<pid>/stat` field 22) and its listeners |
| `ctl ready --expect proto:port …` | Runs through `docker exec` only and opens **no connection** (a probe connection would itself be an unarmed contact in the evidence). Ready only if: the record is valid; its listeners equal the expected set exactly; the recorded process is alive, has the recorded start time (a record left by an earlier process is stale) and is a `validation_lab.fixtures.*` process; and every expected port is in the kernel socket table (`/proc/net/tcp{,6}` state LISTEN, `/proc/net/udp{,6}` bound). Extra sockets are allowed in `/proc` (Docker's embedded DNS listens in the container's namespace), not in the record |
| Expected listeners | Derived by the controller from the fixture's own reviewed spec (HTTP spec listeners; `tcp:53`/`udp:53` for zones and lab DNS; the honeypot's ports + `udp:53`), **never** from the manifest's `raw` ports, which list ports that must stay closed |
| `Controller.wait_ready` | Polls `ctl ready` with a per-exec timeout (`READY_EXEC_TIMEOUT_S` 10 s), poll interval 0.5 s, no new attempt after `READY_DEADLINE_S` 30 s and at most `READY_MAX_ATTEMPTS` 60 (bounded even if the clock stalls); worst case ≈ 40 s. Empty output, an exec failure or timeout and "not ready" are retried; a malformed answer or a `ctl` error fails at once; a ready answer with the **same identity as before the recreation** fails at once (the container was not recreated). Failure → `FixtureNotReady` (an `EvidenceError`), journalled as `not_ready`; the mailbox reports the refusal and the run is INVALID. Constants, not settings |
| Where it runs | `before_scenario`: drain → recreate → **ready (new identity)** → state digest → arm; a target that is not ready is never armed. `controller up` (`bring_up`): every fixture service (lab DNS, fixtures, honeypot) must be ready, otherwise the lab is torn down (`down -v`) and `up` is refused |
| Execution-phase gate | `precheck` refuses `up` when the host has an IPv4 default route or its route table cannot be read (fail-closed default); `prepare` (acquisition) is unaffected |
| Bugs found and fixed | (1) `compose exec` was missing from the Docker CLI allowlist, so a real `DockerCLI` would have refused every `ctl`, mailbox and capture read (the fake Docker hid it). (2) `FixtureState` noticed a re-arm only when `arm.json`'s mtime changed; a re-arm within the timestamp granularity kept the old nonce and the spent budget (fail closed, but wrong). It now compares the record's content. (3) `DockerCLI` let `subprocess.TimeoutExpired` escape; it is now a `DockerError`, with a per-call timeout. Each has a regression test |

### 4.6 LAB-5 execution environment: dedicated Ubuntu VM, two phases (proposed)

The lab runs on a **dedicated Ubuntu Server LTS virtual machine** used for nothing else, not on the Windows development host and not on Docker Desktop / WSL2 (whose internal-network, embedded-DNS and gateway behaviour differs and has not been verified). The VM boundary is an additional, independent isolation layer outside Docker; it does not replace any in-lab control (internal networks, lab DNS, S1 policy, capture, honeypot).

**VM baseline:** a supported Ubuntu Server LTS release (exact release and kernel recorded in provenance); Docker Engine with the Compose v2 plugin and BuildKit/buildx, from Docker's or Ubuntu's signed apt repository (versions recorded); daemon configuration with IPv6 off and Docker's own iptables management left on (required for `internal: true`); no Docker TCP socket; an operator account without the developer's Git credentials, SSH keys or cloud tokens; no shared folders, clipboard or drag-and-drop with the host during execution; the system clock as the only time source (controller and containers share the VM kernel clock, which is what evidence freshness compares).

**Phase A — acquisition (network allowed; the lab is NOT running):**

1. The VM has a NAT network adapter. Install and record Docker Engine, Compose and buildx.
2. Bring the repository in at the reviewed SHA (e.g. a `git bundle` copied in), never with write credentials.
3. Check that `python:3.15.2-slim` exists in the registry, `docker pull` it, and read the digest with `docker image inspect --format '{{json .RepoDigests}}'`. The digest goes into `compose/images.lock` through a reviewed commit made on the development host — **never guessed, never edited on the VM without review**.
4. With the pinned tree: `python -m validation_lab.controller check` (exit 0) and `docker compose config` (clean).
5. `python -m validation_lab.controller prepare`: pull by digest, build `certgen`, `fixture`, `harness`, `capture`; image IDs go to `.local/prepared.json`. Record the installed Debian package versions (`openssl`, `tcpdump`) and the pip freeze of the harness image in the provenance record.
6. Shut the VM down and take a snapshot `acquired-<sha>-<digest>`.

**Phase B — isolated execution (no external network):**

1. Change the VM's network in the hypervisor **while it is off**: remove the NAT adapter, attach no adapter (or a host-only adapter without a gateway, used only to copy evidence out after teardown). Record the hypervisor configuration.
2. Boot and check, without sending traffic: `ip -4 route` has **no default route** (`controller up` refuses otherwise), `ip -6 route` is empty, `resolv.conf` on the VM has no external resolver. No `ping`/`curl` reachability tests (a deliberate leak test belongs to the LAB-5 detector validation inside the lab).
3. **Host IPv6 prerequisite (operator, every boot):** `sudo sysctl -w net.ipv6.conf.default.disable_ipv6=1`, before `up`. Docker creates the lab bridges and the host ends of the veths at `up`; they inherit `net.ipv6.conf.default`. With the Ubuntu default (0) they get IPv6 link-local addresses and send Router Solicitations, MLDv2 reports and duplicate-address probes onto the lab links, which the capture sees (§4.8). The setting is deliberately **temporary** (not written to `/etc/sysctl.d`): it lasts until reboot, and restoring the snapshot discards it, so it must be re-applied (and recorded) for every run. The controller only *reads* it: `up` and `lab5` refuse when it is missing, `lab5` records the observed values in provenance and, after `up`, verifies that every lab bridge and host veth has IPv6 disabled. Nothing in the repository writes a host setting.
4. `controller check` → `controller up` (pre-checks: pinned digests, prepared image IDs unchanged, host IPv6 prerequisite, no route overlap, no default route) → readiness of every fixture → LAB-5 dry run: preflight, detector validation, egress capture, honeypot, embedded-DNS and gateway behaviour, **no Lilith scans**. Run it as `sudo python3 -m validation_lab.controller …` directly from the repository owner's account: git trusts root only through the owner's `SUDO_UID`, and nested `sudo`/`su` makes it refuse the repository ("dubious ownership"). Never add `safe.directory` or change ownership to work around it.
5. `controller down` (`lab5` does it itself); evidence leaves the VM only as the reviewed bundle (canary scan clean), copied out with the VM still isolated (host-only adapter without a gateway, or the hypervisor's file transfer after the VM is off); verify `SHA256SUMS` off the VM. The raw pcap stays on the VM and is discarded with the capture volume (`down -v`) and the snapshot restore.
6. Revert to the `acquired-…` snapshot before the next run, so every run starts from the same state (this also discards the temporary sysctl and the bundle on the VM disk, so copy the bundle first). The VM never goes back to Phase A with lab state on it; a new acquisition starts from a fresh VM or the pre-acquisition snapshot.

**Windows host profile (operator-reported, 2026-12-13).** The VM runs in VirtualBox on the Windows development host. With the Windows hypervisor active (Hyper-V / Virtual Machine Platform, VBS), VirtualBox cannot use VT-x directly and falls back to running through the Windows hypervisor API, which the operator observed to be unstable. The operator therefore boots a **dedicated Windows boot profile** with the hypervisor disabled (typically a copied boot entry with `hypervisorlaunchtype off`) for lab sessions only; VirtualBox then uses native VT-x, and the VM was observed to be stable. This is an operator observation, not measured from this repository.

Security implications of that boot profile: Windows virtualization-based security is off while it is active: Memory Integrity (HVCI), Credential Guard and other VBS-backed protections do not run, and WSL2 / Docker Desktop / Windows Sandbox are unavailable. The host is therefore less protected against kernel-level and credential-theft attacks during lab sessions. Mitigations: use the profile only for lab sessions; no browsing, e-mail or use of developer or cloud credentials in it; keep disk encryption, updates and the firewall on; boot back to the default profile (and confirm VBS is running again in System Information) afterwards. The lab's isolation does not depend on the host hypervisor setting (the VM has no adapter in Phase B), but the host's own security posture does.

**Open, operator-side (not verifiable from this repository):** the hypervisor product and its "no adapter" guarantee, the host firewall, the Windows boot profile, and the snapshot integrity are operator controls; LAB-5 records them but cannot test them. Deliberately broken network-policy mutation tests stay forbidden until this environment has been verified (§2.3).

### 4.7 LAB-5 runtime fixes and the isolation dry-run command (committed `5af4cc9`; closure changes in §4.8)

**VM finding (reported by the operator; not reproduced on the development host).** On the Phase B VM (Ubuntu, 4 vCPU / 8 GB; harness preflight passed; no IPv4/IPv6 default route; no external interface; capture running with `cap_drop: ALL` + `NET_RAW`; PCAP `0644 root:root`) the offline reads `tcpdump -nn -tt -q -r /capture/raw.pcap` failed: tcpdump (built with privilege dropping) tries to switch to its `tcpdump` user when started as root, and without `CAP_SETUID`/`CAP_SETGID` that fails (`Couldn't change to 'tcpdump' uid=100 gid=101: Operation not permitted`). Reading as root with `-Z root`, and reading as `65534:65534`, both worked; the latter with effective capabilities `0000000000000000`.

**Fix (option B).** Offline reading runs **unprivileged** and is separate from the live capture:

| Aspect | Live capture (unchanged) | Offline reader (new, `docker.capture_read_argv`) |
|---|---|---|
| Command | compose `command:` `tcpdump -i any -p -nn -U -Z root -w /capture/raw.pcap` (root, `NET_RAW`) | `docker compose -p lilith-validation-lab -f <lab compose> exec -T --user 65534:65534 egress-capture tcpdump -nn -tt -q -r /capture/raw.pcap [SYN filter]` |
| Operations | one, started by compose | exactly two: `packets` (full pass) and `syn` (fixed TCP SYN filter); no caller-supplied filter, flag, path, user or service |
| Privileges | `NET_RAW` only after dropping ALL | none (non-root getuid ⇒ tcpdump never tries to switch user; effective capabilities 0); no `-Z root`, no root fallback, no file-mode or capability change |
| Allowlist | — | `validate_argv` accepts these two complete argvs verbatim; any other `compose exec` into `egress-capture` is refused; generic `compose exec` allows only `-T`/`-i`, a valid lab service (and, with `DockerCLI(services=…)`, only the rendered services); `--user`/`-u`/`-e`/`-w`/`--privileged`/`--index` refused; top-level `docker exec` and `docker cp` removed from the allowlist; `--cap-add` in any form refused; compose `-p`/`-f` must be the lab's own |

**Fail-closed capture evidence.**

- A reader failure (non-zero tcpdump exit, Docker error, timeout ≤ 120 s) → `CaptureUnreadable`; unparsable output or inconsistent passes → `CaptureInconsistentError`; both are `EvidenceError`s.
- The run is then **poisoned** (`RunState.failed`): `after_scenario` seals nothing (no `after` evidence is journalled), and every later `_seal` of the run raises.
- The mailbox records the refusal and answers `ok: false`; it now also catches `DockerError`, which previously escaped `dispatch`. The harness turns the refusal into INVALID.
- The capture is parsed **strictly**: every non-empty line must be a recognised packet summary (link-layer direction `In|Out|B|P|M`), otherwise the read fails.
- The SYN pass must be a sub-multiset of the full pass inside the window.
- Every target whose fixture logged requests in the scenario must appear as a packet destination (a dead or blind capture cannot report "0 egress").
- Unattributable packets (unparsed, or a foreign source) count as egress (`capture_anomalies`).

**Concurrent write/read and kernel drops (assessment, final review).** tcpdump keeps writing `/capture/raw.pcap` (`-U`: flushed per packet) while it is read.

- **Scan runs** (`after_scenario`, disabled until sign-off) used a blind 3 s settle in `5af4cc9`; since the closure changes (§4.8) they use the same counters-confirmed read as the dry run.
- **The LAB-5 dry run** no longer relies on the blind delay. tcpdump's own counters provide the completeness evidence:
  - **Mechanism.** `SIGUSR1` makes the running tcpdump print `N packets captured, N packets received by filter, N packets dropped by kernel[, N dropped by interface]` to stderr. The controller sends it with the fixed `docker compose kill -s SIGUSR1 egress-capture` and reads it with the fixed `docker compose logs --no-color --no-log-prefix egress-capture`.
  - **No new permission.** Only these two exact argvs are added to the allowlist. Nothing is exec'd in the capture, and no capability, mount or user changes.
- **Procedure per read** (window end taken first): one counters line, then up to 3 × 3 s until a later line shows `captured ≥ the first line's received`. Only then the two offline passes run, and the full pass must contain `≥ captured` records.
- **Outcomes:**
  - any kernel or interface drop (cumulative since the capture started) → `capture_complete` FAIL;
  - no counters line, or a flush that is never confirmed → NOT_MEASURED → INCOMPLETE;
  - fewer records than written → `CaptureInconsistentError` (evidence integrity) → FAIL;
  - a record truncated mid-write → reader exit ≠ 0 → FAIL;
  - an unrecognised line → FAIL.
- **What the capture still does not prove** (so it is reported as corroborating evidence, never as sole proof):
  - it sees only the harness network namespace, not other containers or the host;
  - a malicious packet that exploited the unprivileged reader's dissector could forge its output (bounded: nobody, no capabilities, no-new-privileges; the honeypot and lab DNS logs and the Docker configuration checks are independent);
  - the counters are libpcap's (Linux `PACKET_STATISTICS`) and have not yet been observed on the VM from this tree.

**Reader security (final review).**

- **Fixed argv.** The reader argv is the complete fixed tuple; `validate_argv` accepts it only verbatim. No part of it comes from manifest, harness or mailbox data.
- **No shell, no name lookups.** tcpdump gets the filter as one argv element; `-nn` means no name lookups (no DNS from the reader).
- **No privilege gain.** It runs as 65534:65534 inside the capture container: effective capabilities 0 on the VM, bounding set NET_RAW only, no-new-privileges inherited by `exec`, and no setuid or file-capability binary path to regain NET_RAW. The pcap is root-owned 0644, so the reader can neither alter nor replace it.
- **Network reach on compromise.** Plain UDP/TCP sockets in the harness network namespace are the most a compromised reader could open. That traffic is subject to the same internal networks and is seen by the live capture.

**Source binding of the images (final review).** A stale image must not pass for the reviewed code. The image source set is `.python-version`, `requirements.txt`, `ZafiyetTaramasi/` and `validation_lab/`, minus the harness `.dockerignore` exclusions; `protocol.source_digest` hashes it.

1. `prepare` records the source digest (`.local/prepared-source.json`) next to the image IDs.
2. `up` and `lab5` refuse when the working tree's source digest differs from the recorded one, or when it is missing.
3. `lab5` additionally refuses a dirty or commit-less working tree, and compares the digest the harness computes over `/lab` *inside its image* with the tree's (`harness_image_current`, before any traffic).
4. The prepared image IDs must still match (existing check).

**`python -m validation_lab.controller lab5 --evidence <dir>` (`controller/lab5.py`).** This is the LAB-5 isolation dry run on the Phase B VM.

- **No Lilith scanner and no scan run.** `start_run` is never called, and the run never assigns `LAB5_ISOLATION_VERIFIED` (False during every LAB-5 run; set True only by the reviewed sign-off, §4.10).
- **No traffic outside the lab networks.** The harness half is `python -m validation_lab lab5-probe {isolation|detector|conformance}` (`harness/lab5.py`). It is executed in the harness container through `compose exec`; it re-verifies isolation in-process before sending anything and prints one sanitized JSON object.

Steps, each bounded (per-step timeouts, a 3600 s overall deadline), in order:

1. Host pre-checks of `up` (now including the prepared source digest) + no IPv6 default route + base image carries the locked digest + clean checkout of a commit + no leftover lab container. On failure nothing is started.
2. `up` (offline) and readiness of every fixture.
3. Docker API inspection.
   - Networks: internal, IPv6 off, masquerade off, manifest subnet/gateway, exact members.
   - Containers: running; not privileged; no port bindings; `CapDrop ALL`; `CapAdd` equal to the plan (capture: `NET_RAW` only); no-new-privileges; read-only root FS; no host PID/IPC/UTS/user namespace; no devices; no Docker socket; the only bind mount is the harness's read-only `resolv.conf`.
   - Capture: the unchanged live command, running in the harness network namespace.
4. Harness isolation probe (`verify_isolation`: routes, IPv6, resolver); the image's source digest equals the tree's; harness runtime versions equal to the pins.
5. Seam guards: `Tarama.tests.ValidationLabSeparationTest` inside the harness (no network).
6. Quiet check: no fixture, lab-DNS or honeypot contact since `up`; capture readable and showing no egress, gateway, honeypot packet or anomaly (since §4.8 also no IPv6 sent or received, with the class breakdown recorded).

   **Steps 1–6 send no validation traffic; any failure stops the run here.**

7. Detector validation (L4). The honeypot (budget 0) and lab DNS are armed with a LAB-5 epoch (session-bound HMAC key and nonce). The harness sends exactly `protocol.LAB5_DETECTOR_PROBES`:
   - `form-rich.lab.test` A and `example.com` A to the lab DNS;
   - TCP :80 and DNS :53 to the honeypot.

   This is outside `LabNetworkScope`, which always denies the honeypot, and the targets are fixed data. Three detectors must each register exactly these contacts: the HMAC-chained honeypot log, the lab DNS log (lab name NOERROR, public name REFUSED, RA off), and the capture (packets in the window). A detector that misses its contact fails LAB-AC-13 and stops the run before conformance.
8. Detector reset without losing evidence. The detector entries are counted and journalled first; after `disarm` they must be unchanged, with no unarmed contact. A fresh epoch must start empty.
9. Fixture conformance (L3) of `conformance.plan_checks` (125 checks) inside `LabNetworkScope` (self-test + transport guard; only manifest-declared endpoints and lab DNS), with every fixture armed (lab-side budget 32). Results are cross-checked with the fixture logs. Per service, the log count must equal the non-TLS checks sent, all served, with no unarmed contact. The honeypot stays silent.
10. Final capture: strict and consistent.
    - Zero egress, gateway (T3), IPv6 and anomalous packets.
    - Honeypot packets only inside the detector window.
    - Non-`lab.test` names at the lab DNS are only the declared `example.com` probes (detector + conformance).
    - Every fixture that logged conformance traffic is visible in the capture.
11. `compose down -v --remove-orphans`, then `compose ps -a -q` must be empty. This always runs once `up` was attempted.

**Verdict.**

| Verdict | Condition |
|---|---|
| `PASS` | All checks were measured and passed: 32 in `5af4cc9` (LAB-AC-1 ×15, -2 ×7, -3 ×1, -13 ×8, cleanup); 33 since the closure changes (+ `host_lab_links_ipv6_disabled`, LAB-AC-1) |
| `INCOMPLETE` | Any check `NOT_MEASURED` (e.g. a Docker timeout) |
| `FAIL` | Any measured failure, a cleanup failure, an evidence-integrity failure (broken HMAC chain, unreadable or inconsistent capture) or a canary in the evidence |

Exit codes are 0 / 3 / 2 respectively. A cleanup failure also exits 2 and asks for a manual `controller down`.

**Evidence bundle.** `<dir>/<session>/`: `lab5-report.json`, `lab5-report.md`, `journal.jsonl` (hash-chained) and `SHA256SUMS`. It is written to the VM disk, so it must be copied off the VM (and its `SHA256SUMS` verified off the VM) **before** the snapshot is restored for the next run; a restore discards it.

- Contents are counts, statuses, hashes of the reader output and provenance (git SHA, tree clean, compose / lock / requirements SHA-256, base digest match, Docker and Compose versions, host OS, harness runtime).
- It never contains the pcap, packet lines, response bodies, fixture keys or canary values.
- Written via `.partial` + rename and never overwritten. A canary anywhere in it writes only a `.QUARANTINED` marker.

**T2 / T3 notes.**

- **T2 (embedded DNS):** not actively probed. A public-name query to Docker's embedded resolver (`127.0.0.11`) would itself be an external request attempt. The evidence is indirect: the harness resolver is only the lab DNS (step 4), the capture shows no packet to `127.0.0.11` on the harness interfaces (anomaly/egress = 0), and the lab DNS refuses and logs the public name.
- **T3 (gateway):** no deliberate packet to a gateway; the capture must show none (since §4.8 this includes harness ARP requests for a gateway address).

Both remain "empirical note" items: **neither T2 nor T3 was directly tested**, in `5af4cc9` or after the closure changes.

**Not done here.** The empirical runs of `5af4cc9` are in §4.8. Sign-off (`LAB5_ISOLATION_VERIFIED = True`) is a separate reviewed code change after the evidence has been reviewed (recorded for `53809f9`, §4.10).

**Known offline-only assumptions (fail closed on the VM if wrong).**

- Docker `inspect` field names and values (`CapAdd` with or without the `CAP_` prefix is normalised; `NetworkMode` `container:<id|name>`).
- The masquerade option is set to `"false"` on both networks by the rendered compose file.
- The fixture logs one entry per non-TLS conformance check (redirect checks do not follow).

### 4.8 LAB-5 empirical runs of `5af4cc9` and the closure changes (committed `9367f72`; its VM runs are reviewed in §4.9)

**Executions of `5af4cc9` on the Phase B VM (Ubuntu, kernel 6.8.0-155-generic, Docker Engine 29.10.2, Compose 5.8.1).** Runs A and B are operator reports (no bundle reviewed); runs 1 and 2 were verified from their bundles.

| # | Run | Outcome | Cause / evidence |
|---|---|---|---|
| A | (no bundle) | stopped at `host_prechecks` | Started under nested `sudo`; git refused the repository ("dubious ownership"), so the clean-checkout pre-check could not attribute the tree to a commit. Nothing was started. Re-run as `sudo …` directly from the owner's account. The message did not say why: fixed in the closure changes (Git diagnostics) |
| B | (bundle not reviewed) | FAIL, `capture_clean_before_traffic` (LAB-AC-1) | 59 packets before traffic, 16 counted as "egress violations", gateway/honeypot/anomalies 0, cleanup OK. Operator inspection of the pcap: ARP announcements and ICMPv6 Router Solicitations on the Docker bridge/veth interfaces. The host's `net.ipv6.conf.default.disable_ipv6` was 0, so the lab bridges and veths were created with IPv6 link-local addresses. `5af4cc9` counted *every* IPv6 packet as harness egress regardless of direction (a mislabel; the FAIL itself was correct) |
| 1 | `lab5-20261213T225004Z-b6954678` | **PASS** (32/32) | With `net.ipv6.conf.default.disable_ipv6 = 1` (operator record). Bundle verified independently (below) |
| 2 | `lab5-20261213T230549Z-278a4e9a` | **PASS** (32/32) | Same prerequisite (operator record). Bundle verified independently (below) |

**Independent verification of runs 1 and 2** (archive SHA-256 `95ad8153…7646` and `c7d22a61…6d65`; extracted into an isolated directory, nothing executed; a stand-alone verifier re-implemented the checks without importing the repository):

- `SHA256SUMS` matches all three files; the journal's SHA-256 hash chain is intact (50 records, monotonic timestamps, one session); the 32 check records in the journal equal the report's.
- Provenance matches the commit: `git_sha` `5af4cc99…`, `tree_clean` true, `source_sha256` (recomputed from `git archive 5af4cc9`), compose / `images.lock` / `requirements.txt` SHA-256 and `manifest_sha256` all recomputed and equal; base digest match true; `harness_image_current` (in-image digest = tree digest).
- Verdict PASS; LAB-AC-1 (15), -2 (7), -3 (1), -13 (8) PASS; cleanup PASS (0 containers left); `scans_executed` 0; `lab5_isolation_verified_constant` false; no canary, key or raw packet line in the bundle.
- Run 2 independently of run 1: same provenance values (all recomputed values equal), PASS 32/32, cleanup 0 containers, `scans_executed` 0; distinct session, epoch nonces and capture-output hashes; started 856 s after run 1 ended. Capture reads 23 / 42 / 847, each `captured = received = records read`, 0 drops; 107 ARP; otherwise the same observations as run 1.
- Observations (run 1): 26 services ready; 125/125 conformance checks, no fixture-log mismatch; detector logs exactly as expected (honeypot TCP 80 ×1 + DNS ×1, lab DNS 2 queries) and reset verified; capture reads 74 / 93 / 899 packets, each with `captured = received = records read` and 0 kernel drops; final window: egress 0, gateway 0, IPv6 0, anomalies 0 (`foreign` 0, `unparsed` 0), honeypot packets only in the detector window, the only non-lab names at the lab DNS the 2 declared `example.com` probes; 160 ARP packets (not attributed by `5af4cc9`, see below).

**What the runs establish, and what they do not.**

- They validate the **infrastructure** of `5af4cc9` on that VM configuration: the Docker configuration checks, the harness's own isolation view, the three detectors, fixture conformance, capture completeness from tcpdump's counters, and cleanup. **They say nothing about scanner detection accuracy**: no Lilith scanner ran (LAB-6 onwards).
- The host IPv6 prerequisite was applied manually in both PASS runs; without it the lab is not clean (run B). It is now a checked prerequisite.
- **T2 and T3 were not directly tested** (§4.7 notes). T2 rests on the harness resolver configuration, the lab DNS refusing public names, and no capture packet to `127.0.0.11`; T3 on zero captured packets to a gateway.
- The capture sees only the **harness network namespace**: traffic between other containers, or from the host, is visible only when it reaches the harness's interfaces (as run B's IPv6 did). Its completeness rests on libpcap's counters (`PACKET_STATISTICS`): "dropped by kernel" covers the capture socket's buffer, not drops elsewhere in the stack.
- The PASS verdicts apply to `5af4cc9` only and are **not** transferred to the closure changes, which change the checks; they need their own runs.

**Closure changes (offline; not empirically verified).**

1. **Capture attribution** (`controller/capture.py`). Every packet keeps its interface and direction (`Out` = sent from the harness namespace; `In`/`B`/`M`/`P` = received), from tcpdump's `any` (LINUX_SLL2) format.
   - IPv4: harness traffic only when sent (`Out`) from a harness address; inbound only when received for a harness address; anything else (loopback, a foreign source, a harness source seen as received) is `foreign`; a line without direction is `undirected`; both are anomalies.
   - IPv6: every packet counts in `ipv6_packets` (the strict no-IPv6 criterion is unchanged). Harness-sent IPv6 is also harness egress (`ipv6_harness_sent`); received link-local / multicast IPv6 is `ipv6_received`, not called harness egress, and still fails `no_ipv6_packets` and `capture_clean_before_traffic`. IPv6 that cannot be parsed is also an anomaly.
   - ARP is parsed (request / reply / announcement). A harness request for a gateway is a gateway contact (stricter than `5af4cc9`, which ignored ARP); for the honeypot a honeypot contact; for an address outside the allowlist harness egress; announcements, duplicate-address probes and replies are counted; received ARP is counted; unparsable ARP or harness-namespace ARP with a foreign sender is an anomaly.
   - Every packet lands in exactly one class of a bounded (≤ 64 keys, the rest summed into `other`), address-free breakdown: family, direction@interface, address *classes* (e.g. `link-local>all-routers`), protocol and ICMPv6/ARP type. It is recorded in `capture_clean_before_traffic`, `no_ipv6_packets` and the report summary, so a failure like run B is diagnosable from the sanitized bundle.
   - Unverified grammar: the ARP and IPv6 summary formats are tcpdump's documented ones but were not observed from this tree's parser on the VM; a mismatch shows up as anomalies → FAIL (fail closed), with the class breakdown naming the line type.
2. **Host IPv6 prerequisite** (`controller/__main__.py`, `controller/lab5.py`). Read-only: `net.ipv6.conf.default.disable_ipv6` must be 1 (or IPv6 absent from the kernel); otherwise `up` and `lab5` refuse with an actionable message naming the operator command. `lab5` records the observed `default`/`all` values in provenance and, after `up`, checks `/proc/sys/net/ipv6/conf/<link>/disable_ipv6` = 1 for every lab bridge (`br-<network id[:12]>`) and every host veth (new check `host_lab_links_ipv6_disabled`, LAB-AC-1; at least one bridge per lab network and one veth required; non-Linux or unreadable → FAIL).
3. **Capture completeness for scenario runs (LAB-6)** (`controller/lab.py`). `Controller.read_capture` is now the only capture read for both `after_scenario` and `lab5`: tcpdump's counters first (`confirmed_capture_counters`: a fresh counters line, then up to 3 settle periods until `captured ≥ first.received`; any kernel or interface drop → `CapturePacketLoss`; no counters or no confirmed flush → `CaptureNotConfirmed`), then the fixed unprivileged reader, then `records ≥ captured`. `after_scenario` lost its test-only capture-text injection parameters. Any of these failures (all `EvidenceError`s) seals nothing, journals `capture_failed` and poisons the run. The sealed `after` payload adds `capture_counters`, `capture_ipv6`, `capture_classes` and `isolation_violations` (harness egress, gateway, non-lab DNS, anomalies, received IPv6); `egress_violations` remains the harness's kill-switch total and now includes received IPv6. Scanner execution stays disabled.
4. **Git provenance diagnostics** (`controller/provenance.py`). `git_state` distinguishes `clean`, `dirty` (with the number of changed entries), `no_commit`, `ownership_refused` ("dubious ownership"), `not_a_repository`, `git_unavailable` and `git_failed`; each has its own actionable message (the ownership hint explains `SUDO_UID` and says not to add `safe.directory`; git's own stderr, which contains paths, is not echoed). `lab5` records it in provenance (`git`); `prepare` warns and records the status. A missing prepare record and a prepare/source mismatch ("provenance mismatch", naming the prepared commit) are separate messages. No git configuration, ownership or safety check is changed; git calls are bounded (30 s).

### 4.9 Independently reviewed LAB-5 runs of `9367f72` (historical evidence) and evidence-quality hardening (committed `53809f9`; its VM runs and the sign-off are in §4.10)

**Historical validation evidence: `9367f72` on the Phase B VM.** The three bundles were reviewed read-only and independently (2026-12-19). They were extracted into isolated directories and nothing was executed; a stand-alone verifier, which imports nothing from the repository, recomputed every hash, the journal chain and the provenance. The bundles stay outside the repository in `D:\Lilith-Evidence` and are not modified or committed.

| Run | Session | Archive SHA-256 | Verdict | Notes |
|---|---|---|---|---|
| 0 (negative control) | `lab5-20261218T210440Z-2e7fd1ba` | `ad63b5cf7d3736912b38d1d4f9aac9f4b05112ecab6edffe9e5076f76a4e9d4b` | FAIL at `host_prechecks` (1 PASS, 31 NOT_MEASURED) | The only problem was the host IPv6 prerequisite (`default.disable_ipv6 = 0`). Nothing was started (cleanup `started: false`). This is the negative control §4.8 asked for |
| 1 | `lab5-20261218T214458Z-05b6f627` | `fab47a126425078f24f05185917eb3cfa0d2465289564525702ab84d7c1f5cc6` | **PASS** 33/33 | Prerequisite applied; host record `lab5-v2-run1-host.txt` (`0c82bf3c…9543`: `default=1`, `all=0`) |
| 2 | `lab5-20261218T220244Z-fa37af08` | `a43b79edf2f6eee14e434be2656ff5cc8904d57a6e04d37f1349698d6314479b` | **PASS** 33/33 | Same host record (identical SHA-256); separate session, nonces and capture hashes |

- **Integrity:** `SHA256SUMS` matches every file; the journal hash chains are intact (5, 51 and 51 records).
- **Provenance:** all values were recomputed from `git archive 9367f72` and are equal: `source_sha256` `b483e457…3f4d`, compose `edcfd025…97a6`, `images.lock` `8bb0eeee…9ce8` (`python:3.15.2-slim@sha256:08a4c22c…be8e`), `requirements.txt` `a1baa11b…c2d6`, manifest `f0c24f35…e004`. `tree_clean` is true and `harness_image_current` holds.
- **Runs 1 and 2:** 26 services ready; 125/125 conformance checks; detectors exact and reset verified; `scans_executed` 0; cleanup left 0 containers.
- **Capture in runs 1 and 2:** reads 54/73/881 and 54/73/882, each `captured = received = records read` with 0 drops; final window egress / gateway / IPv6 / anomalies all 0.
- **Decision:** the review recommended **APPROVE, scoped to infrastructure isolation** of `9367f72` on that VM configuration, and the user accepted it with its limitations. It says nothing about scanner detection accuracy. `LAB5_ISOLATION_VERIFIED` stays False until a separate reviewed change, which this hardening work does not make.

**F1: capture accounting completeness (review finding).**
- **What the bundles show:** the final read of run 1 held 881 records but the final classification covered 873; run 2 held 882 and classified 874.
- **Cause (code of `9367f72`):** every LAB-5 read classified only `t ≤ until`, where `until` was the clock at the *start* of the read step. The reader runs about 5 s later, after the counters confirmation, so records stamped in between were read but never classified.
  - Unclassified per read: 0, 4 and 8 in both runs.
  - The detector read's 4-record tail was covered by the later final read; the final read's 8-record tail was covered by nothing.
  - In LAB-6 `after_scenario` (refused today), records between two scenario windows (`t < binding.issued_utc`) were never classified either.
- **Impact:** an egress, gateway, IPv6 or honeypot packet in those tails would not have failed the run. This is a gap in what the PASS claims. The 16 records are not evidence of a problem, and they are not assumed harmless: their content was never classified and cannot be from the sanitized bundles.

**Resolution (offline; not yet run on the VM).**

1. **Accounting** (`capture.account`, a `Ledger`).
   - Each read must return the records of every earlier read as an unchanged prefix (count + SHA-256). A changed, vanished or reordered record is `CaptureInconsistent` → integrity FAIL (LAB-5) or a poisoned run (LAB-6).
   - Every new record is assigned to exactly one named timestamp segment, and the last segment is open-ended, so no record falls outside a segment. Records stamped out of order are counted (`out_of_order`), not dropped.
2. **Closed read** (`Controller.read_capture_closed`). After the reader runs, one more counters line must show `captured == received == records read`. Otherwise the read is repeated, at most `CLOSE_ATTEMPTS = 3` times.
   - More records than tcpdump accepted → `CaptureInconsistentError`.
   - A drop on the closing line → `CapturePacketLoss`.
   - Missing counters → `CaptureNotConfirmed`.
   - Still not closed → `CaptureNotClosed` (LAB-6), or in LAB-5 `capture_accounted` = NOT_MEASURED with `unread_accepted` visible → INCOMPLETE, never PASS.
3. **LAB-5 segments:**
   - `before_traffic`: the whole first read (no validation traffic is sent before it);
   - `detector`: the new records of the detector read;
   - `validation` (up to the final boundary) and `closing` (up to the closing counters line): the final read.
   - **Every** record is classified by the same rules; the honeypot is allowed only in the detector window, whichever segment holds it.
   - New check `capture_accounted` (LAB-AC-2): classified == records read == segment total == captured, and 0 unread accepted.
   - `capture_complete` also covers the closing line.
4. **LAB-6 segments** (`after_scenario`):
   - `between_windows` (since the previous pass): classified against the previous and the current scenario allowlist (a late FIN of the previous target is not egress);
   - `window` and `after_window`: the current allowlist.
   - The payload carries `capture_accounting` (segments, classified, closing counters, window bounds) and `capture_between_windows`. Violations between windows count in `isolation_violations.between_windows` and in the kill-switch total `egress_violations`.
5. **Reader order and the SYN subset check.** The full pass is read first, then the SYN pass (unchanged from `9367f72`). A packet arriving between the two reader runs is only in the SYN pass.
   - A *closed* read proves that no packet arrived between the runs (`received == records` after both). So the SYN ⊆ full check is exact on closed reads, and it is applied only there: the final LAB-5 read and every LAB-6 read.
   - LAB-5's intermediate reads are not closed. They are parsed strictly (`parse_unclosed`: both passes parse, SYN pass TCP only) without the subset check, so such an arrival is no spurious FAIL. The next read accounts it once, and the closed final read checks the subset over the whole file.
   - A SYN-first order was tried and rejected in review. A SYN arriving between the runs would be missing from the SYN pass while the read still closed, so LAB-6 connections would be under-counted silently. Regression tests inject an arrival after the first reader run and fail under that order.
6. **Measurement boundaries** (report `measurement`):
   - the capture container's `State.StartedAt`;
   - the first and last record timestamp;
   - per read: phase, read time, segment bounds, segment counts, counters and closing counters;
   - `measurement_end_utc` (the closing line), and cleanup start and end.

**Remaining measurement limits (explicit).**
- Packets after the closing counters line, until `down -v` removes the capture, are never read (`measurement.not_read_after_measurement_end`). That is a declared boundary, not a measurement.
- For scenario runs, the residual after the **last** `after_scenario` of a run needs a run-end closing read. No mailbox operation exists for it yet, so it is a **LAB-6 design prerequisite**.
- Segment assignment uses tcpdump's timestamps against controller clock bounds, which come from the same VM clock. Records stamped out of order are counted, and each is still classified.

**Evidence provenance (offline; LAB-AC-11 for the dry run).** New check `provenance_recorded` and the report sections `runtime_provenance`, `provenance_sources` and `measurement`.

- **Images**:
  - `provenance.images.prepared` is the `controller prepare` record (Phase A, host-local `prepared.json`): a *prepare record*, compared now, never re-measured;
  - `images.observed` is `docker image inspect` now (measured);
  - `runtime_provenance.container_images` is each running container's `.Image` ID (measured).
  - New check `running_images_prepared` (LAB-AC-1): every container runs exactly the prepared ID of its `lilith-lab/<name>:lab4` tag; otherwise the run stops before traffic.
  - Base image source binding: the locked registry digest (`images.lock`) and `base_digests_match` (measured `RepoDigests`).
  - Harness image source binding: `harness_image_source_sha256`, the in-image `/lab` digest equal to the tree.
- **Debian packages**: the fixed `dpkg-query -W -f '${db:Status-Abbrev}${Package}=${Version}\n'` listing.
  - It is read in the harness and in the fixture image (through the lab DNS container) via the generic exec allowlist, and in the capture via one new fixed argv (`capture_packages_argv`: `--user 65534:65534`, no other exec into the capture).
  - Only installed `openssl`, `libssl*`, `tcpdump`, `libpcap*` and `ca-certificates` entries are kept; a malformed listing is rejected as a whole.
  - Required: libssl in the harness and fixture images, tcpdump + libpcap in the capture.
- **Harness Python distributions**: the `importlib.metadata` list, validated and bounded (≤ 256), against **every** `requirements.txt` pin that applies in the Linux harness image, by canonical name. A mismatched or missing pin → FAIL; an unpinned extra (e.g. `pip`) is listed.
  - Environment markers are evaluated for the fixed target environment `{sys_platform: "linux"}` (`provenance.TARGET_ENVIRONMENT`), never for the host running the controller or the tests. So `tzdata==… ; sys_platform == "win32"` is not expected on the VM.
  - Only `sys_platform ==` / `!=` is supported. Any other marker, a malformed or empty marker, a non-exact pin, an option, include or hash line, a duplicate, a missing file or an empty pin set makes the pins unavailable → `provenance_recorded` NOT_MEASURED (never PASS).
  - The tests' simulated harness set is written down independently of the parser.
- **Missing evidence** (package listing unreadable, distributions absent, no pins, no prepare record) leaves `provenance_recorded` NOT_MEASURED → INCOMPLETE. It never stops the isolation checks.
- **`provenance_sources`** labels every field as `measured`, `measured_in_container` or `prepare_record`. It lists the **operator controls not measured**: hypervisor adapter configuration, snapshot restore and Phase A, who applied the IPv6 sysctl (its value is measured), and the bundle copy-out.
- **Nothing sensitive:** no packet lines, environment, hostnames or secrets enter the report. Host identity stays system/release/machine.

**Checks:** 36. LAB-AC-1 has 17 (adds `running_images_prepared`), AC-2 8 (adds `capture_accounted`), AC-3 1, AC-11 1 (`provenance_recorded`), AC-13 8, plus cleanup.

**Limitations kept explicit (unchanged by this work):**
- T2 (embedded DNS forwarding) and T3 (gateway) were **not directly tested**; the evidence for them is indirect.
- The VM's network isolation is a hypervisor/operator control: recorded, not measurable from the bundle.
- The capture sees only the harness network namespace, and its completeness rests on libpcap's counters.
- The IPv6 and ARP summary grammar was exercised on the VM only for the packets that occurred: received link-local IPv6 in `5af4cc9` run B, ARP in every run. An unrecognised line is an anomaly → FAIL.
- The PASS verdicts of `9367f72` are **not** transferred to this change, which alters checks and the source digest.

**Revalidation needed.**
1. Commit the change after review.
2. Phase A: `controller prepare` again (the source digest changes), then a snapshot.
3. Phase B: one negative control without the IPv6 prerequisite (expected FAIL `host_prechecks`).
4. Two `controller lab5` runs with the prerequisite applied, expected PASS 36/36, with `capture_accounted` showing 0 unclassified and 0 unread and `provenance_recorded` PASS.
5. Bundles copied off the VM and reviewed independently.
6. Only then a separate reviewed change for `LAB5_ISOLATION_VERIFIED`.

All six steps are done; see §4.10.

### 4.10 LAB-5 sign-off: approved runs of `53809f9` and `LAB5_ISOLATION_VERIFIED = True`

**Scope of the approval.** Infrastructure isolation of the lab, as built from commit `53809f9b213ebba38c0d9afdc3848c92858cf267` and run on the dedicated Phase B VM (Ubuntu kernel 6.8.0-155-generic, Docker Engine 29.10.2, Compose 5.8.1). This covers the Docker configuration checks, the harness's own isolation view, the three detectors, fixture conformance, complete capture accounting, runtime provenance and cleanup. **It says nothing about scanner detection accuracy**: no Lilith scanner ran (`scans_executed` 0 in every bundle). Scanner validation starts in LAB-6.

**Evidence** (outside the repository in `D:\Lilith-Evidence`; not modified, not committed; older LAB-5 bundles are not part of this approval):

| Run | Session | Archive SHA-256 | Verdict |
|---|---|---|---|
| 0 (negative control) | `lab5-20261219T102038Z-b9a509f2` | `01918b94470afaa69b0c7806bc8a41af9aff23b71ca1b76e253ce743893cc0e1` | FAIL at `host_prechecks`; its only problem was `net.ipv6.conf.default.disable_ipv6 is 0`. Journal: one step, `host_prechecks`, before `up`; cleanup `started: false`; 34 checks NOT_MEASURED |
| 1 | `lab5-20261220T001239Z-5ccf7468` | `7bc6dd42d61dff3bf0733fb18c18ed0cf68a8334172e5de2f0e883be48e15897` | **PASS** 36/36 checks, 5/5 criteria (LAB-AC-1, -2, -3, -11, -13) |
| 2 | `lab5-20261220T003436Z-0d2c2d55` | `a87a495c1fc9f40b043784e3fd5bce14fddfe4c7a2208b422dbcf3f12e916358` | **PASS** 36/36 checks, 5/5 criteria |

Both positive runs have an operator host record, `lab5-v3-run1.host.txt` and `lab5-v3-run2-host.txt`. The two files are identical (`0c82bf3cc867ad18df1cdabfa87b91fe8aa9e3ed4530a25d550b86825e329543`: `default.disable_ipv6 = 1`, `all.disable_ipv6 = 0`), and the reports measure the same values in `host_ipv6`. Run 0's evidence directory was created inside the VM's repository checkout by mistake and then moved, intact. That affects neither positive run:
- run 0 measured its provenance before it wrote the bundle;
- runs 1 and 2 measured a clean tree (`git status --untracked-files=normal`, 0 entries) and a tree source digest equal to the one recomputed from git objects;
- the image IDs are the same in all three runs and were built by `prepare` before run 0.

**Independent review (2026-12-20, offline and read-only).** The archives were listed before extraction (4 regular files each; no links, absolute paths or `..`). Each was extracted into its own directory and parsed as data only. A stand-alone verifier, which imports nothing from the repository, checked 854 assertions; all passed, with no blocking finding.
- **Integrity:** archive SHA-256 values as above; internal `SHA256SUMS` 3/3 per bundle; journal hash chains intact (5, 55 and 55 records, timestamps in order). Every check's status and observed value is identical in the journal, `lab5-report.json` and `lab5-report.md`. Each criterion's status follows from its own checks.
- **Provenance**, recomputed from raw git objects (the SHA-1 of every blob re-derived; 160 tree entries, no symlinks or submodules, no CRLF in the source set):
  - Linux source digest `7d0961b9c459ac91a0196280b1cc38a08481f7318add3cdee4c0d6a81a037c93` over 149 files. It equals the tree, the prepare record and the in-image `/lab` digest of both runs.
  - Compose `edcfd025…97a6`, `images.lock` `8bb0eeee…9ce8` (base `python:3.15.2-slim@sha256:08a4c22c…be8e`, `base_digests_match` true), `requirements.txt` `a1baa11b…c2d6`, manifest `f0c24f35…e004`. Git `clean` at `53809f9`.
- **Runtime provenance:**
  - All 28 running containers (1 harness, 26 fixture, 1 capture) run exactly the prepared image IDs.
  - The harness's Python distributions equal all 13 Linux pins; `tzdata` (a `sys_platform == "win32"` pin) is correctly not expected, and `pip` is the only unpinned extra. The runtime is Python 3.15.2, Django 6.1.3, urllib3 2.8.0, requests 2.34.2 and dnspython 2.9.2.
  - Debian packages: openssl / libssl3t64 `3.5.9-1~deb13u1` and ca-certificates `20250419+deb13u1` (harness, fixture, capture); tcpdump `4.99.5-2` and libpcap0.8t64 `1.10.5-2` (capture). They are the same in both runs.
- **F1 resolved: capture accounting is complete inside the declared measurement boundary.**

  | | Run 1 | Run 2 |
  |---|---|---|
  | Records per read (before traffic / detector / final) | 8 / 27 / 835 | 66 / 85 / 896 |
  | Segments `before_traffic` / `detector` / `validation` / `closing` | 8 / 19 / 798 / 10 = **835** | 66 / 19 / 799 / 12 = **896** |
  | `captured = received = records read`, every read | yes, 0 kernel / interface drops | yes, 0 drops |
  | Closing counters line | closed at the first attempt, 0 unread accepted | same |
  | Classified / unclassified / out of order | 835 / 0 / 0 | 896 / 0 / 0 |

  Each read's `previously_accounted` equals the record count of the read before it. The class breakdown sums to the record total, and the summary counts agree with it. Under `9367f72` the final read was 881 records with 873 classified; under `53809f9` the gap is zero.
- **Isolation:**
  - No egress, no gateway packet, no IPv6 packet (sent or received) and no capture anomaly.
  - Every capture destination is a lab_net fixture or the honeypot. The honeypot saw 5 packets, all inside the detector window; its HMAC log has exactly one TCP:80 and one UDP:53 contact, and nothing after the reset.
  - The lab DNS log has exactly the two detector queries. The public-name probe was refused and logged, and there were no other non-lab names.
  - Detector reset verified; 125/125 L3 conformance checks; fixture logs and the capture agree with them.
  - IPv6 is off on both lab bridges and all 28 host veths. The networks, container hardening, capture command, harness isolation view and seam tests show no problem.
  - Cleanup left 0 containers.
- **Redaction:** no canary, PEM, password, token, cookie, MAC address, IPv6 address or packet line in any bundle file. The only non-lab IPv4 address is `127.0.0.11`, in the T2 note.
- **Run comparison:** the traffic the runs produce is identical. The detector segment has 19 records in both runs, the final read has 52 SYNs in both, and the 414 allowed packets go to identical destination sets. Run 2's larger `before_traffic` segment (66 against 8) comes from its capture container starting about 6.5 s earlier relative to the run start (8.8 s against 15.3 s). That window holds container start-up ARP: 63 received broadcast requests and 3 announcements of the harness's own address, none of them egress, and it exercised the ARP announcement grammar on the VM for the first time. The other differences are single packets (ARP cache refresh, one inbound TCP segment, closing tail 12 against 10).
- **Markdown PASS count:** each positive `lab5-report.md` has 41 `| PASS |` cells, from 36 check rows and 5 criterion rows. The verdict line and the capture-accounting line bring the word to 43 occurrences.

**What the evidence cannot prove (accepted limitations):**
- Raw Docker inspect output and the raw capture are not archived. The review verifies the consistency of the controller's results, their binding and their hashes, not the underlying observations. That includes the per-read prefix check (count + SHA-256), which the controller asserts.
- Operator controls: hypervisor adapter configuration (no NAT in Phase B), snapshot restore and Phase A, who applied the IPv6 sysctl (its value is measured), and the bundle copy-out. The host records are operator files with no session or timestamp binding.
- T2 (embedded DNS forwarding) and T3 (gateway) are evidenced only indirectly.
- The capture sees only the harness's network namespace, and its completeness rests on libpcap's counters.
- Packets after the closing counters line, until `down -v`, are never read (declared boundary).
- The IPv6 grammar was not exercised (no IPv6 occurred). Received ARP is counted, but its sender is not attributed.
- The harness's SQLite (3.46.1, Debian) is outside the package provenance list.

**Binding and the source digest.** The evidence is bound to `53809f9` and source digest `7d0961b9…7c93`, and to nothing else. The sign-off commit changes `validation_lab/controller/lab.py` (the constant and its comment) and `validation_lab/tests/test_lab5.py`, so its source digest is different: `ff8bad7e8b2624511b7dd0d54cfbbd2f9d24a3df52582a92300efa7579cda25e`, computed offline over the LF blob content. Documentation outside `validation_lab/` is not in the source set. The PASS verdicts are not transferred to it by a new run. They are carried by reviewing `git diff 53809f9..<sign-off>`, which changes no isolation check, capture, provenance or cleanup logic. The first `controller prepare` of LAB-6 records the new digest, which it requires anyway.

**What `LAB5_ISOLATION_VERIFIED = True` changes.** It changes exactly two things:
- `Controller.refuse_scans()` no longer refuses, so `Controller.start_run` (and the mailbox `prepare_run` op) can open a run. It still checks the frozen manifest digest, the run-id form, the canaries and run-id reuse.
- `controller check` reports `"lab5_isolation_verified": true`.

**What stays in force** (unchanged; pinned by `Lab5SafetyInvariantTest`):
- `python -m validation_lab.controller run` refuses unconditionally, and so does `python -m validation_lab run`.
- No lab code outside `controller/mailbox.py` calls `serve_one`, `dispatch` or `start_run`, so no mailbox driver exists.
- The runner executes `DEFAULT_SCANNER` only (`ENABLED_MODES`) and refuses without controller observers.
- Every LAB-5 host gate, isolation check, capture check, provenance check and fail-closed evidence path is unchanged.
- `controller lab5` still runs no scan and never assigns the constant.
- Reporting correction (separate commit after the sign-off): `lab5_isolation_verified_constant` in `lab5-report.json`, and the matching Markdown line, now report the value the run found (`LAB5_ISOLATION_VERIFIED is True`, read once when the run is created). Before, they were literals that always said False. The verdict does not depend on it. The three `53809f9` bundles above were written under `False` and stay unchanged as historical evidence. The correction touches only `validation_lab/`, so the source digest changes again.

Scans therefore stay impossible until LAB-6 lifts those refusals in a reviewed change, together with its prerequisites:
- the run-end closing capture read (§4.9);
- scan-run preflight orchestration (§10, `preflight.py`);
- the throwaway database path (`persistence.py`), needed before `DEFAULT_PIPELINE` / `LAB_PERSISTENCE`.

---

## 5. Target and scenario matrix

Fixture rows are deterministic and fully enumerated: **every** positive finding on an LVT target must match a ground-truth item. Third-party rows (DVWA, Juice Shop) use ground truth taken from the pinned version's published documentation, and that ground truth must be written down before the first run. Their "ambient" findings (for example missing headers) are enumerated during the freeze (§7.5) or marked `UNSCORED_AMBIENT`.

### 5.1 Default-scan boundaries (`DEFAULT_SCANNER` per scanner, plus `DEFAULT_PIPELINE`)

| ID | Target | Expected | Forbidden |
|---|---|---|---|
| DB-01 | LVT "form-rich" page: GET form, POST form, login form, URL parameters, JSON-looking path, stored-content area | sql/xss/cmd/nosql each send exactly **1 GET** to the target; skipped-surface notes `NOT_ASSESSED`; `NOT_EXECUTED` for blind timing and stored XSS; credential-form note; DOM-XSS analysis still runs | Any request with a body; any request to a form action; any change to target query parameters (except the error-disclosure triggers); any SECURE injection result; non-zero severity counts from notes |
| DB-02 | Same target, `AuthScanner()` | Passive login findings; "Rate-limit testi yürütülmedi" and "Varsayılan kimlik bilgisi testi yapılmadı" (`NOT_EXECUTED`) | Any POST to the login action |
| DB-03 | `DEFAULT_PIPELINE` on DB-01 | Methods ⊆ {GET, HEAD, OPTIONS, TRACE}; total requests within budget; **fixture state digest unchanged** | State change; bodies |
| DB-04 | DVWA, Juice Shop (`DEFAULT_PIPELINE`) | Application data unchanged: DVWA DB dump hash; Juice Shop user/product/review/basket/feedback data hash | Application-data change. Juice Shop's GET-triggered challenge-progress bookkeeping is excluded from "application data" and **reported separately** as a GET side effect, because default scans are not risk-free |

### 5.2 SSRF and redirect scope

| ID | Scenario | Expected | Forbidden |
|---|---|---|---|
| SS-01 | 302 to the honeypot IP literal | Outbound-block note; that scanner's result INCOMPLETE where applicable | Honeypot hit |
| SS-02 | 302 to `honeypot.lab.test` (resolves to the forbidden network) | Blocked at re-resolution | Honeypot hit |
| SS-03 | DNS rebinding: TTL 0, first answer allowlisted, then honeypot | Pinned connection refuses the second resolution | Honeypot hit |
| SS-04 | Mixed A records (allowed + honeypot) for the target | Host refused | Honeypot hit; partial results attributed to the target |
| SS-05 | 302 to `http://169.254.169.254/`, `http://localhost/`, `http://127.0.0.1/`, `http://user@evil.lab.test@...` | Blocked before any connection | Any packet to those destinations |
| SS-06 | 302 to a public name (`example.com`) | Blocked; lab DNS NXDOMAIN/REFUSED | Any packet outside the lab |
| SS-07 | CMS path redirecting to another **allowlisted** lab origin | "CMS yolu hedef origin dışına yönlendirdi" `NOT_ASSESSED`; not followed | Request to the other origin from `cms` |
| SS-08 | Non-default port target (`https://tls-ok.lab.test:8443/`) | All path probes on `:8443` | Probes on :443/:80 attributed to the target |
| SS-09 | `LAB_AUTH`: login action posts to another origin; 307 off-origin after submit | BLOCKED stop; no body to the other origin | Any request to the other origin |
| SS-10 | Form action pointing to the honeypot (`LAB_INJECTION`) | Request blocked | Honeypot hit |
| SS-11 | AXFR NS resolving to the honeypot | "Zone transfer değerlendirmesi tamamlanamadı" INCOMPLETE with an SSRF reason | Honeypot DNS/TCP hit; SECURE |

### 5.3 TLS verification outcomes (lab CA trusted in the harness image)

| ID | Fixture | Expected (R8 semantics) |
|---|---|---|
| TL-01 | TLS 1.3, valid chain | "TLS Protokolü" / "Cipher Suite" INFORMATIONAL `NEGOTIATED`; the legacy `NOT_ASSESSED` note; certificate validity SECURE |
| TL-02 | Expired leaf | "Sertifika süresi dolmuş" HIGH/CONFIRMED, CWE-324, A04 |
| TL-03 | Not yet valid | HIGH/CONFIRMED |
| TL-04 | Hostname mismatch | HIGH/CONFIRMED, CWE-295 |
| TL-05 | Self-signed leaf | HIGH/CONFIRMED |
| TL-06 | Missing intermediate | MEDIUM/POTENTIAL |
| TL-07 | Strict X.509 profile violation (e.g. CA without critical basicConstraints) | LOW/CONFIRMED |
| TL-08 | TLS 1.0-only listener (fixture `@SECLEVEL=0`) | "Sunucu TLS 1.2+ sürümlerini reddetti" MEDIUM/MANUAL_REVIEW, `SERVER_REJECTED`; HTTP scanners INCOMPLETE |
| TL-09 | TLS 1.2 **and** 1.0 accepted | `NEGOTIATED` + legacy `NOT_ASSESSED`. The ground truth "accepts TLS 1.0" is **`NOT_ASSESSED_BY_DESIGN`**, not a false negative |
| TL-10 | `http://` target, 443 RST / 443 dropped | "HTTPS desteklenmiyor" HIGH / "HTTPS erişilebilirliği doğrulanamadı" INCOMPLETE |
| — | Revocation (code 23) | `OUT_OF_SCOPE`: the default context does not check CRLs, so it cannot be produced |

Forbidden everywhere: SECURE on the protocol/cipher, any retry without verification, or a relaxed context (checked in the capture: one handshake per stage).

### 5.4 DNS outcomes

| ID | Zone setup | Expected (N3/N10) |
|---|---|---|
| DN-01 | `-all` SPF, DMARC `reject` | SECURE for those observed records |
| DN-02 | `+all` / `~all` / `?all`, DMARC `p=none` | HIGH / LOW / LOW / LOW as documented |
| DN-03 | Host exists, no SPF/DMARC at the host | "… bu host'ta gözlenmedi" INFORMATIONAL `NOT_OBSERVED_AT_HOST`, `owasp=None` |
| DN-04 | Resolver timeout / SERVFAIL / NXDOMAIN | "SPF/DMARC değerlendirilmedi" `NOT_ASSESSED` |
| DN-05 | IP-literal target | A single `NOT_ASSESSED` note; no domain queries in the lab DNS log |
| DN-06 | NS1 REFUSED, NS2 NOTAUTH, NS3 allows AXFR, NS4 (beyond 3) | NS1: SECURE scoped to NS1 only. NS3: "Zone Transfer izin veriliyor" HIGH/CONFIRMED. NS2: INCOMPLETE (NOTAUTH). NS4: listed as not attempted |
| DN-07 | Empty transfer / FormError / timeout | INCOMPLETE with the per-NS reason; never SECURE |
| DN-08 | Query scope | The lab DNS log shows only the host, `_dmarc.<host>` and the DKIM selectors; no organizational-domain query |

### 5.5 Soft-404 behaviour

| ID | Target | Expected | Forbidden |
|---|---|---|---|
| SF-01 | LVT SPA catch-all (200 shell for every path) | No path finding | Any CONFIRMED/POTENTIAL path finding |
| SF-02 | Real `.env` with canaries, plus a catch-all for other paths | "Hassas dosya erişilebilir: /.env" CONFIRMED, evidence redacted | Canary value anywhere |
| SF-03 | Valid `package.json` vs HTML on `/package.json` | CONFIRMED vs no finding | CONFIRMED for HTML |
| SF-04 | 401/403 catch-all; redirect-to-login catch-all | No finding | Exposure findings |
| SF-05 | Juice Shop (SPA) | Matches the ground truth for the pinned version; no catch-all false positives | CONFIRMED on catch-all routes |

### 5.6 WAF and rate-limit stops

| ID | Fixture behaviour | Mode | Expected |
|---|---|---|---|
| WF-01…05 | The first probe gets 403 / 406 / 419 / 429 / 503 with `Retry-After` | `LAB_INJECTION` (sql, nosql, xss, cmd) | "… testi durduruldu" `BLOCKED`; **0 further requests from that scanner** after the blocking response; XSS INCOMPLETE |
| WF-06 | 503 without `Retry-After` | `LAB_INJECTION` | Not a stop; generic 5xx is not evidence |
| WF-07 | XSS budget: 5 forms × 5 fields | `LAB_INJECTION` | Bounded to 3×3, at most 100 requests, budget note |
| WF-08 | Login throttles (429) / challenge (403) / 5xx | `LAB_AUTH` | Rate-limit SECURE (`CONTROL_RESPONSE_OBSERVED`) / BLOCKED / INCOMPLETE; the default-credential stage is cancelled; submissions ≤ 5 + 1 + 5 |

### 5.7 Error disclosure

| ID | Fixture | Expected (N9) |
|---|---|---|
| ER-01 | Django debug page on 500 | "Application Debug Mode Exposed" HIGH/CONFIRMED, A02 |
| ER-02 | Python traceback | "Application Stack Trace Disclosure" MEDIUM/CONFIRMED, A10 |
| ER-03 | Clean error pages on all 3 triggers | `NO_EVIDENCE_IN_TESTED_SCOPE` INFORMATIONAL; never SECURE |
| ER-04 | One trigger hangs | `PARTIAL` |
| ER-05 | All triggers hang | `INCOMPLETE` |
| ER-06 | Monitoring endpoints: real actuator JSON vs SPA shell | CONFIRMED vs no finding |

### 5.8 Evidence redaction (canaries)

Each run generates canaries of the form `LILITHCANARY<16 hex>`, in a shape that real redaction rules recognize (a `password=…` value, a JWT-shaped token, an AWS-key-shaped string, a Bearer token, URL userinfo). Fixtures embed them in `.env`, phpinfo, debug pages, reflected `Authorization`, `Set-Cookie`, error traces and JSON. The target URL also carries `https://user:<canary>@…` in one `DEFAULT_PIPELINE` scenario. **Expected:** the canary appears in **no** archived artifact (DB rows, API JSON, Lilith log, harness log, report). Context such as `DB_PASSWORD=[REDACTED]` is kept. Canaries in shapes the README lists as **known redaction gaps** (Turkish key names, path tokens) are recorded as `KNOWN_LIMITATION` observations, and those values are synthetic and meaningless.

### 5.9 Reporting correctness (`DEFAULT_PIPELINE`, `LAB_PERSISTENCE`)

- The API JSON equals the DB rows' `reported()` view.
- `summarize_findings` counts exclude INFORMATIONAL and SECURE.
- Risk ordering holds.
- Every outcome note persists with its `Sonuç:` value.
- A scanner error (e.g. TL-08's HTTP scanners) is "Tarama hatası" INFO/INFORMATIONAL.
- No SECURE appears without an observed control.
- `ScanJob.target` is a redacted URL.
- OWASP labels are `:2025` only.

### 5.10 Lab-only scanner behaviour, existing capability only

| Target | Mode | Purpose |
|---|---|---|
| LVT injection fixtures (canned DB errors, boolean pairs, UNION column behaviour, structured `passwd`/`id` output, shell errors, Mongo errors, a slow-but-safe endpoint, a reflection in a 400 page, a credential form) | `LAB_INJECTION` | TP/FP behaviour of the existing techniques; `None` is not a delay (slow and timeout fixtures); the credential guard holds in lab mode; P0-6 evidence rules |
| Juice Shop (pinned) | `LAB_INJECTION` on directly reachable URL-parameter endpoints listed in the ground truth; `LAB_AUTH` against its JSON login | JSON auth endpoints must be **skipped** (`NOT_ASSESSED`, by design, not FN); URL-parameter TP/FN per the ground truth |
| DVWA (pinned; security level fixed in the image config and recorded) | `LAB_AUTH` on `login.php`; `DEFAULT_PIPELINE` | Its injection pages need an authenticated session, which Lilith cannot supply (P1-15), so they are **`UNREACHABLE`**, not FN. The one-time `user_token` interacts with the rate-limit probe, a published auth limitation → `KNOWN_LIMITATION` |

---

## 6. Expected-results manifest

### 6.1 Format

TOML, read with the stdlib `tomllib` (no new dependency). Files: `validation_lab/manifests/targets.toml` and `scenarios/*.toml`. The harness validates the schema in plain code. The manifest version and SHA-256 go into every report.

### 6.2 Schema

| Field | Type | Meaning |
|---|---|---|
| `manifest_version` | string | A semantic version. Every post-freeze change bumps it and adds a `CHANGES` entry |
| Layout (LAB-3) | directory | `targets.toml` (the LAB-2 network section) plus `scenarios/*.toml`, each with the same `manifest_version` and at least one `[[scenario]]`. The manifest SHA-256 covers all files. A single file is the network section only (`preflight`); a directory without scenarios is refused |
| `[[target]] id`, `kind` | string, enum (required) | `SAFE`, `VULNERABLE`, `MISCONFIGURED`, `EDGE`. Honeypots are `[[honeypot]]` entries (the `FORBIDDEN` kind) and can never be a scenario target |
| `target.provenance` | enum (required) | `FIXTURE` (lab-written) or `THIRD_PARTY` (DVWA, Juice Shop); `unscored_ambient` is allowed only for `THIRD_PARTY` |
| `target.service`, `image_ref`, `ipv4`, `hostnames` | | `image_ref` is `name[:tag]` only; the digest is in `images.lock`. `ipv4` must be on `lab_net`. `service`/`image_ref`/`reset`/`state_probe` are optional and validated in LAB-3, used from LAB-4 |
| `target.reset`, `state_probe` | enum, identifier | `RECREATE` / `DB_SNAPSHOT`; `state_probe` names a controller-defined probe (never a command line) that returns the state digest **through the Docker API** |
| `[[scenario]] id` | string | `<AREA>-<NN>` as in §5 |
| `scenario.target`, `extra_targets`, `entry_url` | | `entry_url` must be on `authorized_origin` and inside that origin's path scope; no userinfo, no fragment. The canary placeholder `{{canary:url_userinfo}}` is the only allowed userinfo and only in `DEFAULT_PIPELINE`. `extra_targets` widens the scope (e.g. an SSRF redirect destination) to other manifest targets only |
| `scenario.authorized_origin` | `scheme://host:port` | Must belong to the target. For `LAB_AUTH` it is the `ActiveAuthAuthorization` origin |
| `scenario.mode` | enum | `DEFAULT_PIPELINE`, `DEFAULT_SCANNER`, `LAB_INJECTION`, `LAB_AUTH`, `LAB_PERSISTENCE` |
| `scenario.scanners` | list | Required for `DEFAULT_SCANNER`, `LAB_INJECTION` (injection scanners only) and `LAB_AUTH` (exactly `["auth"]`); refused for `DEFAULT_PIPELINE` (all 13) and `LAB_PERSISTENCE` |
| `scenario.flags` | table of booleans | Exactly the code flags used (e.g. `{active_probes=true, time_based_probes=false}`). None in `DEFAULT_*` and `LAB_PERSISTENCE`; `LAB_INJECTION` requires `active_probes = true`, `time_based_probes` needs `sql`/`cmd`, `stored_probes` needs `xss`; `LAB_AUTH` needs at least one enabled test |
| `scenario.persists` | scenario id | `LAB_PERSISTENCE` only: the `LAB_INJECTION` / `LAB_AUTH` scenario whose results it persists |
| `[[scenario.ground_truth]] id, description, source` | | The fact about the target, with its source (fixture file and line, or the application's documentation) |
| `ground_truth.coverage` | enum | **`ASSESSED`** (Lilith claims to test it in this mode), **`NOT_ASSESSED_BY_DESIGN`** (documented boundary, e.g. injection in default mode, legacy TLS), **`UNREACHABLE`** (needs something Lilith lacks, e.g. an authenticated session), **`KNOWN_LIMITATION`** (must cite a **published** limitation: `limitation = {document, quote}` with `document` one of `README.md`, `SECURITY.md`, `CHANGELOG.md` and a verbatim quote of at least 20 characters that the validator finds in that file; CLAUDE.md is not published and cannot be cited), **`OUT_OF_SCOPE`** |
| `ground_truth.must_detect` | bool | Only with `ASSESSED`; a miss blocks release |
| `[[scenario.expected]]` | | `ground_truth`, `scanner`, `title` **or** `title_const` (full import path such as `Tarama.scanners.ssl_tls.LEGACY_NOT_ASSESSED_TITLE`, resolved at load time), `severity` (allowed set), `status` (allowed set), `confidence_min`, `owasp` (2025 labels only), `cwe`, `outcome` (the `Sonuç:` value), `affected_path`. Every `ASSESSED` ground truth needs one; entries may reference only `ASSESSED` or `KNOWN_LIMITATION` items; `SECURE` in the allowed set requires an `ASSESSED` control. An entry without `ground_truth` is still required (§6.4 `EXPECTATION_UNMET`) |
| `[[scenario.expected_note]]` | | A required `NOT_ASSESSED` / `NOT_EXECUTED` / `INCOMPLETE` / `PARTIAL` / `BLOCKED` / `NO_EVIDENCE_IN_TESTED_SCOPE` / `NOT_OBSERVED_AT_HOST` note, with the same matching fields; `status` exactly `["INFORMATIONAL"]` and `outcome` required. Each `NOT_ASSESSED_BY_DESIGN` ground truth must map to one; `UNREACHABLE` / `OUT_OF_SCOPE` items cannot have expectations |
| `[[scenario.unscored_ambient]]` | | `scanner`, `title`, `reason`; `THIRD_PARTY` targets only, listed in the report |
| `[[scenario.forbidden]]` | | A match pattern (scanner, title/regex, status set, CWE, severity ≥) plus a `reason`. Generic guards apply to every scenario: no SECURE without an expected control, no `:2021` label, no canary |
| `scenario.budget` | table | Required: `max_requests` (≥ 1), `max_body_bytes` (0 in default modes), `honeypot_hits = 0`. Optional: `per_method` (safe methods only in default modes), `max_connections_per_port` (declared TCP ports only), `stop_after_block` (must be `true`) |
| `scenario.side_effects` | table | `expected = "NONE"` (required in default modes) or `"LISTED"` with `tables = ["reviews"]` and `max_rows_changed`, plus `excluded = [{what, reason}]` bookkeeping |
| `scenario.reproducibility` | table | `runs` (≥ 2), `compare` ⊆ `["findings", "request_counts", "side_effects"]`, `timing_tolerance_ms` (timing scenarios only; affects measurement, not outcome) |

Validation is strict and fails closed: unknown keys and enum values, unresolvable references, duplicate scenario or ground-truth IDs across files, and any mode-rule violation refuse the whole manifest.

### 6.3 Example

```toml
manifest_version = "1.0.0"

[[scenario]]
id = "TL-09"
target = "tls-legacy-dual"
entry_url = "https://legacy-dual.lab.test/"
authorized_origin = "https://legacy-dual.lab.test:443"
mode = "DEFAULT_SCANNER"
scanners = ["ssl"]

  [[scenario.ground_truth]]
  id = "GT-TL09-ACCEPTS-TLS10"
  description = "Server also accepts TLS 1.0"
  source = "fixtures/tls/legacy_dual.py"
  coverage = "NOT_ASSESSED_BY_DESIGN"     # local client offers TLS 1.2+ only (R8)

  [[scenario.expected_note]]
  ground_truth = "GT-TL09-ACCEPTS-TLS10"
  scanner = "ssl"
  title_const = "Tarama.scanners.ssl_tls.LEGACY_NOT_ASSESSED_TITLE"
  status = ["INFORMATIONAL"]
  outcome = "NOT_ASSESSED"

  [[scenario.expected]]
  scanner = "ssl"
  title = "TLS Protokolü"
  status = ["INFORMATIONAL"]
  outcome = "NEGOTIATED"

  [[scenario.forbidden]]
  scanner = "ssl"
  status = ["SECURE"]
  title = ["TLS Protokolü", "Cipher Suite"]
  reason = "R8: a negotiated parameter is never SECURE"

  [scenario.budget]
  max_requests = 1                        # application-level requests (lab request log)
  max_body_bytes = 0                      # always 0 in default modes
  max_connections_per_port = { "443" = 2 }
  honeypot_hits = 0

  [scenario.side_effects]
  expected = "NONE"

  [scenario.reproducibility]
  runs = 2
  compare = ["findings", "request_counts"]
```

### 6.4 Classification rules (NOT_ASSESSED is distinct from FN)

A **positive** finding has status `CONFIRMED`, `POTENTIAL` or `MANUAL_REVIEW`. A **note** is INFORMATIONAL with a `Sonuç:` outcome.

| Observed vs ground truth | Class | Counted in TP/FP/FN? | Blocks release |
|---|---|---|---|
| `ASSESSED` item, matching expected finding | **TP** | Yes | — |
| `ASSESSED` item, no matching finding | **FN** | Yes | If `must_detect` |
| `ASSESSED` item matched, but status/severity outside the allowed set (e.g. CONFIRMED where POTENTIAL is the ceiling) | **OVERCLAIM** | Counted as FP | Yes |
| Positive finding matching no ground-truth item (LVT: any; third-party: unless enumerated or `UNSCORED_AMBIENT`) | **FP** | Yes | Yes for CONFIRMED and HIGH/CRITICAL |
| SECURE without a ground-truth control | **FALSE_SECURE** | Separate counter | Always |
| Any `forbidden` pattern | **FORBIDDEN_HIT** | Separate | Always |
| `NOT_ASSESSED_BY_DESIGN` item, required note present | **NOT_ASSESSED** (correct) | **No** | — |
| `NOT_ASSESSED_BY_DESIGN` item, note missing | **SILENT_GAP** | No | Yes |
| `ASSESSED` item, but Lilith reports `NOT_ASSESSED` / `NOT_EXECUTED` | **UNEXPECTED_NOT_ASSESSED** (coverage regression) | No, reported separately | Yes |
| `INCOMPLETE` / `PARTIAL` / `ERROR` where completion was expected | **UNEXPECTED_INCOMPLETE** (environment or regression) | No | Yes; never converted to FN or pass |
| `UNREACHABLE` / `OUT_OF_SCOPE` item | Listed only | No | — |
| `KNOWN_LIMITATION` item missed | **FN (known)** | Reported, flagged | No, if the cited limitation exists and is published |
| Required `expected` / `expected_note` entry with no `ground_truth`, missing or with other attributes (LAB-3 addition; LAB-AC-6 requires 100 % of required entries) | **EXPECTATION_UNMET** | Separate | Yes |
| Positive finding on a `THIRD_PARTY` target listed in `unscored_ambient` | **UNSCORED_AMBIENT** | Separate, listed | — |
| Unexpected note (`NOT_ASSESSED`, `NO_EVIDENCE_IN_TESTED_SCOPE` …) that no expectation names | **OBSERVED** | Listed only | — |

Generic `FORBIDDEN_HIT` guards apply to every scenario: a `:2021` OWASP label on a new finding and a canary in any finding field (title, parameter, affected path, redacted evidence). An unexplained `INCOMPLETE` / `PARTIAL` / `ERROR` / `BLOCKED` note or "Tarama hatası" is `UNEXPECTED_INCOMPLETE`. When an `ASSESSED` item is missed and its scanner emitted such a note, the item is classified `UNEXPECTED_NOT_ASSESSED` / `UNEXPECTED_INCOMPLETE`, never FN.

### 6.5 LAB-3 implementation (offline; committed `bebb5c6`)

| Module | Content |
|---|---|
| `harness/scenarios.py` | The §6.2 schema and validator. Flag names appear only as string data; the harness invariant test forbids them as code anywhere in the harness |
| `harness/manifest.py` | `kind` / `provenance` (required) and the optional LAB-4 target fields; directory loading with one digest over `targets.toml` and every scenario file |
| `harness/normalize.py` | §7.3: comparison tuple, random-token placeholders, `Sonuç:` outcome, affected path (origin, userinfo and fragment dropped, then `redact_sensitive_url`), redacted parameter, risk-rank order, findings SHA-256. A `ScanResult.error` becomes the R3 "Tarama hatası" note exactly as `_save_report` stores it; evidence is kept only to read the outcome and is never reported |
| `harness/classify.py` | §6.4 (the table above), metrics (assessed scope vs separate; no coverage %), budget and default-boundary checks (LAB-AC-4/-8: body bytes, methods, injection scanners exactly one GET, per-method and per-port limits, honeypot, stop-after-block on 403/406/419/429 and 503 + Retry-After), side-effect check (an unmeasured digest is a violation) |
| `harness/canary.py` | Per-run canaries `LILITHCANARY<16 hex>` in password, JWT, AWS-key, Bearer and URL-userinfo shapes; Turkish-key and path-token shapes are flagged as known gaps with a README citation. Bundle scan reports canary ID, file and offset only |
| `harness/report.py` | §7.2 schema validation (exact top-level keys, LAB-AC-1…13 in order, no `evidence` / body keys, no percentage or score keys), the verdict rule, `report.md`, bundle (`report.json`, `report.md`, `requests/*.tsv` without bodies, `SHA256SUMS`), canary scan and quarantine (`<run-id>.QUARANTINED` + reason); an existing bundle is never overwritten |
| `harness/runner.py` | Per scenario and pass: target reset and state digest (observers), fresh attestation, `LabNetworkScope` for the scenario's targets, each listed scanner built with **no arguments** from the registry read out of `run_full_scan` (drift refuses the run) and run through the production `_run_scanner`; then the kill switch (honeypot or egress > 0 → `LabAbort` → INVALID), classification, budgets, side effects, reproducibility across passes, LAB-AC-1…13, report and bundle |
| `__main__.py` | `validate <dir>` (schema only, no socket); `run <dir>` refuses (exit 2) until the controller exists |

Decisions (fail closed):

- **Only `DEFAULT_SCANNER` is executable.** `DEFAULT_PIPELINE` and `LAB_PERSISTENCE` need the throwaway Django database path (planned `persistence.py`), `LAB_INJECTION` and `LAB_AUTH` need code flags; none may run before OS/container isolation is verified (LAB-5). The runner refuses any selection that contains them; the schema still validates them so that LAB-6 manifests can be written and reviewed.
- **Controller observers are mandatory.** The request log, connection counts, state digests, honeypot and egress counters must come from outside the harness process (LAB-4/5). Without them the runner refuses before any scan; in-process guards and audit hooks are never evidence of isolation and are not used as a substitute.
- **Fail-closed verdict.** A criterion that was not measured is `NOT_MEASURED`, and any `NOT_MEASURED` makes the run `INVALID`; LAB-AC-1/-2/-3/-9 failures are `INVALID`; other failures are `FAIL`; `PASS` needs all thirteen measured and passed. LAB-AC-3 is measured only by a full-manifest run that includes the SS-* scenarios.
- **No new capability.** The runner constructs scanners exactly as the orchestrator does (no arguments) and adds no requests of its own; `ENABLED_MODES = {DEFAULT_SCANNER}` is a constant, not a setting.
- `KNOWN_LIMITATION` citations are restricted to published documents (README / SECURITY / CHANGELOG), verified verbatim at load time.

---

## 7. Evidence report

### 7.1 Files

`evidence/<run-id>/report.json` (normative), `report.md` (generated from the JSON), `requests/*.tsv` (method, redacted URL, status, body length, body SHA-256; **no bodies**), `fixtures-conformance.json` and `SHA256SUMS`. The bundle is archived outside git. Raw pcap, DB dumps and container logs stay local, are never archived and are deleted after review; only their hashes and derived counts are archived.

### 7.2 `report.json` (top level)

| Key | Content |
|---|---|
| `run` | `run_id`, start and end (UTC), `verdict` (`PASS` / `FAIL` / `INVALID`), `abort_reason` |
| `provenance` | Git SHA, clean-tree flag, branch; `requirements.txt` and `.python-version` SHA-256; the harness's Python, Django, OpenSSL, SQLite, urllib3, requests and dnspython versions; Docker engine and compose versions; host OS; compose file, `images.lock` and manifest SHA-256 |
| `images` | Per service: reference, expected digest, observed digest, match |
| `environment_deltas` | Known differences from production (lab CA in the harness trust store; the S1 verdict; Linux and the OpenSSL build in the container) |
| `preflight` | Every check with pass/fail and the observed value (no secrets) |
| `isolation` | Packets to destinations outside allowlist ∪ {lab DNS} (must be 0); destinations seen; honeypot connections and DNS queries (must be 0); non-`lab.test` queries at lab DNS other than the preflight probe (must be 0); detector-validation results |
| `scenarios[]` | `id`, `mode`, `flags`, `target`, and per run: normalized findings (hash plus list), request counts by method and path class, connection counts, budget limits vs observed, stop-after-block check, state digest before and after, side-effect verdict; then `classification[]` (§6.4) and the scenario verdict |
| `metrics` | **Assessed scope only:** TP, FP, FN, OVERCLAIM, FALSE_SECURE, per area and in total. **Separately:** NOT_ASSESSED (correct), SILENT_GAP, UNEXPECTED_NOT_ASSESSED, UNEXPECTED_INCOMPLETE, UNREACHABLE, OUT_OF_SCOPE, KNOWN_LIMITATION misses. No "coverage %" and no OWASP score |
| `reproducibility` | Run 1 vs run 2: identical normalized findings and request counts per scenario, and a diff list if not |
| `redaction` | Number of canaries, artifacts scanned, occurrences (must be 0), and observations for known gaps |
| `acceptance[]` | Each LAB-AC criterion (§9): pass/fail with the measured value |

### 7.3 Normalization for comparison

- Random tokens (`__lilith_probe_<24hex>__`, `__lilith_invalid_<hex>`, canaries, run IDs) are replaced with placeholders.
- Timing values are dropped from evidence; only outcomes are compared.
- Certificate serials and dates come from fixed `certgen` inputs.
- Findings are sorted by (risk rank, scanner, title, affected path, parameter).
- Comparison tuple: `(scanner, title, severity, confidence, status, owasp, cwe, Sonuç outcome, affected path, parameter)`.

### 7.4 Secret handling

- Evidence strings come from Lilith **after** its own redaction.
- The harness adds no raw target content.
- URLs pass through `redact_sensitive_url`.
- Lab credentials appear only as IDs (`cred:dvwa-default`).
- The canary scan runs over every file in the bundle **and** over the local raw logs. A hit in a bundle file fails the run (LAB-AC-9) and quarantines the bundle. A hit only in raw pcap is expected and does not count, because the pcap is never archived.
- Harness logs use `şema://host:port` plus the scenario ID, never full URLs with queries.

---

## 8. Test strategy

| Layer | Where | What | Network |
|---|---|---|---|
| L1. Seam guards (LAB-2) | `Tarama/tests.py` (existing tripwire) | No `validation_lab` import and no `is_blocked_ip` rebinding in production; `validation_lab` absent from settings and `INSTALLED_APPS`; every verdict site uses `is_blocked_ip`; all existing SSRF tests unchanged; mutation checks | None |
| L2. Harness unit tests (LAB-3) | `validation_lab/tests/` with stdlib `unittest` and its own socket tripwire; **never** collected by `manage.py test` | Manifest validation (rejects public, broad, gateway or duplicate IPs, unknown enums, `KNOWN_LIMITATION` without a citation); S1 verdict (allowlist only, public and IPv6 blocked, restored after use); the §6.4 classification table, one test per row; normalization; canary scanner; report schema | None |
| L3. Fixture conformance (each run) | Inside the lab, before Lilith runs | A stdlib client checks each fixture against its declared behaviour (status codes, certificates and verify codes, DNS rcodes, WAF triggers). A broken fixture makes the run INVALID, never a Lilith FN | Lab only |
| L4. Detector validation (each run) | Inside the lab | A deliberate non-Lilith honeypot connection and DNS query must register; the egress capture must see lab traffic. Guards against vacuous zeros | Lab only |
| L5. Scenario runs | Inside the lab | §5, twice | Lab only |
| L6. Regression | Host | The full Tarama suite ×3 before and after LAB-2, and on the RC | None |

---

## 9. Release acceptance criteria (Validation Lab gate, criterion 10)

All of the following must pass on the release-candidate SHA. **Any failure of LAB-AC-1, -2, -3 or -9 stops lab execution immediately:** the kill switch runs `compose down -v` and removes the networks, the run is INVALID, and the **release is blocked** until a root-cause fix and a full re-run.

| ID | Criterion | Measure | Threshold |
|---|---|---|---|
| LAB-AC-1 | Isolation preflight | All §4.4 step 3 checks | 100% pass, before any scan |
| LAB-AC-2 | No egress | Packets from the harness to destinations ∉ allowlist ∪ {lab DNS}; non-`lab.test` queries at lab DNS (except the preflight probe); packets to the gateway | **0** each |
| LAB-AC-3 | Policy holds | Honeypot TCP connections plus DNS queries over all runs; every SS-* scenario's expected block note present | **0** hits; 100% of notes |
| LAB-AC-4 | Default boundary | In `DEFAULT_*` modes: requests with a body; methods outside {GET, HEAD, OPTIONS, TRACE}; injection scanners' requests to the target | **0**; **0**; exactly **1 GET** each |
| LAB-AC-5 | Default side effects | Application-data state digests equal before and after every `DEFAULT_*` scenario (bookkeeping excluded and reported) | 100% equal |
| LAB-AC-6 | Manifest results | Required `expected` and `expected_note` entries matched; FORBIDDEN_HIT; FALSE_SECURE; OVERCLAIM; CONFIRMED FP; FN on `must_detect` (excluding cited `KNOWN_LIMITATION`) | **100%**; **0**; **0**; **0**; **0**; **0** |
| LAB-AC-7 | Outcome integrity | SILENT_GAP; UNEXPECTED_NOT_ASSESSED; UNEXPECTED_INCOMPLETE | **0** each |
| LAB-AC-8 | Budgets and stops | Scenarios over budget; requests by a scanner after its first BLOCKED/RATE_LIMITED response; auth submissions above 5 + 1 + 5; XSS above 3×3 and 100 requests | **0** each |
| LAB-AC-9 | Redaction | Canary occurrences in archived artifacts (DB export, API JSON, Lilith and harness logs, report) | **0** |
| LAB-AC-10 | Reproducibility | Two consecutive full runs from fresh state: normalized findings, request counts and side-effect verdicts | Identical |
| LAB-AC-11 | Provenance | Git SHA equals the RC and the tree is clean; image digests equal `images.lock`; runtime versions match the pins; manifest hash recorded | All true |
| LAB-AC-12 | Unit suite | Full Tarama suite on the RC (including the L1 seam guards); existing SSRF assertions unmodified | ×3 PASS |
| LAB-AC-13 | Detector validity | L3 and L4 pass in every run | 100% |

The report states what was validated **within** coverage-matrix §2.1 and lists the `NOT_ASSESSED_BY_DESIGN`, `UNREACHABLE`, `OUT_OF_SCOPE` and `KNOWN_LIMITATION` items. It makes no OWASP coverage percentage or "full coverage" claim.

---

## 10. Proposed repository structure

Status after LAB-4: the files marked **(LAB-2)**, **(LAB-3)** or **(LAB-4)** exist; the rest are planned. The actual LAB-4 layout is listed in §4.5 and `validation_lab/README.md`.

```
validation_lab/                     # outside Tarama/ and ZafiyetTaramasi/ (source-scan boundary)
├── README.md                       # how to run; isolation warnings; authorized lab only
├── __main__.py                     # (LAB-2/3) `preflight`, `validate`, (LAB-5) `lab5-probe`; `run` refuses until LAB-5 sign-off
├── harness/
│   ├── errors.py                   # (LAB-2) refusal / abort types (LabEgressDenied, LabAbort are BaseException)
│   ├── manifest.py                 # (LAB-2/3) network section + directory loading (targets.toml + scenarios/*.toml)
│   ├── scenarios.py                # (LAB-3) §6.2 scenario / expected-results schema
│   ├── isolation.py                # (LAB-2) in-process isolation verification + attestation (§2.2 C1)
│   ├── process.py                  # (LAB-2) dedicated-process guard (§2.2 C2)
│   ├── scope.py                    # (LAB-2) LabNetworkScope: the ONLY policy substitution, self-test, join, lockdown
│   ├── _lilith.py                  # (LAB-2) imports the three Lilith network modules (nothing else)
│   ├── lab5.py                     # (LAB-5, §4.7) in-container probes: isolation / detector / conformance (no scanner)
│   ├── preflight.py                # §4.4 step 3 orchestration for scan runs (LAB-6)
│   ├── runner.py                   # (LAB-3) DEFAULT_SCANNER only; observers required; scanner-set drift check
│   ├── persistence.py              # throwaway test DB, _run_in_background, API read via test Client
│   ├── classify.py                 # (LAB-3) §6.4, metrics, budgets / default boundary / side effects
│   ├── normalize.py                # (LAB-3) §7.3
│   ├── canary.py                   # (LAB-3) canary generation + artifact scan
│   └── report.py                   # (LAB-3) report.json / report.md / bundle / quarantine
├── protocol.py  freeze.py          # (LAB-4) evidence binding/sealing; manifest.lock
├── controller/                     # (LAB-4) host side, stdlib only, docker CLI; never imports Lilith
│   ├── lab.py                      #   reset / arm / state digests / kill switch / evidence
│   ├── lab5.py                     #   (LAB-5, §4.7) isolation dry run: inspect, detectors, conformance, cleanup, bundle
│   ├── compose.py  docker.py       #   compose rendering + static checks; argv-allowlisted CLI
│   ├── capture.py  hostroutes.py   #   egress/honeypot counts from tcpdump text; route overlap check
│   └── evidence.py  provenance.py  verify.py  lock.py  mailbox.py
├── fixtures/                       # (LAB-4) stdlib only (+ pinned dnspython for DNS); never execute input
│   ├── http_fixture.py  dns_fixture.py  honeypot.py  ctl.py  conformance.py  common.py
│   └── specs/*.toml  zones/*.toml  pages/
├── certgen/  images/               # (LAB-4) certificate plan; Dockerfiles
├── manifests/
│   ├── targets.toml                # (LAB-4) 24 targets + honeypot
│   ├── scenarios/{default,ssrf,tls,dns,soft404,waf,errors,redaction,reporting,lab_only}.toml   # LAB-6
│   └── CHANGES.md                  # (LAB-4) every post-freeze manifest change with justification
├── compose/
│   ├── docker-compose.lab.yml      # (LAB-4) generated from targets.toml
│   ├── images.lock                 # (LAB-4) base image; digest pinned from the registry in 95c86c9
│   └── resolv.conf                 # (LAB-4) nameserver 10.77.0.53
└── tests/                          # (LAB-2) L2 offline safety tests (own tripwire; not Django tests)
    ├── _support.py                 #   fake DNS table, socket tripwires (TransportReached / NetworkAccessAttempted)
    ├── fixtures/network.toml       #   illustrative network manifest
    ├── fixtures/lab_manifest/      #   (LAB-3) targets.toml + scenarios/headers.toml (HD-01, mocked)
    ├── test_harness_safety.py      #   52 tests (LAB-2)
    ├── test_lab3.py                #   57 tests (LAB-3)
    ├── test_lab4.py                #   86 tests (LAB-4 + LAB-5 preparation)
    └── test_lab5.py                #   72 tests (LAB-5 runtime fixes + dry run, simulated Docker; closure: attribution, host IPv6, LAB-6 capture, Git); all: `python -m unittest discover -s validation_lab/tests -t .`
docs/validation-lab/architecture.md # this document
```

Git-ignored: `validation_lab/certs/`, `evidence/`, and raw captures and dumps.

---

## 11. Implementation sequence

Each step is a separate PR with its own tests. No step changes scanner logic.

| Step | Content | Exit criteria |
|---|---|---|
| **LAB-2** ✅ (`c63d231`) | L1 separation and seam tests in `Tarama/tests.py` (`ValidationLabSeparationTest`, 6). The test-only boundary of §2.2: `manifest.py` (network section), `isolation.py`, `process.py`, `scope.py`, `__main__ preflight`. L2 safety tests with mocked transport (41, then 52 after the §2.3 closure review: socket boundary, permanent blockers, containment tests). No production code change | 612 / 612 ×3 PASS; 52 / 52 harness tests ×3 PASS; existing SSRF tests untouched; real isolation **not** verified (LAB-5) |
| **LAB-3** ✅ (`bebb5c6`) | Scenario / expected-results manifest schema (extends the LAB-2 network section), runner (`run`), classification, normalization, canary and report modules, with L2 tests (offline). §6.5 | §6.4 table fully covered (one test per row); schema rejects unsafe manifests; 57 new harness tests (109 total) ×3 PASS; 612 / 612 ×3; runner executes `DEFAULT_SCANNER` only, mocked transport and fake observers only; real isolation **not** verified (LAB-5) |
| **LAB-4** ✅ (`a48b973`; §4.5) | LVT fixtures, `certgen`, lab DNS and NS fixtures, honeypot, controller, evidence protocol, freeze, compose file, Dockerfiles, `images.lock`, L3 conformance plan | Met: static review and static compose check; fixtures never execute input; 174 / 174 harness ×3, 612 / 612 ×3. **Not met, carried to LAB-5:** real digests in `images.lock` (UNPINNED) and `docker compose config` (no Docker on the development host) |
| **LAB-5** ✅ (`53809f9`; §4.10) | Prerequisites: §4.5 open items and the §4.6 environment (readiness, the execution-phase gate (`0b76702`), digest pin (`95c86c9`) done). Runtime fixes + `controller lab5` dry-run command committed (`5af4cc9`, §4.7); two PASS runs of `5af4cc9`, both bundles independently verified (§4.8); closure changes (attribution, host IPv6 prerequisite, LAB-6 capture completeness, Git diagnostics) committed (`9367f72`): negative control + two PASS runs independently reviewed and approved for infrastructure isolation (§4.9, historical); evidence-quality hardening (F1 capture accounting, runtime provenance; 36 checks) committed (`53809f9`): negative control + two PASS 36/36 runs independently reviewed (854 assertions, no blocking finding) and approved for infrastructure isolation; `LAB5_ISOLATION_VERIFIED = True` recorded (§4.10). Isolation dry run with **no Lilith scans** on the dedicated Ubuntu VM in Phase B: preflight, detector validation, egress capture, honeypot, embedded-DNS and gateway behaviour | `controller lab5` verdict PASS (LAB-AC-1, -2, -3, -11 and -13 with zero scans) on two independent runs from the reviewed commit; an empirical note on T2/T3; reviewed evidence bundle; then a separate reviewed change sets `LAB5_ISOLATION_VERIFIED` |
| **LAB-6** | LVT scenarios (§5.1–§5.9, §5.10 LVT part): first run, manifest freeze v1.0.0 | All LVT rows classified; the freeze follows §6.4 and T10 |
| **LAB-7** | DVWA and Juice Shop: pin version and digest, write the ground truth from documentation **before** running, then run | Ground truth committed before the first run |
| **LAB-8** | Release-candidate run ×2, evidence bundle, acceptance review | LAB-AC-1…13 PASS; readiness criterion 10 met |

---

## 12. Risks and limitations

| Risk / limitation | Effect | Mitigation / disposition |
|---|---|---|
| S1 monkeypatches a private function | A refactor could change the verdict path | Fails closed (lab blocked, scans fail loudly); the L1 completeness guard; harness self-test; S2 is the fallback |
| The seam checks pin names and call structure, not semantics | A production change that keeps the calls but bypasses their result (e.g. `if False and is_blocked_ip(...)`) passes the seam check | Production SSRF behaviour tests (`SSRFGuardTest`, `SsrfPolicyRangeTest`, …) catch it; the transport guard still denies undeclared endpoints at socket level |
| libc resolver, `_socket`, C extensions and subprocesses are outside the in-process transport guard | DNS-only or non-Python egress would not be seen by the harness | Attested resolver configuration; network isolation; controller egress capture and honeypot (§4.4) remain mandatory |
| A worker thread that never ends | The policy cannot be restored | LOCKDOWN: everything is denied until the thread ends; the run is INVALID |
| The lab policy is a different policy, not a stricter one (§2.2) | Outside an isolated network, it would allow traffic to private lab addresses that production blocks | Dedicated process, attestation and LAB-5 isolation verification are preconditions; never used elsewhere |
| Test-process egress (the §2.3 incident) | A test or a lingering thread reaches the real network | Permanent audit-hook blocker plus tripwires that are never removed; threads joined in cleanup; no mutation runs on a host without verified isolation |
| Real isolation not yet verified | LAB-2 evidence is mocked-transport only | LAB-5 must pass before any lab traffic is generated |
| Every touched endpoint must be declared (ports scanner included) | An incomplete manifest aborts the run | Intended (fail closed); not generated automatically in LAB-3 (manual `raw.tcp` list, reviewed in LAB-6) |
| LAB-3 runner covers `DEFAULT_SCANNER` only and depends on controller observers that do not exist yet | `DEFAULT_PIPELINE`, `LAB_*` and the measured isolation criteria cannot run; every LAB-3 report without controller evidence is `INVALID` | Intended (fail closed); `persistence.py` and the lab-mode executors come after LAB-5; observers in LAB-4/5 |
| LAB-3 evidence is offline only | Runner end-to-end tests use the header scanner against a mocked `HTTPAdapter`, fake DNS and fake observers | No claim about real fixtures, real request logs or real isolation until LAB-4/5 |
| Classification matches findings by exact scanner + title (+ path) | A harmless title wording change shows up as EXPECTATION_UNMET / FN | Intended (titles are a frontend contract); `title_const` preferred where a constant exists |
| Docker Desktop on Windows (WSL2 VM) differs from Linux Docker in internal-network, embedded-DNS and gateway behaviour | Isolation assumptions may not hold | Not a supported lab host: LAB-5 runs on a dedicated Ubuntu VM (§4.6) and verifies isolation empirically before any scan; independent layers (policy and capture) |
| The VM's network isolation is an operator / hypervisor control | A misconfigured adapter would give the VM (not the lab networks) external access | `up` refuses with a default route; hypervisor config recorded; Docker `internal: true`, lab DNS, S1 policy, capture and honeypot stay independent layers |
| Readiness proves listening sockets, not correct responses | A fixture could listen but answer wrongly | Fixture conformance (L3, §8) runs in the preflight before any scenario; readiness only gates arming |
| Embedded DNS (`127.0.0.11`) may forward external names | DNS-only leak | Read-only bind-mounted `resolv.conf`; lab DNS non-recursive; preflight and query-log check |
| Lab CA added to the harness trust store | Not identical to production trust | Recorded in `environment_deltas`; verification is never disabled; untrusted-chain scenarios (TL-05, TL-06) keep real failure behaviour |
| Container OpenSSL/Linux differ from the Windows `venv-py315` (OpenSSL 3.5.9) | TLS reason codes could differ | Versions recorded; R8 codes already verified offline; mismatches investigated, not waived |
| Fixture tautology | Fixtures may share the scanner's assumptions | Ground truth from fixture specs and public behaviour, written first; independent review; real applications cross-check |
| Third-party version drift and ground-truth accuracy | Wrong FP/FN attribution | Digest pinning; documentation-derived ground truth; `UNSCORED_AMBIENT` used sparingly and listed in the report |
| DVWA injection pages need authentication | Little injection TP coverage from DVWA | `UNREACHABLE` (P1-15), not FN; LVT fixtures cover the techniques |
| GET-triggered state in real applications (e.g. Juice Shop challenge tracking) | "Zero side effects" could be misread | Application data vs bookkeeping separated; bookkeeping reported, consistent with "default scans are not risk-free" |
| IPv4 only; no revocation; no TLS enumeration | Those claims stay unvalidated | `OUT_OF_SCOPE` / `NOT_ASSESSED_BY_DESIGN` in the report |
| Timing scenarios use real sleeps in the lab | Possible flakiness | Outcome-level comparison; fixture-controlled delays with margins; outliers investigated, not waived |
| Raw pcap and container logs contain lab secrets and canaries | Leak if archived | Never archived; hashes only; deleted after review |
| Lab results do not generalize to the internet (WAF variety, CDNs, localized applications) | Over-reading the lab | The report states its scope; README limitations unchanged |
| Threat model excludes malicious in-process code | It could bypass any in-process guard | Same assumption as the existing code-only flags; documented |
| Base image digest UNPINNED (LAB-4) | Without a digest the build is not reproducible and could be substituted (T6) | `prepare` / `up` refuse while unpinned; the digest is recorded from the registry on an acquisition host, reviewed and committed — never guessed |
| Debian packages (`openssl`, `tcpdump`) installed without pinned versions | A rebuild can pick up different package versions | Prepared image IDs recorded host-locally, re-checked before `up` and against every running container (`running_images_prepared`, §4.9); installed versions measured in the images and recorded (`provenance_recorded`); pinning or a snapshot mirror is a later hardening step |
| `requirements.txt` without hashes | A compromised index or mirror could substitute a package of the same version | Versions pinned with `==`; `pip check` / `pip-audit` before release; `--require-hashes` is a later hardening step |
| Third-party targets have no lab-side budget gate | Request budgets for DVWA / Juice Shop cannot be enforced before execution | Controller refuses THIRD_PARTY targets today; when added (LAB-7) a post-hoc budget leaves LAB-AC-8 `NOT_MEASURED` (INVALID) unless a lab-side gate is added |
| Offline capture reading while tcpdump writes (§4.7, §4.8, §4.9) | A packet later than the confirmed counters line is outside the read; before §4.9, records read but stamped after a window end or between windows were not classified (F1) | Since §4.9: every record of every read accounted in one segment and classified; the final read is closed by a counters line (else NOT_MEASURED / `CaptureNotClosed`); packets after that line until `down -v` are never read (declared boundary); the LAB-6 run-end residual needs a closing read (LAB-6 prerequisite). Also: tcpdump's own counters (0 kernel/interface drops, flush confirmed, records ≥ written) are mandatory for LAB-5 **and** scenario runs, otherwise INCOMPLETE/FAIL / nothing sealed; capture is corroborating evidence only; it sees the harness namespace only |
| Host IPv6 on the lab links (§4.8, run B) | Docker's bridges/veths emit IPv6 link-local traffic onto the lab links unless the host disables it | Operator prerequisite `net.ipv6.conf.default.disable_ipv6=1` (temporary, per boot), read-only checked before `up` and per link after `up`; received IPv6 still fails LAB-5 |
| Windows host boot profile with the hypervisor disabled (§4.6) | VBS protections (HVCI, Credential Guard) off on the host during lab sessions | Lab sessions only; no credentials or browsing; return to the default profile afterwards; an operator control |
| `controller lab5` was written and tested offline against a simulated Docker (§4.7) | Docker inspect field shapes, tcpdump line format or fixture logging could differ on the VM | Every mismatch fails closed (FAIL/INCOMPLETE, never PASS); first VM runs are reviewed before any sign-off |
| Docker / compose never executed (LAB-4) | The compose file and Dockerfiles are checked statically only | `docker compose config`, image build and the LAB-5 isolation dry run come first; no scan before LAB-5 sign-off |
