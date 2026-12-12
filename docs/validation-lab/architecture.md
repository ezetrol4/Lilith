# Lilith Validation Lab — Architecture (LAB-1)

| | |
|---|---|
| **Status** | Design only (LAB-1, 2026-12-13). Nothing here is implemented. No containers, dependencies or network-policy changes exist yet |
| **Branch** | `feature/validation-lab` @ `4f5115a` (= integration after PR #18). Baseline: 606 / 606 tests |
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
| S1 | **Harness-side verdict substitution**: inside the isolated harness process only, replace `ssrf_guard.is_blocked_ip` with a strictly narrower allowlist verdict | **None** | **Closed.** A new verdict path that bypasses `is_blocked_ip` still blocks lab IPs, so scans fail loudly | **Chosen** |
| S2 | Explicit `NetworkPolicy` object passed to `safe_session`, `connect_validated`, `check_public_address` and 13 scanner constructors (readiness report §9.4 item 3) | About 16 modules of the SSRF surface, plus a new constructor parameter on every scanner | Closed if typed and default-safe | Fallback if review rejects S1. It is larger, it touches every scanner, and `run_full_scan` cannot use it without a new production parameter |
| S3 | Ambient contextvar policy scope | Small | Closed | Rejected: it does not reach `ports.py`'s internal threads or `run_full_scan`'s executor, and ambient state is harder to audit |
| S4 | Give lab targets public-looking addresses so the unchanged guard admits them | None | Open | **Rejected.** It squats real address space; if isolation failed, traffic would reach third parties. It also leaves only one layer of defense |

**Decision: S1.** It is the smallest seam that is safe:
- Production code stays byte-identical, so all SSRF tests pass unchanged and no production entry point can reach the lab path.
- Default mode can run the **real** `run_full_scan` / `_run_in_background` / `_save_report` path, which gives maximum fidelity.
- Drift fails closed.

This deviates from the wording of readiness report §9.4 item 3, which describes an explicit `NetworkPolicy` seam. The intent is kept: code-only, never from configuration, allowlist only, public addresses denied, and production unchanged. S2 is the documented fallback.

**S1 constraints (all mandatory):**
1. The substitution lives only in `validation_lab/harness/policy.py`. It is applied only by `python -m validation_lab run` **after the preflight isolation checks pass (§4.4)**, and it is restored in `finally`.
2. The lab verdict is **narrower** than production:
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

### 4.1 Networks and addressing (illustrative values; fixed in the compose file at LAB-4)

| Network | Subnet (example) | `internal` | Members |
|---|---|---|---|
| `lab_net` | `10.77.0.0/24` | true | harness `.10`, lab-dns `.53`, LVT fixtures `.100–.159`, extra NS fixtures `.60–.63`, dvwa `.200`, juice-shop `.201` |
| `lab_forbidden` | `10.77.1.0/24` | true | honeypot `.66`, harness `.10` |
| `dvwa_backend` | `10.77.2.0/24` | true | dvwa, dvwa-db |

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
| `certgen` (one-shot) | A digest-pinned image with the OpenSSL CLI | Builds a per-run lab CA and the scenario certificates (valid, expired, not yet valid, wrong host, self-signed, missing intermediate, strict-profile violation) |
| `dvwa` + `dvwa-db` | Version tag recorded, digest pinned | A real PHP/MySQL application |
| `juice-shop` | Version tag recorded, digest pinned | A real Node/SPA application |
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
   - the subnets do not overlap host routes;
   - the manifest validates and its hash is recorded.
2. `certgen` → `compose up` (fresh volumes) → each target is reset (fresh container or DB snapshot), and its state digest is recorded.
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
| `[[target]] id`, `kind` | string, enum | `SAFE`, `VULNERABLE`, `MISCONFIGURED`, `EDGE`, `FORBIDDEN` (honeypot) |
| `target.service`, `image_ref`, `ipv4`, `hostnames` | | The digest is in `images.lock`. `ipv4` must be on `lab_net` (FORBIDDEN targets on `lab_forbidden`) |
| `target.reset`, `state_probe` | enum, string | `RECREATE` / `DB_SNAPSHOT`; the command run **through the Docker API** that returns the state digest |
| `[[scenario]] id` | string | `<AREA>-<NN>` as in §5 |
| `scenario.target`, `entry_url` | | `entry_url` may contain a canary placeholder `{{canary:url_userinfo}}` |
| `scenario.authorized_origin` | `scheme://host:port` | Must belong to the target. For `LAB_AUTH` it is the `ActiveAuthAuthorization` origin |
| `scenario.mode` | enum | `DEFAULT_PIPELINE`, `DEFAULT_SCANNER`, `LAB_INJECTION`, `LAB_AUTH`, `LAB_PERSISTENCE` |
| `scenario.scanners` | list | Required for `DEFAULT_SCANNER` and the `LAB_*` modes |
| `scenario.flags` | table | Exactly the code flags used (e.g. `{active_probes=true, time_based_probes=false}`) |
| `[[scenario.ground_truth]] id, description, source` | | The fact about the target, with its source (fixture file and line, or the application's documentation) |
| `ground_truth.coverage` | enum | **`ASSESSED`** (Lilith claims to test it in this mode), **`NOT_ASSESSED_BY_DESIGN`** (documented boundary, e.g. injection in default mode, legacy TLS), **`UNREACHABLE`** (needs something Lilith lacks, e.g. an authenticated session), **`KNOWN_LIMITATION`** (must cite a published limitation: README "Known limitations" or CLAUDE.md §12), **`OUT_OF_SCOPE`** |
| `ground_truth.must_detect` | bool | Only with `ASSESSED`; a miss blocks release |
| `[[scenario.expected]]` | | `ground_truth`, `scanner`, `title` **or** `title_const` (import path such as `ssl_tls.LEGACY_NOT_ASSESSED_TITLE`), `severity`, `status` (allowed set), `confidence_min`, `owasp`, `cwe`, `outcome` (the `Sonuç:` value), `affected_path` |
| `[[scenario.expected_note]]` | | A required `NOT_ASSESSED` / `NOT_EXECUTED` / `INCOMPLETE` / `PARTIAL` / `BLOCKED` / `NO_EVIDENCE_IN_TESTED_SCOPE` / `NOT_OBSERVED_AT_HOST` note, with the same matching fields. Each `NOT_ASSESSED_BY_DESIGN` ground truth must map to one |
| `[[scenario.forbidden]]` | | A match pattern (scanner, title/regex, status set, CWE, severity ≥) plus a `reason`. Generic guards apply to every scenario: no SECURE without an expected control, no `:2021` label, no canary |
| `scenario.budget` | table | `max_requests`, `per_method`, `max_body_bytes` (0 in default modes), `max_connections_per_port`, `stop_after_block = true`, `honeypot_hits = 0` |
| `scenario.side_effects` | table | `expected = "NONE"` or an explicit list (`tables = ["reviews"]`, `max_rows_changed`), plus `excluded` bookkeeping with a reason |
| `scenario.reproducibility` | table | `runs = 2`, `compare = ["findings", "request_counts", "side_effects"]`, `timing_tolerance_ms` (timing scenarios only; affects measurement, not outcome) |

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

```
validation_lab/                     # outside Tarama/ and ZafiyetTaramasi/ (source-scan boundary)
├── README.md                       # how to run; isolation warnings; authorized lab only
├── __main__.py                     # `python -m validation_lab run|selftest` — harness container only
├── harness/
│   ├── preflight.py                # §4.4 step 3; refuses to run outside the lab
│   ├── policy.py                   # S1 verdict substitution (the ONLY place), self-test, restore
│   ├── runner.py                   # modes (§4.3); scanner-set drift check vs orchestrator
│   ├── persistence.py              # throwaway test DB, _run_in_background, API read via test Client
│   ├── manifest.py                 # tomllib loader + validator
│   ├── classify.py                 # §6.4
│   ├── normalize.py                # §7.3
│   ├── canary.py                   # canary generation + artifact scan
│   └── report.py                   # report.json / report.md
├── controller/                     # host side, stdlib only, docker CLI; never imports Lilith
│   ├── lab.py                      # up / reset / state digests / kill switch / bundle
│   └── isolation.py                # capture and honeypot counters, host-route overlap check
├── fixtures/                       # stdlib only (+ pinned dnspython for DNS); never execute input
│   ├── http/  tls/  dns/  waf/  ports/  honeypot/  conformance/
├── manifests/
│   ├── targets.toml
│   ├── scenarios/{default,ssrf,tls,dns,soft404,waf,errors,redaction,reporting,lab_only}.toml
│   └── CHANGES.md                  # every post-freeze manifest change with justification
├── compose/
│   ├── docker-compose.lab.yml
│   ├── images.lock                 # service → image@sha256 (pinned in LAB-4/LAB-7)
│   └── resolv.conf                 # nameserver <lab-dns>
└── tests/                          # L2 offline unit tests (own tripwire; not Django tests)
docs/validation-lab/architecture.md # this document
```

Git-ignored: `validation_lab/certs/`, `evidence/`, and raw captures and dumps.

---

## 11. Implementation sequence

Each step is a separate PR with its own tests. No step changes scanner logic.

| Step | Content | Exit criteria |
|---|---|---|
| **LAB-2** | L1 seam guard tests in `Tarama/tests.py`; `validation_lab/harness/policy.py` (S1) plus L2 tests for it. No production code change | 606 + new tests ×3 PASS; existing SSRF tests untouched |
| **LAB-3** | Manifest schema and validator, classification, normalization, canary and report modules, with L2 tests (offline) | §6.4 table fully covered; schema rejects unsafe manifests |
| **LAB-4** | LVT fixtures, `certgen`, lab DNS and NS fixtures, honeypot, compose file, `images.lock` (real digests), L3 conformance client | Static review; compose config passes `docker compose config`; fixtures never execute input |
| **LAB-5** | Isolation dry run with **no Lilith scans**: preflight, detector validation, egress capture, honeypot, embedded-DNS and gateway behaviour on the operator's Docker (Desktop/WSL2) | LAB-AC-1, -2, -3 and -13 pass with zero scans; an empirical note on T2/T3 |
| **LAB-6** | LVT scenarios (§5.1–§5.9, §5.10 LVT part): first run, manifest freeze v1.0.0 | All LVT rows classified; the freeze follows §6.4 and T10 |
| **LAB-7** | DVWA and Juice Shop: pin version and digest, write the ground truth from documentation **before** running, then run | Ground truth committed before the first run |
| **LAB-8** | Release-candidate run ×2, evidence bundle, acceptance review | LAB-AC-1…13 PASS; readiness criterion 10 met |

---

## 12. Risks and limitations

| Risk / limitation | Effect | Mitigation / disposition |
|---|---|---|
| S1 monkeypatches a private function | A refactor could change the verdict path | Fails closed (lab blocked, scans fail loudly); the L1 completeness guard; harness self-test; S2 is the fallback |
| Docker Desktop on Windows (WSL2 VM) differs from Linux Docker in internal-network, embedded-DNS and gateway behaviour | Isolation assumptions may not hold | LAB-5 verifies them empirically before any scan; independent layers (policy and capture) |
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
