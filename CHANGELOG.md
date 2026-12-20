# Changelog

All notable changes to Lilith are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [1.1.0] — Unreleased (release candidate)

**Not released yet.** The 1.1.0 release still has open gates. The **Validation Lab** is mandatory
and not complete. Its infrastructure is built and its network isolation is verified (LAB-1 …
LAB-5), but no scanner has been validated in the lab yet (LAB-6 … LAB-8). The `pip-audit` re-run
on the release candidate, sign-off on the `check --deploy` HTTPS warnings, the merge to `main` and
the `v1.1.0` tag are also open.
See [Remaining release gates](#remaining-release-gates).

V1.1 is an accuracy and safety release. It does not add scanner categories, payload families or
scan breadth. Several behaviours change on purpose, so a V1.1 report can differ from a V1.0 report
of the same target. Read **Changed** before you compare results.

### Added

- **Outbound SSRF enforcement on every connection (P0-1).** A single `SafeSession` / `safe_socket`
  layer validates the target, every redirect hop, every form action and every raw socket
  (ports, TLS, DNS AXFR) before it connects. DNS is pinned per connection, and all A/AAAA records
  must be public.
- **Sensitive-evidence redaction (P0-2).** Credentials, tokens, keys, cookies, connection strings
  and URL secrets are replaced with `[REDACTED]` before evidence is truncated or stored, and again
  when it is served. Stored targets and `affected_url` values are redacted URLs.
- **Soft-404 baselines for path probes (P0-3).** Path probes are compared with two random
  non-existent paths. A `200` that looks like the site's "not found" page is not reported.
- **Authentication validation model (P0-4 / P0-4.1).** Passive login checks run in every scan. The
  bounded rate-limit and default-credential tests exist but are **lab-only**: they run only with an
  `ActiveAuthAuthorization` object built in code. Login success needs a failed-login baseline and
  several independent signals. Injection scanners never send payloads to credential forms or JSON
  authentication endpoints.
- **OWASP Top 10:2025 mapping (P0-5).** New findings carry `Axx:2025` labels from a single module,
  mapped per finding. A03, A06 and A09 are never assigned without evidence. See the
  [coverage matrix](docs/roadmap/v1.1-owasp-top10-2025.md#21-summary-current-v110-release-candidate).
- **Structured outcome notes.** Every skipped or unfinished check is reported as an INFORMATIONAL
  note with a `Sonuç:` outcome: `NOT_EXECUTED`, `NOT_ASSESSED`, `INCOMPLETE`, `PARTIAL`, `BLOCKED`,
  `NEGOTIATED`, `NOT_OBSERVED_AT_HOST`, `NO_EVIDENCE_IN_TESTED_SCOPE` or `ERROR`. None of them is
  `SECURE`, and none counts as a vulnerability.
- **Secure Django defaults (R5).** `DEBUG` is off unless enabled explicitly. Only loopback `Host`
  headers are accepted, and wildcards are refused. There is no hard-coded `SECRET_KEY`, and
  forwarded headers are not trusted. System check `lilith.W001` warns when a published placeholder
  key is configured.
- **Target-scope helper (N4).** `origin_base()` keeps the scheme, the bracketed IPv6 host and the
  explicit port. CMS path probes do not follow redirects that leave the target origin.
- **Version metadata (R10).** `Tarama/version.py` holds the single version constant shown on the
  dashboard.
- **Documentation (R10 / N11).** This changelog, an updated README and SECURITY.md, and a
  corrected OWASP Top 10:2025 coverage matrix.
- **Tests:** 185 (V1.0.0) → **612**. The suite is network-isolated and deterministic.

### Changed

- **Default scans send no active injection payloads (R1 / R2).** SQL, XSS, OS command and NoSQL
  scanners request only the target page in a default scan. Forms (GET forms included), URL
  parameters, JSON bodies and request headers are reported as not assessed. Passive discovery and
  static DOM-XSS analysis still run. Active probing exists only behind code-only flags for the
  future Validation Lab; no API field, setting or environment variable can enable it.
- **Blind time-based SQL and command probes are off** in default scans (`NOT_EXECUTED`). When they
  are enabled in code, a timeout or network failure is never treated as a delay.
- **OWASP labels moved from 2021 to 2025** (P0-5). Historical findings keep their 2021 labels;
  the year in the label tells them apart.
- **Scanner errors are not vulnerabilities (R3).** Every scanner error is stored as
  `INFO` / `INFORMATIONAL` "Tarama hatası" with a fixed, sanitized message. V1.0 stored it as MEDIUM.
- **TLS results (R8).** The negotiated protocol and cipher are INFORMATIONAL (`NEGOTIATED`), never
  `SECURE`. Every scan adds a note that acceptance of legacy protocols and weak ciphers was **not
  assessed**. Certificate errors are classified by OpenSSL verify code: expired, hostname, revoked
  or self-signed → HIGH/CONFIRMED; unknown issuer → MEDIUM/POTENTIAL; strict X.509 profile
  violations → LOW/CONFIRMED.
- **XSS outcome (R7).** The XSS scanner never states "no XSS". It reports positive findings,
  "no evidence in the tested scope", "incomplete" or "not executed".
- **Error-page check (N9).** It never reports `SECURE`. Full scope with no disclosure is
  `NO_EVIDENCE_IN_TESTED_SCOPE`; partial scope is `PARTIAL`; no response is `INCOMPLETE`.
- **SPF/DMARC (N10).** A record that is absent at the exact host is now INFORMATIONAL
  (`NOT_OBSERVED_AT_HOST`, no OWASP label). V1.0 reported it as MEDIUM/CONFIRMED. Resolver failures
  are `NOT_ASSESSED`, and IP-address targets skip domain-based checks.
- **DNS zone transfer (N3).** `SECURE` is reported only for an explicit REFUSED answer, scoped to
  that one nameserver. NOTAUTH, other error codes, empty answers and network failures are
  `INCOMPLETE`.
- **CMS scanner port (N4).** Targets on a non-default port are probed on that port, not on 443/80.
- **Command-injection evidence (P0-6).** `CONFIRMED` requires structured command output that is
  absent from the baseline, is not a reflection of the payload, and appears again on a repeat.
  WAF or rate-limit responses stop all further command probes.
- **Injection response semantics (P0-3.1 / R9).** Responses are classified by status code, never by
  truthiness. Database errors on 4xx/5xx pages are considered; blocking and rate-limit responses
  stop that scanner and are never evidence.
- **Browser flow (P0-2).** The landing form posts the target in the request body, and the
  dashboard is opened only with `scan_id`. The legacy `/Ana/?url=` route redirects to `/index` and
  is never read.
- **Runtime (R4).** Python 3.12.2 / Django 5.0.4 (end of life) → **Python 3.15.2 / Django 6.1.3**.
  Every runtime dependency, transitive ones included, is pinned exactly, and urllib3 is pinned on
  purpose.

### Fixed

- SSRF bypasses through redirects, form actions, DNS re-resolution and raw sockets; `100.64.0.0/10`
  and IPv4-embedded IPv6 forms are blocked (P0-1).
- Target secrets (for example a `.env` file body) stored verbatim in evidence (P0-2).
- Soft-404 / SPA catch-all pages reported as CRITICAL or HIGH confirmed exposures (P0-3).
- 4xx/5xx responses treated as "no response" because of `Response` truthiness (P0-3.1, R9).
- Default-credential success decided by a keyword on any page: a CRITICAL false-positive risk
  (P0-4).
- A timeout or a slow endpoint reported as CRITICAL/CONFIRMED time-based SQL injection (R1).
- Unbounded XSS form probing that could persist payloads on the target (R2).
- Every `http://` scan carrying an extra MEDIUM "Tarama hatası" (R3).
- Resolved internal IP addresses disclosed by API error messages (R6).
- `ftp://user:pass@host` rewritten to `https://ftp://…` and its password stored in the scan
  history (R6).
- Contradictory "XSS zafiyeti bulunamadı" next to real XSS findings (R7).
- TLS protocol and cipher reported as `SECURE` without testing legacy acceptance (R8).
- False `SECURE` results for zone transfer (N3) and error pages (N9); DNS failures reported as
  missing SPF/DMARC (N10).

### Security

- **Local-only deployment model.** Lilith has no authentication. It accepts only loopback `Host`
  headers and must run bound to `127.0.0.1`. Remote or multi-user deployment is **not supported**.
  See [SECURITY.md](SECURITY.md).
- **Active testing is off by default.** Active injection payloads, blind timing probes, stored-XSS
  probes and active authentication tests cannot be enabled from the UI, API, settings or
  environment.
- **Default scans are not risk-free.** They still send requests to the target: path probes, TRACE
  and OPTIONS requests, three error-trigger requests (one carries a `'` in a query parameter),
  TCP connections to 19 ports with banner reads (HTTP `HEAD`, Redis `PING`), and DNS queries
  including AXFR attempts. Scan only authorized targets.
- Certificate verification is never disabled or retried with `verify=False`, and strict X.509
  verification stays on.
- Dependency audit on 2026-11-30: `pip-audit` (PyPI + OSV) reported no known vulnerabilities in
  the pinned runtime dependencies. It must be re-run on the release candidate.

### Deprecated

- The synchronous `/Ana/check_headers`, `/Ana/scan_test`, `/Ana/check_sql_scan` and
  `/Ana/check_xss_scan` endpoints are kept for API compatibility only. The UI uses `POST /api/scan/`.

### Known limitations

- **Scanner validation pending.** The Validation Lab's network isolation has been verified, but no
  scanner has run against lab targets yet. The scanners have only been verified against mocked,
  network-isolated tests.
- Active injection and authentication coverage is **lab-only**. In default scans, A05 coverage is
  limited to static DOM-XSS analysis, and A07 to passive login checks and unauthenticated Redis.
- Acceptance of legacy TLS protocols and weak ciphers is not assessed.
- `NOT_ASSESSED`, `NOT_EXECUTED`, `INCOMPLETE`, `PARTIAL` and `NO_EVIDENCE_IN_TESTED_SCOPE` do
  **not** mean `SECURE`.
- **Historical findings are not reclassified.** Older records keep their original labels and
  statuses, such as OWASP 2021 labels, MEDIUM/CONFIRMED "SPF/DMARC kaydı eksik", SECURE "Hata
  sayfaları bilgi sızdırmıyor" and the aggregate AXFR SECURE. Only legacy MEDIUM scan errors and the
  legacy "XSS zafiyeti bulunamadı" are normalized when displayed.
- SPF/DMARC is checked only on the exact host, without organizational-domain discovery.
- WAF detection relies on status codes. A `200` challenge page or silent filtering is not
  recognized.
- The `forms_detected` / `host_name` pseudo-findings are counted in the API summary (N1).
  Interrupted scans stay `RUNNING` after a restart (N2). jQuery is loaded from a CDN without SRI,
  and Lilith's pages send no CSP (N7).
- Full list: [README — Known limitations](README.md#known-limitations).

### Remaining release gates

1. **Validation Lab** (mandatory; it must not be skipped).
   - Done (LAB-1 … LAB-5): design, the test-only network boundary, the manifest / runner / report
     tooling, fixtures and controller, and the isolation dry run. Infrastructure isolation is approved;
     no scanner ran.
   - Remaining: scenario runs against the lab fixtures (LAB-6), pinned third-party targets (LAB-7)
     and the release-candidate run (LAB-8). They need every expected result matched, zero egress,
     zero default-mode side effects and an archived evidence bundle.
2. Re-run `pip-audit` on the release candidate, and sign off on the `check --deploy` HTTPS warnings
   (W004, W008, W012, W016).
3. Merge to `main` by PR, then tag `v1.1.0` and the retroactive `v1.0.0`.

## [1.0.0] — 2026-09-06

Initial public release (`2884ebf`).

- Modular Django scanners: SQL, XSS, OS command and NoSQL injection, access control,
  authentication, software integrity, error disclosure, CMS/technology detection, ports, TLS/SSL,
  DNS and HTTP security headers.
- A finding model with independent severity, confidence and status
  (`CONFIRMED` / `POTENTIAL` / `MANUAL_REVIEW` / `INFORMATIONAL` / `SECURE`), and
  OWASP 2021 / CWE / MITRE classification.
- Asynchronous scans (`ScanJob` / `ScanFinding`), a JSON API and a jQuery dashboard.
- An SSRF check on the scan target at the API boundary, and sanitized API errors.
- Runtime: Python 3.12, Django 5.0.4. Tests: 185.

[1.1.0]: https://github.com/ezetrol4/Lilith/compare/b8858f7...feature/owasp-top10-2025
[1.0.0]: https://github.com/ezetrol4/Lilith/commit/2884ebf
