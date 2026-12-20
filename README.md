# Lilith

## Ethical Use & Disclaimer

Lilith is intended exclusively for security research, education, and authorized security assessments.

Only use Lilith against systems you own or systems for which you have explicit permission to perform security testing. Do not use the framework to gain unauthorized access, disrupt services, damage systems, or test third-party infrastructure without authorization.

The project and its examples are provided for legitimate security testing and educational purposes. Users are responsible for ensuring that their use of Lilith complies with applicable laws, organizational policies, and authorization requirements.

The author assumes no responsibility for misuse of the software or for actions performed outside an explicitly authorized testing scope.

Lilith is intended to support security awareness, vulnerability research, and secure software development.


**Application Security Validation — local, evidence-first**

Lilith is an open-source web security assessment framework for authorized security testing, research, and education. It focuses on evidence-aware findings, confidence-aware reporting, false-positive reduction, and clear OWASP/CWE/MITRE classification.

`Version 1.1.0 (release candidate — not released)` · `Python 3.15.2` · `Django 6.1.3` · `License: MIT`

> **Release status.** 1.1.0 is a release candidate, not a published release. The **Validation Lab** is a mandatory release gate and is not complete. Its isolated infrastructure has been built and its network isolation verified, in two independently reviewed dry runs with no Lilith scanner. The scanners themselves have not been validated against lab targets yet: they have been verified only by the network-isolated automated test suite. Lilith is **not production-ready**, has not had a third-party security audit, and does **not** provide full OWASP Top 10 coverage. See [CHANGELOG.md](CHANGELOG.md).

<sub>V1.0.0 (historical): Python 3.12 · Django 5.0.4 · 185 tests.</sub>

## Overview

Lilith runs a set of modular scanners against a single authorized target and aggregates their results into one evidence-backed report. Rather than maximizing the raw number of findings, it separates what was *observed* from what was *confirmed*, and reports each finding with an explicit severity, confidence level and status.

Scans run asynchronously in a small, local Django application, and results are reviewed in a browser dashboard.

## Key Principles

- **Accuracy over quantity.** A shorter list of well-supported findings is more useful than a long list of noisy ones.
- **Evidence over assumption.** A finding is reported with the observed evidence that led to it, not because a pattern merely looks suspicious.
- **Confidence is not severity.** How strongly the evidence supports a finding is tracked separately from how serious it would be if true.
- **Potential is not confirmed.** `CONFIRMED` is used only when the evidence justifies it; everything else is `POTENTIAL`, `MANUAL_REVIEW` or `INFORMATIONAL`.
- **Not assessed is not secure.** A check that did not run, could not finish or was out of scope is reported as such, never as `SECURE`.
- **An open port is not a vulnerability.** Discovery and exploitability are different claims.
- **A missing header is not automatically high risk.** Header findings are scored on realistic impact.
- **CWE/OWASP mapping is preferred over forcing a MITRE ATT&CK mapping** that adds no real context.
- **Production safety by design.** Default scans send no active injection payloads and no authentication attempts.

## Default assessment behavior

A default scan (the only kind the UI and API can start) is **passive for injection and authentication** but still sends requests to the target. It is not risk-free.

| Area | What a default scan does | What it does **not** do |
|---|---|---|
| SQL / XSS / OS command / NoSQL injection | Requests the target page once; counts forms; static DOM-XSS source/sink analysis | **Sends no injection payloads**: no form submissions (GET forms included), URL-parameter, JSON-body or request-header probes. Each skipped surface is reported as `NOT_ASSESSED`; blind time-based SQL/command and stored XSS as `NOT_EXECUTED` |
| Authentication | Login discovery (target + 11 paths), login page / form action over HTTP, password autocomplete, CAPTCHA presence | **No login attempts**: the rate-limit and default-credential tests are not executed (`NOT_EXECUTED`). Credential forms and JSON auth endpoints are never sent injection payloads |
| TLS | One handshake: negotiated protocol and cipher (INFORMATIONAL, `NEGOTIATED`); certificate validation with strict X.509 verification; HTTPS availability for `http://` targets | **Legacy protocol (TLS 1.0/1.1, SSLv3) and weak-cipher acceptance is not assessed** (`NOT_ASSESSED` note on every scan) |
| Headers, cookies, CORS, methods | One response's security headers and cookie flags; CORS with a synthetic origin; `OPTIONS` and a `TRACE` request | — |
| Path probes (CMS, sensitive files, admin paths, manifests, logs, monitoring endpoints, directory listing) | `GET` requests to fixed path lists. CMS, integrity and monitoring-endpoint probes are compared with a soft-404 baseline; directory listing requires a server listing marker. CMS probes do not follow redirects off the target origin | No crawling; no content outside the fixed lists |
| Error disclosure | Three error-trigger requests (a missing path, a traversal-style path, a `'` in a query parameter) | Never reports `SECURE`; no evidence means `NO_EVIDENCE_IN_TESTED_SCOPE`, `PARTIAL` or `INCOMPLETE` |
| Ports | TCP connections to 19 fixed ports with a short banner read (`HEAD` on HTTP ports, Redis `PING`) | An open port alone is not a vulnerability |
| DNS / e-mail | A/AAAA/NS/MX/SPF/DMARC/DKIM lookups for the exact host; an AXFR attempt to up to 3 nameservers | No organizational-domain discovery; absence at the host is only an observation |

Active injection probes, blind timing probes, stored-XSS probes and active authentication tests exist only for the future Validation Lab. They can be enabled **only in code** (constructor flags or an `ActiveAuthAuthorization` object). No UI field, API field, Django setting or environment variable can enable them, and tests enforce this.

## Reading results

| Status / outcome | Meaning |
|---|---|
| `CONFIRMED` | The evidence supports the finding with the detection method used |
| `POTENTIAL` / `MANUAL_REVIEW` | An indicator that needs human verification |
| `SECURE` | A control was actually observed (for example, a present header or an explicit DNS REFUSED from one nameserver) |
| `INFORMATIONAL` | An observation or a note about scope; never counted as a vulnerability |
| `Sonuç: NOT_ASSESSED` / `NOT_EXECUTED` | The surface or technique was not tested |
| `Sonuç: INCOMPLETE` / `PARTIAL` / `BLOCKED` / `ERROR` | The check started but could not finish (network, TLS, timeout, WAF or rate-limit response, scanner error) |
| `Sonuç: NO_EVIDENCE_IN_TESTED_SCOPE` | Nothing was found in the limited scope that was tested |

**`NOT_ASSESSED`, `NOT_EXECUTED`, `INCOMPLETE`, `PARTIAL` and `NO_EVIDENCE_IN_TESTED_SCOPE` do not mean `SECURE`.** A scanner error ("Tarama hatası") is an `INFO` / `INFORMATIONAL` assessment failure, not a vulnerability.

**Historical findings may reflect older classification rules.** Scans stored by earlier versions are not reclassified: they keep OWASP 2021 labels and V1.0-era statuses (for example MEDIUM/CONFIRMED "SPF/DMARC kaydı eksik", SECURE "Hata sayfaları bilgi sızdırmıyor", or an aggregate zone-transfer SECURE). Only legacy MEDIUM scan errors and the legacy "XSS zafiyeti bulunamadı" note are normalized when displayed. Re-scan to get V1.1 semantics.

## Scanner capabilities

| Scanner | Default-scan capability | Lab-only (code flag) |
|---|---|---|
| `sql` | Form discovery; skipped-surface notes | Error-based, boolean, UNION, second-order, JSON, URL-parameter and time-based probes |
| `xss` | Static DOM-XSS source/sink analysis (`POTENTIAL` / `MANUAL_REVIEW`) | Reflected (forms, URL parameters, headers) and stored probes, within 3 forms × 3 fields and 100 requests |
| `cmd` | Form discovery; skipped-surface notes | Structured-output, shell-error and time-based probes |
| `nosql` | Form discovery; skipped-surface notes | Error, operator/boolean and JSON probes (never `CONFIRMED`) |
| `auth` | Passive login checks | Rate-limit probe (≤ 5) and ≤ 5 default credential pairs, origin-bound |
| `headers` | Security headers, HSTS/CSP/XCTO quality, version-leak headers | — |
| `access_control` | CORS wildcard/reflection, cookie flags, `OPTIONS`/`TRACE`, directory listing | — |
| `cms` | CMS/technology detection, version files, sensitive files (content-verified), admin paths | — |
| `integrity` | SRI on third-party script/style, inline script without CSP, exposed manifests and logs | — |
| `error_disclosure` | Stack trace / debug-mode disclosure, monitoring and API-doc endpoints | — |
| `ssl` | Negotiated parameters (observation), certificate classification by OpenSSL verify code | — |
| `ports` | 19 fixed TCP ports, cleartext FTP/Telnet, unauthenticated Redis | — |
| `dns` | Records, SPF/DMARC/DKIM at the exact host, per-nameserver AXFR | — |

OWASP Top 10:2025 coverage is **partial and uneven**. No category is fully covered; A03, A06 and A09 are not assessed. The per-category matrix, which separates default coverage from lab-only capability, is in [docs/roadmap/v1.1-owasp-top10-2025.md](docs/roadmap/v1.1-owasp-top10-2025.md#21-summary-current-v110-release-candidate).

## Architecture

```mermaid
flowchart TD
    A[Browser / jQuery dashboard] --> B[Django views / API]
    B --> C[Scan runner / orchestrator]
    C --> D[scanners/]
    D --> E[SafeSession / safe_socket - SSRF guard]
    E --> T[(Authorized target)]
    D --> F[(ScanJob / ScanFinding - SQLite)]
    F --> G[JSON results]
    G --> H[Dashboard / Findings UI]
```

- **Django views/API** accept a target URL in a `POST` body, validate it, and expose a small JSON API for starting scans and polling status. Rejected targets get fixed messages.
- **SSRF guard** runs on **every outbound connection**, not only at the API: every redirect hop, form action and raw socket is checked, all A/AAAA records must be public, and the connection is pinned to the validated IP.
- **Orchestrator** runs the scanners concurrently and isolates failures, so one scanner's error does not drop the others' results.
- **Scanners** are independent modules on a shared base, each producing `Finding` objects.
- **Evidence redaction** removes credentials, tokens and URL secrets before evidence is truncated, stored, served or logged.
- **ScanJob / ScanFinding** persist results locally in SQLite.

## Finding model

| Field | Meaning | Values |
|---|---|---|
| **Severity** | The potential impact *if the finding is real* | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| **Confidence** | How strongly the evidence supports the finding | `LOW`, `MEDIUM`, `HIGH` |
| **Status** | How to interpret the finding operationally | `CONFIRMED`, `POTENTIAL`, `MANUAL_REVIEW`, `INFORMATIONAL`, `SECURE` |

Findings may carry an OWASP Top 10:2025 label (`Axx:2025 - …`), a CWE, and a MITRE ATT&CK reference when it adds context. OWASP labels are mapped per finding, not per scanner name; technology discovery, reachability-only results, SPF/DMARC/AXFR and scope notes have no OWASP label. Findings are ordered by risk (CRITICAL → INFO).

## Installation

### Runtime requirements

| Component | Validated version | Notes |
|---|---|---|
| Python | **3.15.2** (see `.python-version`) | Supported stable release. Prerelease and end-of-life interpreters are not supported |
| Django | **6.1.3** | Supports Python 3.12–3.15 (3.15 as of 6.1.3) |
| SQLite | ≥ 3.37 (bundled with Python; 3.53.4 validated) | Django 6.1 minimum |
| OpenSSL | Bundled with Python (3.5.9 validated) | Default TLS minimum 1.2 |

`requirements.txt` pins every runtime dependency, including transitive ones, to an exact version. `urllib3` is pinned on purpose: Lilith's SSRF-enforcing HTTP session depends on its internals. Development tools such as `pip-audit` are not runtime requirements; run them in a separate environment.

Since Python 3.13, certificate verification is stricter (`VERIFY_X509_STRICT`). Certificates that violate RFC 5280 but are accepted by browsers can fail verification. Lilith keeps strict verification on and never retries with verification disabled; HTTP scanners report such a target as an `INCOMPLETE` assessment, and the TLS scanner as a LOW strict-profile finding.

### Clean virtual environment — Windows (PowerShell)

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
Copy-Item .env.example .env
.\.venv\Scripts\python.exe ZafiyetTaramasi/manage.py migrate
.\.venv\Scripts\python.exe ZafiyetTaramasi/manage.py check
.\.venv\Scripts\python.exe ZafiyetTaramasi/manage.py runserver 127.0.0.1:8000 --insecure
```

### Clean virtual environment — Unix / macOS

```bash
python3.15 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
cp .env.example .env
.venv/bin/python ZafiyetTaramasi/manage.py migrate
.venv/bin/python ZafiyetTaramasi/manage.py check
.venv/bin/python ZafiyetTaramasi/manage.py runserver 127.0.0.1:8000 --insecure
```

Then open **http://127.0.0.1:8000/**.

Calling the venv's `python` directly (`python -m pip`) keeps working if the repository folder is moved. A venv's `activate` scripts and console launchers (`pip.exe`, `django-admin.exe`) embed the absolute path at creation time; after moving the folder, recreate the venv.

`DEBUG` is off by default. Django's development server serves static files (the stylesheet) only in `DEBUG` mode unless `--insecure` is passed. Despite its name, `--insecure` only lets the local development server serve static files; it does not disable any security control. Alternatively, set `DJANGO_DEBUG=True` in `.env` for local development only.

### Local-only deployment requirements

Lilith is a **single-user, local** tool with **no authentication or authorization**: anyone who can reach its HTTP port can start scans and read every stored result.

- Bind to loopback only (`127.0.0.1:8000`). Never bind to `0.0.0.0` or expose the port through a proxy, tunnel or port forward.
- Keep `DJANGO_ALLOWED_HOSTS` at its loopback default. Wildcards are refused at start-up.
- Use Django's development server only on your own machine; it is not a production server.
- Scan results can contain sensitive findings about authorized targets. Protect `ZafiyetTaramasi/db.sqlite3` and do not commit it.

Remote or multi-user deployment is **not supported** in 1.1.0. It would require authentication, authorization, TLS (the four `check --deploy` HTTPS warnings W004/W008/W012/W016 are left open on purpose for local HTTP), a reverse proxy configured for trusted forwarded headers, and network access controls. See [SECURITY.md](SECURITY.md).

### Environment variables

`.env.example` documents every variable the application reads. Copy it to `.env` and never commit `.env` itself. Every variable is optional; when one is absent or empty, Lilith uses the secure default.

| Variable | Default when unset | Purpose |
|---|---|---|
| `DJANGO_SECRET_KEY` | Random key generated at each start (`/admin` sessions do not survive a restart) | Django's signing key. Set a strong value for persistent sessions or any multi-process use. Published example values are never used: Lilith replaces them with a random key and reports system check warning `lilith.W001` |
| `DJANGO_DEBUG` | `False` | Development mode, enabled only by an explicit `True`. It shows tracebacks and settings, so use it for local development only. It never relaxes host validation |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1]` | Comma-separated, explicit host names. Wildcards (`*`, `.example.com`) are refused at start-up. Other `Host` headers get `400`, which blocks DNS-rebinding access to scan results |

No variable, setting or API field enables active probes or relaxes the SSRF guard.

### Upgrading and rollback

Create a **new** virtual environment for each runtime or dependency upgrade, and keep the previous one until the new one is validated:

1. Create a new venv with the target Python, run `python -m pip install -r requirements.txt`, then `python -m pip check`.
2. Run `manage.py check`, `manage.py makemigrations --check --dry-run` and the full test suite (three consecutive passes).
3. Check migrations against a **copy** of `db.sqlite3`, never the original.

To roll back, use the previous virtual environment and restore the previous `requirements.txt` from git. 1.1.0 has no schema migration, so the database works with both. Use a rollback environment only temporarily: the V1.0 runtime (Django 5.0.4, end of life) has known security advisories.

## Usage

1. Start Lilith locally (see above) and open `http://127.0.0.1:8000/`.
2. Enter a target URL **you own or are explicitly authorized to assess**.
3. Wait for the scan to complete.
4. Review the Overview, Findings, Web Application, Network, and TLS & DNS sections.
5. Read severity, confidence, status, evidence and recommendation together, and check the `NOT_ASSESSED` / `NOT_EXECUTED` / `INCOMPLETE` notes to see what was **not** tested.

The target is sent only in the `POST /api/scan/` body. It is never placed in the browser URL, storage or cookies, and the dashboard is opened with `scan_id` only.

**Only scan systems you own or are explicitly authorized to assess.** Even a default scan sends dozens of requests, connects to 19 ports and attempts DNS zone transfers; it can trigger IDS/WAF alerts and appear in the target's logs.

## Screenshots

<img width="1866" height="675" alt="1" src="https://github.com/user-attachments/assets/b2e9dc8c-c457-475a-8c5d-739078f5a573" />

<img width="1863" height="564" alt="2" src="https://github.com/user-attachments/assets/e04471a9-5d19-4b13-b2e9-c99fb8840f5f" />

<img width="1859" height="843" alt="3" src="https://github.com/user-attachments/assets/f6c0dab6-06d2-4ce0-a32e-6ff4aa02702d" />

These screenshots show the V1.0 dashboard and V1.0 result semantics. Release screenshots will use authorized lab targets only.

## Project Structure

```
./                      (repository root)
├── requirements.txt
├── .python-version
├── .env.example
├── README.md
├── CHANGELOG.md
├── SECURITY.md
├── LICENSE
├── docs/roadmap/       (OWASP 2025 coverage matrix, release-readiness review)
├── docs/validation-lab/ (Validation Lab architecture and evidence record)
├── validation_lab/     (Validation Lab harness, fixtures and controller; test-only, outside the Django project)
├── static/css/lilith.css
├── templates/base.html
└── ZafiyetTaramasi/
    ├── manage.py
    ├── ZafiyetTaramasi/    (settings, security_defaults)
    └── Tarama/
        ├── scanners/
        ├── services/       (orchestrator, scan_runner, ssrf_guard, safe_http, safe_socket, evidence_redaction, …)
        ├── migrations/
        ├── templates/
        ├── version.py
        ├── models.py
        ├── views.py
        ├── urls.py
        └── tests.py
```

## Security boundaries

- **Authorized targets only.** Lilith does not verify authorization; you are responsible for it.
- **SSRF enforcement.** Loopback, private, link-local, CGNAT, multicast, reserved, documentation, cloud-metadata and IPv4-embedded IPv6 addresses are refused on every connection, including redirects, form actions, port and TLS sockets and DNS nameservers. The guard cannot be relaxed by a setting or environment variable, so private-network lab targets are blocked too.
- **Sensitive evidence handling.** Evidence is redacted before truncation and again at every storage and output point. Error messages are fixed and sanitized; tracebacks, resolved internal IPs and credentials do not reach the API or UI.
- **Active-probe boundary.** Default scans send no injection payloads and no authentication attempts. Active modes are code-only and bounded (3 forms × 3 fields; XSS 100 requests; auth 5 + 1 + ≤ 5 submissions); WAF, challenge or rate-limit responses stop further probing with no retry or evasion.
- **TLS.** Certificate verification is never disabled or relaxed.
- **Untrusted output.** The dashboard inserts every scan-result string as text, not HTML.
- **Local data.** Results are stored in local SQLite; nothing is sent to a third-party service.

Lilith has not undergone a formal third-party security audit. Treat it as an open-source V1 project, not an audited product.

## Known limitations

**Release and validation**
- The **Validation Lab is not complete**. Its network isolation has been verified (stages LAB-1 … LAB-5), but no scanner has run against lab targets yet (LAB-6 … LAB-8). All scanner verification so far is the network-isolated, mocked test suite; real-target accuracy is unverified.
- Not production-ready; no remote or multi-user deployment; no authentication, user accounts or report export.

**Coverage**
- No full OWASP Top 10 coverage. In default scans, A05 (Injection) is limited to static DOM-XSS analysis and A07 (Authentication) to passive login checks and unauthenticated Redis. Active injection and authentication testing is lab-only and has no UI/API entry point.
- Acceptance of legacy TLS protocols and weak ciphers is not assessed (the local client offers only TLS 1.2+ and strong ciphers).
- No crawling: only the target page, fixed path lists and the first 3 nameservers are examined.
- SPF/DMARC is checked only on the exact host (no organizational-domain lookup), so absence is an observation, not a finding.
- AXFR is reported `SECURE` only for an explicit REFUSED answer; NOTAUTH, empty answers and connection failures are `INCOMPLETE`.
- Redirect-scope checks cover CMS path probes only; an http→https redirect counts as a different origin.

**Accuracy**
- WAF and rate-limit detection relies on status codes (403/406/419/429, 503 with `Retry-After`); a `200` challenge page or silent filtering is not recognized, and an application's own 403 stops that scanner's probes.
- DOM-XSS analysis is static source/sink proximity, not data-flow analysis; RAWTEXT/RCDATA contexts (`<textarea>`, `<title>`, `<style>`) are not classified.
- Credential-surface detection and success/negative-signal patterns are English-oriented; localized forms can be missed or over-skipped.
- Path baselines are measured without extensions; servers that behave differently per extension can produce `POTENTIAL` results.
- In lab mode, injection payloads can change target state and command payloads run read-only commands; CMD/NoSQL URL-parameter paths have no repeat, and a time-based SQL finding is CRITICAL.

**Reporting**
- Historical findings keep the classification rules of the version that produced them (see [Reading results](#reading-results)).
- The `forms_detected` / `host_name` pseudo-findings are counted in the API summary totals, although the UI hides them.
- After a server restart, scans that were running stay `RUNNING` and the dashboard keeps polling.
- jQuery is loaded from a CDN without Subresource Integrity, and Lilith's pages send no Content-Security-Policy.
- Redaction does not cover positional SQL dump values, Turkish key names (`sifre`, `parola`), path-embedded tokens or third-party exception text in server-side tracebacks.

## Testing

```bash
python ZafiyetTaramasi/manage.py check
python ZafiyetTaramasi/manage.py makemigrations --check --dry-run
python ZafiyetTaramasi/manage.py test Tarama
```

The suite contains **612** automated tests. It blocks all real network access (DNS and sockets) and mocks timing, so it is deterministic and runs offline. It covers scanner regressions and false-positive cases, the finding contract, OWASP 2025 mapping, SSRF enforcement on every connection, evidence and URL redaction, soft-404 baselines, response semantics, the default active-probe and authentication boundaries, TLS and DNS classification, secure settings and host validation, API contracts, and failure isolation. A `RuntimeError: db_connection_string_xyz_secret` traceback in the output is the expected log of a failure-isolation test.

The Validation Lab harness has its own offline suite (316 tests: `python -m unittest discover -s validation_lab/tests -t .` from the repository root). It is not part of `manage.py test`.

## Roadmap

- **1.1.0 release gates:** Validation Lab scanner validation runs (mandatory; LAB-6 … LAB-8, after the completed isolation stages LAB-1 … LAB-5), `pip-audit` re-run, sign-off on the `check --deploy` HTTPS warnings, merge to `main`, tags.
- **After 1.1.0:** scanner accuracy refinements, per-version TLS enumeration, UI/accessibility polish, optional report export.

No dates are promised, and none of this changes 1.1.0's scope.

## Contributing

1. Open an issue describing the change you'd like to make.
2. Keep scanner changes evidence-based: new detections must rest on observable, reproducible behavior.
3. Add or update regression tests for any behavior you change.
4. Do not weaken the SSRF guard, redaction, TLS verification or the default active-probe boundary.
5. Run the complete test suite before submitting a change.

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

Created and maintained by Hamza Bicer.
