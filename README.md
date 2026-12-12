# Lilith

## Ethical Use & Disclaimer

Lilith is intended exclusively for security research, education, and authorized security assessments.

Only use Lilith against systems you own or systems for which you have explicit permission to perform security testing. Do not use the framework to gain unauthorized access, disrupt services, damage systems, or test third-party infrastructure without authorization.

The project and its examples are provided for legitimate security testing and educational purposes. Users are responsible for ensuring that their use of Lilith complies with applicable laws, organizational policies, and authorization requirements.

The author assumes no responsibility for misuse of the software or for actions performed outside an explicitly authorized testing scope.

Lilith is intended to support security awareness, vulnerability research, and secure software development.


**Web Security Assessment Framework**

Lilith is an open-source web security assessment framework designed for authorized security testing, research, and education. It focuses on evidence-aware findings, confidence-aware reporting, false-positive reduction, and clear OWASP/CWE/MITRE classification.

`Python 3.15.2` · `Django 6.1.3` · `License: MIT`

<sub>V1.0.0 baseline (historical): Python 3.12 · Django 5.0.4 · 185 tests.</sub>

## Overview

Lilith runs a set of modular scanners against a single authorized target and aggregates their results into a unified, evidence-backed report. Rather than maximizing the raw number of findings, Lilith is built around distinguishing what was *observed* from what was *confirmed*, and reporting each finding with an explicit severity, confidence level, and operational status.

Scans run asynchronously through a small Django backend, and results are reviewed in a browser-based dashboard.

## Key Principles

Lilith's reporting model is built on a small set of consistent principles:

- **Accuracy over quantity.** A shorter list of well-supported findings is more useful than a long list of noisy ones.
- **Evidence over assumption.** A finding is only reported with the observed evidence that led to it — not because a pattern merely looks suspicious.
- **Confidence is not severity.** How strongly the evidence supports a finding is tracked separately from how serious that finding would be if true.
- **Potential is not confirmed.** Findings are only marked `CONFIRMED` when the available evidence justifies it; everything else is reported as `POTENTIAL`, `MANUAL_REVIEW`, or `INFORMATIONAL`.
- **An open port is not a vulnerability.** Discovery and exploitability are different claims, and Lilith does not conflate them.
- **A detected pattern is not a confirmed exploit.** Signature or heuristic matches are reported as indicators, not proof.
- **A missing header is not automatically high risk.** Header findings are scored based on realistic impact, not on the mere absence of a control.
- **Modern security guidance is preferred over deprecated controls** when the two disagree.
- **CWE/OWASP mapping is preferred over forcing a MITRE ATT&CK mapping** that would not add real context.
- **False-positive reduction is prioritized over aggressive detection.** Lilith would rather stay quiet than mislead.

## Features

### Web Application

- SQL Injection
- Cross-Site Scripting (XSS)
- OS Command Injection
- NoSQL Injection
- Access Control checks
- Authentication checks
- Software Integrity checks
- Error / Information Disclosure
- CMS / Technology Detection

### Network / Protocol

- Port Discovery
- TLS / SSL assessment
- DNS security checks

### HTTP

- HTTP Security Headers

Lilith reports *indicators* of these issues with explicit confidence and status metadata. It does not perform exploitation, and it only marks a finding as `CONFIRMED` where its detection method actually supports that conclusion (for example, reproducible time-based injection behavior). Most findings are intentionally reported as `POTENTIAL` or `MANUAL_REVIEW` pending human verification.

## Architecture

```mermaid
flowchart TD
    A[Browser / jQuery frontend] --> B[Django views / API]
    B --> C[Scan runner / orchestrator]
    C --> D[scanners/]
    C --> E[SSRF Guard]
    D --> F[(ScanJob / ScanFinding)]
    E --> C
    F --> G[JSON results]
    G --> H[Dashboard / Findings UI]
```

- **Django views/API** accept a target URL, validate it, and expose a small JSON API for starting scans and polling their status.
- **SSRF Guard** validates every scan target before any request is made, rejecting private/internal/metadata addresses and unsupported schemes.
- **Scan runner / orchestrator** starts each scanner concurrently against the target and isolates individual scanner failures so that one scanner's error does not drop the rest of the scan's results.
- **Scanners** are independent modules built on a shared `Scanner` base abstraction, each producing a list of `Finding` objects for its area (injection, headers, TLS, DNS, etc.).
- **ScanJob / ScanFinding** persist the scan's status and findings so results survive the async polling cycle.
- **Dashboard / Findings UI** is a server-rendered Django template with jQuery-driven AJAX polling — no separate frontend framework or build step.

## Finding Model

Every finding Lilith reports carries three independent pieces of metadata, deliberately kept separate:

| Field | Meaning | Values |
|---|---|---|
| **Severity** | The potential impact *if the finding is real*. | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| **Confidence** | How strongly the available evidence supports the finding. | `LOW`, `MEDIUM`, `HIGH` |
| **Status** | How the finding should be interpreted operationally. | `CONFIRMED`, `POTENTIAL`, `INFORMATIONAL`, `SECURE`, `MANUAL_REVIEW` |

A finding can be high severity with low confidence (a serious issue that needs manual verification), or low severity with high confidence (a minor issue that is well-evidenced). Collapsing these into a single score would hide that distinction — Lilith keeps them separate so each can be reasoned about on its own.

Findings may also include OWASP and CWE classification, and a MITRE ATT&CK reference when one adds meaningful context. MITRE ATT&CK is not forced onto findings where it would not — it is omitted rather than mapped arbitrarily.

## Installation

### Runtime requirements

| Component | Validated version | Notes |
|---|---|---|
| Python | **3.15.2** (see `.python-version`) | Supported stable release. Prerelease and end-of-life interpreters are not supported |
| Django | **6.1.3** | Officially supports Python 3.12–3.15 (3.15 as of 6.1.3) |
| SQLite | ≥ 3.37 (bundled with Python; 3.53.4 validated) | Django 6.1 minimum |
| OpenSSL | Bundled with Python (3.5.9 validated) | Default TLS minimum 1.2 |

`requirements.txt` pins every runtime dependency, including transitive ones, to an exact version. `urllib3` is pinned on purpose because Lilith's SSRF-enforcing HTTP session depends on its internals. Development tools such as `pip-audit` are not part of the runtime requirements; install them in a separate environment.

Since Python 3.13, certificate verification is stricter by default (`VERIFY_X509_STRICT`). Certificates that violate RFC 5280 but are accepted by browsers can fail verification. Lilith keeps this strict verification enabled.

### Windows (PowerShell)

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m pip check
Copy-Item .env.example .env
python ZafiyetTaramasi/manage.py migrate
python ZafiyetTaramasi/manage.py runserver --insecure
```

### Unix / macOS

```bash
python3.15 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m pip check
cp .env.example .env
python ZafiyetTaramasi/manage.py migrate
python ZafiyetTaramasi/manage.py runserver --insecure
```

Then open **http://127.0.0.1:8000/**.

`DEBUG` is off by default. Django's development server serves static files (the stylesheet) only in `DEBUG` mode unless `--insecure` is passed. Despite its name, `--insecure` only lets this local development server serve static files; it does not disable any security control. Alternatively, opt in to development mode with `DJANGO_DEBUG=True` in `.env`, local use only. `runserver` listens on `127.0.0.1` by default; do not bind it to `0.0.0.0`.

This setup is intended for local, development, and educational use. It has not been hardened for, and should not be treated as ready for, a public production deployment.

### Upgrading and rollback

Create a **new** virtual environment for each runtime or dependency upgrade, and keep the previous one until the new one is validated:

1. Create a new venv with the target Python and run `pip install -r requirements.txt`, then `python -m pip check`.
2. Run `manage.py check`, `manage.py makemigrations --check --dry-run` and the full test suite (three consecutive passes).
3. Check migrations against a **copy** of `db.sqlite3`, never the original.

To roll back, activate the previous virtual environment and restore the previous `requirements.txt` from git (`git checkout <previous-commit> -- requirements.txt`). The schema did not change in this upgrade, so the database works with both environments.

Use a rollback environment only temporarily: the V1.0 runtime (Django 5.0.4, end of life) has known security advisories.

### Environment Variables

`.env.example` documents every variable the application reads. Copy it to `.env` and adjust as needed — never commit `.env` itself. Every variable is optional: when a variable is absent or empty, Lilith uses the secure default.

| Variable | Default when unset | Purpose |
|---|---|---|
| `DJANGO_SECRET_KEY` | Random key generated at each start (sessions such as `/admin` logins do not survive a restart) | Django's signing key. Set a strong value for persistent sessions or any multi-process use. Published example values are never used: Lilith replaces them with a random key and reports system check warning `lilith.W001` |
| `DJANGO_DEBUG` | `False` | Development mode, enabled only by explicit opt-in (`True`). It shows tracebacks and settings, so use it for local development only. It never relaxes host validation |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1]` | Comma-separated, explicit host names. Wildcards (`*`, `.example.com`) are refused at start-up. Requests with any other `Host` header get `400`, which blocks DNS-rebinding access to scan results |

## Usage

1. Start Lilith locally.
2. Open the dashboard.
3. Enter an authorized target URL.
4. Run the assessment.
5. Wait for the full scan to complete.
6. Review the Overview, Findings, Web Application, Network, TLS & DNS, and technology/framework sections.
7. Use the severity, status, confidence, evidence, and recommendation fields together when analyzing results — no single field tells the whole story.

**Only scan systems you own or are explicitly authorized to assess.**

## Screenshots

<img width="1866" height="675" alt="1" src="https://github.com/user-attachments/assets/b2e9dc8c-c457-475a-8c5d-739078f5a573" />

<img width="1863" height="564" alt="2" src="https://github.com/user-attachments/assets/e04471a9-5d19-4b13-b2e9-c99fb8840f5f" />

<img width="1859" height="843" alt="3" src="https://github.com/user-attachments/assets/f6c0dab6-06d2-4ce0-a32e-6ff4aa02702d" />

Release screenshots will use authorized lab targets only.

## Project Structure

```
./                      (repository root)
├── requirements.txt
├── .env.example
├── README.md
├── SECURITY.md
├── LICENSE
├── static/
│   └── css/
│       └── lilith.css
├── templates/
│   └── base.html
└── ZafiyetTaramasi/
    ├── manage.py
    ├── ZafiyetTaramasi/
    └── Tarama/
        ├── scanners/
        ├── services/
        ├── migrations/
        ├── templates/
        ├── models.py
        ├── views.py
        ├── urls.py
        └── tests.py
```

## Security & Responsible Use

V1's security-relevant design choices:

- **SSRF protection.** Every scan target is validated before use, rejecting localhost, private/internal ranges, cloud metadata addresses, and unsupported schemes.
- **Sanitized error handling.** Unexpected internal exception details are not exposed through the API or frontend — the server-side log receives the full detail; the client receives a generic, sanitized message.
- **Untrusted output handling.** The frontend treats every scan-result string as untrusted data and renders evidence using safe text insertion rather than raw HTML.
- **Local-first data.** Scan results are stored locally in SQLite by default; nothing is sent to a third-party service.
- **Secure defaults.** `DEBUG` is off, only loopback `Host` headers are accepted, forwarded-host headers are not trusted, no CORS headers are sent, and CSRF protection stays enabled for every scan-starting endpoint.
- **Deployment model.** Lilith is a single-user, local tool **without authentication or authorization**: anyone who can reach its HTTP port can start scans and read every scan result. Do not expose it on a network. Remote or multi-user deployment requires authentication, authorization, TLS (`SECURE_*` / secure cookies — the four `manage.py check --deploy` warnings that remain are HTTPS-only settings left off for local HTTP), a reverse proxy configured for trusted forwarded headers, and network access controls. None of these are provided in V1.1. See [SECURITY.md](SECURITY.md).

Lilith has not undergone a formal third-party security audit. Treat it as a V1 open-source project, not an audited product.

Lilith is intended for security research, education, and authorized security assessments. Only scan systems you own or systems for which you have explicit permission to test. Users are responsible for ensuring their testing complies with applicable authorization, policy, and legal requirements.

## Testing

```bash
python ZafiyetTaramasi/manage.py check
python ZafiyetTaramasi/manage.py test Tarama --verbosity=1
```

V1 currently contains 185 automated tests, covering:

- scanner regression behavior
- injection false-positive cases
- the finding contract (severity/confidence/status/evidence)
- severity and status aggregation
- SSRF protection
- orchestrator failure isolation
- asynchronous scan persistence
- API contracts
- sensitive error leakage

## Current V1 Limitations

Lilith V1 is transparent about its current boundaries:

- DOM XSS detection is heuristic/static proximity analysis, not full data-flow analysis.
- RAWTEXT/RCDATA HTML contexts such as `<textarea>`, `<title>`, and `<style>` are not specially classified during XSS context detection.
- URL-parameter reproducibility validation for command and NoSQL injection is less extensive than the equivalent form-field paths.
- Baseline/timing helper logic is currently duplicated across several injection scanners rather than sharing a common module.
- V1 is intended primarily for local, educational, and authorized assessment workflows.
- No report export / PDF generation in V1.
- No user/account system.
- No scan-history UI in the public dashboard.

## Roadmap

### V1.x

- Scanner accuracy refinements
- UI/accessibility polish
- Better evidence normalization
- Improved documentation
- Optional report export

### V2

- Plugin/extensibility model
- Richer scan orchestration
- More structured reporting
- Expanded lab/testing environment support

No dates are promised for the above, and none of it changes V1's current scope.

## Contributing

1. Open an issue describing the change you'd like to make.
2. Keep scanner changes evidence-based — new detections should be grounded in observable, reproducible behavior.
3. Add or update regression tests for any scanner behavior you change.
4. Avoid changes that increase false-positive rates without supporting evidence.
5. Run the complete test suite before submitting a change.

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

Created and maintained by Hamza Bicer.
