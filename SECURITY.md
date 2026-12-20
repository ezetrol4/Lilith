# Security Policy

## Supported Versions

| Version | Status |
|---|---|
| 1.1.x | Release candidate (1.1.0 is not yet released; the Validation Lab release gate is open: lab isolation verified, scanner validation pending). Security fixes are made on this line |
| 1.0.x | **Not supported.** Runs on an end-of-life runtime (Django 5.0.4) with known advisories, and lacks the V1.1 SSRF, redaction and default-probe safeguards. Upgrade to 1.1.x |

## Reporting a Vulnerability

Please do **not** open a public issue containing exploitable security details.

Preferred reporting mechanism: GitHub private vulnerability reporting / Security Advisory, if enabled on this repository.

If private reporting is not available, please contact the maintainer privately through the contact method listed on the GitHub profile or repository, rather than through a public issue or discussion.

When reporting, please include:

- Affected version
- Affected component
- Reproduction steps
- Impact
- Suggested remediation, if known

## Authorized use

Use Lilith only against systems you own or are explicitly authorized to test. Lilith cannot verify authorization; the operator is responsible for the scope and legality of every scan.

## Deployment model: local only

Lilith is a **single-user, local** tool. It has **no authentication or authorization**: anyone who can send HTTP requests to it can start scans and read all stored scan results.

Run it only on your own machine, bound to loopback (`runserver 127.0.0.1:8000`). Do not bind it to `0.0.0.0`, and do not expose it through a proxy, tunnel or port forward.

Secure defaults (no configuration needed):

- `DEBUG` is off unless explicitly enabled with `DJANGO_DEBUG=True`.
- Only `localhost`, `127.0.0.1` and `[::1]` are accepted as `Host`. Other hosts get `400`, which blocks DNS rebinding. Wildcard `DJANGO_ALLOWED_HOSTS` entries are refused at start-up.
- `X-Forwarded-Host`, `X-Forwarded-Port` and `X-Forwarded-Proto` are not trusted.
- No CORS headers are sent, and CSRF protection is enforced on every endpoint that starts a scan.
- If `DJANGO_SECRET_KEY` is missing, a random per-process key is used. Published example keys are never used (system check `lilith.W001` warns).
- Rejected scan targets get fixed messages that do not reveal resolved internal addresses, DNS details or credentials.

`manage.py check --deploy` still reports W004 (HSTS), W008 (SSL redirect), W012 (secure session cookie) and W016 (secure CSRF cookie). These HTTPS-only settings are intentionally left off, because enabling them breaks local HTTP, and remote deployment is unsupported.

**Remote or multi-user deployment is not supported in 1.1.** Exposing Lilith beyond the local machine requires, at minimum:

- authentication and per-user authorization for the UI and API;
- TLS, with HSTS, secure session/CSRF cookies and an HTTPS redirect;
- a production application server instead of Django's development server;
- a reverse proxy explicitly configured for the forwarded headers it sets;
- network access controls and rate limiting.

None of these are provided by Lilith. Reports that depend on an exposed deployment without these controls are out of scope.

## Outbound request safety (SSRF)

- Every outbound connection is validated, not only the submitted target. This covers each redirect hop, form action, raw socket (ports, TLS) and DNS nameserver used for AXFR.
- All A/AAAA records of a host must be public, and the connection is pinned to the validated address, which prevents DNS rebinding between check and connect.
- Refused: loopback, private, link-local, `100.64.0.0/10`, multicast, unspecified, reserved, documentation/benchmark, IPv6 ULA/link-local/site-local, IPv4-embedded IPv6 (mapped, 6to4, NAT64), cloud metadata, unsupported schemes and userinfo tricks.
- The guard **cannot be relaxed** by a setting, environment variable or API field. Private-network lab targets are therefore blocked as well.
- Known gaps: hostnames are resolved with the system resolver, so the authoritative DNS server sees the lookup, and keep-alive connections stay on the address validated when they were opened.

## Sensitive evidence handling

- All target content is untrusted. Evidence is redacted (`[REDACTED]`) **before** it is truncated, and again when it is persisted, returned by the API and logged. This covers passwords, secrets, tokens, API keys, private keys, session and CSRF values, `Authorization` and `Cookie` headers, URL userinfo, SQL credentials and known token formats.
- Stored targets and affected URLs are redacted URLs. The raw target URL exists only in memory for the duration of the scan; it is never placed in the browser URL, storage, cookies or the session.
- Errors are fixed, sanitized messages. Tracebacks, exception text, resolved internal IPs and certificate details do not reach the API or UI; they appear only in the local server log.
- The local SQLite database (`ZafiyetTaramasi/db.sqlite3`) still contains findings about the assessed targets. Protect it, and never commit or share it.
- Redaction is defense in depth and is not complete. Positional SQL dump values, Turkish key names (`sifre`, `parola`), path-embedded tokens and third-party exception text inside server-side tracebacks are not redacted.

## Active-probe boundaries

- **Default scans send no active injection payloads.** SQL, XSS, OS command and NoSQL scanners only request the target page. Forms (GET forms included), URL parameters, JSON bodies and request headers are reported as `NOT_ASSESSED`.
- **Active authentication is not executed by default.** No login attempt, rate-limit probe or default-credential test is sent. These are reported as `NOT_EXECUTED`.
- Active modes exist only for the future Validation Lab. They can be enabled **only in code**, through constructor flags or an origin-bound `ActiveAuthAuthorization` object. No UI field, API field, setting or environment variable can enable them, and source-scanning tests enforce this.
- Active modes are bounded: 3 forms × 3 fields; at most 100 XSS requests per scan; for authentication, at most 5 rate-limit attempts, 1 baseline and 5 default credential pairs. A WAF, challenge or rate-limit response stops all further probing of that scanner, with no retry, evasion or credential guessing. Payloads are never sent to credential forms or authentication endpoints. In lab mode, payloads can change target state.
- **Default scans are not risk-free.** They still send dozens of `GET` path probes, `OPTIONS` and `TRACE` requests, and three error-trigger requests (one with a `'` in a query parameter). They also connect to 19 TCP ports with banner reads (HTTP `HEAD`, Redis `PING`), and make DNS lookups and AXFR attempts. These requests can trigger IDS/WAF alerts or rate limits, appear in the target's logs, and, on a poorly designed application, a `GET` can have side effects.

## Reporting limitations

- `NOT_ASSESSED`, `NOT_EXECUTED`, `INCOMPLETE`, `PARTIAL`, `BLOCKED` and `NO_EVIDENCE_IN_TESTED_SCOPE` do **not** mean `SECURE`. A scanner error is an `INFORMATIONAL` assessment failure, not a vulnerability.
- Acceptance of legacy TLS protocols and weak ciphers is not assessed. Certificate verification is never disabled or retried without verification.
- OWASP Top 10:2025 coverage is partial. Active injection and authentication coverage is lab-only. See the coverage matrix in `docs/roadmap/v1.1-owasp-top10-2025.md`.
- Historical findings keep the classification rules of the version that created them, such as OWASP 2021 labels and V1.0-era `SECURE` / MEDIUM results. They are not reclassified.
- The scanners have not yet been validated against real targets in the isolated Validation Lab, which is a mandatory release gate for 1.1.0. The lab's network isolation has been verified in dry runs that ran no scanner; the scanner validation runs are pending.

## Dependency policy

- Only supported, stable Python and Django releases are used. Prerelease and end-of-life runtimes are not used.
- Every runtime dependency, transitive ones included, is pinned exactly in `requirements.txt`. `urllib3` is pinned deliberately, because the SSRF-enforcing session depends on its internals.
- A dependency audit (`pip-audit` or equivalent) is run before each release, and its result goes into the release notes. On 2026-11-30 it reported no known vulnerabilities; it must be re-run on the 1.1.0 release candidate.
- Security patches are applied promptly. An upgrade is merged only after the full test suite passes three times in a row and the SSRF regression tests pass.

## Scope

Security issues in Lilith itself are in scope for this policy.

Vulnerabilities discovered in third-party systems while *using* Lilith are not vulnerabilities in Lilith and must not be reported as Lilith security issues. Report those to the owner of the affected system instead.

## Responsible Disclosure

Please allow reasonable time for a fix before any public disclosure. We will do our best to acknowledge reports promptly and keep you informed of remediation progress.
