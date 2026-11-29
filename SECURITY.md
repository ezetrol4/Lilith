# Security Policy

## Supported Versions

V1.x is currently supported.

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

## Deployment Model

Lilith is a **single-user, local** tool. It has **no authentication or authorization**: anyone who can send HTTP requests to it can start scans and read all stored scan results.

Secure defaults (no configuration needed):

- `DEBUG` is off unless explicitly enabled with `DJANGO_DEBUG=True`.
- Only `localhost`, `127.0.0.1` and `[::1]` are accepted as `Host`. Other hosts get `400`, which blocks DNS rebinding. Wildcard `DJANGO_ALLOWED_HOSTS` entries are refused.
- `X-Forwarded-Host`, `X-Forwarded-Port` and `X-Forwarded-Proto` are not trusted.
- No CORS headers are sent, and CSRF protection is enforced on every endpoint that starts a scan.
- If `DJANGO_SECRET_KEY` is missing, a random per-process key is used. Published example keys are never used.
- Rejected scan targets get fixed messages that do not reveal resolved internal addresses, DNS details or credentials.

**Remote or multi-user deployment is not supported in V1.1.** Exposing Lilith beyond the local machine requires, at minimum:

- authentication and per-user authorization for the UI and API;
- TLS, with HSTS, secure session/CSRF cookies and an HTTPS redirect;
- a reverse proxy explicitly configured for the forwarded headers it sets;
- network access controls and rate limiting.

None of these are provided by Lilith. Reports that depend on an exposed deployment without these controls are out of scope.

## Scope

Security issues in Lilith itself are in scope for this policy.

Vulnerabilities discovered in third-party systems while *using* Lilith are not vulnerabilities in Lilith and must not be reported as Lilith security issues. Report those to the owner of the affected system instead.

## Responsible Disclosure

Please allow reasonable time for a fix before any public disclosure. We will do our best to acknowledge reports promptly and keep you informed of remediation progress.
