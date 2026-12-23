# Security Policy

## Supported Versions

Security updates are maintained on the `main` branch of RiskLatch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, credential leaks, or tenant/vendor document exposure flaws.

Instead, report findings privately through GitHub Security Advisories or contact the maintainer via [jasonpauledwards.com](https://jasonpauledwards.com/) with:

- A description of the vulnerability and affected endpoints or files.
- Reproduction steps or a minimal proof of concept.
- Any suggested remediation or configuration mitigation.

## Security Architecture Notes

- **Secrets:** `APP_ENV=production` enforces minimum entropy lengths (`>= 32` characters for `SECRET_KEY`, `>= 12` characters for `ADMIN_PASSWORD`) and rejects common placeholder values.
- **Session & CSRF Protection:** Sessions use `HttpOnly`, `SameSite=Lax`, and configurable `Secure` cookies bound to a server-side HMAC tag of `ADMIN_PASSWORD` so password rotation invalidates active sessions. All state-changing requests require a per-session CSRF token.
- **Rate Limiting:** Login and portal abuse is bounded via SQLite-backed fixed-window attempt counters shared across Gunicorn workers.
- **Upload & Path Safety:** PDF uploads enforce a 15 MB limit, `%PDF-` header inspection, strict filename sanitization, symlink rejection, and containment checks within `DATA_DIR/uploads`.
- **CSV & HTTP Hardening:** Compliance CSV exports neutralize spreadsheet formula prefixes, and HTTP responses set `Cache-Control: private, no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and a strict `Content-Security-Policy`.
