# Changelog

All notable changes to RiskLatch are documented in this file.

## [Unreleased]

### Security & Reliability Hardening
- Refactored `app.py` into a `create_app()` application factory with fail-closed `APP_ENV=production` secret/password validation, strict integer/email/HTTPS URL parsing, and `ProxyFix` support (`TRUST_PROXY_HOPS`).
- Added defensive HTTP response headers (`Content-Security-Policy`, `Permissions-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: private, no-store`) and generic `400`/`404`/`413`/`500` error handlers without stack trace disclosure.
- Hardened SQLite lifecycle with WAL mode, `PRAGMA synchronous=NORMAL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, thread-safe schema initialization, and rollback-safe `db()` context management.
- Added `/health` database readiness endpoint, `%PDF-` upload validation, symlink-safe path containment, and CSV formula injection neutralization in `/reports/compliance.csv`.
- Hardened `Dockerfile` (non-root `risklatch` user, `APP_ENV=production`, `HEALTHCHECK`, bounded Gunicorn timeouts) and `compose.yaml` (`read_only: true`, `cap_drop: ALL`, `no-new-privileges`, `tmpfs`, optional `.env`).
- Added `.env.example`, `.dockerignore`, `.gitignore`, `static/app.js` (replacing inline script behavior), expanded `.github/workflows/tests.yml` (Ruff, Bandit, `pip-audit`, pytest, Docker Compose config, Docker build), `test_security_hardening.py`, and Phase 3 documentation (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`).
- Updated `snapshot.py` manifest validation to raise `TypeError` on non-mapping manifests alongside duplicate-entry, path-traversal, and size-cap checks.

## [2.0.0] — Initial RiskLatch Operations Release
- Implemented vendor compliance tracking, project requirements, invoice clearance workflow, renewal monitoring, broker reminders, PDF extraction, shared login throttling, and `snapshot.py` backup/restore.
