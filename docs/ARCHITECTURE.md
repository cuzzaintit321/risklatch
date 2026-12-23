# RiskLatch Architecture

## Overview

RiskLatch is a single-tenant Flask + SQLite web application served behind Gunicorn for managing vendor insurance compliance, project assignments, document reviews, renewal reminders, and advisory invoice clearance decisions.

```mermaid
flowchart LR
    Admin["Administrator Browser"] -->|HTTPS / Session Cookie + CSRF| Proxy["Reverse Proxy (optional ProxyFix)"]
    Vendor["Vendor / Broker Browser"] -->|HTTPS / Bearer Portal Token| Proxy
    Proxy --> Gunicorn["Gunicorn (2 workers) + Flask app.py"]
    Gunicorn --> DB[("SQLite WAL: DATA_DIR/app.db")]
    Gunicorn --> Uploads[("Sandboxed PDFs: DATA_DIR/uploads/")]
    Gunicorn --> PyPDF["pypdf text extraction"]
    Gunicorn -.->|Optional manual send| SMTP["SMTP Server (STARTTLS)"]
    Snapshot["snapshot.py CLI"] --> DB
    Snapshot --> Uploads
```

## Core Components

- **`app.py` (`create_app`)**: Application factory initializing configuration, `ProxyFix` (when `TRUST_PROXY_HOPS > 0`), security headers, error handlers, CSRF & session verification (`before_request`), SQLite schema initialization, and routes.
- **Database (`DATA_DIR/app.db`)**: SQLite configured with `WAL`, `foreign_keys=ON`, `synchronous=NORMAL`, and `busy_timeout=5000`. Tables store `vendors`, `docs`, `projects`, `assignments`, `invoices`, `reminders`, `audit`, and `login_windows`.
- **Upload Storage (`DATA_DIR/uploads`)**: PDF submissions are sanitized with `secure_filename`, verified for `%PDF-` magic bytes, capped at 15 MB, stored with randomized prefixes, and served exclusively via resolved path containment checks.
- **`snapshot.py`**: Online SQLite `backup()` + SHA-256 manifest ZIP exporter and strict fresh-directory restorer with duplicate-entry, path-traversal, entry-size, and checksum verification.
- **`static/` & `templates/`**: Server-rendered Jinja2 templates (`autoescape` enabled) and minimal DOM event logic (`static/app.js`) compliant with `script-src 'self'` CSP.

## Security & Trust Boundaries

1. **Administrator Authentication**: `ADMIN_PASSWORD` is verified via keyed HMAC comparison (`hmac.compare_digest`), rate-limited in `login_windows` (15 attempts/minute), and bound into the session via `admin_tag` so password rotation invalidates existing sessions.
2. **Vendor Portal (`/portal/<token>`)**: Scoped exclusively to PDF document uploads for the matching vendor token; enforces CSRF token matching, file extension/magic-header checks, and rate limiting.
3. **Database & File Operations**: All SQL statements use parameterized bindings, all uploaded filenames are validated against `SAFE_STORED_RE` without symlinks, and compliance CSV exports escape formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`).
