![RiskLatch](assets/cover.png)

# RiskLatch v2.0 — Risk Operations Platform

**Lock Down Risk. Unlock Confidence.**

[![Application smoke tests](https://github.com/cuzzaintit321/risklatch/actions/workflows/tests.yml/badge.svg)](https://github.com/cuzzaintit321/risklatch/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3776AB)
![Flask](https://img.shields.io/badge/Flask-000000)
![Docker](https://img.shields.io/badge/Docker-2496ED)
![Status](https://img.shields.io/badge/status-development-orange)

RiskLatch is a self-hosted vendor compliance and risk operations platform designed for commercial contractors, property managers and facilities teams. It brings insurance documentation, vendor requirements, renewal tracking and payment review into a centralized workspace.

> **Development preview:** RiskLatch currently supports one organization and is intended for evaluation with synthetic data. It is not a production-ready compliance or insurance verification service.

## Engineering overview

A vendor-risk application that centralizes insurance documents, compliance records, renewal tracking and payment review. It provides a controlled single-organization evaluation workflow, not a substitute for independent insurance/legal verification or a production-ready multi-tenant service.

**Source map**

- [`app.py`](app.py) — Flask application.
- [`templates`](templates) — Operator workflows.
- [`snapshot.py`](snapshot.py) — Backup and restore.
- [`docs`](docs) — Architecture and security notes.
- [`test_security_hardening.py`](test_security_hardening.py) — Security regression suite.

## Contents

- [The problem](#the-problem)
- [Capabilities](#capabilities)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [API and route overview](#api-and-route-overview)
- [Security and limitations](#security-and-limitations)
- [Automated validation](#automated-validation)
- [Backup and recovery drill](#backup-and-recovery-drill)
- [Roadmap](#roadmap)

## The problem

Contractors and property managers frequently rely on spreadsheets, shared folders and email threads to track vendor insurance, licenses and payment documentation. Missing paperwork, expired coverage and inconsistent project requirements can create costly operational risks.

RiskLatch aims to replace fragmented administrative workflows with a single, reviewable record of vendor compliance.

## Capabilities

| Module | Current capabilities |
| --- | --- |
| Vendor management | Centralized vendor records and document checklists |
| Document management | PDF uploads for insurance certificates, W-9s and lien waivers |
| Vendor portal | Private upload links for external document submissions |
| Insurance review | PDF text extraction and human-reviewed coverage limits and expiration dates |
| Project compliance | Project creation, vendor assignments and configurable requirements |
| Coverage tracking | General liability, umbrella, workers' compensation employer liability and commercial auto requirements |
| License tracking | Vendor license requirements and review |
| Renewal management | Expiration indicators and 60-day renewal calendar |
| Payment review | Invoice queue, lien waiver attestations and advisory clearance decisions |
| Communications | Reminder drafts and optional SMTP delivery initiated by an operator |
| Reporting | Compliance CSV exports and audit activity |

### Designed for

- General contractors managing subcontractors across multiple projects
- Commercial property management teams coordinating service vendors
- Facilities and maintenance departments tracking contractor documentation
- Risk and accounts payable teams reviewing compliance before payment

## How it works

1. **Onboard:** Create a vendor record and configure the applicable requirements.
2. **Collect:** Share a private upload link with the vendor or its insurance representative.
3. **Review:** Examine submitted documents, original policies and endorsements; record coverage details and review decisions.
4. **Assign:** Associate vendors with projects and monitor applicable requirements.
5. **Monitor:** Review expiration indicators, renewal calendars and missing documentation.
6. **Communicate:** Generate reminder drafts and send them manually when SMTP is configured.
7. **Review payment:** Record invoice-level attestations and advisory payment recommendations.
8. **Report:** Export compliance information and review recorded audit activity.

Payment recommendations do not authorize, block or execute payments in an accounting system.

## Architecture

RiskLatch uses a lightweight Python web application designed for straightforward self-hosting.

| Layer | Technology |
| --- | --- |
| Application | Python / Flask |
| Interface | Server-rendered HTML and CSS |
| Database | SQLite |
| Document processing | PyPDF text extraction |
| Application server | Gunicorn |
| Deployment | Docker / Docker Compose |
| Email | Configurable SMTP |

```mermaid
flowchart LR
    A[Administrator] --> B[RiskLatch web application]
    C[Vendor or broker] --> D[Private upload portal]
    D --> B
    B --> E[(SQLite database)]
    B --> F[Document storage]
    B --> G[PDF text extraction]
    B --> H[Optional SMTP]
    B --> I[CSV reporting]
```

## Getting started

### Prerequisites

- Linux host or another Docker-compatible environment
- Docker Engine and Docker Compose
- OpenSSL
- Git

### Installation

```bash
git clone https://github.com/cuzzaintit321/risklatch.git
cd risklatch
chmod +x setup.sh
./setup.sh
```

The repository is private; authenticated GitHub access is required. The setup script generates administrator credentials, stores configuration in `.env` and starts the application.

The setup script keeps ADMIN_PASSWORD in the private .env file. Set RISKLATCH_PORT=8126 there before running setup if FieldForge occupies 8125. Use the port reported by setup for both the URL and any SSH tunnel.

By default, open **http://localhost:8125** on the Docker host. For remote evaluation, use SSH port forwarding:

```bash
ssh -N -L 8125:127.0.0.1:8125 user@server
```

Sign in and open `/operations` to access the v2.0 operations workspace.

### Container management

```bash
docker compose ps
docker compose logs -f
docker compose up -d --build
docker compose down
```

Back up the named data volume before upgrading. Do not use `docker compose down -v` unless you intend to delete persistent data. The original SubClear volume is not automatically migrated when renaming the Compose project.

## Configuration

Copy [`.env.example`](.env.example) to `.env` (or run `./setup.sh`). Never commit `.env` or real vendor documents to GitHub.

| Setting | Default | Purpose |
| --- | --- | --- |
| `SECRET_KEY` | Required | Session & CSRF signing key (`>= 32` chars when `APP_ENV=production`) |
| `ADMIN_PASSWORD` | Required | Administrator sign-in secret (`>= 12` chars when `APP_ENV=production`) |
| `APP_ENV` | `""` (`production` in Docker) | Enforces strong secrets when set to `production` |
| `DATA_DIR` | `data` (`/app/data` in Docker) | SQLite database and uploaded PDF directory |
| `SECURE_COOKIE` | `1` | Set to `1` behind HTTPS reverse proxy; `0` only for local HTTP |
| `SESSION_HOURS` | `12` | Admin session lifetime in hours (`1`–`168`) |
| `TRUST_PROXY_HOPS` | `0` | Reverse proxy hops trusted by `ProxyFix` (`0`–`5`) |
| `RISKLATCH_PORT` | `8125` | Localhost port published by `compose.yaml` |
| `PUBLIC_BASE_URL` | `""` | HTTPS base URL used in external upload portal links |
| `SMTP_HOST` / `SMTP_PORT` | `""` / `587` | SMTP server host and STARTTLS port |
| `SMTP_FROM` / `SMTP_USER` / `SMTP_PASSWORD` | `""` | Optional SMTP sender credentials |

Email reminders are manually generated and sent; scheduled delivery is not implemented. Use a trusted reverse proxy with HTTPS for any network-accessible evaluation. Do not expose plain HTTP to the public internet.

## API and route overview

| Area | Endpoints | Notes |
| --- | --- | --- |
| Health & Auth | `GET /health`, `GET/POST /login`, `POST /logout` | SQLite health probe, HMAC password check, rate limiting (`429`) |
| Vendors & Portal | `GET /`, `POST /vendors`, `GET /vendors/{id}`, `POST /vendors/{id}/rotate`, `POST /vendors/{id}/requirements`, `GET/POST /portal/{token}` | Tokenized vendor PDF upload portal (`%PDF-` verified, 15 MB cap) |
| Documents | `POST /docs/{id}/review`, `GET /files/{id}` | Coverage review & sandboxed PDF file download |
| Operations | `GET /operations`, `POST /projects`, `POST /assignments`, `POST /invoices`, `POST /invoices/{id}/decision` | Project thresholds & advisory payment clearance |
| Reminders & Export | `POST /reminders/queue`, `POST /reminders/{id}/send`, `GET /reports/compliance.csv` | STARTTLS SMTP dispatch & formula-safe CSV export |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md) for architecture details, vulnerability reporting, development guidelines, and release notes.

## Security and limitations

RiskLatch is an early-stage prototype. **Use synthetic documents only.** Real W-9s, insurance policies and other sensitive records should not be uploaded until appropriate encryption, access controls, retention policies, malware scanning, rate limiting, audit hardening and independent security review are implemented.

- Single-organization deployment; no multi-tenant isolation or multi-user role management.
- Upload links are reusable bearer credentials until rotated.
- PDF text extraction is not OCR and may not read scanned documents.
- Insurance coverage and endorsements require qualified human review. A certificate alone does not establish coverage.
- Invoice-specific waiver attestations are not a complete electronic signature or legal waiver management system.
- Payment decisions are advisory; accounting integrations and automated payment holds are not implemented.
- No subscription billing, SMS or scheduled reminder service.
- No production security audit or assurance of regulatory compliance.

RiskLatch does not provide legal, accounting or insurance advice.

## Roadmap

The following items are planned, not currently available.

| Milestone | Planned work |
| --- | --- |
| Security foundation | Multi-tenancy, role-based access, encrypted storage, upload hardening and security testing |
| Document intelligence | OCR, structured ACORD extraction, confidence scores and reviewer workflows |
| Automation | Scheduled renewal notifications, broker follow-ups and escalation rules |
| Integrations | QuickBooks Online, Procore, REST API and webhooks |
| Commercial platform | Subscription billing, organization onboarding and operational monitoring |
| Enterprise capabilities | SSO, advanced reporting, configurable policies and audit exports |

## Project status

RiskLatch v2.0 is under active development. The current release focuses on validating core compliance and risk operations workflows before introducing production-grade automation and commercial integrations.

---

**RiskLatch** · Vendor Compliance · Insurance Review · Risk Operations

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.

## automated validation

[CI workflow](https://github.com/cuzzaintit321/risklatch/actions/workflows/tests.yml): Isolated authentication and route smoke tests and Docker build; vendor upload and email delivery require functional acceptance.

## Backup and recovery drill

Run from the repository root on the Docker host. Choose a private backup directory outside the repository. The archive contains sensitive records and referenced uploads. Keep it encrypted at rest and transfer a protected copy offsite. Keep configuration secrets separately. Pause document changes during capture. If any required file is missing the command fails.

```sh
(
  set -eu
  umask 077
  folder=$(mktemp -d "$HOME/risklatch-backup.XXXXXXXX")
  docker compose exec -T web python - backup < snapshot.py > "$folder/snapshot.zip"
  python3 snapshot.py restore "$folder/snapshot.zip" "$folder/recovered"
  printf 'Verified snapshot in %s\n' "$folder"
)
```

Restore only trusted archives. The restore command requires a new directory and checks file hashes, SQLite integrity and foreign keys. It leaves the live deployment alone. Run a separate isolated instance against the recovered directory before switching over. The recovery drill creates a plaintext copy, so protect that directory as carefully as the original data.

## Sign-in limits

Each client address has a fixed one-minute allowance of 15 sign-in attempts. The server returns HTTP 429 with Retry-After when the allowance is exhausted. Clients behind a common proxy may share this allowance. Apply per-client limits at the trusted proxy as well. SQLite 3.35 or newer is required.
