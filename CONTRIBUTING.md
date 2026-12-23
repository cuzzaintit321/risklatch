# Contributing to RiskLatch

Thank you for contributing to RiskLatch.

## Local Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest ruff bandit pip-audit
export SECRET_KEY="local-dev-secret-key-at-least-32-chars-001"
export ADMIN_PASSWORD="local-dev-admin-password-001"
export DATA_DIR="./local-data"
export SECURE_COOKIE="0"
flask --app app run --port 8125
```

## Verification Before Submitting a PR

Run all unit, security, lint, dependency, and container configuration checks:

```bash
python -m pytest -v test_access.py test_snapshot.py test_security_hardening.py
ruff check .
bandit -r app.py snapshot.py -ll
pip-audit -r requirements.txt
docker compose config -q
```

## Contribution Guidelines

- Keep changes focused, minimal, and backed by automated tests.
- Never commit `.env`, real vendor PDFs, certificates, or credentials.
- Use parameterized SQLite queries (`?` placeholders) and maintain strict path containment for any file operations.
- Update documentation (`README.md`, `docs/ARCHITECTURE.md`, `.env.example`, and `CHANGELOG.md`) when adding configuration options or routes.
