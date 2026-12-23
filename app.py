"""Compliance and risk operations web application for RiskLatch."""

import csv
import hmac
import io
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import threading
import time
from contextlib import contextmanager
from datetime import date, timedelta
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlparse

from flask import (
    Flask,
    Response,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from pypdf import PdfReader
from pypdf.errors import PyPdfError
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

MAX_UPLOAD_BYTES = 15 * 1024 * 1024
MAX_NUMBER = 1_000_000_000
MAX_TEXT_LENGTH = 200
MAX_NOTES_LENGTH = 4000
ALLOWED_DOC_KINDS = ("COI", "W-9", "Lien waiver", "Endorsement", "License")
ALLOWED_DOC_STATUSES = ("Approved", "Rejected", "Pending")
ALLOWED_INVOICE_STATUSES = ("Pending", "Review needed", "Recommended for payment")
ALLOWED_PDF_MIMETYPES = {"", "application/pdf", "application/x-pdf", "application/octet-stream"}
PUBLIC_ENDPOINTS = {"login", "portal", "static", "health"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
WEAK_SECRETS = {
    "changeme",
    "secret",
    "password",
    "admin",
    "default",
    "risklatch",
    "123456",
    "12345678",
}

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
SAFE_STORED_RE = re.compile(r"^[A-Za-z0-9._-]+\.pdf$")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS login_windows(
    bucket TEXT PRIMARY KEY,
    window INTEGER NOT NULL,
    hits INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_windows_age ON login_windows(window);
CREATE TABLE IF NOT EXISTS vendors(
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT,
    broker TEXT,
    token TEXT UNIQUE,
    limit_required INTEGER DEFAULT 1000000,
    umbrella INTEGER DEFAULT 0,
    additional INTEGER DEFAULT 1,
    created TEXT
);
CREATE TABLE IF NOT EXISTS docs(
    id INTEGER PRIMARY KEY,
    vendor INTEGER REFERENCES vendors(id),
    kind TEXT,
    filename TEXT,
    stored TEXT,
    expiry TEXT,
    coverage INTEGER,
    umbrella INTEGER,
    additional INTEGER DEFAULT 0,
    status TEXT DEFAULT 'Pending',
    notes TEXT,
    extracted TEXT,
    created TEXT
);
CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY,
    vendor INTEGER,
    action TEXT,
    created TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS projects(
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    liability INTEGER NOT NULL,
    umbrella INTEGER NOT NULL,
    additional INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS assignments(
    project INTEGER REFERENCES projects(id),
    vendor INTEGER REFERENCES vendors(id),
    PRIMARY KEY(project, vendor)
);
CREATE TABLE IF NOT EXISTS invoices(
    id INTEGER PRIMARY KEY,
    vendor INTEGER REFERENCES vendors(id),
    project INTEGER REFERENCES projects(id),
    reference TEXT NOT NULL,
    cents INTEGER NOT NULL,
    status TEXT DEFAULT 'Pending',
    notes TEXT DEFAULT '',
    created TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reminders(
    id INTEGER PRIMARY KEY,
    vendor INTEGER REFERENCES vendors(id),
    recipient TEXT,
    subject TEXT,
    body TEXT,
    status TEXT DEFAULT 'Queued',
    created TEXT DEFAULT CURRENT_TIMESTAMP
);
"""

MIGRATION_QUERIES = {
    ("vendors", "workers"): "ALTER TABLE vendors ADD COLUMN workers INTEGER DEFAULT 0",
    ("vendors", "auto"): "ALTER TABLE vendors ADD COLUMN auto INTEGER DEFAULT 0",
    ("vendors", "license"): "ALTER TABLE vendors ADD COLUMN license INTEGER DEFAULT 0",
    ("docs", "workers"): "ALTER TABLE docs ADD COLUMN workers INTEGER DEFAULT 0",
    ("docs", "auto"): "ALTER TABLE docs ADD COLUMN auto INTEGER DEFAULT 0",
}

_DB_LOCK = threading.Lock()
_INITIALIZED_DBS: set[Path] = set()


def _parse_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"Invalid integer for {name}") from exc
    if not (minimum <= value <= maximum):
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}")
    return value


def _validate_secrets(secret_key: str, admin_password: str, app_env: str) -> None:
    if not secret_key.strip() or not admin_password.strip():
        raise RuntimeError("Set SECRET_KEY and ADMIN_PASSWORD")
    if app_env == "production":
        if len(secret_key.strip()) < 32 or secret_key.strip().lower() in WEAK_SECRETS:
            raise RuntimeError("SECRET_KEY must be at least 32 characters in production mode")
        if len(admin_password.strip()) < 12 or admin_password.strip().lower() in WEAK_SECRETS:
            raise RuntimeError("ADMIN_PASSWORD must be at least 12 characters in production mode")


def _data_dir() -> Path:
    configured = current_app.config.get("DATA_DIR") if current_app else None
    return Path(configured or os.getenv("DATA_DIR", "data"))


def _ensure_uploads_dir() -> Path:
    root_dir = _data_dir()
    root_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    uploads_dir = root_dir / "uploads"
    uploads_dir.mkdir(mode=0o700, exist_ok=True)
    return uploads_dir


def _ensure_db(db_path: Path) -> None:
    resolved = db_path.resolve()
    with _DB_LOCK:
        if resolved in _INITIALIZED_DBS and resolved.exists():
            return
        _ensure_uploads_dir()
        conn = sqlite3.connect(resolved, timeout=30.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.executescript(SCHEMA_SQL)
            existing_columns = {
                table: {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                for table in ("vendors", "docs")
            }
            for (table, column), query in MIGRATION_QUERIES.items():
                if column not in existing_columns[table]:
                    conn.execute(query)
            conn.commit()
        finally:
            conn.close()
        _INITIALIZED_DBS.add(resolved)


@contextmanager
def db():
    """Yield an initialized SQLite connection that commits or rolls back and always closes."""
    db_path = _data_dir() / "app.db"
    _ensure_db(db_path)
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _admin_password() -> str:
    configured = current_app.config.get("ADMIN_PASSWORD_OVERRIDE")
    if configured is not None:
        return configured
    return os.getenv("ADMIN_PASSWORD", "")


def _admin_tag() -> str:
    admin_password = _admin_password()
    if not admin_password:
        return ""
    return hmac.digest(
        current_app.secret_key.encode(),
        b"admin:" + admin_password.encode(),
        "sha256",
    ).hex()


def _verify_password(candidate: str, expected: str, secret_key: str) -> bool:
    if not expected:
        return False
    digest_a = hmac.digest(secret_key.encode(), candidate.encode(), "sha256")
    digest_b = hmac.digest(secret_key.encode(), expected.encode(), "sha256")
    return hmac.compare_digest(digest_a, digest_b)


def log_audit(conn: sqlite3.Connection, vendor_id: int, action: str) -> None:
    """Record an audit log action for a vendor."""
    conn.execute("INSERT INTO audit(vendor, action) VALUES(?, ?)", (vendor_id, action))


def csrf() -> str:
    """Return or initialize the per-session CSRF token."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def reserve_attempt(address: str, purpose: str, secret: str, limit: int) -> int:
    """Enforce a fixed 60-second rate limit window shared across Gunicorn workers."""
    now = int(time.time())
    window = now // 60
    bucket = hmac.digest(secret.encode(), (purpose + ":" + address).encode(), "sha256").hex()
    with db() as conn:
        conn.execute("DELETE FROM login_windows WHERE window < ?", (window,))
        row = conn.execute(
            """
            INSERT INTO login_windows VALUES (?, ?, 1)
            ON CONFLICT(bucket) DO UPDATE SET
                hits=CASE WHEN window=excluded.window THEN hits+1 ELSE 1 END,
                window=excluded.window
            RETURNING hits
            """,
            (bucket, window),
        ).fetchone()
    return 60 - now % 60 if row[0] > limit else 0


def _vendor_or_404(conn: sqlite3.Connection, vendor_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM vendors WHERE id=?", (vendor_id,)).fetchone()
    if not row:
        abort(404)
    return row


def _number(name: str, default: int | None = 0) -> int:
    raw = request.form.get(name)
    if raw is None or raw.strip() == "":
        if default is None:
            abort(400)
        return default
    try:
        value = int(raw)
    except ValueError:
        abort(400)
    if not (0 <= value <= MAX_NUMBER):
        abort(400)
    return value


def _validate_email(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > 254 or not EMAIL_RE.fullmatch(cleaned):
        abort(400, "Invalid email address")
    return cleaned


def _validate_https_url(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned or any(ch in cleaned for ch in ("\r", "\n", " ", "\t")):
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        return ""
    return cleaned.rstrip("/")


def _sanitize_pdf_filename(raw_name: str, kind: str) -> str:
    cleaned = secure_filename(raw_name or "")
    stem = cleaned[:-4].strip("._-") if cleaned.lower().endswith(".pdf") else ""
    if not stem:
        stem = kind.lower().replace(" ", "-")
    return f"{stem[:110]}.pdf"


def _resolve_upload_path(uploads_dir: Path, stored: str, must_exist: bool) -> Path:
    if not stored or ".." in stored or not SAFE_STORED_RE.fullmatch(stored):
        abort(404 if must_exist else 400)
    if Path(stored).name != stored:
        abort(404 if must_exist else 400)
    base_dir = uploads_dir.resolve()
    raw_target = base_dir / stored
    if raw_target.is_symlink():
        abort(404 if must_exist else 400)
    target = raw_target.resolve()
    if not target.is_relative_to(base_dir) or target.parent != base_dir:
        abort(404 if must_exist else 400)
    if must_exist and not target.is_file():
        abort(404)
    return target


def _csv_safe_cell(value: str) -> str:
    if value and (
        value[0] in ("=", "+", "-", "@", "\t", "\r", "\n")
        or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def gaps(
    conn: sqlite3.Connection,
    vendor_row: sqlite3.Row,
    project_row: sqlite3.Row | None = None,
    invoice: bool = False,
) -> list[str]:
    """Compute compliance deficiencies for a vendor and optional project assignment."""
    docs = conn.execute("SELECT * FROM docs WHERE vendor=?", (vendor_row["id"],)).fetchall()
    today = date.today().isoformat()
    out: list[str] = []
    liability = max(vendor_row["limit_required"], project_row["liability"] if project_row else 0)
    umbrella = max(vendor_row["umbrella"], project_row["umbrella"] if project_row else 0)
    additional = vendor_row["additional"] or (project_row and project_row["additional"])
    cois = [
        doc
        for doc in docs
        if doc["kind"] == "COI"
        and doc["status"] == "Approved"
        and doc["expiry"]
        and doc["expiry"] >= today
    ]
    if not any(
        (doc["coverage"] or 0) >= liability
        and (doc["umbrella"] or 0) >= umbrella
        and (doc["workers"] or 0) >= vendor_row["workers"]
        and (doc["auto"] or 0) >= vendor_row["auto"]
        and (not additional or doc["additional"])
        for doc in cois
    ):
        out.append("Current COI meeting all coverage and endorsement requirements")
    if not any(doc["kind"] == "W-9" and doc["status"] == "Approved" for doc in docs):
        out.append("Approved W-9")
    if vendor_row["license"] and not any(
        doc["kind"] == "License"
        and doc["status"] == "Approved"
        and doc["expiry"]
        and doc["expiry"] >= today
        for doc in docs
    ):
        out.append("Current approved license")
    if invoice:
        out.append("Invoice-specific lien waiver and contractual payment review required")
    return out


def create_app(
    *,
    secret_key: str | None = None,
    admin_password: str | None = None,
    data_dir: str | Path | None = None,
    app_env: str | None = None,
    secure_cookie: bool | None = None,
    trust_proxy_hops: int | None = None,
) -> Flask:
    """Build and configure a hardened RiskLatch Flask application instance."""
    resolved_secret = os.getenv("SECRET_KEY", "") if secret_key is None else secret_key
    resolved_password = os.getenv("ADMIN_PASSWORD", "") if admin_password is None else admin_password
    resolved_env = (os.getenv("APP_ENV", "") if app_env is None else app_env).strip().lower()
    _validate_secrets(resolved_secret, resolved_password, resolved_env)

    application = Flask(__name__)
    application.secret_key = resolved_secret
    session_hours = _parse_int_env("SESSION_HOURS", 12, 1, 168)
    is_secure_cookie = (
        os.getenv("SECURE_COOKIE", "1") == "1" if secure_cookie is None else secure_cookie
    )
    application.config.update(
        MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
        SESSION_COOKIE_NAME="risklatch_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=is_secure_cookie,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=session_hours),
    )
    if data_dir is not None:
        application.config["DATA_DIR"] = str(data_dir)
    if admin_password is not None:
        application.config["ADMIN_PASSWORD_OVERRIDE"] = admin_password

    hops = (
        _parse_int_env("TRUST_PROXY_HOPS", 0, 0, 5)
        if trust_proxy_hops is None
        else trust_proxy_hops
    )
    if hops > 0:
        application.wsgi_app = ProxyFix(application.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)

    application.jinja_env.globals["csrf"] = csrf

    with application.app_context():
        _ensure_db(_data_dir() / "app.db")

    _register_hooks_and_routes(application)
    return application


def _register_hooks_and_routes(application: Flask) -> None:
    @application.after_request
    def protect_records(response):
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "img-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        return response

    @application.before_request
    def guard():
        if request.method in STATE_CHANGING_METHODS:
            token = session.get("csrf")
            provided = request.form.get("csrf", "")
            if (
                not isinstance(token, str)
                or not token
                or not hmac.compare_digest(provided.encode(), token.encode())
            ):
                abort(400)
        if request.endpoint not in PUBLIC_ENDPOINTS:
            session_tag = session.get("admin_tag")
            expected_tag = _admin_tag()
            if (
                not isinstance(session_tag, str)
                or not expected_tag
                or not hmac.compare_digest(session_tag, expected_tag)
            ):
                return redirect(url_for("login"))

    @application.errorhandler(400)
    def handle_bad_request(err):
        return Response(err.description or "Bad request", status=400, mimetype="text/plain")

    @application.errorhandler(404)
    def handle_not_found(_err):
        return Response("Not found", status=404, mimetype="text/plain")

    @application.errorhandler(413)
    def handle_too_large(_err):
        return Response("Upload exceeds 15 MB limit", status=413, mimetype="text/plain")

    @application.errorhandler(500)
    def handle_server_error(err):
        application.logger.exception("Unhandled application error: %s", type(err).__name__)
        return Response("Internal server error", status=500, mimetype="text/plain")

    @application.get("/health")
    def health():
        try:
            with db() as conn:
                conn.execute("SELECT 1").fetchone()
            return {"status": "ok"}, 200
        except (sqlite3.Error, OSError):
            application.logger.exception("Health check failed")
            return {"status": "error"}, 503

    @application.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            retry = reserve_attempt(
                request.remote_addr or "unknown", "login", current_app.secret_key, 15
            )
            if retry:
                return "Too many login attempts", 429, {"Retry-After": str(retry)}
            if _verify_password(
                request.form.get("password", ""), _admin_password(), current_app.secret_key
            ):
                session.clear()
                session.permanent = True
                session["admin"] = True
                session["admin_tag"] = _admin_tag()
                return redirect("/")
            flash("Invalid password")
        return render_template("login.html")

    @application.post("/logout")
    def logout():
        session.clear()
        return redirect("/login")

    @application.get("/")
    def home():
        soon_cutoff = (date.today() + timedelta(days=30)).isoformat()
        today = date.today().isoformat()
        with db() as conn:
            rows = []
            for vendor_row in conn.execute("SELECT * FROM vendors ORDER BY id DESC"):
                docs = conn.execute(
                    "SELECT * FROM docs WHERE vendor=?", (vendor_row["id"],)
                ).fetchall()
                missing = gaps(conn, vendor_row)
                expiring = any(
                    doc["kind"] == "COI"
                    and doc["status"] == "Approved"
                    and doc["expiry"]
                    and today <= doc["expiry"] <= soon_cutoff
                    for doc in docs
                )
                rows.append((vendor_row, missing, expiring))
        return render_template("home.html", rows=rows)

    @application.post("/vendors")
    def add():
        name = request.form.get("name", "").strip()
        if not name or len(name) > MAX_TEXT_LENGTH:
            abort(400)
        email = _validate_email(request.form.get("email"))
        broker = _validate_email(request.form.get("broker"))
        limit_required = _number("limit", default=1_000_000)
        umbrella = _number("umbrella", default=0)
        additional = int("additional" in request.form)
        with db() as conn:
            cur = conn.execute(
                """
                INSERT INTO vendors(name, email, broker, token, limit_required, umbrella, additional, created)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    email,
                    broker,
                    secrets.token_urlsafe(32),
                    limit_required,
                    umbrella,
                    additional,
                    date.today().isoformat(),
                ),
            )
            log_audit(conn, cur.lastrowid, "Vendor created")
        return redirect("/")

    @application.get("/vendors/<int:i>")
    def detail(i: int):
        with db() as conn:
            vendor_row = _vendor_or_404(conn, i)
            docs = conn.execute(
                "SELECT * FROM docs WHERE vendor=? ORDER BY id DESC", (i,)
            ).fetchall()
            events = conn.execute(
                "SELECT * FROM audit WHERE vendor=? ORDER BY id DESC", (i,)
            ).fetchall()
            missing = gaps(conn, vendor_row)
        return render_template(
            "detail.html", v=vendor_row, docs=docs, missing=missing, events=events
        )

    @application.post("/vendors/<int:i>/rotate")
    def rotate(i: int):
        with db() as conn:
            _vendor_or_404(conn, i)
            conn.execute("UPDATE vendors SET token=? WHERE id=?", (secrets.token_urlsafe(32), i))
            log_audit(conn, i, "Upload link rotated")
        return redirect(url_for("detail", i=i))

    @application.route("/portal/<token>", methods=["GET", "POST"])
    def portal(token: str):
        if not TOKEN_RE.fullmatch(token):
            abort(404)
        client_addr = request.remote_addr or "unknown"
        if request.method == "POST":
            retry = reserve_attempt(client_addr, "portal-upload", current_app.secret_key, 30)
            if retry:
                return "Too many upload requests", 429, {"Retry-After": str(retry)}
        with db() as conn:
            vendor_row = conn.execute("SELECT * FROM vendors WHERE token=?", (token,)).fetchone()
            if not vendor_row:
                retry = reserve_attempt(client_addr, "portal-lookup", current_app.secret_key, 60)
                if retry:
                    return "Too many requests", 429, {"Retry-After": str(retry)}
                abort(404)
            if request.method == "POST":
                uploaded = request.files.get("file")
                kind = request.form.get("kind")
                if (
                    not uploaded
                    or not uploaded.filename
                    or kind not in ALLOWED_DOC_KINDS
                    or not uploaded.filename.lower().endswith(".pdf")
                ):
                    abort(400)
                mimetype = (uploaded.mimetype or "").split(";")[0].strip().lower()
                if mimetype not in ALLOWED_PDF_MIMETYPES:
                    abort(400)
                if uploaded.stream.read(5) != b"%PDF-":
                    abort(400)
                uploaded.stream.seek(0)
                stored = f"{secrets.token_hex(24)}.pdf"
                uploads_dir = _ensure_uploads_dir()
                target = _resolve_upload_path(uploads_dir, stored, must_exist=False)
                uploaded.save(target)
                os.chmod(target, 0o600)
                try:
                    reader = PdfReader(target, strict=False)
                    extracted = "\n".join(
                        (page.extract_text() or "") for page in reader.pages[:20]
                    )[:30000]
                except (
                    PyPdfError,
                    OSError,
                    ValueError,
                    TypeError,
                    KeyError,
                    IndexError,
                    RecursionError,
                ):
                    application.logger.warning(
                        "PDF text extraction unavailable for stored document %s", stored
                    )
                    extracted = "Text extraction unavailable; manual review required."
                safe_name = _sanitize_pdf_filename(uploaded.filename, kind)
                conn.execute(
                    """
                    INSERT INTO docs(vendor, kind, filename, stored, extracted, created)
                    VALUES(?, ?, ?, ?, ?, ?)
                    """,
                    (
                        vendor_row["id"],
                        kind,
                        safe_name,
                        stored,
                        extracted,
                        date.today().isoformat(),
                    ),
                )
                log_audit(conn, vendor_row["id"], kind + " uploaded")
                flash("Document received. Awaiting review.")
                return redirect(url_for("portal", token=token))
        return render_template("portal.html", v=vendor_row)

    @application.post("/docs/<int:i>/review")
    def review(i: int):
        status = request.form.get("status")
        if status not in ALLOWED_DOC_STATUSES:
            abort(400)
        expiry = (request.form.get("expiry") or "").strip() or None
        if expiry:
            try:
                date.fromisoformat(expiry)
            except ValueError:
                abort(400)
        coverage = _number("coverage", default=0)
        umbrella = _number("umbrella", default=0)
        workers = _number("workers", default=0)
        auto = _number("auto", default=0)
        notes = request.form.get("notes", "").strip()[:MAX_NOTES_LENGTH]
        with db() as conn:
            doc = conn.execute("SELECT * FROM docs WHERE id=?", (i,)).fetchone()
            if not doc:
                abort(404)
            conn.execute(
                """
                UPDATE docs
                SET status=?, expiry=?, coverage=?, umbrella=?, additional=?, notes=?, workers=?, auto=?
                WHERE id=?
                """,
                (
                    status,
                    expiry,
                    coverage,
                    umbrella,
                    int("additional" in request.form),
                    notes,
                    workers,
                    auto,
                    i,
                ),
            )
            log_audit(conn, doc["vendor"], f"{doc['kind']} reviewed: {status}")
        return redirect(url_for("detail", i=doc["vendor"]))

    @application.get("/docs/<int:i>/download")
    def download(i: int):
        with db() as conn:
            doc = conn.execute("SELECT * FROM docs WHERE id=?", (i,)).fetchone()
        if not doc:
            abort(404)
        uploads_dir = _ensure_uploads_dir().resolve()
        stored = doc["stored"] or ""
        _resolve_upload_path(uploads_dir, stored, must_exist=True)
        download_name = _sanitize_pdf_filename(doc["filename"] or "", doc["kind"] or "document")
        return send_from_directory(
            uploads_dir,
            stored,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=download_name,
        )

    @application.get("/operations")
    def operations():
        cutoff = (date.today() + timedelta(days=60)).isoformat()
        with db() as conn:
            vendors = conn.execute("SELECT * FROM vendors ORDER BY name").fetchall()
            projects = conn.execute("SELECT * FROM projects ORDER BY name").fetchall()
            assignments = conn.execute(
                """
                SELECT a.*, p.name project_name, v.name vendor_name
                FROM assignments a
                JOIN projects p ON p.id=a.project
                JOIN vendors v ON v.id=a.vendor
                """
            ).fetchall()
            invoices = conn.execute(
                """
                SELECT i.*, v.name vendor_name, p.name project_name
                FROM invoices i
                JOIN vendors v ON v.id=i.vendor
                JOIN projects p ON p.id=i.project
                ORDER BY i.id DESC
                """
            ).fetchall()
            reminders = conn.execute(
                "SELECT * FROM reminders ORDER BY id DESC LIMIT 100"
            ).fetchall()
            risks = [(vendor_row, gaps(conn, vendor_row)) for vendor_row in vendors]
            project_risks = [
                (
                    assignment,
                    gaps(
                        conn,
                        _vendor_or_404(conn, assignment["vendor"]),
                        conn.execute(
                            "SELECT * FROM projects WHERE id=?", (assignment["project"],)
                        ).fetchone(),
                    ),
                )
                for assignment in assignments
            ]
            expiring = conn.execute(
                """
                SELECT d.*, v.name vendor_name
                FROM docs d
                JOIN vendors v ON v.id=d.vendor
                WHERE d.status='Approved' AND d.expiry IS NOT NULL AND d.expiry<=?
                ORDER BY d.expiry
                """,
                (cutoff,),
            ).fetchall()
        return render_template(
            "operations.html",
            vs=vendors,
            ps=projects,
            assignments=assignments,
            invoices=invoices,
            reminders=reminders,
            risks=risks,
            project_risks=project_risks,
            exp=expiring,
        )

    @application.post("/projects")
    def create_project():
        name = request.form.get("name", "").strip()
        if not name or len(name) > MAX_TEXT_LENGTH:
            abort(400)
        liability = _number("liability", default=0)
        umbrella = _number("umbrella", default=0)
        with db() as conn:
            conn.execute(
                "INSERT INTO projects(name, liability, umbrella, additional) VALUES(?, ?, ?, ?)",
                (name, liability, umbrella, int("additional" in request.form)),
            )
        return redirect("/operations")

    @application.post("/assignments")
    def assign():
        vendor_id = _number("vendor", default=None)
        project_id = _number("project", default=None)
        with db() as conn:
            vendor_row = _vendor_or_404(conn, vendor_id)
            if not conn.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone():
                abort(404)
            conn.execute("INSERT OR IGNORE INTO assignments VALUES(?, ?)", (project_id, vendor_row["id"]))
            log_audit(conn, vendor_row["id"], f"Assigned to project {project_id}")
        return redirect("/operations")

    @application.post("/vendors/<int:i>/requirements")
    def requirements(i: int):
        liability = _number("liability", default=0)
        umbrella = _number("umbrella", default=0)
        workers = _number("workers", default=0)
        auto = _number("auto", default=0)
        with db() as conn:
            _vendor_or_404(conn, i)
            conn.execute(
                """
                UPDATE vendors
                SET limit_required=?, umbrella=?, additional=?, workers=?, auto=?, license=?
                WHERE id=?
                """,
                (
                    liability,
                    umbrella,
                    int("additional" in request.form),
                    workers,
                    auto,
                    int("license" in request.form),
                    i,
                ),
            )
            log_audit(conn, i, "Requirements updated")
        return redirect(url_for("detail", i=i))

    @application.post("/invoices")
    def invoice():
        vendor_id = _number("vendor", default=None)
        project_id = _number("project", default=None)
        ref = request.form.get("reference", "").strip()
        cents = _number("cents", default=None)
        if not ref or len(ref) > 120 or cents <= 0:
            abort(400)
        with db() as conn:
            if not conn.execute(
                "SELECT 1 FROM assignments WHERE project=? AND vendor=?", (project_id, vendor_id)
            ).fetchone():
                abort(400, "Assign vendor to project first")
            conn.execute(
                "INSERT INTO invoices(vendor, project, reference, cents) VALUES(?, ?, ?, ?)",
                (vendor_id, project_id, ref, cents),
            )
            log_audit(conn, vendor_id, "Invoice queued: " + ref)
        return redirect("/operations")

    @application.post("/invoices/<int:i>/decision")
    def decision(i: int):
        status = request.form.get("status")
        notes = request.form.get("notes", "").strip()
        if status not in ALLOWED_INVOICE_STATUSES or not notes or len(notes) > MAX_NOTES_LENGTH:
            abort(400)
        with db() as conn:
            inv = conn.execute("SELECT * FROM invoices WHERE id=?", (i,)).fetchone()
            if not inv:
                abort(404)
            project_row = conn.execute(
                "SELECT * FROM projects WHERE id=?", (inv["project"],)
            ).fetchone()
            if status == "Recommended for payment" and (
                gaps(conn, _vendor_or_404(conn, inv["vendor"]), project_row)
                or "waiver" not in request.form
            ):
                abort(400, "Resolve compliance gaps and attest invoice-specific waiver review first")
            conn.execute("UPDATE invoices SET status=?, notes=? WHERE id=?", (status, notes, i))
            log_audit(conn, inv["vendor"], f"Invoice {inv['reference']}: {status}; {notes}")
        return redirect("/operations")

    @application.post("/reminders/queue")
    def queue():
        today = date.today().isoformat()
        soon_cutoff = (date.today() + timedelta(days=30)).isoformat()
        base_url = _validate_https_url(os.getenv("PUBLIC_BASE_URL", ""))
        with db() as conn:
            for vendor_row in conn.execute("SELECT * FROM vendors").fetchall():
                missing = gaps(conn, vendor_row)
                soon = conn.execute(
                    """
                    SELECT expiry FROM docs
                    WHERE vendor=? AND kind='COI' AND status='Approved' AND expiry BETWEEN ? AND ?
                    """,
                    (vendor_row["id"], today, soon_cutoff),
                ).fetchall()
                recipient = vendor_row["broker"] or vendor_row["email"]
                if not recipient or not (missing or soon):
                    continue
                if conn.execute(
                    "SELECT 1 FROM reminders WHERE vendor=? AND created>=datetime('now','-7 days')",
                    (vendor_row["id"],),
                ).fetchone():
                    continue
                portal_path = f"{base_url}/portal/{vendor_row['token']}"
                body = (
                    "Please review the following compliance items for "
                    + vendor_row["name"]
                    + ":\n"
                    + "\n".join(missing + ["COI expiration: " + row["expiry"] for row in soon])
                    + "\nUpload: "
                    + portal_path
                )
                conn.execute(
                    "INSERT INTO reminders(vendor, recipient, subject, body) VALUES(?, ?, ?, ?)",
                    (vendor_row["id"], recipient, "RiskLatch compliance update", body),
                )
                log_audit(conn, vendor_row["id"], "Reminder queued")
        return redirect("/operations")

    @application.post("/reminders/<int:i>/send")
    def send_reminder(i: int):
        smtp_host = os.getenv("SMTP_HOST", "").strip()
        smtp_from = os.getenv("SMTP_FROM", "").strip()
        base_url = _validate_https_url(os.getenv("PUBLIC_BASE_URL", ""))
        if (
            not smtp_host
            or not smtp_from
            or not base_url
            or any(ch in smtp_host + smtp_from for ch in ("\r", "\n"))
        ):
            abort(400, "Configure SMTP and HTTPS PUBLIC_BASE_URL first")
        smtp_port = _parse_int_env("SMTP_PORT", 587, 1, 65535)
        smtp_user = os.getenv("SMTP_USER", "").strip()
        smtp_password = os.getenv("SMTP_PASSWORD", "")
        if smtp_user and not smtp_password:
            abort(400, "Configure SMTP_PASSWORD when SMTP_USER is set")
        with db() as conn:
            reminder = conn.execute("SELECT * FROM reminders WHERE id=?", (i,)).fetchone()
            if not reminder or reminder["status"] != "Queued":
                abort(400)
            recipient = _validate_email(reminder["recipient"])
            if not recipient:
                abort(400)
            vendor_row = _vendor_or_404(conn, reminder["vendor"])
            msg = EmailMessage()
            msg["From"] = smtp_from
            msg["To"] = recipient
            msg["Subject"] = reminder["subject"].replace("\r", " ").replace("\n", " ")
            msg.set_content(
                reminder["body"].split("\nUpload:")[0]
                + "\nUpload: "
                + base_url
                + "/portal/"
                + vendor_row["token"]
            )
            try:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as smtp:
                    smtp.starttls(context=ssl.create_default_context())
                    if smtp_user:
                        smtp.login(smtp_user, smtp_password)
                    smtp.send_message(msg)
            except (OSError, smtplib.SMTPException, ValueError):
                flash("Email failed; check SMTP settings.")
                return redirect("/operations")
            conn.execute("UPDATE reminders SET status='Sent' WHERE id=?", (i,))
            log_audit(conn, reminder["vendor"], "Reminder sent")
        return redirect("/operations")

    @application.get("/reports/compliance.csv")
    def report():
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Vendor", "Project", "Status", "Deficiencies"])
        with db() as conn:
            for vendor_row in conn.execute("SELECT * FROM vendors").fetchall():
                projects = (
                    conn.execute(
                        """
                        SELECT p.* FROM projects p
                        JOIN assignments a ON a.project=p.id
                        WHERE a.vendor=?
                        """,
                        (vendor_row["id"],),
                    ).fetchall()
                    or [None]
                )
                for project_row in projects:
                    item_gaps = gaps(conn, vendor_row, project_row)
                    writer.writerow(
                        [
                            _csv_safe_cell(vendor_row["name"]),
                            _csv_safe_cell(project_row["name"]) if project_row else "",
                            "Review needed" if item_gaps else "Checklist clear",
                            _csv_safe_cell("; ".join(item_gaps)),
                        ]
                    )
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=risklatch-compliance.csv"},
        )


app = create_app()
