"""Security and reliability regression tests for RiskLatch."""

from __future__ import annotations

import io
import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

from snapshot import DB_NAME, restore


def _get_create_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SECRET_KEY", "s" * 40)
    monkeypatch.setenv("ADMIN_PASSWORD", "strong-admin-password-1234")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "_bootstrap"))
    monkeypatch.setenv("APP_ENV", "")
    from app import create_app

    return create_app


def _login_client(app):
    client = app.test_client()
    client.get("/login")
    with client.session_transaction() as sess:
        token = sess["csrf"]
    res = client.post("/login", data={"csrf": token, "password": "strong-admin-password-1234"})
    assert res.status_code == 302
    assert client.get("/").status_code == 200
    with client.session_transaction() as sess:
        token = sess["csrf"]
    return client, token


def test_production_mode_rejects_weak_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_app = _get_create_app(tmp_path, monkeypatch)
    with pytest.raises(RuntimeError):
        create_app(
            secret_key="short",
            admin_password="strong-admin-password-1234",
            data_dir=tmp_path,
            app_env="production",
        )
    with pytest.raises(RuntimeError):
        create_app(
            secret_key="s" * 40,
            admin_password="changeme",
            data_dir=tmp_path,
            app_env="production",
        )


def test_health_and_security_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_app = _get_create_app(tmp_path, monkeypatch)
    app = create_app(
        secret_key="s" * 40,
        admin_password="strong-admin-password-1234",
        data_dir=tmp_path,
        app_env="production",
        secure_cookie=True,
    )
    client = app.test_client()
    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json() == {"status": "ok"}

    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert login_page.headers["X-Content-Type-Options"] == "nosniff"
    assert login_page.headers["X-Frame-Options"] == "DENY"
    assert login_page.headers["Referrer-Policy"] == "no-referrer"
    assert "no-store" in login_page.headers["Cache-Control"]
    assert "script-src 'self'" in login_page.headers["Content-Security-Policy"]
    assert "object-src 'none'" in login_page.headers["Content-Security-Policy"]


def test_upload_validation_path_traversal_and_csv_neutralization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_app = _get_create_app(tmp_path, monkeypatch)
    app = create_app(
        secret_key="s" * 40,
        admin_password="strong-admin-password-1234",
        data_dir=tmp_path,
        app_env="production",
        secure_cookie=False,
    )
    client, csrf_token = _login_client(app)

    res = client.post(
        "/vendors",
        data={"csrf": csrf_token, "name": "=CMD('calc')", "email": "vendor@example.com"},
    )
    assert res.status_code == 302

    csv_resp = client.get("/reports/compliance.csv")
    assert csv_resp.status_code == 200
    assert "'=CMD('calc')" in csv_resp.text

    with sqlite3.connect(tmp_path / "app.db") as conn:
        vendor_id, token = conn.execute("SELECT id, token FROM vendors").fetchone()

    client.get(f"/portal/{token}")
    with client.session_transaction() as sess:
        portal_csrf = sess["csrf"]
    bad_upload = client.post(
        f"/portal/{token}",
        data={
            "csrf": portal_csrf,
            "kind": "COI",
            "file": (io.BytesIO(b"not-a-pdf"), "evil.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert bad_upload.status_code == 400

    good_upload = client.post(
        f"/portal/{token}",
        data={
            "csrf": portal_csrf,
            "kind": "COI",
            "file": (io.BytesIO(b"%PDF-1.4\n%%EOF\n"), "coi.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert good_upload.status_code == 302

    with sqlite3.connect(tmp_path / "app.db") as conn:
        doc_id = conn.execute("SELECT id FROM docs WHERE vendor=?", (vendor_id,)).fetchone()[0]
        conn.execute("UPDATE docs SET stored=? WHERE id=?", ("../../etc/passwd", doc_id))
        conn.commit()
    assert client.get(f"/files/{doc_id}").status_code == 404


def test_snapshot_rejects_zip_slip_and_bad_manifest(tmp_path: Path) -> None:
    bad_manifest_zip = tmp_path / "bad_manifest.zip"
    with zipfile.ZipFile(bad_manifest_zip, "w") as zf:
        zf.writestr("manifest.json", json.dumps(["not", "a", "dict"]))
    with pytest.raises(TypeError):
        restore(bad_manifest_zip, tmp_path / "out1")
    assert not (tmp_path / "out1").exists()

    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr(DB_NAME, b"SQLite format 3\x00")
        zf.writestr("../escape.txt", b"bad")
        zf.writestr("manifest.json", json.dumps({DB_NAME: "0" * 64, "../escape.txt": "0" * 64}))
    with pytest.raises(ValueError):
        restore(slip_zip, tmp_path / "out2")
    assert not (tmp_path / "out2").exists()
    assert not (tmp_path / "escape.txt").exists()
