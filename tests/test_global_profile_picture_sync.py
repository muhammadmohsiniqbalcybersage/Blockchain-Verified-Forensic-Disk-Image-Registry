"""Tests for Global Profile Picture Synchronization across all 4 roles, header, dropdown, profile & User Management."""

import io
import sys
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db, init_db


def _tab(resp) -> str:
    assert resp.status_code in (302, 303), f"Expected redirect, got {resp.status_code}"
    return resp.headers["Location"].split("tab=")[1].split("&")[0]


def _make_img_bytes(fmt="PNG", size=(128, 128), color=(34, 211, 238)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format=fmt)
    return buf.getvalue()


def test_global_profile_picture_sync_all_roles_and_validation(tmp_path, monkeypatch):
    db_file = tmp_path / "test_avatar_sync.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)
    with app.app_context():
        from werkzeug.security import generate_password_hash
        db = get_db()
        if not db.execute("SELECT id FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone():
            db.execute(
                """
                INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
                VALUES ('USR-REV-TEST', 'Sara Khan', 'reviewer.test@example.invalid', 'Quality Assurance', 'Reviewer', 'Reviewer', ?, 'Active', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00')
                """,
                (generate_password_hash("ReviewerDemo!2026"),),
            )
            db.commit()
    client = app.test_client()

    # Log in all 4 roles simultaneously in isolated tab sessions
    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}))
    t_inv = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}))
    t_exa = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}))
    t_rev = _tab(client.post("/login", data={"email": "reviewer.test@example.invalid", "password": "ReviewerDemo!2026"}))

    # Scenario 8: Validation rejections (bad ext, corrupted bytes, >2MB, <32x32)
    r_ext = client.post(f"/api/workspace/profile/picture?tab={t_adm}", data={"picture": (io.BytesIO(b"hello"), "bad.txt")}, content_type="multipart/form-data")
    assert r_ext.status_code == 400
    r_corrupt = client.post(f"/api/workspace/profile/picture?tab={t_adm}", data={"picture": (io.BytesIO(b"not-a-png"), "bad.png")}, content_type="multipart/form-data")
    assert r_corrupt.status_code == 400
    r_small = client.post(f"/api/workspace/profile/picture?tab={t_adm}", data={"picture": (io.BytesIO(_make_img_bytes("PNG", (16, 16))), "tiny.png")}, content_type="multipart/form-data")
    assert r_small.status_code == 400
    r_big = client.post(f"/api/workspace/profile/picture?tab={t_adm}", data={"picture": (io.BytesIO(b"x" * (2 * 1024 * 1024 + 10)), "big.png")}, content_type="multipart/form-data")
    assert r_big.status_code == 400

    # Scenario 1: Upload Admin PNG & verify global header, dropdown, profile, and User Management
    up1 = client.post(
        f"/api/workspace/profile/picture?tab={t_adm}",
        data={"picture": (io.BytesIO(_make_img_bytes("PNG", (128, 128), (10, 120, 220))), "admin1.png")},
        content_type="multipart/form-data",
    )
    assert up1.status_code == 200
    d1 = up1.get_json()
    assert d1["ok"] is True
    url1 = d1["picture_url"]
    assert "/static/uploads/avatars/avatar_" in url1 and "?v=" in url1

    # Check Admin dashboard header & profile page contain url1
    adm_dash = client.get(f"/admin/dashboard?tab={t_adm}").get_data(as_text=True)
    assert url1 in adm_dash
    adm_prof = client.get(f"/workspace/profile?tab={t_adm}").get_data(as_text=True)
    assert adm_prof.count(url1) >= 3  # header, dropdown, profile circle/main

    # Scenario 4: Other 3 role tabs do NOT show Admin's picture
    for tok in (t_inv, t_exa, t_rev):
        html = client.get(f"/workspace/profile?tab={tok}").get_data(as_text=True)
        assert url1 not in html

    # Upload WEBP for Investigator
    up_inv = client.post(
        f"/api/workspace/profile/picture?tab={t_inv}",
        data={"picture": (io.BytesIO(_make_img_bytes("WEBP", (96, 96), (16, 185, 129))), "inv.webp")},
        content_type="multipart/form-data",
    )
    assert up_inv.status_code == 200
    url_inv = up_inv.get_json()["picture_url"]
    assert url_inv != url1

    # Scenario 6: User Management shows Admin's url1 and Investigator's url_inv
    users_html = client.get(f"/admin/users?tab={t_adm}").get_data(as_text=True)
    assert url1 in users_html
    assert url_inv in users_html

    # Scenario 2: Replace Admin picture with JPEG -> new URL replaces old URL everywhere
    up2 = client.post(
        f"/api/workspace/profile/picture?tab={t_adm}",
        data={"picture": (io.BytesIO(_make_img_bytes("JPEG", (160, 160), (245, 158, 11))), "admin2.jpg")},
        content_type="multipart/form-data",
    )
    assert up2.status_code == 200
    url2 = up2.get_json()["picture_url"]
    assert url2 != url1
    adm_dash2 = client.get(f"/admin/dashboard?tab={t_adm}").get_data(as_text=True)
    assert url2 in adm_dash2
    assert url1 not in adm_dash2

    # Scenario 3: Remove Admin picture -> initials fallback restored, img hidden
    rem = client.post(f"/api/workspace/profile/picture/remove?tab={t_adm}")
    assert rem.status_code == 200
    assert rem.get_json()["profile_picture_path"] == ""
    adm_dash3 = client.get(f"/admin/dashboard?tab={t_adm}").get_data(as_text=True)
    assert url2 not in adm_dash3

    # Clean up created test avatar files from frontend/static/uploads/avatars
    avatars_dir = ROOT / "frontend" / "static" / "uploads" / "avatars"
    for u in (url1, url2, url_inv):
        fname = u.split("/static/uploads/avatars/")[1].split("?")[0]
        p = avatars_dir / fname
        if p.is_file():
            p.unlink()
