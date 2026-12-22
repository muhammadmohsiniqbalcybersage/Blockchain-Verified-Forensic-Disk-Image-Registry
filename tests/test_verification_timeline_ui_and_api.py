"""Tests for Verification Timeline Service, API, PDF Export, RBAC, and Dashboard Integration."""

import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app
from backend.models.database import get_db
from backend.security.auth_middleware import create_tab_session
from backend.services.verification_timeline_service import (
    generate_verification_timeline_pdf,
    query_verification_timeline,
)


def test_verification_timeline_service_and_pdf_on_live_db():
    app = create_app("development")
    with app.app_context():
        db = get_db()
        admin = db.execute("SELECT * FROM users WHERE email LIKE 'admin.test%'").fetchone()
        assert admin is not None

        res = query_verification_timeline(admin, {"case_id": "CASE-2026-00011"})
        assert res["summary"]["total"] >= 1
        assert len(res["records"]) >= 1
        rec = res["records"][0]
        assert rec["case_id"] == "CASE-2026-00011"
        assert rec["status_label"] in (
            "Integrity Verified",
            "File Integrity Mismatch",
            "Commitment Mismatch",
            "Blockchain Proof Mismatch",
            "Verification Incomplete",
            "Blockchain Unavailable",
            "Verification In Progress",
        )
        assert rec["comparison"]["sha256_status"] in ("MATCHED", "MISMATCHED", "NOT SELECTED", "NOT AVAILABLE")
        # Missing optional SHA-512 must not be marked MISMATCHED when not originally selected
        for r in res["records"]:
            if not r["comparison"]["sha512_orig"]:
                assert r["comparison"]["sha512_status"] == "NOT SELECTED"

        # Oldest vs Newest sort
        asc = query_verification_timeline(admin, {"case_id": "CASE-2026-00011", "sort": "asc"})
        assert len(asc["records"]) == len(res["records"])
        if len(asc["records"]) > 1:
            assert asc["records"][0]["id"] != res["records"][0]["id"]

        pdf_bytes = generate_verification_timeline_pdf(admin, {"case_id": "CASE-2026-00011"})
        assert pdf_bytes.startswith(b"%PDF-")


def test_verification_timeline_routes_and_rbac():
    app = create_app("development")
    with app.app_context():
        db = get_db()
        admin = db.execute("SELECT id, assigned_role FROM users WHERE email LIKE 'admin.test%'").fetchone()
        inv = db.execute("SELECT id, assigned_role FROM users WHERE email LIKE 'investigator.test%'").fetchone()
        exm = db.execute("SELECT id, assigned_role FROM users WHERE email LIKE 'examiner.test%'").fetchone()
        rev = db.execute("SELECT id, assigned_role FROM users WHERE email LIKE 'reviewer.test%'").fetchone()

        t_admin = create_tab_session(admin["id"], admin["assigned_role"])
        t_inv = create_tab_session(inv["id"], inv["assigned_role"])
        t_exm = create_tab_session(exm["id"], exm["assigned_role"])
        t_rev = create_tab_session(rev["id"], rev["assigned_role"])

    with app.test_client() as client:
        # Unauthenticated rejected
        assert client.get("/api/verification-timeline/events").status_code in (401, 302)

        # Investigator cannot trigger reverification (403)
        r_inv_rev = client.post(
            f"/api/verification-timeline/reverify?tab={t_inv}",
            json={"evidence_db_id": 1},
        )
        assert r_inv_rev.status_code == 403

        # All 4 roles can render their Verification Timeline views without 500
        for url in (
            f"/admin/evidence/verifications?tab={t_admin}&vtab=history",
            f"/examiner/integrity-verification?tab={t_exm}&vtab=history",
            f"/examiner/integrity-verification?tab={t_exm}&vtab=overview",
            f"/reviewer/verification?tab={t_rev}&vtab=history",
            f"/cases/CASE-2026-00011?tab={t_inv}&ctab=history",
        ):
            resp = client.get(url)
            assert resp.status_code == 200, f"Failed {url}: {resp.status_code}"
            html = resp.get_data(as_text=True)
            assert "Verification Timeline" in html

        # API JSON & PDF endpoints
        r_api = client.get(f"/api/verification-timeline/events?tab={t_exm}&case_id=CASE-2026-00011")
        assert r_api.status_code == 200
        assert r_api.get_json()["total"] >= 1

        r_pdf = client.get(f"/api/verification-timeline/pdf?tab={t_exm}&case_id=CASE-2026-00011")
        assert r_pdf.status_code == 200
        assert r_pdf.data.startswith(b"%PDF-")
