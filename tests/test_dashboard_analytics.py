"""Tests for Role-Scoped Live SQLite Dashboard Analytics & Chart.js Integration."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db, init_db


def _tab(resp) -> str:
    assert resp.status_code in (302, 303), f"Expected redirect, got {resp.status_code}"
    return resp.headers["Location"].split("tab=")[1].split("&")[0]


def test_role_scoped_analytics_endpoints_and_dashboard_rendering(tmp_path, monkeypatch):
    db_file = tmp_path / "test_analytics.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)

    from werkzeug.security import generate_password_hash
    with app.app_context():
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
    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}))
    t_inv = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}))
    t_exa = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}))
    t_rev = _tab(client.post("/login", data={"email": "reviewer.test@example.invalid", "password": "ReviewerDemo!2026"}))

    # Cross-role RBAC enforcement
    assert client.get(f"/api/analytics/admin?tab={t_inv}").status_code == 403
    assert client.get(f"/api/analytics/investigator?tab={t_exa}").status_code == 403
    assert client.get(f"/api/analytics/examiner?tab={t_rev}").status_code == 403
    assert client.get(f"/api/analytics/reviewer?tab={t_adm}").status_code == 403

    # Authorized analytics JSON responses
    r_adm = client.get(f"/api/analytics/admin?days=30&network=ganache&tab={t_adm}")
    assert r_adm.status_code == 200 and r_adm.get_json()["ok"] is True
    assert "case_status_distribution" in r_adm.get_json()
    assert "blockchain_activity" in r_adm.get_json()
    assert "evidence_integrity_overview" in r_adm.get_json()

    r_inv = client.get(f"/api/analytics/investigator?days=7&tab={t_inv}")
    assert r_inv.status_code == 200 and r_inv.get_json()["ok"] is True
    assert "investigation_status" in r_inv.get_json()

    r_exa = client.get(f"/api/analytics/examiner?days=90&tab={t_exa}")
    assert r_exa.status_code == 200 and r_exa.get_json()["ok"] is True
    assert "processing_status" in r_exa.get_json()
    assert "anchoring_status" in r_exa.get_json()

    r_rev = client.get(f"/api/analytics/reviewer?days=30&tab={t_rev}")
    assert r_rev.status_code == 200 and r_rev.get_json()["ok"] is True
    assert "integrity_results" in r_rev.get_json()
    assert "review_decisions" in r_rev.get_json()

    # Dashboards include bundled offline Chart.js & analytics canvases
    for url in (
        f"/admin/dashboard?tab={t_adm}",
        f"/investigator/dashboard?tab={t_inv}",
        f"/examiner/dashboard?tab={t_exa}",
        f"/reviewer/dashboard?tab={t_rev}",
    ):
        html = client.get(url).get_data(as_text=True)
        assert "vendor/chart.umd.min.js" in html
        assert "js/dashboard_charts.js" in html
        assert "<canvas id=\"chart-" in html
