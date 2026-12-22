"""Tests for Incident Date/Time Picker backend UTC storage, Asia/Karachi display, draft persistence & future-date rejection."""

import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import init_db
from backend.services.case_service import CaseServiceError, format_incident_datetime_display, parse_and_validate_incident_datetime


def _tab(resp) -> str:
    assert resp.status_code in (302, 303)
    return resp.headers["Location"].split("tab=")[1].split("&")[0]


def test_incident_datetime_validation_utc_and_draft_persistence(tmp_path, monkeypatch):
    # 1. Unit checks: Asia/Karachi -> UTC and invalid/future rejection
    utc_val = parse_and_validate_incident_datetime("21 Dec 2026, 02:30 PM")
    assert utc_val == "2026-12-21T09:30:00+00:00"
    assert format_incident_datetime_display(utc_val) == "21 Dec 2026, 02:30 PM"

    for bad in ("not-a-date", "2099-12-31T23:59:00+00:00", "31 Dec 2099, 11:59 PM"):
        try:
            parse_and_validate_incident_datetime(bad)
            raise AssertionError(f"Expected rejection for {bad}")
        except CaseServiceError:
            pass

    # 2. Isolated DB end-to-end Draft -> Create Case -> Case Details
    db_file = tmp_path / "test_dt.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)
    client = app.test_client()

    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))

    # Save Draft with UTC incident_datetime
    drf = client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={"tab_token": t_adm, "wizard_action": "draft", "title": "Draft DT Case", "incident_datetime": "2026-12-21T09:30:00+00:00"},
        follow_redirects=False,
    )
    assert drf.status_code == 302
    draft_ref = drf.headers["Location"].split("draft=")[1].split("&")[0]

    # Reopen Draft and verify display value is rendered
    reopen = client.get(f"/admin/cases/create?tab={t_adm}&draft={draft_ref}")
    assert reopen.status_code == 200
    assert "21 Dec 2026, 02:30 PM" in reopen.get_data(as_text=True)

    # Reject future date on Create Case
    bad_case = client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={"tab_token": t_adm, "wizard_action": "create", "title": "Future Case", "category": "Data Theft", "priority": "High", "department": "Lab", "description": "Valid description", "incident_datetime": "2099-05-01T10:00:00+00:00"},
        follow_redirects=False,
    )
    assert bad_case.status_code == 200
    assert "future" in bad_case.get_data(as_text=True).lower()

    # Create valid case -> verify UTC in DB & PKT on Case Details
    ok_case = client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={"tab_token": t_adm, "wizard_action": "create", "draft_ref": draft_ref, "title": "Valid DT Case", "category": "Data Theft", "priority": "High", "department": "Lab", "description": "Valid description", "incident_datetime": "2026-12-21T09:30:00+00:00"},
        follow_redirects=False,
    )
    assert ok_case.status_code == 302
    cid = ok_case.headers["Location"].split("/cases/")[1].split("?")[0]

    conn = sqlite3.connect(str(db_file))
    row = conn.execute("SELECT incident_datetime, created_at FROM cases WHERE case_id = ?", (cid,)).fetchone()
    conn.close()
    assert row[0] == "2026-12-21T09:30:00+00:00"
    assert row[0] != row[1]

    det = client.get(f"/cases/{cid}?tab={t_adm}")
    assert det.status_code == 200
    assert "21 Dec 2026, 02:30 PM" in det.get_data(as_text=True)
