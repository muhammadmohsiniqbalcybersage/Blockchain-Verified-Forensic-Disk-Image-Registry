"""Isolated functional test suite for Phase 06 Case Management."""

import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from backend import create_app
from backend.models.database import init_db


@pytest.fixture()
def phase6_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase6.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.setenv("APP_ORIGIN", "http://127.0.0.1:5000")
    monkeypatch.setenv("APP_DOMAIN", "127.0.0.1:5000")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)
    return app, db_file


def _tab(resp) -> str:
    return parse_qs(urlparse(resp.headers["Location"]).query).get("tab", [""])[0]


def _seed_reviewer(client, db_file, admin_tab):
    acct = Account.create()
    r1 = client.post(
        "/register",
        data={
            "tab_binding_id": "t-p6-rev",
            "full_name": "Sara Khan",
            "email": "sara.p6@forensicregistry.edu",
            "department": "Review",
            "requested_role": "Reviewer",
            "password": "ReviewerPass!2026",
            "confirm_password": "ReviewerPass!2026",
            "accept_policy": "on",
        },
        follow_redirects=False,
    )
    draft_ref = parse_qs(urlparse(r1.headers["Location"]).query)["draft"][0]
    ch = client.post("/api/register/wallet/challenge", json={"registration_reference": draft_ref, "tab_binding_id": "t-p6-rev", "wallet_address": acct.address, "chain_id": 1}).get_json()
    sig = acct.sign_message(encode_defunct(text=ch["message"])).signature.hex()
    if not sig.startswith("0x"):
        sig = "0x" + sig
    client.post("/api/register/wallet/verify", json={"registration_reference": draft_ref, "tab_binding_id": "t-p6-rev", "challenge_reference": ch["challenge_reference"], "wallet_address": acct.address, "signature": sig})
    client.post("/register/submit", data={"registration_reference": draft_ref, "tab_binding_id": "t-p6-rev"})
    conn = sqlite3.connect(str(db_file))
    rev_id = conn.execute("SELECT id FROM users WHERE email = 'sara.p6@forensicregistry.edu'").fetchone()[0]
    conn.close()
    client.post(f"/admin/approvals/{rev_id}/approve?tab={admin_tab}", data={"tab_token": admin_tab, "assigned_role": "Reviewer"})
    return rev_id


def test_phase6_case_lifecycle_wizard_team_priority_closure_and_multitab(phase6_env):
    app, db_file = phase6_env
    client = app.test_client()
    year = datetime.now(timezone.utc).year

    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    t_inv = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    t_exa = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))
    rev_id = _seed_reviewer(client, db_file, t_adm)
    t_rev = _tab(client.post("/login", data={"email": "sara.p6@forensicregistry.edu", "password": "ReviewerPass!2026"}, follow_redirects=False))

    conn = sqlite3.connect(str(db_file))
    inv_id = conn.execute("SELECT id FROM users WHERE email = 'investigator.test@example.invalid'").fetchone()[0]
    exa_id = conn.execute("SELECT id FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()[0]
    conn.close()

    # 1. Single sidebar across Case Management & Wizard
    for path in ["/admin/cases", "/admin/cases/create", "/admin/cases?tab_name=team", "/admin/cases?tab_name=history", "/admin/cases?tab_name=archived"]:
        sep = "&" if "?" in path else "?"
        html = client.get(f"{path}{sep}tab={t_adm}").data.decode()
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1

    # 2. Save Draft & Resume
    drf_resp = client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={"tab_token": t_adm, "wizard_action": "draft", "title": "Draft Theft Case", "category": "Data Theft", "priority": "High", "department": "Cyber Unit", "description": "Initial draft"},
        follow_redirects=False,
    )
    drf_ref = parse_qs(urlparse(drf_resp.headers["Location"]).query)["draft"][0]
    assert drf_ref.startswith("DRF-")

    # 3. Create complete case from draft -> CASE-YYYY-00001
    c1_resp = client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={
            "tab_token": t_adm,
            "draft_ref": drf_ref,
            "wizard_action": "create",
            "title": "Office Data Theft",
            "category": "Data Theft",
            "priority": "High",
            "department": "Cyber Unit",
            "reporting_date": "2026-12-22",
            "investigation_objective": "Recover deleted logs",
            "description": "Workstation imaging investigation",
            "investigator_id": str(inv_id),
            "examiner_id": str(exa_id),
            "reviewer_id": str(rev_id),
        },
        follow_redirects=False,
    )
    case1_id = f"CASE-{year}-00001"
    assert case1_id in c1_resp.headers["Location"]

    # 4. Create unassigned case -> CASE-YYYY-00002
    c2_resp = client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={
            "tab_token": t_adm,
            "wizard_action": "create",
            "title": "Unassigned USB Alert",
            "category": "Unauthorized USB Activity",
            "priority": "Medium",
            "department": "SOC",
            "reporting_date": "2026-12-22",
            "investigation_objective": "Inspect USB",
            "description": "Unassigned case test",
        },
        follow_redirects=False,
    )
    case2_id = f"CASE-{year}-00002"
    assert case2_id in c2_resp.headers["Location"]

    # 5. Investigator sees CASE-YYYY-00001, NOT unassigned CASE-YYYY-00002 (record-level isolation!)
    inv_cases_html = client.get(f"/investigator/cases?tab={t_inv}").data.decode()
    assert case1_id in inv_cases_html
    assert case2_id not in inv_cases_html
    assert client.get(f"/cases/{case2_id}?tab={t_inv}").status_code == 403

    # 6. Investigator accepts CASE-YYYY-00001
    acc_resp = client.post(f"/cases/{case1_id}/accept?tab={t_inv}", data={"tab_token": t_inv}, follow_redirects=False)
    assert acc_resp.status_code == 302
    case1_html = client.get(f"/cases/{case1_id}?tab={t_adm}").data.decode()
    assert "Investigation Active" in case1_html

    # 7. Admin changes priority & deadline
    client.post(f"/cases/{case1_id}/priority?tab={t_adm}", data={"tab_token": t_adm, "priority": "Critical", "reason": "Urgent executive escalation"})
    client.post(f"/cases/{case1_id}/deadline?tab={t_adm}", data={"tab_token": t_adm, "deadline": "2026-12-30", "reason": "SLA target"})

    # 8. Closure blocked when evidence prerequisites are incomplete
    close_try = client.post(f"/cases/{case1_id}/close?tab={t_adm}", data={"tab_token": t_adm, "remarks": "Premature close"}, follow_redirects=False)
    assert "incomplete+prerequisites" in close_try.headers["Location"]

    # 9. Test eligible closure & reopening with isolated synthetic fixture
    conn = sqlite3.connect(str(db_file))
    c1_db_id = conn.execute("SELECT id FROM cases WHERE case_id = ?", (case1_id,)).fetchone()[0]
    conn.execute(
        """
        INSERT INTO evidence_items (
            evidence_id, case_db_id, filename, evidence_format, description,
            sha256_hash, sha512_hash, integrity_status, blockchain_status,
            registered_by, registered_at
        ) VALUES ('EVD-FIX-001', ?, 'fixture.E01', 'E01', 'Synthetic fixture', 'a', 'b', 'Verified', 'Anchored', ?, '2026-12-22T00:00:00Z')
        """,
        (c1_db_id, exa_id),
    )
    conn.commit()
    conn.close()

    client.post(f"/cases/{case1_id}/close?tab={t_adm}", data={"tab_token": t_adm, "remarks": "All prerequisites satisfied"})
    assert "Closed" in client.get(f"/cases/{case1_id}?tab={t_adm}").data.decode()

    # Archive & Restore (restores to Closed, does not reopen)
    client.post(f"/cases/{case1_id}/archive?tab={t_adm}", data={"tab_token": t_adm, "reason": "Retention archive"})
    assert "Archived" in client.get(f"/cases/{case1_id}?tab={t_adm}").data.decode()
    client.post(f"/cases/{case1_id}/restore?tab={t_adm}", data={"tab_token": t_adm, "reason": "Audit review"})
    assert "Closed" in client.get(f"/cases/{case1_id}?tab={t_adm}").data.decode()

    # Reopen closed case
    client.post(f"/cases/{case1_id}/reopen?tab={t_adm}", data={"tab_token": t_adm, "target_stage": "Investigation Active", "justification": "New evidence discovered"})
    assert "Investigation Active" in client.get(f"/cases/{case1_id}?tab={t_adm}").data.decode()

    # 10. CSV Export & 4-tab independence
    csv_resp = client.get(f"/admin/cases/export?tab={t_adm}")
    assert csv_resp.status_code == 200
    assert case1_id.encode() in csv_resp.data
    assert client.get(f"/examiner/cases?tab={t_exa}").status_code == 200
    assert client.get(f"/reviewer/assigned?tab={t_rev}").status_code == 200
