"""Isolated automated tests for Phase 04 Administrator Dashboard, Corrections, Audit Logs, and Sessions."""

import sqlite3
from urllib.parse import urlparse, parse_qs

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from backend import create_app
from backend.models.database import init_db


@pytest.fixture()
def phase4_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase4.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.setenv("APP_ORIGIN", "http://127.0.0.1:5000")
    monkeypatch.setenv("APP_DOMAIN", "127.0.0.1:5000")
    monkeypatch.setenv("GANACHE_RPC_URL", "")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["GANACHE_RPC_URL"] = ""
    init_db(app)
    return app, db_file


def _tab(resp) -> str:
    return parse_qs(urlparse(resp.headers["Location"]).query).get("tab", [""])[0]


def _seed_active_reviewer(client, db_file, admin_tab):
    acct = Account.create()
    r1 = client.post(
        "/register",
        data={
            "tab_binding_id": "t-p4-rev",
            "full_name": "Sara Khan",
            "email": "sara.p4@forensicregistry.edu",
            "department": "Review",
            "requested_role": "Reviewer",
            "password": "ReviewerPass!2026",
            "confirm_password": "ReviewerPass!2026",
            "accept_policy": "on",
        },
        follow_redirects=False,
    )
    draft_ref = parse_qs(urlparse(r1.headers["Location"]).query)["draft"][0]
    ch = client.post(
        "/api/register/wallet/challenge",
        json={"registration_reference": draft_ref, "tab_binding_id": "t-p4-rev", "wallet_address": acct.address, "chain_id": 1},
    ).get_json()
    sig = acct.sign_message(encode_defunct(text=ch["message"])).signature.hex()
    if not sig.startswith("0x"):
        sig = "0x" + sig
    client.post(
        "/api/register/wallet/verify",
        json={"registration_reference": draft_ref, "tab_binding_id": "t-p4-rev", "challenge_reference": ch["challenge_reference"], "wallet_address": acct.address, "signature": sig},
    )
    client.post("/register/submit", data={"registration_reference": draft_ref, "tab_binding_id": "t-p4-rev"})
    conn = sqlite3.connect(str(db_file))
    rev_id = conn.execute("SELECT id FROM users WHERE email = 'sara.p4@forensicregistry.edu'").fetchone()[0]
    conn.close()
    client.post(f"/admin/approvals/{rev_id}/approve?tab={admin_tab}", data={"tab_token": admin_tab, "assigned_role": "Reviewer"})
    return rev_id


def test_admin_pages_single_sidebar_cases_team_corrections_audit_and_sessions(phase4_env):
    app, db_file = phase4_env
    client = app.test_client()

    # Login Admin & Investigator
    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    t_inv = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))

    rev_id = _seed_active_reviewer(client, db_file, t_adm)

    # 1. Verify single sidebar on all Admin pages
    for path in ["/admin/dashboard", "/admin/approvals", "/admin/corrections", "/admin/cases", "/admin/audit-logs", "/admin/sessions", "/admin/network-config"]:
        html = client.get(f"{path}?tab={t_adm}", follow_redirects=True).data.decode()
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1

    # 2. Create New Case & Assign Team
    client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={"tab_token": t_adm, "title": "Office Data Theft", "department": "Cyber Unit", "description": "Workstation imaging case"},
        follow_redirects=False,
    )
    conn = sqlite3.connect(str(db_file))
    case_row = conn.execute("SELECT id, case_id, version_number FROM cases WHERE title = 'Office Data Theft'").fetchone()
    inv_id = conn.execute("SELECT id FROM users WHERE email = 'investigator.test@example.invalid'").fetchone()[0]
    exa_id = conn.execute("SELECT id FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()[0]
    conn.close()
    assert case_row[1].startswith("CASE-") and case_row[1].endswith("-00001")
    assert case_row[2] == 1

    client.post(
        f"/admin/team-assignment?tab={t_adm}",
        data={"tab_token": t_adm, "case_db_id": case_row[0], "investigator_id": inv_id, "examiner_id": exa_id, "reviewer_id": rev_id},
        follow_redirects=False,
    )

    # 3. Correction submission (protected field rejected; valid field submitted)
    bad_cor = client.post(
        f"/admin/corrections/submit?tab={t_adm}",
        data={"tab_token": t_adm, "record_type": "case", "record_id": case_row[0], "field_name": "sha256_hash", "proposed_value": "fake", "request_reason": "test"},
        follow_redirects=False,
    )
    assert "forensically+protected" in bad_cor.headers["Location"]

    # Submit valid correction as Investigator (via service) so Admin can approve independently (no self-approval)
    with app.app_context():
        from backend.services.correction_service import submit_correction_request, CorrectionError
        from backend.models.database import get_db
        inv_user = get_db().execute("SELECT * FROM users WHERE id = ?", (inv_id,)).fetchone()
        cor_res = submit_correction_request(inv_user, "case", case_row[0], "title", "Office Workstation Theft", "Clarify device type")
        cor_id = get_db().execute("SELECT id FROM correction_requests WHERE public_id = ?", (cor_res["public_id"],)).fetchone()[0]

    # Admin approves correction -> creates v2 snapshot
    client.post(
        f"/admin/corrections/{cor_id}/decide?tab={t_adm}",
        data={"tab_token": t_adm, "decision": "Approved", "decision_reason": "Verified case title"},
        follow_redirects=False,
    )

    conn = sqlite3.connect(str(db_file))
    updated_case = conn.execute("SELECT title, version_number FROM cases WHERE id = ?", (case_row[0],)).fetchone()
    ver_count = conn.execute("SELECT COUNT(*) FROM record_versions WHERE record_type = 'case' AND record_id = ?", (case_row[0],)).fetchone()[0]
    assert updated_case == ("Office Workstation Theft", 2)
    assert ver_count == 2

    # 4. Append-only audit log SQLite trigger enforcement
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit_logs SET action = 'Tampered'")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit_logs")
    conn.close()

    # 5. Audit CSV export
    csv_resp = client.get(f"/admin/audit-logs/export?tab={t_adm}")
    assert csv_resp.status_code == 200
    assert b"Event ID,Timestamp (UTC)" in csv_resp.data

    # 6. Selective session revocation (Admin revokes Investigator's session without affecting Admin)
    conn = sqlite3.connect(str(db_file))
    inv_sess_id = conn.execute("SELECT id FROM tab_sessions WHERE session_token = ?", (t_inv,)).fetchone()[0]
    conn.close()
    client.post(f"/admin/sessions/{inv_sess_id}/revoke?tab={t_adm}", data={"tab_token": t_adm})
    assert client.get(f"/investigator/dashboard?tab={t_inv}", follow_redirects=False).status_code == 302
    assert client.get(f"/admin/dashboard?tab={t_adm}").status_code == 200

    # 7. Blockchain monitor API returns Not Configured when RPC URL is empty
    bm = client.get(f"/api/admin/blockchain/status?tab={t_adm}&force=1").get_json()
    assert bm["connection_status"] == "Not Configured"
    assert bm["contract_status"] == "Contract Not Deployed"
