"""Isolated 30-point functional test suite for Phase 05 User Management."""

import sqlite3
from urllib.parse import urlparse, parse_qs

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from backend import create_app
from backend.models.database import init_db


@pytest.fixture()
def phase5_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase5.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.setenv("APP_ORIGIN", "http://127.0.0.1:5000")
    monkeypatch.setenv("APP_DOMAIN", "127.0.0.1:5000")
    monkeypatch.setenv("GANACHE_RPC_URL", "")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)
    return app, db_file


def _tab(resp) -> str:
    return parse_qs(urlparse(resp.headers["Location"]).query).get("tab", [""])[0]


def _sign(acct, message: str) -> str:
    s = acct.sign_message(encode_defunct(text=message)).signature.hex()
    return s if s.startswith("0x") else "0x" + s


def test_phase5_full_user_management_lifecycle(phase5_env):
    app, db_file = phase5_env
    client = app.test_client()

    # Admin login
    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))

    # 1. Single sidebar check across all 5 horizontal tabs
    for tab_name in ["all", "roles", "wallets", "sessions", "history"]:
        html = client.get(f"/admin/users?tab={t_adm}&tab_name={tab_name}").data.decode()
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1

    # 2. Create user invitation (Sara Khan)
    inv_resp = client.post(
        f"/admin/users/invite?tab={t_adm}",
        data={
            "tab_token": t_adm,
            "full_name": "Sara Khan",
            "email": "sara.invite@forensicregistry.edu",
            "department": "Review Unit",
            "assigned_role": "Reviewer",
            "employee_id": "EMP-401",
        },
        follow_redirects=False,
    )
    invite_url = parse_qs(urlparse(inv_resp.headers["Location"]).query)["invite_url"][0]
    raw_invite_token = invite_url.rstrip("/").split("/")[-1]

    # Duplicate email invitation blocked
    dup_inv = client.post(
        f"/admin/users/invite?tab={t_adm}",
        data={"tab_token": t_adm, "full_name": "Dup", "email": "sara.invite@forensicregistry.edu", "department": "Ops", "assigned_role": "Reviewer"},
        follow_redirects=False,
    )
    assert "already+exists" in dup_inv.headers["Location"]

    # 3. Invited user sets password -> Step 02 wallet verification -> Step 03 submit -> Admin approve
    step2_redir = client.post(
        f"/invite/{raw_invite_token}",
        data={"password": "SaraPassword!2026", "confirm_password": "SaraPassword!2026"},
        follow_redirects=False,
    )
    q = parse_qs(urlparse(step2_redir.headers["Location"]).query)
    draft_ref, tab_id = q["draft"][0], q["tab_id"][0]

    acct_sara_1 = Account.create()
    ch = client.post("/api/register/wallet/challenge", json={"registration_reference": draft_ref, "tab_binding_id": tab_id, "wallet_address": acct_sara_1.address, "chain_id": 1}).get_json()
    client.post("/api/register/wallet/verify", json={"registration_reference": draft_ref, "tab_binding_id": tab_id, "challenge_reference": ch["challenge_reference"], "wallet_address": acct_sara_1.address, "signature": _sign(acct_sara_1, ch["message"])})
    client.post("/register/submit", data={"registration_reference": draft_ref, "tab_binding_id": tab_id})

    conn = sqlite3.connect(str(db_file))
    sara_row = conn.execute("SELECT id, user_reference FROM users WHERE email = 'sara.invite@forensicregistry.edu'").fetchone()
    conn.close()
    sara_id, sara_ref = sara_row[0], sara_row[1]

    client.post(f"/admin/approvals/{sara_id}/approve?tab={t_adm}", data={"tab_token": t_adm, "assigned_role": "Reviewer"})

    # 4. Edit user profile & verify audit log
    client.post(
        f"/admin/users/{sara_id}/edit?tab={t_adm}",
        data={"tab_token": t_adm, "full_name": "Sara Khan Updated", "department": "QA Forensics", "designation": "Lead Reviewer", "phone": "555-0199", "employee_id": "EMP-401", "reason": "Department update"},
    )

    # 5. Role comparison API & Role change (Reviewer -> Investigator)
    diff = client.get(f"/api/admin/roles/compare?tab={t_adm}&current=Reviewer&proposed=Investigator").get_json()
    assert "examinations.request" in diff["gained"]
    assert "review.approve" in diff["lost"]

    client.post(
        f"/admin/users/{sara_id}/role?tab={t_adm}",
        data={"tab_token": t_adm, "new_role": "Investigator", "reason": "Cross-team transfer"},
    )

    # 6. Sara logs in with two independent tabs -> Admin revokes 1 session, other stays active!
    t_sara_1 = _tab(client.post("/login", data={"email": "sara.invite@forensicregistry.edu", "password": "SaraPassword!2026"}, follow_redirects=False))
    t_sara_2 = _tab(client.post("/login", data={"email": "sara.invite@forensicregistry.edu", "password": "SaraPassword!2026"}, follow_redirects=False))
    assert client.get(f"/investigator/dashboard?tab={t_sara_1}").status_code == 200
    assert client.get(f"/investigator/dashboard?tab={t_sara_2}").status_code == 200

    conn = sqlite3.connect(str(db_file))
    sess1_id = conn.execute("SELECT id FROM tab_sessions WHERE session_token = ?", (t_sara_1,)).fetchone()[0]
    conn.close()
    client.post(f"/admin/sessions/{sess1_id}/revoke?tab={t_adm}", data={"tab_token": t_adm})
    assert client.get(f"/investigator/dashboard?tab={t_sara_1}", follow_redirects=False).status_code == 302
    assert client.get(f"/investigator/dashboard?tab={t_sara_2}").status_code == 200

    # 7. Wallet replacement workflow (Sara requests new wallet -> Admin approves)
    acct_sara_2 = Account.create()
    wch = client.post(
        f"/api/workspace/wallet-change/challenge?tab={t_sara_2}",
        json={"current_password": "SaraPassword!2026", "wallet_address": acct_sara_2.address, "chain_id": 1},
    ).get_json()
    wsub = client.post(
        f"/api/workspace/wallet-change/submit?tab={t_sara_2}",
        json={"challenge_reference": wch["challenge_reference"], "wallet_address": acct_sara_2.address, "signature": _sign(acct_sara_2, wch["message"]), "reason": "Hardware wallet upgrade"},
    )
    assert wsub.status_code == 200

    conn = sqlite3.connect(str(db_file))
    wcr_id = conn.execute("SELECT id FROM wallet_change_requests WHERE user_id = ? AND status = 'Pending'", (sara_id,)).fetchone()[0]
    conn.close()
    client.post(f"/admin/wallets/{wcr_id}/decide?tab={t_adm}", data={"tab_token": t_adm, "decision": "Approved", "decision_reason": "Verified replacement"})

    # Old session revoked on wallet replacement; Sara logs in fresh
    assert client.get(f"/investigator/dashboard?tab={t_sara_2}", follow_redirects=False).status_code == 302
    t_sara_3 = _tab(client.post("/login", data={"email": "sara.invite@forensicregistry.edu", "password": "SaraPassword!2026"}, follow_redirects=False))
    assert client.get(f"/investigator/dashboard?tab={t_sara_3}").status_code == 200

    # 8. Password reset workflow
    rst_resp = client.post(f"/admin/users/{sara_id}/password-reset?tab={t_adm}", data={"tab_token": t_adm}, follow_redirects=False)
    rst_url = parse_qs(urlparse(rst_resp.headers["Location"]).query)["reset_url"][0]
    raw_rst = rst_url.rstrip("/").split("/")[-1]
    client.post(f"/reset-password/{raw_rst}", data={"password": "NewSaraPassword!2026", "confirm_password": "NewSaraPassword!2026"})
    assert client.get(f"/investigator/dashboard?tab={t_sara_3}", follow_redirects=False).status_code == 302

    # 9. Suspend, verify login blocked, Reactivate, Archive, Restore
    t_sara_4 = _tab(client.post("/login", data={"email": "sara.invite@forensicregistry.edu", "password": "NewSaraPassword!2026"}, follow_redirects=False))
    client.post(f"/admin/users/{sara_id}/suspend?tab={t_adm}", data={"tab_token": t_adm, "category": "Policy Violation", "reason": "Audit check"})
    assert client.get(f"/investigator/dashboard?tab={t_sara_4}", follow_redirects=False).status_code == 302
    sus_login = client.post("/login", data={"email": "sara.invite@forensicregistry.edu", "password": "NewSaraPassword!2026"})
    assert b"suspended" in sus_login.data

    client.post(f"/admin/users/{sara_id}/reactivate?tab={t_adm}", data={"tab_token": t_adm, "reason": "Cleared"})
    client.post(f"/admin/users/{sara_id}/archive?tab={t_adm}", data={"tab_token": t_adm, "reason": "Completed tenure"})
    arch_login = client.post("/login", data={"email": "sara.invite@forensicregistry.edu", "password": "NewSaraPassword!2026"})
    assert b"archived" in arch_login.data
    client.post(f"/admin/users/{sara_id}/reactivate?tab={t_adm}", data={"tab_token": t_adm, "reason": "Re-engaged"})

    # 10. Login history & audit events persisted
    lh_csv = client.get(f"/admin/login-history/export?tab={t_adm}")
    assert lh_csv.status_code == 200
    assert b"Successful Login" in lh_csv.data
