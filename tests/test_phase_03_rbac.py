"""Isolated automated RBAC, Single Sidebar, Tasks, Notifications & Multi-Tab tests for Phase 03."""

import sqlite3
from urllib.parse import urlparse, parse_qs

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from backend import create_app
from backend.models.database import init_db


@pytest.fixture()
def phase3_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase3.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.setenv("APP_ORIGIN", "http://127.0.0.1:5000")
    monkeypatch.setenv("APP_DOMAIN", "127.0.0.1:5000")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)
    return app, db_file


def _tab_from_redirect(resp) -> str:
    return parse_qs(urlparse(resp.headers["Location"]).query).get("tab", [""])[0]


def _register_approve_reviewer(client, db_file, admin_tab):
    acct = Account.create()
    r1 = client.post(
        "/register",
        data={
            "tab_binding_id": "tab-rev-reg",
            "full_name": "Sara Khan",
            "email": "reviewer.test@example.invalid",
            "department": "Independent Review",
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
        json={"registration_reference": draft_ref, "tab_binding_id": "tab-rev-reg", "wallet_address": acct.address, "chain_id": 1},
    ).get_json()
    signed = acct.sign_message(encode_defunct(text=ch["message"]))
    sig = signed.signature.hex()
    if not sig.startswith("0x"):
        sig = "0x" + sig
    client.post(
        "/api/register/wallet/verify",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": "tab-rev-reg",
            "challenge_reference": ch["challenge_reference"],
            "wallet_address": acct.address,
            "signature": sig,
        },
    )
    client.post("/register/submit", data={"registration_reference": draft_ref, "tab_binding_id": "tab-rev-reg"})

    conn = sqlite3.connect(str(db_file))
    rev_id = conn.execute("SELECT id FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone()[0]
    conn.close()
    return rev_id, draft_ref


def test_four_roles_single_sidebar_rbac_tasks_and_suspension(phase3_env):
    app, db_file = phase3_env
    client = app.test_client()

    # 1. Login Admin, Examiner, Investigator
    r_adm = client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False)
    r_exa = client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False)
    r_inv = client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False)

    assert "/admin/dashboard" in r_adm.headers["Location"]
    assert "/examiner/dashboard" in r_exa.headers["Location"]
    assert "/investigator/dashboard" in r_inv.headers["Location"]

    t_adm = _tab_from_redirect(r_adm)
    t_exa = _tab_from_redirect(r_exa)
    t_inv = _tab_from_redirect(r_inv)

    # 2. Register Reviewer -> triggers Admin notification & pending task
    rev_id, draft_ref = _register_approve_reviewer(client, db_file, t_adm)

    adm_dash = client.get(f"/admin/dashboard?tab={t_adm}").data.decode()
    assert adm_dash.count('class="ws-sidebar"') == 1
    assert adm_dash.count('class="ws-topbar"') == 1
    assert "role-admin" in adm_dash
    assert "Sara Khan" in adm_dash  # Pending task & notification visible to Admin

    # Examiner must NOT see Admin's pending registration task or notifications
    exa_dash = client.get(f"/examiner/dashboard?tab={t_exa}").data.decode()
    assert exa_dash.count('class="ws-sidebar"') == 1
    assert exa_dash.count('class="ws-topbar"') == 1
    assert "role-examiner" in exa_dash
    assert "Sara Khan" not in exa_dash
    assert "You&#39;re all caught up." in exa_dash or "You're all caught up." in exa_dash

    # Investigator dashboard check
    inv_dash = client.get(f"/investigator/dashboard?tab={t_inv}").data.decode()
    assert inv_dash.count('class="ws-sidebar"') == 1
    assert inv_dash.count('class="ws-topbar"') == 1
    assert "role-investigator" in inv_dash

    # 3. Admin approves Reviewer -> resolves pending task
    client.post(
        f"/admin/approvals/{rev_id}/approve?tab={t_adm}",
        data={"tab_token": t_adm, "assigned_role": "Reviewer"},
        follow_redirects=False,
    )
    adm_dash_after = client.get(f"/admin/dashboard?tab={t_adm}").data.decode()
    assert "You&#39;re all caught up." in adm_dash_after or "You're all caught up." in adm_dash_after

    # 4. Reviewer logs in -> /reviewer/dashboard
    r_rev = client.post("/login", data={"email": "reviewer.test@example.invalid", "password": "ReviewerPass!2026"}, follow_redirects=False)
    assert "/reviewer/dashboard" in r_rev.headers["Location"]
    t_rev = _tab_from_redirect(r_rev)
    rev_dash = client.get(f"/reviewer/dashboard?tab={t_rev}").data.decode()
    assert rev_dash.count('class="ws-sidebar"') == 1
    assert rev_dash.count('class="ws-topbar"') == 1
    assert "role-reviewer" in rev_dash

    # 5. Cross-role RBAC enforcement (default-deny)
    assert client.get(f"/examiner/hash-engine?tab={t_adm}").status_code == 403
    assert client.get(f"/reviewer/decisions?tab={t_adm}").status_code == 403
    assert client.get(f"/admin/approvals?tab={t_exa}").status_code == 403
    assert client.get(f"/examiner/hash-engine?tab={t_inv}").status_code == 403
    assert client.get(f"/examiner/blockchain?tab={t_rev}").status_code == 403
    assert client.get(f"/admin/users?tab={t_rev}").status_code == 403

    # 6. Global search scoping: Examiner searching "Sara" gets 0 results; Admin gets Sara Khan
    s_exa = client.get(f"/api/workspace/search?tab={t_exa}&q=Sara").get_json()["results"]
    s_adm = client.get(f"/api/workspace/search?tab={t_adm}&q=Sara").get_json()["results"]
    assert len(s_exa) == 0
    assert any("Sara Khan" in item["title"] for item in s_adm)

    # 7. Notification ownership isolation: Examiner cannot mark Reviewer's notification read
    conn = sqlite3.connect(str(db_file))
    rev_notif_id = conn.execute("SELECT id FROM notifications WHERE recipient_user_id = ?", (rev_id,)).fetchone()[0]
    conn.close()
    assert client.post(f"/api/workspace/notifications/{rev_notif_id}/read?tab={t_exa}").status_code == 403
    assert client.post(f"/api/workspace/notifications/{rev_notif_id}/read?tab={t_rev}").status_code == 200

    # 8. Suspended account blocked immediately
    client.post(f"/admin/users/{rev_id}/suspend?tab={t_adm}", data={"tab_token": t_adm})
    assert client.get(f"/reviewer/dashboard?tab={t_rev}", follow_redirects=False).status_code == 302
    sus_login = client.post("/login", data={"email": "reviewer.test@example.invalid", "password": "ReviewerPass!2026"})
    assert b"suspended" in sus_login.data

    # 9. Reactivate & verify independent logout
    client.post(f"/admin/users/{rev_id}/reactivate?tab={t_adm}", data={"tab_token": t_adm})
    r_rev2 = client.post("/login", data={"email": "reviewer.test@example.invalid", "password": "ReviewerPass!2026"}, follow_redirects=False)
    t_rev2 = _tab_from_redirect(r_rev2)
    client.post("/logout", data={"tab_token": t_exa})
    assert client.get(f"/examiner/dashboard?tab={t_exa}", follow_redirects=False).status_code == 302
    assert client.get(f"/admin/dashboard?tab={t_adm}").status_code == 200
    assert client.get(f"/investigator/dashboard?tab={t_inv}").status_code == 200
    assert client.get(f"/reviewer/dashboard?tab={t_rev2}").status_code == 200
