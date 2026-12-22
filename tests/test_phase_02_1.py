"""Isolated automated functional tests for Phase 02.1 (disposable SQLite + eth_account)."""

import sqlite3
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from backend import create_app


@pytest.fixture()
def test_env(tmp_path, monkeypatch):
    """Create an isolated Flask app with a disposable SQLite database."""
    db_file = tmp_path / "test_forensic_registry.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.setenv("APP_ORIGIN", "http://127.0.0.1:5000")
    monkeypatch.setenv("APP_DOMAIN", "127.0.0.1:5000")

    # Reload config values onto TestingConfig
    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    from backend.models.database import init_db
    init_db(app)

    return app, db_file


def _extract_query_param(location: str, param: str) -> str:
    parsed = urlparse(location)
    return parse_qs(parsed.query).get(param, [""])[0]


def _sign_message(acct, message: str) -> str:
    signed = acct.sign_message(encode_defunct(text=message))
    sig_hex = signed.signature.hex()
    return sig_hex if sig_hex.startswith("0x") else "0x" + sig_hex


def _register_and_verify_user(client, acct, email="test.reviewer@forensicregistry.edu", full_name="Test Reviewer", role="Reviewer", tab_id="tab-reg-1"):
    resp = client.post(
        "/register",
        data={
            "tab_binding_id": tab_id,
            "full_name": full_name,
            "email": email,
            "department": "Digital Evidence Review",
            "requested_role": role,
            "password": "StrongPassword!123",
            "confirm_password": "StrongPassword!123",
            "accept_policy": "on",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    draft_ref = _extract_query_param(resp.headers["Location"], "draft")
    assert draft_ref.startswith("REG-")

    ch_resp = client.post(
        "/api/register/wallet/challenge",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": tab_id,
            "wallet_address": acct.address,
            "chain_id": 11155111,
        },
    )
    assert ch_resp.status_code == 200
    ch_data = ch_resp.get_json()

    signature = _sign_message(acct, ch_data["message"])
    ver_resp = client.post(
        "/api/register/wallet/verify",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": tab_id,
            "challenge_reference": ch_data["challenge_reference"],
            "wallet_address": acct.address,
            "signature": signature,
        },
    )
    assert ver_resp.status_code == 200
    assert ver_resp.get_json()["verified"] is True

    sub_resp = client.post(
        "/register/submit",
        data={"registration_reference": draft_ref, "tab_binding_id": tab_id},
        follow_redirects=False,
    )
    assert sub_resp.status_code == 302
    assert "/register/submitted" in sub_resp.headers["Location"]
    return draft_ref


def test_invalid_registration_and_administrator_blocked(test_env):
    app, _ = test_env
    client = app.test_client()

    # Attempt to register as Administrator
    resp = client.post(
        "/register",
        data={
            "tab_binding_id": "t1",
            "full_name": "Bad Actor",
            "email": "bad@forensicregistry.edu",
            "department": "Ops",
            "requested_role": "Administrator",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "accept_policy": "on",
        },
    )
    assert resp.status_code == 200
    assert b"valid requested role" in resp.data

    # Mismatched password
    resp2 = client.post(
        "/register",
        data={
            "tab_binding_id": "t1",
            "full_name": "Test User",
            "email": "user@forensicregistry.edu",
            "department": "Ops",
            "requested_role": "Reviewer",
            "password": "Password123!",
            "confirm_password": "DifferentPassword!",
            "accept_policy": "on",
        },
    )
    assert resp2.status_code == 200
    assert b"Passwords do not match" in resp2.data


def test_cannot_skip_wallet_verification_sequence(test_env):
    app, _ = test_env
    client = app.test_client()

    # Direct access to /register/wallet without draft redirects to /register
    resp = client.get("/register/wallet", follow_redirects=False)
    assert resp.status_code == 302
    assert "/register" in resp.headers["Location"]

    # Create draft but try to submit without verifying wallet
    r1 = client.post(
        "/register",
        data={
            "tab_binding_id": "tab-skip",
            "full_name": "Skip Tester",
            "email": "skip@forensicregistry.edu",
            "department": "Lab",
            "requested_role": "Investigator",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "accept_policy": "on",
        },
        follow_redirects=False,
    )
    draft_ref = _extract_query_param(r1.headers["Location"], "draft")
    sub = client.post(
        "/register/submit",
        data={"registration_reference": draft_ref, "tab_binding_id": "tab-skip"},
        follow_redirects=False,
    )
    assert sub.status_code == 302
    assert "/register/wallet" in sub.headers["Location"]


def test_signature_security_edges_invalid_reused_expired_account_change(test_env):
    app, db_file = test_env
    client = app.test_client()
    acct1 = Account.create()
    acct2 = Account.create()

    r1 = client.post(
        "/register",
        data={
            "tab_binding_id": "tab-sec",
            "full_name": "Sec Tester",
            "email": "sec@forensicregistry.edu",
            "department": "Lab",
            "requested_role": "Reviewer",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "accept_policy": "on",
        },
        follow_redirects=False,
    )
    draft_ref = _extract_query_param(r1.headers["Location"], "draft")

    ch = client.post(
        "/api/register/wallet/challenge",
        json={"registration_reference": draft_ref, "tab_binding_id": "tab-sec", "wallet_address": acct1.address, "chain_id": 1},
    ).get_json()

    # 1. Invalid signature (signed by acct2 instead of acct1)
    bad_sig = _sign_message(acct2, ch["message"])
    v_bad = client.post(
        "/api/register/wallet/verify",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": "tab-sec",
            "challenge_reference": ch["challenge_reference"],
            "wallet_address": acct1.address,
            "signature": bad_sig,
        },
    )
    assert v_bad.status_code == 400
    assert v_bad.get_json()["error"] == "SIGNER_MISMATCH"

    # 2. Account change mismatch
    v_chg = client.post(
        "/api/register/wallet/verify",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": "tab-sec",
            "challenge_reference": ch["challenge_reference"],
            "wallet_address": acct2.address,
            "signature": bad_sig,
        },
    )
    assert v_chg.status_code == 400
    assert v_chg.get_json()["error"] == "WALLET_CHANGED"

    # 3. Valid signature succeeds and consumes challenge
    good_sig = _sign_message(acct1, ch["message"])
    v_ok = client.post(
        "/api/register/wallet/verify",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": "tab-sec",
            "challenge_reference": ch["challenge_reference"],
            "wallet_address": acct1.address,
            "signature": good_sig,
        },
    )
    assert v_ok.status_code == 200

    # 4. Reused challenge rejected
    v_reuse = client.post(
        "/api/register/wallet/verify",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": "tab-sec",
            "challenge_reference": ch["challenge_reference"],
            "wallet_address": acct1.address,
            "signature": good_sig,
        },
    )
    assert v_reuse.status_code == 400
    assert v_reuse.get_json()["error"] == "CHALLENGE_CONSUMED"

    # 5. Expired challenge rejected
    ch2 = client.post(
        "/api/register/wallet/challenge",
        json={"registration_reference": draft_ref, "tab_binding_id": "tab-sec", "wallet_address": acct1.address, "chain_id": 1},
    ).get_json()
    past_iso = (datetime.now(timezone.utc) - timedelta(minutes=10)).replace(microsecond=0).isoformat()
    conn = sqlite3.connect(str(db_file))
    conn.execute("UPDATE wallet_challenges SET expires_at = ? WHERE challenge_reference = ?", (past_iso, ch2["challenge_reference"]))
    conn.commit()
    conn.close()

    sig2 = _sign_message(acct1, ch2["message"])
    v_exp = client.post(
        "/api/register/wallet/verify",
        json={
            "registration_reference": draft_ref,
            "tab_binding_id": "tab-sec",
            "challenge_reference": ch2["challenge_reference"],
            "wallet_address": acct1.address,
            "signature": sig2,
        },
    )
    assert v_exp.status_code == 410
    assert v_exp.get_json()["error"] == "CHALLENGE_EXPIRED"


def test_duplicate_wallet_and_email_rejected(test_env):
    app, _ = test_env
    client = app.test_client()
    acct = Account.create()

    _register_and_verify_user(client, acct, email="first@forensicregistry.edu", tab_id="tab-dup-1")

    # Duplicate email rejected at Step 01
    dup_email = client.post(
        "/register",
        data={
            "tab_binding_id": "tab-dup-2",
            "full_name": "Second User",
            "email": "first@forensicregistry.edu",
            "department": "Lab",
            "requested_role": "Reviewer",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "accept_policy": "on",
        },
    )
    assert b"already registered" in dup_email.data

    # Duplicate wallet rejected at challenge generation
    r2 = client.post(
        "/register",
        data={
            "tab_binding_id": "tab-dup-3",
            "full_name": "Third User",
            "email": "third@forensicregistry.edu",
            "department": "Lab",
            "requested_role": "Reviewer",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "accept_policy": "on",
        },
        follow_redirects=False,
    )
    draft_ref2 = _extract_query_param(r2.headers["Location"], "draft")
    ch_dup = client.post(
        "/api/register/wallet/challenge",
        json={"registration_reference": draft_ref2, "tab_binding_id": "tab-dup-3", "wallet_address": acct.address, "chain_id": 1},
    )
    assert ch_dup.status_code == 409
    assert ch_dup.get_json()["error"] == "WALLET_ALREADY_REGISTERED"


def test_pending_login_blocked_admin_approval_rejection_and_multitab_isolation(test_env):
    app, db_file = test_env
    client = app.test_client()
    acct_rev = Account.create()
    acct_rej = Account.create()

    # Register Reviewer (pending)
    _register_and_verify_user(client, acct_rev, email="rev.pending@forensicregistry.edu", full_name="Sara Test", role="Reviewer", tab_id="tab-4")

    # Pending account cannot log in
    pending_login = client.post(
        "/login",
        data={"email": "rev.pending@forensicregistry.edu", "password": "StrongPassword!123"},
    )
    assert pending_login.status_code == 200
    assert b"awaiting administrator approval" in pending_login.data

    # Register another user to test rejection
    _register_and_verify_user(client, acct_rej, email="rej.user@forensicregistry.edu", full_name="Reject Test", role="Investigator", tab_id="tab-5")

    # Tab 1: Admin logs in normally (without MetaMask)
    l_admin = client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False)
    assert l_admin.status_code == 302
    tab_admin = _extract_query_param(l_admin.headers["Location"], "tab")

    # Tab 2: Examiner logs in normally
    l_exam = client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False)
    assert l_exam.status_code == 302
    tab_exam = _extract_query_param(l_exam.headers["Location"], "tab")

    # Tab 3: Investigator logs in normally
    l_inv = client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False)
    assert l_inv.status_code == 302
    tab_inv = _extract_query_param(l_inv.headers["Location"], "tab")

    # Lookup pending user IDs
    conn = sqlite3.connect(str(db_file))
    rev_id = conn.execute("SELECT id FROM users WHERE email = 'rev.pending@forensicregistry.edu'").fetchone()[0]
    rej_id = conn.execute("SELECT id FROM users WHERE email = 'rej.user@forensicregistry.edu'").fetchone()[0]
    conn.close()

    # Examiner cannot access admin approvals (403)
    assert client.get(f"/admin/approvals?tab={tab_exam}").status_code == 403

    # Admin approves Reviewer
    app_resp = client.post(
        f"/admin/approvals/{rev_id}/approve?tab={tab_admin}",
        data={"tab_token": tab_admin, "assigned_role": "Reviewer"},
        follow_redirects=False,
    )
    assert app_resp.status_code == 302

    # Admin rejects second user with reason
    rej_resp = client.post(
        f"/admin/approvals/{rej_id}/reject?tab={tab_admin}",
        data={"tab_token": tab_admin, "rejection_reason": "Unverified department"},
        follow_redirects=False,
    )
    assert rej_resp.status_code == 302

    # Rejected user cannot log in
    rej_login = client.post("/login", data={"email": "rej.user@forensicregistry.edu", "password": "StrongPassword!123"})
    assert b"rejected" in rej_login.data

    # Tab 4: Approved Reviewer logs in normally without MetaMask
    l_rev = client.post("/login", data={"email": "rev.pending@forensicregistry.edu", "password": "StrongPassword!123"}, follow_redirects=False)
    assert l_rev.status_code == 302
    assert "/reviewer/dashboard" in l_rev.headers["Location"]
    tab_rev = _extract_query_param(l_rev.headers["Location"], "tab")

    # All 4 tabs work independently at the same time
    assert client.get(f"/admin/dashboard?tab={tab_admin}").status_code == 200
    assert client.get(f"/examiner/dashboard?tab={tab_exam}").status_code == 200
    assert client.get(f"/investigator/dashboard?tab={tab_inv}").status_code == 200
    assert client.get(f"/reviewer/dashboard?tab={tab_rev}").status_code == 200

    # Independent logout of Tab 2 (Examiner) does NOT log out Tabs 1, 3, or 4
    client.post("/logout", data={"tab_token": tab_exam})
    assert client.get(f"/examiner/dashboard?tab={tab_exam}", follow_redirects=False).status_code == 302
    assert client.get(f"/admin/dashboard?tab={tab_admin}").status_code == 200
    assert client.get(f"/investigator/dashboard?tab={tab_inv}").status_code == 200
    assert client.get(f"/reviewer/dashboard?tab={tab_rev}").status_code == 200

    # Database persistence across app restart
    app_restarted = create_app("testing")
    app_restarted.config["DATABASE_PATH"] = str(db_file)
    app_restarted.config["SEED_DEMO_USERS"] = True
    from backend.models.database import init_db
    init_db(app_restarted)
    c2 = app_restarted.test_client()
    assert c2.get(f"/reviewer/dashboard?tab={tab_rev}").status_code == 200
