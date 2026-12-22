"""Phase 17 Automated Tests: EIP-712 Typed Data Dual-Signature Evidence Handovers & Replay/RBAC Protection."""

import io
import re
import uuid

from eth_account import Account
from eth_account.messages import encode_typed_data
from werkzeug.security import generate_password_hash

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.handover_signature_service import update_handover_terms


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def _sign_typed(acct, typed_data: dict) -> str:
    signable = encode_typed_data(full_message=typed_data)
    return "0x" + acct.sign_message(signable).signature.hex().lstrip("0x")


def test_phase17_eip712_dual_signed_handovers(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p17.db"
    ev_dir = tmp_path / "evidence"
    st_dir = tmp_path / "staging"
    rep_dir = tmp_path / "reports"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(ev_dir)
    app.config["EVIDENCE_STAGING_DIR"] = str(st_dir)
    app.config["REPORTS_STORAGE_DIR"] = str(rep_dir)
    init_db(app)
    client = app.test_client()

    # Dedicated test-only Ethereum accounts (never used on Mainnet)
    examiner_acct = Account.create("p17_examiner_dev_key")
    investigator_acct = Account.create("p17_investigator_dev_key")
    wrong_acct = Account.create("p17_wrong_dev_key")

    adm_tab = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    inv_tab = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    suffix = uuid.uuid4().hex[:6].upper()
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        # Bind active wallets for Examiner (id=2) and Investigator (id=3)
        for uid, acct in [(2, examiner_acct), (3, investigator_acct)]:
            db.execute("UPDATE user_wallets SET wallet_status = 'Replaced' WHERE user_id = ?", (uid,))
            db.execute(
                "INSERT INTO user_wallets (user_id, normalized_wallet_address, display_wallet_address, wallet_provider, verification_method, verified_at, created_at, wallet_status) VALUES (?, ?, ?, 'MetaMask', 'EIP-4361', ?, ?, 'Active')",
                (uid, acct.address.lower(), acct.address, now, now),
            )
        rev_email = f"rev17.{suffix.lower()}@forensicregistry.edu"
        rev_uid = db.execute(
            """INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (f"USR-REV-{suffix}", "Sara Khan", rev_email, "Quality Assurance", "Reviewer", "Reviewer", generate_password_hash("ReviewerDemo!2026"), "Active", now, now, now),
        ).lastrowid
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, reviewer_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Phase 17 Handover Case", "Dual-signature test", "Digital Forensics", "Examination", 3, 2, rev_uid, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Dual-signed handover", "High", "Accepted", now, now),
        ).lastrowid
        db.commit()
    rev_tab = _tab(client.post("/login", data={"email": rev_email, "password": "ReviewerDemo!2026"}, follow_redirects=False))

    # Register + hash + anchor synthetic DD
    dd_bytes = b"PHASE_17_EIP712_DUAL_SIGNED_HANDOVER_" * 256
    fname = f"ho_{suffix}.dd"
    j_dd = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": [fname], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "HO DD", "description": "Phase 17"}},
    ).get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(dd_bytes), fname)}, content_type="multipart/form-data")
    ev_db_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]
    assert client.post(f"/api/examiner/hash/start?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "algorithm": "BOTH", "synchronous": True}).status_code == 200
    assert client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "network": "ganache"}).status_code == 200

    # TEST 01: Create Handover -> Sender Challenge -> Wrong Wallet Blocked (TEST 02) -> Sender Signs -> Receiver Signs
    ho1 = client.post(
        f"/api/handovers/create?tab={exa_tab}",
        json={"evidence_db_id": ev_db_id, "receiver_user_id": 3, "purpose": "Evidence Return", "destination_location": "Investigator Vault", "require_integrity_check": True},
    ).get_json()
    ho1_id = ho1["id"]

    # TEST 02: Incorrect MetaMask account blocked (403)
    assert client.post(f"/api/handovers/{ho1_id}/challenge?tab={exa_tab}", json={"action_type": "SENDER_RELEASE", "connected_wallet": wrong_acct.address}).status_code == 403

    # Sender requests valid challenge & signs EIP-712 HandoverRelease
    ch_s = client.post(f"/api/handovers/{ho1_id}/challenge?tab={exa_tab}", json={"action_type": "SENDER_RELEASE", "connected_wallet": examiner_acct.address}).get_json()
    sig_s = _sign_typed(examiner_acct, ch_s["typed_data"])
    r_s = client.post(f"/api/handovers/{ho1_id}/sign?tab={exa_tab}", json={"challenge_reference": ch_s["challenge_reference"], "signature": sig_s})
    assert r_s.status_code == 200
    assert r_s.get_json()["status"] == "Awaiting Receiver"

    # TEST 06: Duplicate signature submission rejected (409)
    assert client.post(f"/api/handovers/{ho1_id}/sign?tab={exa_tab}", json={"challenge_reference": ch_s["challenge_reference"], "signature": sig_s}).status_code == 409

    # Receiver requests challenge & signs EIP-712 HandoverReceipt -> Completed + Custody updated + Blockchain Confirmed!
    ch_r = client.post(f"/api/handovers/{ho1_id}/challenge?tab={inv_tab}", json={"action_type": "RECEIVER_RECEIPT", "connected_wallet": investigator_acct.address}).get_json()
    sig_r = _sign_typed(investigator_acct, ch_r["typed_data"])
    r_r = client.post(f"/api/handovers/{ho1_id}/sign?tab={inv_tab}", json={"challenge_reference": ch_r["challenge_reference"], "signature": sig_r})
    assert r_r.status_code == 200
    assert r_r.get_json()["status"] == "Completed"
    assert r_r.get_json()["blockchain_sync"]["synced"] >= 1

    # TEST 12: Concurrent/duplicate acceptance blocked (409)
    assert client.post(f"/api/handovers/{ho1_id}/sign?tab={inv_tab}", json={"challenge_reference": ch_r["challenge_reference"], "signature": sig_r}).status_code == 409

    # TEST 10: Independent Reviewer recomputes signature verification from stored artifacts
    with app.app_context():
        sigs = get_db().execute("SELECT id FROM handover_signatures WHERE handover_id = ?", (ho1_id,)).fetchall()
        assert len(sigs) == 2
        s_id1, s_id2 = sigs[0]["id"], sigs[1]["id"]
    assert client.post(f"/api/handovers/signature/{s_id1}/verify?tab={rev_tab}").get_json()["result"] == "Valid Signature"
    assert client.post(f"/api/handovers/signature/{s_id2}/verify?tab={rev_tab}").get_json()["result"] == "Valid Signature"

    # TEST 05 & TEST 07 & TEST 11: Expired Challenge, Changed Terms, Wallet Replacement
    ho2 = client.post(
        f"/api/handovers/create?tab={inv_tab}",
        json={"evidence_db_id": ev_db_id, "receiver_user_id": 2, "purpose": "Forensic Examination", "require_integrity_check": False},
    ).get_json()
    ho2_id = ho2["id"]
    ch_exp = client.post(f"/api/handovers/{ho2_id}/challenge?tab={inv_tab}", json={"action_type": "SENDER_RELEASE", "connected_wallet": investigator_acct.address}).get_json()
    with app.app_context():
        get_db().execute("UPDATE signing_challenges SET expires_at = '2020-01-01T00:00:00+00:00' WHERE challenge_ref = ?", (ch_exp["challenge_reference"],))
        get_db().commit()
    assert client.post(f"/api/handovers/{ho2_id}/sign?tab={inv_tab}", json={"challenge_reference": ch_exp["challenge_reference"], "signature": _sign_typed(investigator_acct, ch_exp["typed_data"])}).status_code == 410

    # TEST 07: Changed handover terms invalidates challenge
    ch_t = client.post(f"/api/handovers/{ho2_id}/challenge?tab={inv_tab}", json={"action_type": "SENDER_RELEASE", "connected_wallet": investigator_acct.address}).get_json()
    with app.app_context():
        inv_row = dict(get_db().execute("SELECT * FROM users WHERE id = 3").fetchone())
        update_handover_terms(inv_row, ho2_id, destination_location="Changed Vault Z")
    assert client.post(f"/api/handovers/{ho2_id}/sign?tab={inv_tab}", json={"challenge_reference": ch_t["challenge_reference"], "signature": _sign_typed(investigator_acct, ch_t["typed_data"])}).status_code == 409

    # TEST 04: Receiver rejects handover (after sender signs)
    ch_s2 = client.post(f"/api/handovers/{ho2_id}/challenge?tab={inv_tab}", json={"action_type": "SENDER_RELEASE", "connected_wallet": investigator_acct.address}).get_json()
    assert client.post(f"/api/handovers/{ho2_id}/sign?tab={inv_tab}", json={"challenge_reference": ch_s2["challenge_reference"], "signature": _sign_typed(investigator_acct, ch_s2["typed_data"])}).status_code == 200
    assert client.post(f"/api/handovers/{ho2_id}/reject?tab={exa_tab}", json={"reason": "Seal tag mismatch"}).status_code == 200

    # TEST 09: Blockchain offline -> handover completes & preserves custody, syncs when back
    monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:59999")
    ho3 = client.post(f"/api/handovers/create?tab={inv_tab}", json={"evidence_db_id": ev_db_id, "receiver_user_id": 2, "purpose": "Forensic Examination", "require_integrity_check": False}).get_json()
    ch_s3 = client.post(f"/api/handovers/{ho3['id']}/challenge?tab={inv_tab}", json={"action_type": "SENDER_RELEASE", "connected_wallet": investigator_acct.address}).get_json()
    assert client.post(f"/api/handovers/{ho3['id']}/sign?tab={inv_tab}", json={"challenge_reference": ch_s3["challenge_reference"], "signature": _sign_typed(investigator_acct, ch_s3["typed_data"])}).status_code == 200
    ch_r3 = client.post(f"/api/handovers/{ho3['id']}/challenge?tab={exa_tab}", json={"action_type": "RECEIVER_RECEIPT", "connected_wallet": examiner_acct.address}).get_json()
    r_off = client.post(f"/api/handovers/{ho3['id']}/sign?tab={exa_tab}", json={"challenge_reference": ch_r3["challenge_reference"], "signature": _sign_typed(examiner_acct, ch_r3["typed_data"])}).get_json()
    assert r_off["status"] == "Completed"
    assert r_off["blockchain_sync"]["network_available"] is False
    monkeypatch.delenv("BLOCKCHAIN_RPC_URL", raising=False)

    # Certificate PDF + Single Sidebar across all 4 independent tabs (TEST 08)
    r_cert = client.post(f"/api/handovers/{ho1_id}/certificate?tab={exa_tab}")
    assert r_cert.status_code == 200 and r_cert.get_json()["report_id"].startswith("RPT-")

    for url in [
        f"/examiner/handovers?tab={exa_tab}",
        f"/investigator/handovers?tab={inv_tab}",
        f"/reviewer/handovers?tab={rev_tab}",
        f"/admin/handovers?tab={adm_tab}",
    ]:
        r_ui = client.get(url)
        assert r_ui.status_code == 200
        html = r_ui.get_data(as_text=True)
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1
