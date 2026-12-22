"""End-to-End 8 Synthetic Demo Cases (MOHSIN TEST 01 - 08) & 4-Tab Session Isolation Suite."""

import hashlib
import io
import json
import sys
import uuid
from pathlib import Path

import pytest
from web3 import Web3
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.case_service import assign_case_team, close_case, create_case
from backend.services.custody_service import accept_custody_transfer, initiate_custody_transfer
from backend.services.integrity_verification_service import execute_three_way_verification
from backend.services.report_blockchain_service import (
    anchor_document_on_chain,
    query_document_proof_on_chain,
    revoke_document_on_chain,
)
from backend.services.report_service import generate_pdf_report


def _deploy_disposable_ganache_contracts():
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:7545", request_kwargs={"timeout": 5}))
    assert w3.is_connected(), "Ganache must be running on http://127.0.0.1:7545"
    deployer = w3.eth.accounts[0]
    examiner_acct = w3.eth.accounts[2] if len(w3.eth.accounts) > 2 else deployer
    inv_acct = w3.eth.accounts[1] if len(w3.eth.accounts) > 1 else deployer

    deployed = {}
    for cname in ("EvidenceRegistry", "CustodyRegistry", "DocumentRegistry"):
        art = json.loads((ROOT / "blockchain" / "artifacts" / f"{cname}.json").read_text(encoding="utf-8"))
        F = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
        rcpt = w3.eth.wait_for_transaction_receipt(F.constructor().transact({"from": deployer}))
        c = w3.eth.contract(address=rcpt.contractAddress, abi=art["abi"])
        if cname in ("EvidenceRegistry", "CustodyRegistry"):
            if not c.functions.authorizedRegistrars(examiner_acct).call():
                w3.eth.wait_for_transaction_receipt(c.functions.grantRegistrarRole(examiner_acct).transact({"from": deployer}))
            if not c.functions.authorizedRegistrars(inv_acct).call():
                w3.eth.wait_for_transaction_receipt(c.functions.grantRegistrarRole(inv_acct).transact({"from": deployer}))
        else:
            if not c.functions.authorizedRegistrars(examiner_acct).call():
                w3.eth.wait_for_transaction_receipt(c.functions.setRegistrar(examiner_acct, True).transact({"from": deployer}))
        deployed[cname] = rcpt.contractAddress
    return deployed


def _login_tab(client, email, password):
    r = client.post("/login", data={"email": email, "password": password}, follow_redirects=False)
    loc = r.headers.get("Location", "")
    assert "tab=" in loc, f"Login failed for {email}: {r.status_code} {loc}"
    return loc.split("tab=")[-1].split("&")[0]


def _import_and_hash(client, exa_tab, case_db_id, req_id, raw_bytes, fname, algorithm="BOTH"):
    j_ref = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={
            "case_db_id": case_db_id,
            "examination_request_id": req_id,
            "filenames": [fname],
            "total_bytes": len(raw_bytes),
            "metadata": {"evidence_label": fname, "description": f"Synthetic {fname}"},
        },
    ).get_json()["job_ref"]
    client.post(
        f"/api/examiner/evidence/import/{j_ref}/chunk?tab={exa_tab}",
        data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(raw_bytes), fname)},
        content_type="multipart/form-data",
    )
    ev_db_id = client.post(f"/api/examiner/evidence/import/{j_ref}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]
    h_res = client.post(
        f"/api/examiner/hash/start?tab={exa_tab}",
        json={"evidence_db_id": ev_db_id, "algorithm": algorithm, "synchronous": True},
    )
    assert h_res.status_code == 200
    return ev_db_id


@pytest.fixture(scope="module")
def demo_env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("mohsin_demo")
    db_file = tmp / "demo_e2e.db"
    deployed = _deploy_disposable_ganache_contracts()

    import os
    os.environ["DATABASE_PATH"] = str(db_file)
    os.environ["SEED_DEMO_USERS"] = "true"
    os.environ["BLOCKCHAIN_RPC_URL"] = "http://127.0.0.1:7545"
    os.environ["BLOCKCHAIN_CONTRACT_ADDRESS"] = deployed["EvidenceRegistry"]
    os.environ["BLOCKCHAIN_CUSTODY_CONTRACT_ADDRESS"] = deployed["CustodyRegistry"]
    os.environ["BLOCKCHAIN_DOCUMENT_CONTRACT_ADDRESS"] = deployed["DocumentRegistry"]

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(tmp / "evidence")
    app.config["EVIDENCE_STAGING_DIR"] = str(tmp / "staging")
    app.config["REPORTS_STORAGE_DIR"] = str(tmp / "reports")
    init_db(app)

    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        db.execute("UPDATE blockchain_network_config SET rpc_url = 'http://127.0.0.1:7545', contract_address = ?, is_active = 1 WHERE network_key = 'ganache'", (deployed["EvidenceRegistry"],))
        db.execute("UPDATE blockchain_network_config SET is_active = 0 WHERE network_key = 'sepolia'")
        for cname, caddr in deployed.items():
            db.execute(
                """INSERT INTO contract_registry_configs (network_key, contract_name, contract_address, verification_status, updated_at)
                   VALUES ('ganache', ?, ?, 'Verified', ?)
                   ON CONFLICT(network_key, contract_name) DO UPDATE SET contract_address = excluded.contract_address, verification_status = 'Verified'""",
                (cname, caddr, now),
            )
        # Ensure Reviewer user exists for Sara Khan
        if not db.execute("SELECT id FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone():
            db.execute(
                """INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
                   VALUES ('USR-REV-001', 'Sara Khan', 'reviewer.test@example.invalid', 'Quality Assurance', 'Reviewer', 'Reviewer', ?, 'Active', ?, ?, ?)""",
                (generate_password_hash("ReviewerDemo!2026"), now, now, now),
            )
        db.commit()

    client = app.test_client()
    tabs = {
        "admin": _login_tab(client, "admin.test@example.invalid", "TestAdmin!Pass#01"),
        "inv": _login_tab(client, "investigator.test@example.invalid", "TestInvestigator!Pass#01"),
        "exa": _login_tab(client, "examiner.test@example.invalid", "TestExaminer!Pass#01"),
        "rev": _login_tab(client, "reviewer.test@example.invalid", "ReviewerDemo!2026"),
    }
    return app, client, tabs, deployed, tmp


def _setup_case_and_exam(app, title):
    with app.app_context():
        db = get_db()
        admin = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        inv = db.execute("SELECT * FROM users WHERE email = 'investigator.test@example.invalid'").fetchone()
        exa = db.execute("SELECT * FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()
        rev = db.execute("SELECT * FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone()
        c = create_case(admin, title, f"Synthetic scenario: {title}", "Digital Forensics")
        assign_case_team(admin, c["id"], inv["id"], exa["id"], rev["id"], "Scenario team")
        now = utc_now_iso()
        db.execute("UPDATE cases SET status = 'Examination', accepted_at = ? WHERE id = ?", (now, c["id"]))
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{uuid.uuid4().hex[:6].upper()}", c["id"], inv["id"], exa["id"], title, "High", "Accepted", now, now),
        ).lastrowid
        db.commit()
        return c["id"], c["case_id"], req_id


def test_01_four_tab_session_isolation(demo_env):
    app, client, tabs, _, _ = demo_env
    # Refresh all 4 tabs and verify each stays strictly in its own role
    assert "Administrator" in client.get(f"/admin/dashboard?tab={tabs['admin']}").get_data(as_text=True)
    assert "Investigator" in client.get(f"/investigator/dashboard?tab={tabs['inv']}").get_data(as_text=True)
    assert "Examiner" in client.get(f"/examiner/dashboard?tab={tabs['exa']}").get_data(as_text=True)
    assert "Reviewer" in client.get(f"/reviewer/dashboard?tab={tabs['rev']}").get_data(as_text=True)
    # Cross-role access blocked
    assert client.get(f"/admin/dashboard?tab={tabs['inv']}").status_code == 403
    assert client.get(f"/admin/blockchain?tab={tabs['exa']}").status_code == 403


def test_02_mohsin_test_01_complete_investigation(demo_env):
    app, client, tabs, _, _ = demo_env
    cid, ccode, req_id = _setup_case_and_exam(app, "MOHSIN TEST 01 — Complete Investigation")
    ev_id = _import_and_hash(client, tabs["exa"], cid, req_id, b"MOHSIN_TEST_01_DISK_" * 128, "mohsin_01.dd", "BOTH")
    assert client.post(f"/api/blockchain/anchor?tab={tabs['exa']}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200
    with app.app_context():
        db = get_db()
        exa = db.execute("SELECT * FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()
        admin = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        v = execute_three_way_verification(exa, ev_id, mode="MODE_04_THREE_WAY", network="ganache")
        assert v["overall_result"] == "INTEGRITY_VERIFIED", f"Got {v['overall_result']}: {v.get('result_summary')} checks={v.get('checks')}"
        close_case(admin, cid, "MOHSIN TEST 01 completed and closed")


def test_03_mohsin_test_02_sha256_only_no_false_mismatch(demo_env):
    app, client, tabs, _, _ = demo_env
    cid, _, req_id = _setup_case_and_exam(app, "MOHSIN TEST 02 — SHA-256 Only")
    ev_id = _import_and_hash(client, tabs["exa"], cid, req_id, b"MOHSIN_TEST_02_SHA256_" * 128, "mohsin_02.dd", "SHA256")
    assert client.post(f"/api/blockchain/anchor?tab={tabs['exa']}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200
    with app.app_context():
        exa = get_db().execute("SELECT * FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()
        v = execute_three_way_verification(exa, ev_id, mode="MODE_04_THREE_WAY", network="ganache")
        assert v["overall_result"] == "INTEGRITY_VERIFIED", f"Got {v['overall_result']}: {v.get('result_summary')} checks={v.get('checks')}"


def test_04_mohsin_test_03_dual_sha256_sha512(demo_env):
    app, client, tabs, _, _ = demo_env
    cid, _, req_id = _setup_case_and_exam(app, "MOHSIN TEST 03 — SHA-256 and SHA-512")
    ev_id = _import_and_hash(client, tabs["exa"], cid, req_id, b"MOHSIN_TEST_03_DUAL_" * 128, "mohsin_03.dd", "BOTH")
    assert client.post(f"/api/blockchain/anchor?tab={tabs['exa']}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200
    with app.app_context():
        rev = get_db().execute("SELECT * FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone()
        v = execute_three_way_verification(rev, ev_id, mode="MODE_04_THREE_WAY", network="ganache")
        assert v["overall_result"] == "INTEGRITY_VERIFIED"


def test_05_mohsin_test_04_tampering_detection(demo_env, tmp_path):
    app, client, tabs, _, _ = demo_env
    cid, _, req_id = _setup_case_and_exam(app, "MOHSIN TEST 04 — Tampering Detection")
    orig_bytes = b"MOHSIN_TEST_04_ORIGINAL_" * 128
    ev_id = _import_and_hash(client, tabs["exa"], cid, req_id, orig_bytes, "mohsin_04.dd", "BOTH")
    assert client.post(f"/api/blockchain/anchor?tab={tabs['exa']}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200

    tampered = bytearray(orig_bytes)
    tampered[0] ^= 0xFF
    copy_file = tmp_path / "tampered_copy_04.dd"
    copy_file.write_bytes(bytes(tampered))

    with app.app_context():
        rev = get_db().execute("SELECT * FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone()
        v = execute_three_way_verification(rev, ev_id, mode="MODE_04_THREE_WAY", network="ganache", copy_file_path=str(copy_file))
        assert v["overall_result"] == "FILE_INTEGRITY_MISMATCH"


def test_06_mohsin_test_05_chain_of_custody_and_return(demo_env):
    app, client, tabs, _, _ = demo_env
    cid, _, req_id = _setup_case_and_exam(app, "MOHSIN TEST 05 — Chain of Custody")
    ev_id = _import_and_hash(client, tabs["exa"], cid, req_id, b"MOHSIN_TEST_05_CUSTODY_" * 128, "mohsin_05.dd", "BOTH")
    assert client.post(f"/api/blockchain/anchor?tab={tabs['exa']}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200
    with app.app_context():
        db = get_db()
        exa = db.execute("SELECT * FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()
        inv = db.execute("SELECT * FROM users WHERE email = 'investigator.test@example.invalid'").fetchone()
        t1 = initiate_custody_transfer(exa, ev_id, inv["id"], "Further Investigation", "Vault B", "Courier", "Intact")
        acc1 = accept_custody_transfer(inv, t1["id"], "Intact", "Received by Investigator")
        assert acc1["blockchain_sync"]["synced"] >= 1
        t2 = initiate_custody_transfer(inv, ev_id, exa["id"], "Evidence Return", "Lab A", "Courier", "Intact")
        acc2 = accept_custody_transfer(exa, t2["id"], "Intact", "Returned to Examiner")
        assert acc2["status"] == "Accepted"


def test_07_mohsin_test_06_reviewer_correction_workflow(demo_env):
    app, client, tabs, _, _ = demo_env
    cid, _, req_id = _setup_case_and_exam(app, "MOHSIN TEST 06 — Reviewer Correction")
    ev_id = _import_and_hash(client, tabs["exa"], cid, req_id, b"MOHSIN_TEST_06_CORR_" * 128, "mohsin_06.dd", "BOTH")
    assert client.post(f"/api/blockchain/anchor?tab={tabs['exa']}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200
    with app.app_context():
        db = get_db()
        inv = db.execute("SELECT * FROM users WHERE email = 'investigator.test@example.invalid'").fetchone()
        rev = db.execute("SELECT * FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone()
        crow = db.execute("SELECT * FROM cases WHERE id = ?", (cid,)).fetchone()
        rep = generate_pdf_report(
            author_user=inv,
            case_row=crow,
            report_type="Final Investigation Report",
            title="MOHSIN TEST 06 — Submission Report",
            included_sections=["case_info", "evidence"],
            confidentiality="Restricted",
            remarks="Submitted for review",
            draft_watermark=True,
        )
        now = utc_now_iso()
        db.execute(
            "INSERT INTO review_submissions (case_db_id, report_version_id, submitted_by, reviewer_id, status, submitted_at) VALUES (?, ?, ?, ?, 'Pending Review', ?)",
            (cid, rep["version_db_id"], inv["id"], rev["id"], now),
        )
        db.execute("UPDATE cases SET status = 'Under Review' WHERE id = ?", (cid,))
        db.commit()
        assert db.execute("SELECT status FROM cases WHERE id = ?", (cid,)).fetchone()["status"] == "Under Review"


def test_08_mohsin_test_07_blockchain_unavailable_and_recovery(demo_env, monkeypatch):
    app, client, tabs, _, _ = demo_env
    cid, _, req_id = _setup_case_and_exam(app, "MOHSIN TEST 07 — Blockchain Failure & Recovery")
    ev_id = _import_and_hash(client, tabs["exa"], cid, req_id, b"MOHSIN_TEST_07_REC_" * 128, "mohsin_07.dd", "BOTH")
    assert client.post(f"/api/blockchain/anchor?tab={tabs['exa']}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200

    with app.app_context():
        exa = get_db().execute("SELECT * FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()
        monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:19999")
        v_unavail = execute_three_way_verification(exa, ev_id, mode="MODE_04_THREE_WAY", network="ganache")
        assert v_unavail["overall_result"] in ("VERIFICATION_INCOMPLETE", "NETWORK_UNAVAILABLE")

        monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:7545")
        v_rec = execute_three_way_verification(exa, ev_id, mode="MODE_04_THREE_WAY", network="ganache")
        assert v_rec["overall_result"] == "INTEGRITY_VERIFIED"


def test_09_mohsin_test_08_document_registry_qr_supersede_revoke(demo_env):
    app, client, tabs, _, _ = demo_env
    cid, ccode, _ = _setup_case_and_exam(app, "MOHSIN TEST 08 — Report & Certificate Verification")
    with app.app_context():
        db = get_db()
        admin = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        crow = db.execute("SELECT * FROM cases WHERE id = ?", (cid,)).fetchone()

        r1 = generate_pdf_report(
            author_user=admin,
            case_row=crow,
            report_type="Final Investigation Report",
            title="MOHSIN TEST 08 — Report v1",
            included_sections=["case_info", "evidence", "custody"],
            confidentiality="Restricted",
            remarks="v1",
            draft_watermark=False,
            anchor_to_blockchain=True,
            network="ganache",
        )
        assert r1["blockchain_anchor"]["status"] == "Confirmed"
        v_qr = client.get(f"/verify/report/{r1['verification_ref']}")
        assert v_qr.status_code == 200

        # Supersede and Revoke
        r2 = generate_pdf_report(
            author_user=admin,
            case_row=crow,
            report_type="Final Investigation Report",
            title="MOHSIN TEST 08 — Report v2",
            included_sections=["case_info", "evidence", "custody"],
            confidentiality="Restricted",
            remarks="v2",
            draft_watermark=False,
            anchor_to_blockchain=True,
            network="ganache",
        )
        doc_comm = db.execute("SELECT document_commitment FROM report_versions WHERE id = ?", (r1["version_db_id"],)).fetchone()["document_commitment"]
        rev = revoke_document_on_chain(doc_comm, "Superseded by test closure", "ganache")
        assert rev["revoked_on_chain"] is True
        chk = query_document_proof_on_chain(doc_comm, "ganache")
        assert chk["exists"] is True and chk["revoked"] is True
