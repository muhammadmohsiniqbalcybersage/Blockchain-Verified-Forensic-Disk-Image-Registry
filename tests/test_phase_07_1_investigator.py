"""Isolated 35-point functional test suite for Phase 07.1 Investigator Upgrade, Custody & PDF Reporting."""

import hashlib
import sqlite3
from urllib.parse import urlparse, parse_qs

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from backend import create_app
from backend.models.database import init_db


@pytest.fixture()
def phase7_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase7.db"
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


def _sign(acct, message: str) -> str:
    s = acct.sign_message(encode_defunct(text=message)).signature.hex()
    return s if s.startswith("0x") else "0x" + s


def _register_and_approve(client, db_file, admin_tab, email, full_name, role, acct):
    r1 = client.post(
        "/register",
        data={
            "tab_binding_id": f"t-{email}",
            "full_name": full_name,
            "email": email,
            "department": "Forensics",
            "requested_role": role,
            "password": "UserPass!2026",
            "confirm_password": "UserPass!2026",
            "accept_policy": "on",
        },
        follow_redirects=False,
    )
    draft_ref = parse_qs(urlparse(r1.headers["Location"]).query)["draft"][0]
    ch = client.post("/api/register/wallet/challenge", json={"registration_reference": draft_ref, "tab_binding_id": f"t-{email}", "wallet_address": acct.address, "chain_id": 1}).get_json()
    client.post("/api/register/wallet/verify", json={"registration_reference": draft_ref, "tab_binding_id": f"t-{email}", "challenge_reference": ch["challenge_reference"], "wallet_address": acct.address, "signature": _sign(acct, ch["message"])})
    client.post("/register/submit", data={"registration_reference": draft_ref, "tab_binding_id": f"t-{email}"})
    conn = sqlite3.connect(str(db_file))
    uid = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()[0]
    conn.close()
    client.post(f"/admin/approvals/{uid}/approve?tab={admin_tab}", data={"tab_token": admin_tab, "assigned_role": role})
    return uid


def test_phase7_1_complete_investigator_custody_findings_pdf_qr_and_review(phase7_env):
    app, db_file = phase7_env
    client = app.test_client()

    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    acct_inv = Account.create()
    acct_bad = Account.create()
    inv_id = _register_and_approve(client, db_file, t_adm, "inv.p7@forensicregistry.edu", "Ali P7", "Investigator", acct_inv)
    rev_id = _register_and_approve(client, db_file, t_adm, "rev.p7@forensicregistry.edu", "Sara P7", "Reviewer", Account.create())
    t_inv = _tab(client.post("/login", data={"email": "inv.p7@forensicregistry.edu", "password": "UserPass!2026"}, follow_redirects=False))
    t_exa = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))
    t_rev = _tab(client.post("/login", data={"email": "rev.p7@forensicregistry.edu", "password": "UserPass!2026"}, follow_redirects=False))

    conn = sqlite3.connect(str(db_file))
    exa_id = conn.execute("SELECT id FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()[0]
    conn.close()

    # 1. Create Case & Accept
    c_resp = client.post(
        f"/admin/cases/create?tab={t_adm}",
        data={"tab_token": t_adm, "wizard_action": "create", "title": "Deleted Docs Inquiry", "category": "Deleted Data Investigation", "priority": "High", "department": "Cyber", "reporting_date": "2026-12-22", "investigation_objective": "Recover docs", "description": "Disk inquiry", "investigator_id": str(inv_id), "examiner_id": str(exa_id), "reviewer_id": str(rev_id)},
        follow_redirects=False,
    )
    case_id = c_resp.headers["Location"].split("/cases/")[1].split("?")[0]
    client.post(f"/cases/{case_id}/accept?tab={t_inv}", data={"tab_token": t_inv})

    # 2. Single sidebar check across Investigator pages
    for p in ["/investigator/dashboard", "/investigator/custody", "/investigator/findings", "/investigator/reports/generate", "/investigator/reports", "/investigator/submit-review", "/investigator/returned"]:
        html = client.get(f"{p}?tab={t_inv}").data.decode()
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1

    # 3. Notes & Examination request
    client.post(f"/investigator/notes?tab={t_inv}", data={"tab_token": t_inv, "case_db_id": "1", "title": "Initial Note", "content": "Observed USB logs"})
    client.post(f"/investigator/examinations?tab={t_inv}", data={"tab_token": t_inv, "case_db_id": "1", "scope": "Image E01 and hash", "priority": "High"})

    # 4. Fixture: Examiner completes exam & registers verified/anchored evidence
    conn = sqlite3.connect(str(db_file))
    c_db_id = conn.execute("SELECT id FROM cases WHERE case_id = ?", (case_id,)).fetchone()[0]
    conn.execute("UPDATE examination_requests SET status = 'Completed' WHERE case_db_id = ?", (c_db_id,))
    conn.execute(
        """
        INSERT INTO evidence_items (
            evidence_id, case_db_id, filename, evidence_format, description,
            sha256_hash, sha512_hash, integrity_status, blockchain_status,
            registered_by, current_custodian_id, registered_at
        ) VALUES ('EVD-P7-001', ?, 'workstation.E01', 'E01', 'Lab drive', 'abc', 'def', 'Verified', 'Anchored', ?, ?, '2026-12-22T00:00:00Z')
        """,
        (c_db_id, exa_id, exa_id),
    )
    ev_db_id = conn.execute("SELECT id FROM evidence_items WHERE evidence_id = 'EVD-P7-001'").fetchone()[0]
    conn.commit()
    conn.close()

    # 5. Examiner initiates custody transfer -> Investigator tests MetaMask ack & accepts
    with app.app_context():
        from backend.services.custody_service import initiate_custody_transfer
        from backend.models.database import get_db
        exa_user = get_db().execute("SELECT * FROM users WHERE id = ?", (exa_id,)).fetchone()
        trf = initiate_custody_transfer(exa_user, ev_db_id, inv_id, "Investigation review", "Lab", "Logical", "Sealed")
        trf_id = trf["id"]

    # Wallet ack: wrong wallet rejected (403); valid wallet verified
    bad_ack = client.post(f"/api/custody/{trf_id}/ack/challenge?tab={t_inv}", json={"wallet_address": acct_bad.address, "chain_id": 1})
    assert bad_ack.status_code == 403
    ok_ch = client.post(f"/api/custody/{trf_id}/ack/challenge?tab={t_inv}", json={"wallet_address": acct_inv.address, "chain_id": 1}).get_json()
    ok_ver = client.post(f"/api/custody/{trf_id}/ack/verify?tab={t_inv}", json={"challenge_reference": ok_ch["challenge_reference"], "wallet_address": acct_inv.address, "signature": _sign(acct_inv, ok_ch["message"])})
    assert ok_ver.status_code == 200

    # Accept transfer + duplicate acceptance blocked
    client.post(f"/investigator/custody/{trf_id}/accept?tab={t_inv}", data={"tab_token": t_inv, "condition": "Intact"})
    dup_acc = client.post(f"/investigator/custody/{trf_id}/accept?tab={t_inv}", data={"tab_token": t_inv, "condition": "Intact"}, follow_redirects=False)
    assert "already+been+processed" in dup_acc.headers["Location"]

    # 6. Findings 5 sections -> 100% readiness
    client.post(
        f"/investigator/findings?tab={t_inv}",
        data={
            "tab_token": t_inv,
            "case_id": case_id,
            "section_1_objective": "Verify deleted document artifacts.",
            "section_2_methodology": "E01 acquisition and dual SHA hashing.",
            "section_3_observations": "Evidence EVD-P7-001 verified.",
            "section_4_limitations": "Scope limited to workstation drive.",
            "section_5_conclusion": "Integrity confirmed; ready for review.",
        },
    )
    dash_html = client.get(f"/investigator/dashboard?tab={t_inv}&case_id={case_id}").data.decode()
    assert "100%" in dash_html

    # 7. Generate A4 PDF Report v1.0, Preview, Download, Verify QR & Tampered PDF check
    gen_resp = client.post(
        f"/investigator/reports/generate?tab={t_inv}",
        data={"tab_token": t_inv, "case_db_id": str(c_db_id), "report_type": "Final Investigation Report", "title": "Final Report v1", "sections": ["case_info", "evidence", "custody", "findings"], "confidentiality": "Restricted"},
        follow_redirects=False,
    )
    v1_id = int(gen_resp.headers["Location"].split("/reports/preview/")[1].split("?")[0])
    pdf_resp = client.get(f"/reports/download/{v1_id}?tab={t_inv}")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF")

    conn = sqlite3.connect(str(db_file))
    vref = conn.execute("SELECT verification_ref, report_db_id FROM report_versions WHERE id = ?", (v1_id,)).fetchone()
    conn.close()

    # Verify unmodified PDF passes; tampered PDF fails
    v_ok = client.post(f"/verify/report/{vref[0]}", data={"pdf_file": (pytest.importorskip("io").BytesIO(pdf_resp.data), "report.pdf")})
    assert b"Supplied PDF copy VERIFIED" in v_ok.data
    v_bad = client.post(f"/verify/report/{vref[0]}", data={"pdf_file": (pytest.importorskip("io").BytesIO(pdf_resp.data + b"TAMPER"), "bad.pdf")})
    assert b"MISMATCH DETECTED" in v_bad.data

    # 8. Submit for Review -> Reviewer returns for correction -> Investigator generates v2.0 & resubmits -> Reviewer approves
    client.post(f"/investigator/submit-review?tab={t_inv}", data={"tab_token": t_inv, "case_db_id": str(c_db_id), "report_version_id": str(v1_id)})

    conn = sqlite3.connect(str(db_file))
    sub_id = conn.execute("SELECT id FROM review_submissions WHERE case_db_id = ?", (c_db_id,)).fetchone()[0]
    conn.close()

    # Investigator cannot approve own submission (403)
    assert client.post(f"/reviewer/submissions/{sub_id}/decide?tab={t_inv}", data={"tab_token": t_inv, "decision": "Approved", "comments": "Self"}).status_code == 403

    # Reviewer returns for correction
    client.post(f"/reviewer/submissions/{sub_id}/decide?tab={t_rev}", data={"tab_token": t_rev, "decision": "Returned for Correction", "comments": "Expand limitations"})
    assert case_id in client.get(f"/investigator/returned?tab={t_inv}").data.decode()

    # Investigator generates v2.0 and resubmits
    gen2 = client.post(
        f"/investigator/reports/generate?tab={t_inv}",
        data={"tab_token": t_inv, "case_db_id": str(c_db_id), "previous_report_db_id": str(vref[1]), "report_type": "Final Investigation Report", "title": "Final Report v2", "sections": ["case_info", "findings"]},
        follow_redirects=False,
    )
    v2_id = int(gen2.headers["Location"].split("/reports/preview/")[1].split("?")[0])
    client.post(f"/investigator/submit-review?tab={t_inv}", data={"tab_token": t_inv, "case_db_id": str(c_db_id), "report_version_id": str(v2_id)})

    conn = sqlite3.connect(str(db_file))
    sub2_id = conn.execute("SELECT id FROM review_submissions WHERE report_version_id = ?", (v2_id,)).fetchone()[0]
    conn.close()
    client.post(f"/reviewer/submissions/{sub2_id}/decide?tab={t_rev}", data={"tab_token": t_rev, "decision": "Approved", "comments": "Verified v2.0"})

    # 9. Examiner cannot download Investigator's report if unauthorized? Examiner IS assigned, so test unrelated user or Admin
    assert client.get(f"/investigator/dashboard?tab={t_exa}").status_code == 403
