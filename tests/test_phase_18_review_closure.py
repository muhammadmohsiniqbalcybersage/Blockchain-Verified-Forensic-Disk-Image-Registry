"""Phase 18 Automated Tests: Independent Forensic Review, Corrections, EIP-712 Decisions, Admin Closure & Reopening."""

import io
import re
import uuid
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data
from werkzeug.security import generate_password_hash

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.findings_service import save_findings
from backend.services.report_service import generate_pdf_report


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def _sign_typed(acct, typed_data: dict) -> str:
    signable = encode_typed_data(full_message=typed_data)
    return "0x" + acct.sign_message(signable).signature.hex().lstrip("0x")


def test_phase18_six_demo_cases_and_rbac(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p18.db"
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

    admin_acct = Account.create("p18_admin_dev_key")
    reviewer_acct = Account.create("p18_reviewer_dev_key")
    wrong_acct = Account.create("p18_wrong_dev_key")

    adm_tab = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    inv_tab = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    suffix = uuid.uuid4().hex[:6].upper()
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        rev_email = f"rev18.{suffix.lower()}@forensicregistry.edu"
        rev_uid = db.execute(
            """INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (f"USR-REV-{suffix}", "Sara Khan", rev_email, "Quality Assurance", "Reviewer", "Reviewer", generate_password_hash("ReviewerDemo!2026"), "Active", now, now, now),
        ).lastrowid
        for uid, acct in [(1, admin_acct), (rev_uid, reviewer_acct)]:
            db.execute("UPDATE user_wallets SET wallet_status = 'Replaced' WHERE user_id = ?", (uid,))
            db.execute(
                "INSERT INTO user_wallets (user_id, normalized_wallet_address, display_wallet_address, wallet_provider, verification_method, verified_at, created_at, wallet_status) VALUES (?, ?, ?, 'MetaMask', 'EIP-4361', ?, ?, 'Active')",
                (uid, acct.address.lower(), acct.address, now, now),
            )
        db.commit()
    rev_tab = _tab(client.post("/login", data={"email": rev_email, "password": "ReviewerDemo!2026"}, follow_redirects=False))

    def _setup_case(tag: str, anchor: bool = True):
        with app.app_context():
            db = get_db()
            now_ = utc_now_iso()
            cid = db.execute(
                "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (f"CASE-P18-{tag}-{suffix}", f"Phase 18 {tag}", "Review workflow test", "Digital Forensics", "Investigation Active", 3, 2, 1, now_, now_, "High"),
            ).lastrowid
            rid = db.execute(
                "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (f"EXM-{tag}-{suffix}", cid, 3, 2, "Review test", "High", "Accepted", now_, now_),
            ).lastrowid
            inv_user = dict(db.execute("SELECT * FROM users WHERE id = 3").fetchone())
            case_row = dict(db.execute("SELECT * FROM cases WHERE id = ?", (cid,)).fetchone())
            db.commit()
            save_findings(inv_user, cid, {"section_1_objective": "Verify disk", "section_5_conclusion": "Complete"}, "Initial findings")
            generate_pdf_report(inv_user, case_row, "Investigation Progress Report", f"Inv Report {tag}", ["case_info", "evidence"])

        dd_bytes = f"PHASE_18_SYNTH_{tag}_{suffix}_".encode("utf-8") * 128
        fn = f"p18_{tag}_{suffix}.dd"
        j_dd = client.post(
            f"/api/examiner/evidence/import/start?tab={exa_tab}",
            json={"case_db_id": cid, "examination_request_id": rid, "filenames": [fn], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": fn, "description": tag}},
        ).get_json()["job_ref"]
        client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(dd_bytes), fn)}, content_type="multipart/form-data")
        ev_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]
        assert client.post(f"/api/examiner/hash/start?tab={exa_tab}", json={"evidence_db_id": ev_id, "algorithm": "BOTH", "synchronous": True}).status_code == 200
        if anchor:
            assert client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_id, "network": "ganache"}).status_code == 200
        return cid, ev_id

    # CASE 01 & CASE 06: Successful Complete Workflow -> EIP-712 Review Approval -> EIP-712 Admin Closure -> Reopen
    c1, ev1 = _setup_case("C1", anchor=True)
    # Conflict of interest: cannot assign Investigator (id=3) or Examiner (id=2) as Reviewer (409)
    assert client.post(f"/api/review/assign?tab={adm_tab}", json={"case_db_id": c1, "reviewer_id": 3}).status_code in (400, 409)
    assert client.post(f"/api/review/assign?tab={adm_tab}", json={"case_db_id": c1, "reviewer_id": rev_uid, "priority": "High"}).status_code == 200

    # Investigator submits case -> readiness 100%
    r_sub1 = client.post(f"/api/review/submit?tab={inv_tab}", json={"case_db_id": c1})
    assert r_sub1.status_code == 200
    sub1_id = r_sub1.get_json()["submission_id"]
    # Duplicate active submission blocked (409)
    assert client.post(f"/api/review/submit?tab={inv_tab}", json={"case_db_id": c1}).status_code == 409

    # Reviewer independently verifies evidence
    assert client.post(f"/api/integrity/verify?tab={rev_tab}", json={"evidence_db_id": ev1, "mode": "MODE_04_THREE_WAY", "network": "ganache"}).get_json()["overall_result"] == "INTEGRITY_VERIFIED"

    # CASE 05: Digital Signature Exception — wrong wallet rejected (403)
    ch_dec = client.post(f"/api/review/{sub1_id}/decision-challenge?tab={rev_tab}", json={"decision": "APPROVE", "remarks": "All verified"}).get_json()
    assert client.post(f"/api/review/{sub1_id}/decision-sign?tab={rev_tab}", json={"challenge_reference": ch_dec["challenge_reference"], "signature": _sign_typed(wrong_acct, ch_dec["typed_data"])}).status_code == 403

    # Valid Reviewer EIP-712 APPROVE signature
    ch_dec2 = client.post(f"/api/review/{sub1_id}/decision-challenge?tab={rev_tab}", json={"decision": "APPROVE", "remarks": "Independently verified"}).get_json()
    r_dec = client.post(f"/api/review/{sub1_id}/decision-sign?tab={rev_tab}", json={"challenge_reference": ch_dec2["challenge_reference"], "signature": _sign_typed(reviewer_acct, ch_dec2["typed_data"])})
    assert r_dec.status_code == 200 and r_dec.get_json()["status"] == "Approved"

    # Duplicate approval blocked (409)
    assert client.post(f"/api/review/{sub1_id}/decision-challenge?tab={rev_tab}", json={"decision": "APPROVE", "remarks": "Dup"}).status_code == 409

    # Admin Final Case Closure (EIP-712 AdministrativeCaseClosure)
    ch_cls = client.post(f"/api/cases/{c1}/closure-challenge?tab={adm_tab}", json={"closure_reason": "All forensic & review gates satisfied"}).get_json()
    r_cls = client.post(
        f"/api/cases/{c1}/closure-sign?tab={adm_tab}",
        json={"challenge_reference": ch_cls["challenge_reference"], "signature": _sign_typed(admin_acct, ch_cls["typed_data"]), "disposition_custodian": "Ahmed Raza"},
    )
    assert r_cls.status_code == 200 and r_cls.get_json()["status"] == "Closed"

    # Review / Closure PDF report
    assert client.post(f"/api/review/{sub1_id}/report?tab={rev_tab}", json={"report_type": "Final Case Closure Certificate"}).status_code == 200

    # CASE 06: Reopen Closed Case -> preserves closure record & requires fresh review
    r_reo = client.post(f"/api/cases/{c1}/reopen-v2?tab={adm_tab}", json={"justification": "New supplemental disk image received"})
    assert r_reo.status_code == 200 and r_reo.get_json()["status"] == "Investigation Active"

    # CASE 02: Documentation Correction Workflow
    c2, _ = _setup_case("C2", anchor=True)
    assert client.post(f"/api/review/assign?tab={adm_tab}", json={"case_db_id": c2, "reviewer_id": rev_uid}).status_code == 200
    sub2_id = client.post(f"/api/review/submit?tab={inv_tab}", json={"case_db_id": c2}).get_json()["submission_id"]
    cor = client.post(f"/api/review/{sub2_id}/correction?tab={rev_tab}", json={"responsible_user_id": 3, "category": "Documentation", "instructions": "Expand timeline notes"}).get_json()
    cor_id = cor["id"]
    # Investigator cannot approve/reassess own correction (403)
    assert client.post(f"/api/corrections/{cor_id}/reassess?tab={inv_tab}", json={"accept": True, "remarks": "Self"}).status_code == 403
    assert client.post(f"/api/corrections/{cor_id}/respond?tab={inv_tab}", json={"response_text": "Timeline notes expanded"}).status_code == 200
    assert client.post(f"/api/corrections/{cor_id}/reassess?tab={rev_tab}", json={"accept": True, "remarks": "Verified"}).get_json()["status"] == "Resolved"

    # CASE 03: Integrity Mismatch blocks approval & closure
    c3, ev3 = _setup_case("C3", anchor=True)
    assert client.post(f"/api/review/assign?tab={adm_tab}", json={"case_db_id": c3, "reviewer_id": rev_uid}).status_code == 200
    sub3_id = client.post(f"/api/review/submit?tab={inv_tab}", json={"case_db_id": c3}).get_json()["submission_id"]
    with app.app_context():
        seg = get_db().execute("SELECT stored_path FROM evidence_segments WHERE evidence_db_id = ?", (ev3,)).fetchone()
        p = Path(seg["stored_path"])
        mod = bytearray(p.read_bytes())
        mod[3] = (mod[3] + 1) % 256
        p.write_bytes(bytes(mod))
    assert client.post(f"/api/integrity/verify?tab={rev_tab}", json={"evidence_db_id": ev3, "mode": "MODE_04_THREE_WAY", "network": "ganache"}).get_json()["overall_result"] == "FILE_INTEGRITY_MISMATCH"
    assert client.post(f"/api/review/{sub3_id}/decision-challenge?tab={rev_tab}", json={"decision": "APPROVE", "remarks": "Try approve"}).status_code == 409

    # CASE 04: Blockchain Verification Failure (unanchored) blocks submission & approval
    c4, _ = _setup_case("C4", anchor=False)
    assert client.post(f"/api/review/assign?tab={adm_tab}", json={"case_db_id": c4, "reviewer_id": rev_uid}).status_code == 200
    assert client.post(f"/api/review/submit?tab={inv_tab}", json={"case_db_id": c4}).status_code == 409

    # Conflict Declaration returns case to Admin
    assert client.post(f"/api/review/{sub3_id}/conflict?tab={rev_tab}", json={"justification": "Prior professional acquaintance"}).status_code == 200

    # Single Sidebar across all 4 dashboards
    for url in [
        f"/reviewer/dashboard?tab={rev_tab}",
        f"/reviewer/decisions?tab={rev_tab}",
        f"/admin/dashboard?tab={adm_tab}",
        f"/investigator/dashboard?tab={inv_tab}",
        f"/examiner/dashboard?tab={exa_tab}",
    ]:
        r_ui = client.get(url)
        assert r_ui.status_code == 200
        html = r_ui.get_data(as_text=True)
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1
