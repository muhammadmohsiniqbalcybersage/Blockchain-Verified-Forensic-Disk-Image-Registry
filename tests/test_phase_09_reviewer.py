"""Phase 09 Automated Tests: Independent Reviewer Workspace, 4-Dashboard Workflow, Decisions, RBAC, and Multi-Tab Isolation."""

import re
import uuid

from werkzeug.security import generate_password_hash

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.custody_service import accept_custody_transfer, initiate_custody_transfer
from backend.services.findings_service import save_findings


def _extract_tab_token(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def test_phase9_four_dashboard_reviewer_workflow_and_rbac(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p09.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.setenv("APP_ORIGIN", "http://127.0.0.1:5000")
    monkeypatch.setenv("APP_DOMAIN", "127.0.0.1:5000")
    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_path)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "evidence")
    app.config["REPORTS_STORAGE_DIR"] = str(tmp_path / "reports")
    init_db(app)
    client = app.test_client()

    # Seed an active Reviewer user
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        rev_email = "reviewer.test@example.invalid"
        existing_rev = db.execute("SELECT id FROM users WHERE email = ?", (rev_email,)).fetchone()
        if existing_rev:
            rev_id = existing_rev["id"]
        else:
            rev_id = db.execute(
                """
                INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """,
                (f"USR-REV-{uuid.uuid4().hex[:6].upper()}", "Sara Khan", rev_email, "Quality Assurance", "Reviewer", "Reviewer", generate_password_hash("ReviewerDemo!2026"), "Active", now, now, now),
            ).lastrowid
        db.commit()

    # Login all 4 roles in independent tabs
    adm_tab = _extract_tab_token(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    inv_tab = _extract_tab_token(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _extract_tab_token(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))
    rev_tab = _extract_tab_token(client.post("/login", data={"email": "reviewer.test@example.invalid", "password": "ReviewerDemo!2026"}, follow_redirects=False))

    # Create case + confirmed evidence + accepted custody + completed findings + examination so readiness is 100%
    suffix = uuid.uuid4().hex[:6].upper()
    case_code = f"CASE-2026-{suffix}"
    sha256_val = "e" * 64
    sha512_val = "f" * 128
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, reviewer_id, created_by, created_at, updated_at, priority, accepted_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (case_code, "Phase 9 Review Case", "Full 4-role workflow", "Digital Forensics", "Examination", 3, 2, rev_id, 1, now, now, "High", now),
        ).lastrowid
        db.execute(
            "INSERT INTO evidence_items (evidence_id, case_db_id, filename, evidence_format, description, file_size_bytes, sha256_hash, sha512_hash, blockchain_status, integrity_status, registered_by, current_custodian_id, registered_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"EVD-2026-{suffix}", case_db_id, "ReviewDisk.E01", "E01", "Test disk", 2048, sha256_val, sha512_val, "Anchored", "Verified", 2, 2, now),
        )
        ev_db_id = db.execute("SELECT id FROM evidence_items WHERE case_db_id = ?", (case_db_id,)).fetchone()["id"]
        db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, completed_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Complete forensic imaging", "High", "Completed", now, now),
        )
        db.commit()
        exa_user = db.execute("SELECT * FROM users WHERE id = 2").fetchone()
        inv_user = db.execute("SELECT * FROM users WHERE id = 3").fetchone()
        initiate_custody_transfer(exa_user, ev_db_id, 3, "Review prep", "Lab -> Investigation", "Vault", "Intact")
        tr_id = db.execute("SELECT id FROM custody_transfers WHERE evidence_db_id = ? ORDER BY id DESC LIMIT 1", (ev_db_id,)).fetchone()["id"]
        accept_custody_transfer(inv_user, tr_id, "Intact", "Accepted")
        save_findings(
            inv_user,
            case_db_id,
            {
                "section_1_objective": "Executive objective summary",
                "section_2_methodology": "Forensic E01 acquisition methodology",
                "section_3_observations": "Key disk artifact observations",
                "section_4_limitations": "No hardware write-blocker limitations",
                "section_5_conclusion": "Investigation findings concluded",
            },
        )

    # Investigator generates report v1 and submits for review
    client.post(
        f"/investigator/reports/generate?tab={inv_tab}",
        data={"tab_token": inv_tab, "case_db_id": case_db_id, "report_type": "Final Investigation Report", "title": "Final Report v1", "sections": ["case_info", "evidence"]},
        follow_redirects=True,
    )
    with app.app_context():
        rv1_id = get_db().execute("SELECT rv.id FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE ir.case_db_id = ? ORDER BY rv.id DESC LIMIT 1", (case_db_id,)).fetchone()["id"]

    r_sub = client.post(
        f"/investigator/submit-review?tab={inv_tab}&case_id={case_code}",
        data={"tab_token": inv_tab, "case_db_id": case_db_id, "report_version_id": rv1_id},
        follow_redirects=True,
    )
    assert r_sub.status_code == 200
    m_err = re.search(rb'alert-error[^>]*>(.*?)</div>', r_sub.data, re.S)
    assert b"submitted for independent review" in r_sub.data, f"Submit failed: {m_err.group(1).decode() if m_err else 'no alert'}"

    with app.app_context():
        sub_id = get_db().execute("SELECT id FROM review_submissions WHERE case_db_id = ? ORDER BY id DESC LIMIT 1", (case_db_id,)).fetchone()["id"]

    # Verify all Reviewer pages return 200 and exactly 1 sidebar + 1 topbar
    reviewer_urls = [
        f"/reviewer/dashboard?tab={rev_tab}",
        f"/reviewer/reviews?tab={rev_tab}",
        f"/reviewer/reviews/{sub_id}?tab={rev_tab}",
        f"/reviewer/returned?tab={rev_tab}",
        f"/reviewer/completed?tab={rev_tab}",
        f"/reviewer/evidence-verification?tab={rev_tab}",
        f"/reviewer/blockchain-proofs?tab={rev_tab}",
        f"/reviewer/chain-of-custody?tab={rev_tab}",
        f"/reviewer/integrity-alerts?tab={rev_tab}",
        f"/reviewer/findings?tab={rev_tab}",
        f"/reviewer/decisions?tab={rev_tab}",
        f"/reviewer/reports/generate?tab={rev_tab}",
        f"/reviewer/reports?tab={rev_tab}",
        f"/reviewer/history?tab={rev_tab}",
    ]
    for url in reviewer_urls:
        resp = client.get(url)
        assert resp.status_code == 200, f"Failed GET {url}: {resp.status_code}"
        html = resp.data.decode("utf-8")
        assert html.count('class="ws-sidebar"') == 1, f"Expected 1 sidebar on {url}"
        assert html.count('class="ws-topbar"') == 1, f"Expected 1 topbar on {url}"

    # Reviewer starts review, creates finding, and returns for correction
    assert client.post(f"/reviewer/reviews/{sub_id}/start?tab={rev_tab}", data={"tab_token": rev_tab}, follow_redirects=True).status_code == 200

    r_fnd = client.post(
        f"/reviewer/findings?tab={rev_tab}",
        data={"tab_token": rev_tab, "action": "create", "case_db_id": case_db_id, "submission_id": sub_id, "title": "Missing timeline note", "category": "Missing Documentation", "severity": "High", "description": "Add acquisition note.", "corrective_action": "Update report v2."},
        follow_redirects=True,
    )
    assert r_fnd.status_code == 200
    assert b"FND-2026-" in r_fnd.data

    with app.app_context():
        fnd_id = get_db().execute("SELECT id FROM review_findings WHERE case_db_id = ? ORDER BY id DESC LIMIT 1", (case_db_id,)).fetchone()["id"]

    r_ret = client.post(
        f"/reviewer/decisions?tab={rev_tab}",
        data={"tab_token": rev_tab, "submission_id": sub_id, "decision": "return", "required_corrections": "Include acquisition note", "remarks": "Please revise and resubmit."},
        follow_redirects=True,
    )
    assert r_ret.status_code == 200
    assert b"returned for correction" in r_ret.data

    # Investigator creates revised report v2 and resubmits
    client.post(
        f"/investigator/reports/generate?tab={inv_tab}",
        data={"tab_token": inv_tab, "case_db_id": case_db_id, "report_type": "Final Investigation Report", "title": "Final Report v2", "sections": ["case_info", "evidence"]},
        follow_redirects=True,
    )
    with app.app_context():
        rv2_id = get_db().execute("SELECT rv.id FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE ir.case_db_id = ? ORDER BY rv.id DESC LIMIT 1", (case_db_id,)).fetchone()["id"]

    client.post(f"/investigator/submit-review?tab={inv_tab}", data={"tab_token": inv_tab, "case_db_id": case_db_id, "report_version_id": rv2_id}, follow_redirects=True)
    with app.app_context():
        sub2_id = get_db().execute("SELECT id FROM review_submissions WHERE case_db_id = ? ORDER BY id DESC LIMIT 1", (case_db_id,)).fetchone()["id"]

    # Backend blocks premature approval before independent verification + custody review + finding resolution
    r_blk = client.post(
        f"/reviewer/decisions?tab={rev_tab}",
        data={"tab_token": rev_tab, "submission_id": sub2_id, "decision": "approve", "remarks": "Trying early approve"},
        follow_redirects=True,
    )
    assert b"Approval blocked" in r_blk.data

    # Complete independent hash verification, custody review, and resolve finding
    r_iv = client.post(
        f"/reviewer/verification?tab={rev_tab}",
        data={"tab_token": rev_tab, "evidence_db_id": ev_db_id, "recalculated_sha256": sha256_val, "recalculated_sha512": sha512_val, "remarks": "Hashes match independently"},
        follow_redirects=True,
    )
    assert b"Fully Verified" in r_iv.data

    r_cu = client.post(
        f"/reviewer/custody-timeline?tab={rev_tab}",
        data={"tab_token": rev_tab, "submission_id": sub2_id, "remarks": "Custody timeline verified"},
        follow_redirects=True,
    )
    assert b"marked complete" in r_cu.data

    client.post(
        f"/reviewer/findings?tab={rev_tab}",
        data={"tab_token": rev_tab, "action": "resolve", "finding_id": fnd_id, "new_status": "Resolved", "resolution_remarks": "Addressed in v2"},
        follow_redirects=True,
    )

    # Now Approve succeeds if blockchain monitor is connected; if local Ganache RPC is offline during unit test, verify honest Unavailable block
    r_app = client.post(
        f"/reviewer/decisions?tab={rev_tab}",
        data={"tab_token": rev_tab, "submission_id": sub2_id, "decision": "approve", "remarks": "All checks verified."},
        follow_redirects=True,
    )
    assert (b"Review approved" in r_app.data) or (b"Blockchain proof confirmation required" in r_app.data)

    # Reviewer generates Review Progress PDF
    r_pdf = client.post(
        f"/reviewer/reports/generate?tab={rev_tab}",
        data={"tab_token": rev_tab, "case_db_id": case_db_id, "report_type": "Independent Review Report", "title": "Reviewer QA Report", "sections": ["case_info"]},
        follow_redirects=True,
    )
    assert r_pdf.status_code == 200
    assert b"RPT-" in r_pdf.data

    # Reviewer RBAC restrictions
    assert client.get(f"/admin/dashboard?tab={rev_tab}").status_code == 403
    assert client.get(f"/examiner/evidence?tab={rev_tab}").status_code == 403

    # Multi-tab logout isolation: log out Reviewer tab, other 3 tabs stay authenticated
    client.post("/logout", data={"tab_token": rev_tab}, follow_redirects=False)
    assert client.get(f"/reviewer/dashboard?tab={rev_tab}").status_code == 302
    assert client.get(f"/admin/dashboard?tab={adm_tab}").status_code == 200
    assert client.get(f"/investigator/dashboard?tab={inv_tab}").status_code == 200
    assert client.get(f"/examiner/dashboard?tab={exa_tab}").status_code == 200
