"""Phase 08 Automated Tests: Forensic Examiner Laboratory, Requests, Clarification, Technical Findings, Reports, and Multi-Tab Isolation."""

import re
import uuid

from backend import create_app
from backend.models.database import get_db, utc_now_iso


def _extract_tab_token(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def test_phase8_examiner_laboratory_workflow_and_rbac(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p08.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.setenv("APP_ORIGIN", "http://127.0.0.1:5000")
    monkeypatch.setenv("APP_DOMAIN", "127.0.0.1:5000")
    app = create_app("testing")
    app.config["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "evidence")
    app.config["REPORTS_STORAGE_DIR"] = str(tmp_path / "reports")
    client = app.test_client()

    r_adm = client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False)
    adm_tab = _extract_tab_token(r_adm)

    r_inv = client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False)
    inv_tab = _extract_tab_token(r_inv)

    r_exa = client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False)
    exa_tab = _extract_tab_token(r_exa)

    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        suffix = uuid.uuid4().hex[:6].upper()
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Phase 8 Lab Case", "Disk examination test", "Digital Forensics", "Assigned", 3, 2, 1, now, now, "High"),
        ).lastrowid
        db.execute(
            "INSERT INTO evidence_items (evidence_id, case_db_id, filename, evidence_format, description, file_size_bytes, sha256_hash, sha512_hash, blockchain_status, integrity_status, registered_by, current_custodian_id, registered_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"EVD-2026-{suffix}", case_db_id, "LabDisk08.E01", "E01", "Test E01 image", 1048576, "c" * 64, "d" * 128, "Unanchored", "Pending", 2, 2, now),
        )
        db.commit()

    r_req = client.post(
        f"/investigator/examinations?tab={inv_tab}",
        data={"tab_token": inv_tab, "case_db_id": case_db_id, "scope": "Acquire and hash LabDisk08.E01", "priority": "High"},
        follow_redirects=True,
    )
    assert r_req.status_code == 200
    assert b"submitted" in r_req.data

    with app.app_context():
        req_row = get_db().execute("SELECT id, request_ref FROM examination_requests WHERE case_db_id = ?", (case_db_id,)).fetchone()
        assert req_row is not None
        req_id = req_row["id"]

    examiner_urls = [
        f"/examiner/dashboard?tab={exa_tab}",
        f"/examiner/requests?tab={exa_tab}",
        f"/examiner/cases?tab={exa_tab}",
        f"/examiner/evidence?tab={exa_tab}",
        f"/examiner/hash-engine?tab={exa_tab}",
        f"/examiner/processing-queue?tab={exa_tab}",
        f"/examiner/blockchain?tab={exa_tab}",
        f"/examiner/verification?tab={exa_tab}",
        f"/examiner/integrity-alerts?tab={exa_tab}",
        f"/examiner/custody?tab={exa_tab}",
        f"/examiner/handover?tab={exa_tab}",
        f"/examiner/findings?tab={exa_tab}",
        f"/examiner/reports/generate?tab={exa_tab}",
        f"/examiner/reports?tab={exa_tab}",
        f"/examiner/activity?tab={exa_tab}",
    ]
    for url in examiner_urls:
        resp = client.get(url)
        assert resp.status_code == 200, f"Failed GET {url}: {resp.status_code}"
        html = resp.data.decode("utf-8")
        assert html.count('class="ws-sidebar"') == 1, f"Expected 1 sidebar on {url}"
        assert html.count('class="ws-topbar"') == 1, f"Expected 1 topbar on {url}"

    r_clar = client.post(
        f"/examiner/requests/{req_id}/clarify?tab={exa_tab}",
        data={"tab_token": exa_tab, "reason_category": "Missing evidence details", "question_text": "Confirm drive bay number."},
        follow_redirects=True,
    )
    assert r_clar.status_code == 200
    assert b"Clarification Required" in r_clar.data

    r_resp = client.post(
        f"/investigator/examinations/{req_id}/respond?tab={inv_tab}",
        data={"tab_token": inv_tab, "response_text": "Drive bay #2 confirmed."},
        follow_redirects=True,
    )
    assert r_resp.status_code == 200
    assert b"Clarification response sent" in r_resp.data

    r_acc = client.post(
        f"/examiner/requests/{req_id}/accept?tab={exa_tab}",
        data={"tab_token": exa_tab},
        follow_redirects=True,
    )
    assert r_acc.status_code == 200
    assert b"Accepted" in r_acc.data

    r_beg = client.post(
        f"/examiner/requests/{req_id}/begin?tab={exa_tab}",
        data={"tab_token": exa_tab},
        follow_redirects=True,
    )
    assert r_beg.status_code == 200
    assert b"In Progress" in r_beg.data

    tf_payload = {
        "tab_token": exa_tab,
        "case_db_id": case_db_id,
        "examination_objective": "Verify LabDisk08.E01 integrity.",
        "evidence_identification": "EVD-2026-08001 (LabDisk08.E01)",
        "examination_environment": "Forensic Lab Linux/Python 3.14",
        "technical_methodology": "Dual SHA-256 and SHA-512 hashing",
        "technical_results": "Hashes computed and recorded.",
        "limitations_discrepancies": "Blockchain anchoring pending Phase 12.",
        "technical_conclusion": "Container structurally intact.",
        "action": "publish",
    }
    r_pub1 = client.post(f"/examiner/findings?tab={exa_tab}", data=tf_payload, follow_redirects=True)
    assert r_pub1.status_code == 200
    assert b"v1 published" in r_pub1.data

    r_overwrite = client.post(f"/examiner/findings?tab={exa_tab}", data=tf_payload, follow_redirects=True)
    assert r_overwrite.status_code == 200
    assert b"cannot be overwritten silently" in r_overwrite.data

    tf_payload["amendment_reason"] = "Added serial number confirmation"
    r_pub2 = client.post(f"/examiner/findings?tab={exa_tab}", data=tf_payload, follow_redirects=True)
    assert r_pub2.status_code == 200
    assert b"v2 published" in r_pub2.data

    r_pdf = client.post(
        f"/examiner/reports/generate?tab={exa_tab}",
        data={
            "tab_token": exa_tab,
            "case_db_id": case_db_id,
            "report_type": "Examination Progress Report",
            "title": "LabDisk08 Progress Report",
            "confidentiality": "Restricted",
            "sections": ["case_info", "evidence"],
            "draft_watermark": "1",
        },
        follow_redirects=True,
    )
    assert r_pdf.status_code == 200
    assert b"RPT-" in r_pdf.data

    assert client.get(f"/admin/dashboard?tab={exa_tab}").status_code == 403
    assert client.get(f"/admin/users?tab={exa_tab}").status_code == 403

    client.post("/logout", data={"tab_token": exa_tab}, follow_redirects=False)
    assert client.get(f"/examiner/dashboard?tab={exa_tab}").status_code == 302
    assert client.get(f"/investigator/dashboard?tab={inv_tab}").status_code == 200
    assert client.get(f"/admin/dashboard?tab={adm_tab}").status_code == 200
