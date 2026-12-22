"""Phase 15 Automated Tests: Continuous Evidence Monitoring, Real-Time Tamper Detection, Protection Holds, & Incident Management."""

import hashlib
import io
import os
import re
import uuid
from pathlib import Path

from werkzeug.security import generate_password_hash

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.case_service import check_case_closure_prerequisites
from backend.services.monitoring_incident_service import compute_hash_diff_segments


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def test_phase15_monitoring_tamper_detection_and_incidents(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p15.db"
    ev_dir = tmp_path / "evidence"
    st_dir = tmp_path / "staging"
    rep_dir = tmp_path / "reports"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.delenv("SEPOLIA_RPC_URL", raising=False)

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(ev_dir)
    app.config["EVIDENCE_STAGING_DIR"] = str(st_dir)
    app.config["REPORTS_STORAGE_DIR"] = str(rep_dir)
    init_db(app)
    client = app.test_client()

    adm_tab = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    inv_tab = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    suffix = uuid.uuid4().hex[:6].upper()
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        rev_email = f"rev.{suffix.lower()}@forensicregistry.edu"
        rev_uid = db.execute(
            """INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (f"USR-REV-{suffix}", "Sara Khan", rev_email, "Quality Assurance", "Reviewer", "Reviewer", generate_password_hash("ReviewerDemo!2026"), "Active", now, now, now),
        ).lastrowid
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, reviewer_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Phase 15 Monitoring Case", "Tamper detection test", "Digital Forensics", "Examination", 3, 2, rev_uid, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Monitor evidence", "High", "Accepted", now, now),
        ).lastrowid
        db.commit()
    rev_tab = _tab(client.post("/login", data={"email": rev_email, "password": "ReviewerDemo!2026"}, follow_redirects=False))

    # 1. Monitoring Policy creation (disabling without reason rejected; valid saved)
    assert client.post(f"/api/monitoring/policy?tab={adm_tab}", json={"enabled": False, "reason": ""}).status_code == 400
    r_pol = client.post(f"/api/monitoring/policy?tab={adm_tab}", json={"metadata_interval_mins": 15, "crypto_interval_mins": 120, "network": "ganache", "enabled": True})
    assert r_pol.status_code == 200 and r_pol.get_json()["policy_ref"].startswith("POL-")

    # 2. Register + hash + anchor a synthetic DD file
    dd_bytes = b"PHASE_15_MONITORING_SYNTHETIC_STREAM_" * 256
    fname = f"mon_{suffix}.dd"
    j_dd = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": [fname], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "Mon DD", "description": "Phase 15"}},
    ).get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(dd_bytes), fname)}, content_type="multipart/form-data")
    ev_db_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]
    assert client.post(f"/api/examiner/hash/start?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "algorithm": "BOTH", "synchronous": True}).status_code == 200
    assert client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "network": "ganache"}).status_code == 200

    # 3. Clean lightweight metadata check + clean full verification
    r_meta1 = client.post(f"/api/monitoring/check-metadata?tab={exa_tab}", json={"evidence_db_id": ev_db_id}).get_json()
    assert r_meta1["signal"] == "CLEAN_METADATA"
    r_ver1 = client.post(f"/api/monitoring/verify-now?tab={exa_tab}", json={"evidence_db_id": ev_db_id}).get_json()
    assert r_ver1["health_status"] == "Verified"

    # 4. Modify 1 byte in stored synthetic DD -> metadata check triggers Layer 3+4 -> FILE_INTEGRITY_MISMATCH + Hold + Notifications + Custody
    with app.app_context():
        seg = get_db().execute("SELECT stored_path FROM evidence_segments WHERE evidence_db_id = ?", (ev_db_id,)).fetchone()
        p = Path(seg["stored_path"])
        mod = bytearray(p.read_bytes())
        mod[20] = (mod[20] + 1) % 256
        p.write_bytes(bytes(mod))

    r_tamper = client.post(f"/api/monitoring/check-metadata?tab={exa_tab}", json={"evidence_db_id": ev_db_id}).get_json()
    assert r_tamper["signal"] == "FILE_INTEGRITY_MISMATCH"
    inc_id = r_tamper["incident"]["incident_id"]
    inc_ref = r_tamper["incident"]["incident_ref"]
    assert inc_ref.startswith("INC-")
    assert r_tamper["incident"]["hold_ref"].startswith("HLD-")

    # 5. Deduplication: second check increments occurrence_count instead of creating duplicate incident
    r_dup = client.post(f"/api/monitoring/verify-now?tab={exa_tab}", json={"evidence_db_id": ev_db_id}).get_json()
    assert r_dup["incident"]["deduplicated"] is True
    assert r_dup["incident"]["occurrence_count"] >= 2

    # 6. Case closure blocked while Protection Hold & Critical incident active
    with app.app_context():
        db = get_db()
        case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
        prereqs = check_case_closure_prerequisites(case_row)
        assert any(pr["label"] == "No active evidence protection holds" and not pr["passed"] for pr in prereqs)
        notifs = db.execute("SELECT COUNT(*) AS c FROM notifications WHERE related_record_ref = ?", (inc_ref,)).fetchone()["c"]
        assert notifs >= 3

    # 7. Hash difference visualization helper
    diff_segs = compute_hash_diff_segments(hashlib.sha256(dd_bytes).hexdigest(), hashlib.sha256(bytes(mod)).hexdigest())
    assert len(diff_segs) == 64 and any(d["diff"] for d in diff_segs)

    # 8. Incident workflow: Examiner cannot resolve Critical incident (403); Reviewer can resolve + release hold
    assert client.post(f"/api/incidents/{inc_id}/transition?tab={exa_tab}", json={"new_status": "Acknowledged", "reason": "Examiner acknowledged"}).status_code == 200
    assert client.post(f"/api/incidents/{inc_id}/transition?tab={exa_tab}", json={"new_status": "Resolved", "reason": "Attempt close"}).status_code == 403
    assert client.post(f"/api/incidents/{inc_id}/assign?tab={adm_tab}", json={"examiner_id": 2, "reviewer_id": rev_uid, "priority": "Critical", "instructions": "Re-examine"}).status_code == 200
    assert client.post(f"/api/incidents/{inc_id}/finding?tab={rev_tab}", json={"finding_type": "Independent Review", "summary": "Confirmed 1-byte discrepancy"}).status_code == 200
    assert client.post(
        f"/api/incidents/{inc_id}/transition?tab={rev_tab}",
        json={"new_status": "Resolved", "resolution_classification": "Integrity Discrepancy Confirmed", "reason": "Confirmed and documented"},
    ).status_code == 200

    # 9. Incident PDF Report
    r_pdf = client.post(f"/api/incidents/{inc_id}/report?tab={exa_tab}")
    assert r_pdf.status_code == 200 and r_pdf.get_json()["report_id"].startswith("RPT-")

    # 10. Demo Lab Scenarios (valid, one_byte, missing, bc_unavail)
    assert client.post(f"/api/monitoring/demo/valid?tab={exa_tab}").get_json()["health_status"] == "Verified"
    assert client.post(f"/api/monitoring/demo/one_byte?tab={exa_tab}").get_json()["signal"] == "FILE_INTEGRITY_MISMATCH"
    assert client.post(f"/api/monitoring/demo/missing?tab={exa_tab}").get_json()["signal"] == "FILE_MISSING"
    assert client.post(f"/api/monitoring/demo/bc_unavail?tab={exa_tab}").get_json()["health_status"] == "Blockchain Proof Unavailable"

    # 11. Single Sidebar across all 4 roles
    for url in [
        f"/examiner/integrity-alerts?tab={exa_tab}",
        f"/admin/alerts?tab={adm_tab}",
        f"/investigator/integrity-alerts?tab={inv_tab}",
        f"/reviewer/integrity-alerts?tab={rev_tab}",
    ]:
        r_ui = client.get(url)
        assert r_ui.status_code == 200
        html = r_ui.get_data(as_text=True)
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1
