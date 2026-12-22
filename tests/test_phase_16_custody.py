"""Phase 16 Automated Tests: Blockchain-Verified Chain of Custody, CustodyRegistry.sol, Outbox Sync, Disputes, & RBAC."""

import io
import re
import uuid
from pathlib import Path

from werkzeug.security import generate_password_hash

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.custody_service import detect_custody_anomalies, verify_custody_event_on_chain


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def test_phase16_blockchain_chain_of_custody(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p16.db"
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

    adm_tab = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    inv_tab = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    suffix = uuid.uuid4().hex[:6].upper()
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        rev_email = f"rev16.{suffix.lower()}@forensicregistry.edu"
        rev_uid = db.execute(
            """INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (f"USR-REV-{suffix}", "Sara Khan", rev_email, "Quality Assurance", "Reviewer", "Reviewer", generate_password_hash("ReviewerDemo!2026"), "Active", now, now, now),
        ).lastrowid
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, reviewer_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Phase 16 Custody Case", "Chain of Custody test", "Digital Forensics", "Examination", 3, 2, rev_uid, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Custody test", "High", "Accepted", now, now),
        ).lastrowid
        db.commit()
    rev_tab = _tab(client.post("/login", data={"email": rev_email, "password": "ReviewerDemo!2026"}, follow_redirects=False))

    # Register + hash + anchor evidence -> automatically creates initial custody event + Hash Generated event
    dd_bytes = b"PHASE_16_CUSTODY_SYNTHETIC_IMAGE_" * 256
    fname = f"custody_{suffix}.dd"
    j_dd = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": [fname], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "Custody DD", "description": "Phase 16"}},
    ).get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(dd_bytes), fname)}, content_type="multipart/form-data")
    ev_db_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]
    assert client.post(f"/api/examiner/hash/start?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "algorithm": "BOTH", "synchronous": True}).status_code == 200
    assert client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "network": "ganache"}).status_code == 200

    with app.app_context():
        evts = get_db().execute("SELECT * FROM custody_events WHERE evidence_db_id = ? ORDER BY id ASC", (ev_db_id,)).fetchall()
        assert len(evts) >= 2
        assert evts[0]["event_type"] == "Evidence Registered"
        assert evts[0]["seq_no"] == 1
        assert evts[1]["event_type"] == "Hash Generated"
        assert evts[1]["previous_commitment"] == evts[0]["event_commitment"]
        assert detect_custody_anomalies(ev_db_id) == []

    # TEST 05: Unauthorized Action — Independent Reviewer cannot initiate transfer (403)
    r_rev_trf = client.post(
        f"/api/custody/transfer?tab={rev_tab}",
        json={"evidence_db_id": ev_db_id, "to_user_id": 3, "purpose": "Evidence Return", "require_integrity_check": False},
    )
    assert r_rev_trf.status_code == 403

    # TEST 01 & TEST 06: Successful Transfer + Concurrent Transfer Conflict (409)
    r_trf1 = client.post(
        f"/api/custody/transfer?tab={exa_tab}",
        json={"evidence_db_id": ev_db_id, "to_user_id": 3, "purpose": "Evidence Return", "transfer_type": "Digital Evidence Handover", "require_integrity_check": True},
    )
    assert r_trf1.status_code == 200, r_trf1.get_json()
    trf1_id = r_trf1.get_json()["id"]

    # Concurrent pending transfer for same evidence must fail with 409
    r_trf_dup = client.post(
        f"/api/custody/transfer?tab={exa_tab}",
        json={"evidence_db_id": ev_db_id, "to_user_id": 3, "purpose": "Evidence Return", "require_integrity_check": False},
    )
    assert r_trf_dup.status_code == 409

    # Sender cannot accept own transfer (403), Reviewer cannot accept (403)
    assert client.post(f"/api/custody/transfer/{trf1_id}/accept?tab={exa_tab}", json={}).status_code == 403
    assert client.post(f"/api/custody/transfer/{trf1_id}/accept?tab={rev_tab}", json={}).status_code == 403

    # Investigator accepts -> custodian changes + outbox anchored on live Ganache CustodyRegistry.sol!
    r_acc1 = client.post(
        f"/api/custody/transfer/{trf1_id}/accept?tab={inv_tab}",
        json={"acceptance_condition": "Intact", "acceptance_remarks": "Verified receipt"},
    )
    assert r_acc1.status_code == 200
    acc_data = r_acc1.get_json()
    assert acc_data["status"] == "Accepted"
    assert acc_data["blockchain_sync"]["synced"] >= 1

    # Double acceptance blocked (409)
    assert client.post(f"/api/custody/transfer/{trf1_id}/accept?tab={inv_tab}", json={}).status_code == 409

    with app.app_context():
        ev_row = get_db().execute("SELECT current_custodian_id FROM evidence_items WHERE id = ?", (ev_db_id,)).fetchone()
        assert int(ev_row["current_custodian_id"]) == 3
        last_evt = get_db().execute("SELECT event_id FROM custody_events WHERE evidence_db_id = ? ORDER BY id DESC LIMIT 1", (ev_db_id,)).fetchone()
        on_chain = verify_custody_event_on_chain(last_evt["event_id"], "ganache")
        assert on_chain["verified"] is True
        assert on_chain["chain_id"] == 1337

    # TEST 02: Rejected Transfer -> custodian remains Investigator (id=3)
    r_trf2 = client.post(
        f"/api/custody/transfer?tab={inv_tab}",
        json={"evidence_db_id": ev_db_id, "to_user_id": 2, "purpose": "Forensic Examination", "require_integrity_check": False},
    ).get_json()
    r_rej = client.post(
        f"/api/custody/transfer/{r_trf2['id']}/reject?tab={exa_tab}",
        json={"rejection_reason": "Seal mismatch on manifest"},
    )
    assert r_rej.status_code == 200
    with app.app_context():
        assert int(get_db().execute("SELECT current_custodian_id FROM evidence_items WHERE id = ?", (ev_db_id,)).fetchone()["current_custodian_id"]) == 3

    # TEST 04: Blockchain Offline -> outbox marks Network Unavailable without false confirmation, then syncs when back
    monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:59999")
    r_trf3 = client.post(
        f"/api/custody/transfer?tab={inv_tab}",
        json={"evidence_db_id": ev_db_id, "to_user_id": 2, "purpose": "Forensic Examination", "require_integrity_check": False},
    ).get_json()
    r_acc3 = client.post(f"/api/custody/transfer/{r_trf3['id']}/accept?tab={exa_tab}", json={"acceptance_condition": "Intact"}).get_json()
    assert r_acc3["status"] == "Accepted"
    assert r_acc3["blockchain_sync"]["network_available"] is False
    monkeypatch.delenv("BLOCKCHAIN_RPC_URL", raising=False)
    r_sync = client.post(f"/api/custody/sync-outbox?tab={exa_tab}", json={"evidence_db_id": ev_db_id}).get_json()
    assert r_sync["synced"] >= 1

    # TEST 03: Integrity Mismatch -> transfer blocked (409) & custody_alerts created
    with app.app_context():
        seg = get_db().execute("SELECT stored_path FROM evidence_segments WHERE evidence_db_id = ?", (ev_db_id,)).fetchone()
        p = Path(seg["stored_path"])
        mod = bytearray(p.read_bytes())
        mod[5] = (mod[5] + 1) % 256
        p.write_bytes(bytes(mod))
    r_mis = client.post(
        f"/api/custody/transfer?tab={exa_tab}",
        json={"evidence_db_id": ev_db_id, "to_user_id": 3, "purpose": "Evidence Return", "require_integrity_check": True},
    )
    assert r_mis.status_code == 409

    # Disputes + Certificate PDF + CSV Export + Single Sidebar across all 4 roles
    d_res = client.post(f"/api/custody/dispute?tab={inv_tab}", json={"evidence_db_id": ev_db_id, "category": "Unexpected hash mismatch", "description": "Detected 1-byte mismatch"}).get_json()
    assert d_res["dispute_ref"].startswith("DSP-")
    with app.app_context():
        did = get_db().execute("SELECT id FROM custody_disputes WHERE dispute_ref = ?", (d_res["dispute_ref"],)).fetchone()["id"]
    assert client.post(f"/api/custody/dispute/{did}/resolve?tab={adm_tab}", json={"resolution_remarks": "Escalated to re-examination"}).status_code == 200

    r_cert = client.post(f"/api/custody/certificate?tab={exa_tab}", json={"evidence_db_id": ev_db_id})
    assert r_cert.status_code == 200 and r_cert.get_json()["report_id"].startswith("RPT-")
    assert client.get(f"/api/custody/export.csv?tab={exa_tab}").status_code == 200

    for url in [
        f"/examiner/custody?tab={exa_tab}",
        f"/investigator/custody?tab={inv_tab}",
        f"/reviewer/custody-timeline?tab={rev_tab}",
        f"/admin/custody?tab={adm_tab}",
    ]:
        r_ui = client.get(url)
        assert r_ui.status_code == 200
        html = r_ui.get_data(as_text=True)
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1
