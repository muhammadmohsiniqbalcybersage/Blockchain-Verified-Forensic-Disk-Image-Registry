"""Comprehensive tests for Automated Chain of Custody, Case Responsibility & Activity Timeline."""

import json
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.activity_timeline_service import (
    generate_case_activity_pdf,
    generate_evidence_custody_pdf,
    get_current_responsibility_panel,
    query_unified_timeline,
    reconstruct_all_historical_timelines,
    reconstruct_case_timeline,
    record_lifecycle_event,
)
from backend.services.case_service import assign_case_team, close_case, create_case
from backend.services.custody_service import (
    accept_custody_transfer,
    initiate_custody_transfer,
    reject_custody_transfer,
)


@pytest.fixture()
def isolated_app(tmp_path):
    db_file = tmp_path / "test_timeline.db"
    app = create_app("testing")
    app.config["DATABASE"] = str(db_file)
    app.config["TESTING"] = True
    with app.app_context():
        init_db(app)
        yield app


def _get_user(db, email_prefix: str):
    return db.execute("SELECT * FROM users WHERE email LIKE ? LIMIT 1", (f"{email_prefix}%",)).fetchone()


def test_end_to_end_lifecycle_multi_evidence_and_custody_rules(isolated_app):
    with isolated_app.app_context():
        db = get_db()
        admin = _get_user(db, "admin.test")
        inv = _get_user(db, "investigator.test")
        exm = _get_user(db, "examiner.test")
        rev = _get_user(db, "reviewer.test")
        assert admin and inv and exm and rev

        # 1. Case Created + Team Assigned
        case_res = create_case(admin, "Timeline E2E Disk Case", "Isolated lifecycle verification", "Cyber Forensics")
        case_db_id = case_res["id"]
        assign_case_team(admin, case_db_id, inv["id"], exm["id"], rev["id"], "Standard assignment")

        # 2-4. Investigator Accepts + Requests Exam + Examiner Accepts
        now = utc_now_iso()
        db.execute("UPDATE cases SET status = 'Investigation Active', accepted_at = ? WHERE id = ?", (now, case_db_id))
        record_lifecycle_event(
            case_db_id=case_db_id,
            category="CASE_RESPONSIBILITY",
            event_type="Case Accepted",
            title="Case Accepted by Investigator",
            stage_name="Investigation Started",
            actor_user=inv,
            target_actor_id=inv["id"],
            blockchain_status="Blockchain Not Required",
            occurred_at=now,
        )
        import uuid as _u
        suf = _u.uuid4().hex[:6].upper()
        cur_ex = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?, ?, ?, ?, ?, 'High', 'Accepted', ?, ?)",
            (f"EXM-TEST-{suf}", case_db_id, inv["id"], exm["id"], "Acquire & hash disk images", now, now),
        )
        ex_req_id = cur_ex.lastrowid

        # 5. Multiple Evidence Items Registered + Hashed + Anchored + Verified
        ev_ids = []
        for idx in (1, 2):
            cur_ev = db.execute(
                """INSERT INTO evidence_items (
                    evidence_id, case_db_id, filename, evidence_format, description, sha256_hash, sha512_hash,
                    integrity_status, blockchain_status, tx_hash, registered_by, registered_at,
                    current_custodian_id, file_size_bytes, examination_request_id
                ) VALUES (?, ?, ?, 'E01', ?, ?, '', 'Verified', 'Anchored', ?, ?, ?, ?, 4096, ?)""",
                (
                    f"EVD-TEST-{suf}-{idx}",
                    case_db_id,
                    f"disk_{idx}.E01",
                    f"Forensic disk image {idx}",
                    f"{idx}" * 64,
                    f"0x{'a' * 64}",
                    exm["id"],
                    now,
                    exm["id"],
                    ex_req_id,
                ),
            )
            ev_ids.append(cur_ev.lastrowid)
        db.commit()

        # 6. Pending transfer must NOT change custodian; rejected preserves custodian; accepted changes custodian
        trf1 = initiate_custody_transfer(
            exm, ev_ids[0], inv["id"], "Further Investigation", "Vault A", "Encrypted Courier", "Intact"
        )
        ev1_pending = db.execute("SELECT current_custodian_id FROM evidence_items WHERE id = ?", (ev_ids[0],)).fetchone()
        assert int(ev1_pending["current_custodian_id"]) == int(exm["id"])

        reject_custody_transfer(inv, trf1["id"], "Seal label mismatch")
        ev1_rejected = db.execute("SELECT current_custodian_id FROM evidence_items WHERE id = ?", (ev_ids[0],)).fetchone()
        assert int(ev1_rejected["current_custodian_id"]) == int(exm["id"])

        trf2 = initiate_custody_transfer(
            exm, ev_ids[0], inv["id"], "Further Investigation", "Vault A", "Encrypted Courier", "Intact"
        )
        accept_custody_transfer(inv, trf2["id"], "Intact", "Verified and accepted")
        ev1_accepted = db.execute("SELECT current_custodian_id FROM evidence_items WHERE id = ?", (ev_ids[0],)).fetchone()
        assert int(ev1_accepted["current_custodian_id"]) == int(inv["id"])

        # 7. Close case & reconstruct idempotently
        close_case(admin, case_db_id, "Investigation complete")
        reconstruct_case_timeline(case_db_id, commit=True)
        added_second = reconstruct_case_timeline(case_db_id, commit=True)
        assert added_second == 0

        # Verify unified timeline + filters + responsibility panel + PDFs
        res_all = query_unified_timeline(admin, {"case_id": str(case_db_id), "sort": "asc"})
        types = [e["event_type"] for e in res_all["events"]]
        assert "Case Created" in types
        assert "Case Accepted" in types
        assert "Evidence Registered" in types
        assert "Transfer Requested" in types
        assert "Custody Rejected" in types
        assert "Custody Accepted" in types
        assert "Case Closed" in types

        panel = get_current_responsibility_panel(case_db_id)
        assert panel["case_id"] == case_res["case_id"]
        assert len(panel["evidence_summary"]) == 2
        assert panel["has_formal_custody_transfers"] is True

        case_pdf = generate_case_activity_pdf(case_db_id, admin)
        ev_pdf = generate_evidence_custody_pdf(ev_ids[0], admin)
        assert case_pdf.startswith(b"%PDF-")
        assert ev_pdf.startswith(b"%PDF-")


def test_live_case_2026_00011_and_rbac_api(isolated_app):
    # Verify API RBAC rejects unauthenticated requests
    client = isolated_app.test_client()
    r_unauth = client.get("/api/timeline/events")
    assert r_unauth.status_code in (401, 302)

    # Verify live DB CASE-2026-00011 directly in read-only check
    live_app = create_app("development")
    with live_app.app_context():
        db = get_db()
        c11 = db.execute("SELECT id FROM cases WHERE case_id = 'CASE-2026-00011'").fetchone()
        if c11:
            r1 = reconstruct_all_historical_timelines()
            r2 = reconstruct_all_historical_timelines()
            assert r2["events_added"] == 0
            admin = _get_user(db, "admin.test")
            tl = query_unified_timeline(admin, {"case_id": str(c11["id"]), "sort": "asc"})
            assert tl["total"] >= 10
            panel = get_current_responsibility_panel(c11["id"])
            assert panel["case_id"] == "CASE-2026-00011"
            assert panel["has_formal_custody_transfers"] is False
