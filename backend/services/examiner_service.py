"""Forensic Examiner Laboratory Service — Phase 08."""

import json
import shutil
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import current_app, has_request_context, url_for

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.blockchain_monitor_service import poll_blockchain_status
from backend.services.case_service import _record_case_history
from backend.services.notification_service import create_notification
from backend.services.task_service import complete_pending_tasks_for_record


def _audit(actor_user, action: str, record_ref: str = "", reason: str = "", result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        actor_user_id=actor_user["id"] if actor_user else None,
        actor_name=actor_user["full_name"] if actor_user else "System",
        actor_role=(actor_user["assigned_role"] or actor_user["requested_role"]) if actor_user else "System",
        event_category="examiner",
        action=action,
        module="examiner",
        record_ref=record_ref,
        reason=reason,
        result=result,
        session_token=session_token,
    )


def _append_case_history(db, case_db_id: int, event_type: str, description: str, actor_id: int) -> None:
    case_row = db.execute("SELECT case_id FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    user_row = db.execute("SELECT * FROM users WHERE id = ?", (actor_id,)).fetchone()
    _record_case_history(
        case_db_id=case_db_id,
        case_id_str=case_row["case_id"] if case_row else str(case_db_id),
        event_type=event_type,
        actor_user=user_row,
        new_value=description,
        reason=description,
    )


class ExaminerServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


CLARIFICATION_REASONS = (
    "Missing evidence details",
    "Incorrect device information",
    "Unclear investigation objective",
    "Missing authorization reference",
    "Missing acquisition details",
    "Incomplete examination instructions",
    "Additional technical information required",
    "Other",
)

TECH_FINDING_SECTIONS = (
    ("examination_objective", "Section 01 — Examination Objective"),
    ("evidence_identification", "Section 02 — Evidence Identification"),
    ("examination_environment", "Section 03 — Examination Environment"),
    ("technical_methodology", "Section 04 — Technical Methodology"),
    ("technical_results", "Section 05 — Technical Results"),
    ("limitations_discrepancies", "Section 06 — Limitations and Discrepancies"),
    ("technical_conclusion", "Section 07 — Technical Conclusion and Recommendations"),
)


def _examiner_cases(db, examiner_id: int) -> List[Dict[str, Any]]:
    rows = db.execute(
        """
        SELECT c.*, ui.full_name AS investigator_name, ur.full_name AS reviewer_name
        FROM cases c
        LEFT JOIN users ui ON c.investigator_id = ui.id
        LEFT JOIN users ur ON c.reviewer_id = ur.id
        WHERE c.examiner_id = ? AND c.status != 'Archived'
        ORDER BY c.updated_at DESC
        """,
        (examiner_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def _compute_evidence_workflow(evidence: Optional[Dict[str, Any]], latest_transfer: Optional[Dict[str, Any]], blockchain_connected: bool) -> Dict[str, Any]:
    if not evidence:
        return {
            "stages": [
                {"num": 1, "label": "Registered", "state": "pending"},
                {"num": 2, "label": "Hashed", "state": "pending"},
                {"num": 3, "label": "Anchor Proof", "state": "pending"},
                {"num": 4, "label": "Verify", "state": "pending"},
                {"num": 5, "label": "Handover", "state": "pending"},
            ],
            "next_action": {"label": "Register Evidence", "endpoint": "dashboard.examiner_evidence_registry", "enabled": True, "reason": "No forensic evidence registered for this case yet."},
        }

    has_hashes = bool(evidence.get("sha256_hash") and evidence.get("sha512_hash") and len(evidence.get("sha256_hash", "")) == 64)
    bc_status = (evidence.get("blockchain_status") or "Unanchored").lower()
    int_status = (evidence.get("integrity_status") or "Pending").lower()
    tr_status = (latest_transfer.get("status") if latest_transfer else "").lower()

    s1 = "completed"
    s2 = "completed" if has_hashes else "current"
    if not has_hashes:
        s3, s4, s5 = "pending", "pending", "pending"
    elif bc_status == "confirmed":
        s3 = "completed"
        if int_status == "mismatch":
            s4, s5 = "mismatch", "pending"
        elif int_status == "verified":
            s4 = "completed"
            s5 = "completed" if tr_status == "accepted" else "current"
        else:
            s4, s5 = "current", "pending"
    elif bc_status == "submitted":
        s3, s4, s5 = "current", "pending", "pending"
    else:
        s3 = "current" if blockchain_connected else "blocked"
        s4, s5 = "pending", "pending"

    if not has_hashes:
        next_act = {"label": "Calculate Hashes", "endpoint": "dashboard.examiner_hash_engine", "enabled": True, "reason": "Local SHA-256 and SHA-512 hashes have not been computed yet."}
    elif bc_status not in ("confirmed", "submitted"):
        next_act = {
            "label": "Anchor Proof",
            "endpoint": "dashboard.examiner_blockchain",
            "enabled": blockchain_connected,
            "reason": "Ready to anchor cryptographic proof on Ethereum." if blockchain_connected else "Blockchain RPC / registry contract unavailable (Phase 12/13 anchoring).",
        }
    elif bc_status == "submitted":
        next_act = {"label": "Check Receipt", "endpoint": "dashboard.examiner_blockchain", "enabled": True, "reason": "Transaction submitted; awaiting confirmation."}
    elif int_status == "mismatch":
        next_act = {"label": "Investigate Incident", "endpoint": "dashboard.examiner_integrity_alerts", "enabled": True, "reason": "Integrity mismatch detected; inspect alert immediately."}
    elif int_status != "verified":
        next_act = {"label": "Verify Integrity", "endpoint": "dashboard.examiner_integrity", "enabled": True, "reason": "Proof confirmed; perform three-way integrity verification."}
    elif tr_status == "pending":
        next_act = {"label": "Track Transfer", "endpoint": "dashboard.examiner_custody", "enabled": True, "reason": "Handover requested; awaiting recipient acceptance."}
    elif tr_status == "accepted":
        next_act = {"label": "View Custody Record", "endpoint": "dashboard.examiner_custody", "enabled": True, "reason": "Custody handover accepted."}
    else:
        next_act = {"label": "Initiate Handover", "endpoint": "dashboard.examiner_handover", "enabled": True, "reason": "Evidence verified and ready for Investigator handover."}

    return {
        "stages": [
            {"num": 1, "label": "Registered", "state": s1},
            {"num": 2, "label": "Hashed", "state": s2},
            {"num": 3, "label": "Anchor Proof", "state": s3},
            {"num": 4, "label": "Verify", "state": s4},
            {"num": 5, "label": "Handover", "state": s5},
        ],
        "next_action": next_act,
    }


def get_examiner_laboratory_context(examiner_user, case_id_param: str = "", evidence_id_param: str = "") -> Dict[str, Any]:
    db = get_db()
    eid = examiner_user["id"]
    cases = _examiner_cases(db, eid)
    selected_case = next((c for c in cases if c["case_id"] == case_id_param), cases[0] if cases else None)

    case_evidence: List[Dict[str, Any]] = []
    selected_evidence: Optional[Dict[str, Any]] = None
    latest_transfer: Optional[Dict[str, Any]] = None
    tech_findings: Optional[Dict[str, Any]] = None

    if selected_case:
        ev_rows = db.execute(
            """
            SELECT e.*, ur.full_name AS registered_by_name, uc.full_name AS custodian_name
            FROM evidence_items e
            LEFT JOIN users ur ON e.registered_by = ur.id
            LEFT JOIN users uc ON e.current_custodian_id = uc.id
            WHERE e.case_db_id = ?
            ORDER BY e.registered_at DESC
            """,
            (selected_case["id"],),
        ).fetchall()
        case_evidence = [dict(r) for r in ev_rows]
        selected_evidence = next((e for e in case_evidence if e["evidence_id"] == evidence_id_param), case_evidence[0] if case_evidence else None)

        if selected_evidence:
            tr_row = db.execute(
                """
                SELECT ct.*, uf.full_name AS from_name, ut.full_name AS to_name
                FROM custody_transfers ct
                JOIN users uf ON ct.from_user_id = uf.id
                JOIN users ut ON ct.to_user_id = ut.id
                WHERE ct.evidence_db_id = ?
                ORDER BY ct.requested_at DESC LIMIT 1
                """,
                (selected_evidence["id"],),
            ).fetchone()
            latest_transfer = dict(tr_row) if tr_row else None

        tf_row = db.execute(
            "SELECT * FROM technical_findings WHERE case_db_id = ? AND examiner_id = ? ORDER BY updated_at DESC LIMIT 1",
            (selected_case["id"], eid),
        ).fetchone()
        tech_findings = dict(tf_row) if tf_row else None

    new_req_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE c.examiner_id = ? AND r.status = 'Pending'",
        (eid,),
    ).fetchone()["c"]
    reg_ev_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE c.examiner_id = ?",
        (eid,),
    ).fetchone()["c"]
    pending_anchors_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE c.examiner_id = ? AND LOWER(COALESCE(e.blockchain_status,'unanchored')) IN ('unanchored','pending','submitted')",
        (eid,),
    ).fetchone()["c"]
    alerts_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM integrity_incidents ii JOIN cases c ON ii.case_db_id = c.id WHERE c.examiner_id = ? AND ii.status = 'Open'",
        (eid,),
    ).fetchone()["c"]

    # Secondary laboratory metrics
    active_exams = db.execute(
        "SELECT COUNT(*) AS c FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE c.examiner_id = ? AND r.status IN ('Accepted','In Progress')",
        (eid,),
    ).fetchone()["c"]
    completed_exams = db.execute(
        "SELECT COUNT(*) AS c FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE c.examiner_id = ? AND r.status = 'Completed'",
        (eid,),
    ).fetchone()["c"]
    pending_jobs = db.execute(
        "SELECT COUNT(*) AS c FROM processing_jobs WHERE initiated_by = ? AND status IN ('Queued','Processing')",
        (eid,),
    ).fetchone()["c"]
    failed_jobs = db.execute(
        "SELECT COUNT(*) AS c FROM processing_jobs WHERE initiated_by = ? AND status IN ('Failed','Interrupted')",
        (eid,),
    ).fetchone()["c"]
    verified_ev = db.execute(
        "SELECT COUNT(*) AS c FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE c.examiner_id = ? AND LOWER(e.integrity_status) = 'verified'",
        (eid,),
    ).fetchone()["c"]
    pending_handover = db.execute(
        "SELECT COUNT(*) AS c FROM custody_transfers WHERE from_user_id = ? AND status = 'Pending'",
        (eid,),
    ).fetchone()["c"]
    reexam_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE c.examiner_id = ? AND r.status = 'Re-examination'",
        (eid,),
    ).fetchone()["c"]

    bc_monitor = poll_blockchain_status()
    bc_connected = bool(bc_monitor.get("connected") and bc_monitor.get("contract_status") in ("Deployed", "Configured"))
    workflow = _compute_evidence_workflow(selected_evidence, latest_transfer, bc_connected)

    active_job = db.execute(
        """
        SELECT pj.*, e.evidence_id AS ev_code, e.filename AS ev_filename
        FROM processing_jobs pj
        LEFT JOIN evidence_items e ON pj.evidence_db_id = e.id
        WHERE (pj.initiated_by = ? OR pj.case_db_id IN (SELECT id FROM cases WHERE examiner_id = ?))
          AND pj.status IN ('Queued', 'Processing')
        ORDER BY pj.updated_at DESC LIMIT 1
        """,
        (eid, eid),
    ).fetchone()

    ev_storage_dir = Path(current_app.config.get("EVIDENCE_STORAGE_DIR", "storage/evidence"))
    disk_free_gb = None
    try:
        ev_storage_dir.mkdir(parents=True, exist_ok=True)
        disk_free_gb = round(shutil.disk_usage(str(ev_storage_dir)).free / (1024 ** 3), 2)
    except Exception:
        disk_free_gb = None

    try:
        import reportlab  # noqa: F401
        report_engine_status = "Available"
    except Exception:
        report_engine_status = "Unavailable"

    return {
        "cases": cases,
        "selected_case": selected_case,
        "case_evidence": case_evidence,
        "selected_evidence": selected_evidence,
        "latest_transfer": latest_transfer,
        "workflow": workflow,
        "tech_findings": tech_findings,
        "blockchain_monitor": bc_monitor,
        "active_job": dict(active_job) if active_job else None,
        "primary_stats": [
            {"label": "New Requests", "value": new_req_cnt, "accent": "cyan", "url": url_for("dashboard.examiner_examinations") if has_request_context() else "/examiner/requests", "icon": "flask"},
            {"label": "Registered Evidence", "value": reg_ev_cnt, "accent": "blue", "url": url_for("dashboard.examiner_evidence_registry") if has_request_context() else "/examiner/evidence", "icon": "drive"},
            {"label": "Pending Anchors", "value": pending_anchors_cnt, "accent": "amber", "url": url_for("dashboard.examiner_blockchain") if has_request_context() else "/examiner/blockchain", "icon": "cube"},
            {"label": "Integrity Alerts", "value": alerts_cnt, "accent": "red", "url": url_for("dashboard.examiner_integrity_alerts") if has_request_context() else "/examiner/integrity-alerts", "icon": "alert"},
        ],
        "secondary_stats": [
            {"label": "Active Examinations", "value": active_exams},
            {"label": "Completed Examinations", "value": completed_exams},
            {"label": "Pending Hash Jobs", "value": pending_jobs},
            {"label": "Verified Evidence", "value": verified_ev},
            {"label": "Failed Processing Jobs", "value": failed_jobs},
            {"label": "Pending Handover", "value": pending_handover},
            {"label": "Re-examination Requests", "value": reexam_cnt},
        ],
        "lab_health": {
            "evidence_storage": "Available" if ev_storage_dir.exists() else "Unavailable",
            "disk_free_gb": disk_free_gb,
            "hash_engine": "Scheduled (Phase 11)",
            "processing_queue": "Ready" if pending_jobs == 0 else "Processing",
            "blockchain_rpc": "Connected" if bc_monitor.get("connected") else "Unavailable",
            "contract_status": bc_monitor.get("contract_status") or "Not Configured",
            "report_engine": report_engine_status,
            "synced_at": utc_now_iso(),
        },
    }


def list_examination_requests(examiner_user, status_filter: str = "", priority: str = "", search: str = "", case_id: str = "") -> List[Dict[str, Any]]:
    db = get_db()
    sql = """
        SELECT r.*, c.case_id, c.title AS case_title, c.status AS case_status, u.full_name AS investigator_name
        FROM examination_requests r
        JOIN cases c ON r.case_db_id = c.id
        JOIN users u ON r.requested_by = u.id
        WHERE c.examiner_id = ?
    """
    params: List[Any] = [examiner_user["id"]]
    if status_filter and status_filter != "All":
        sql += " AND r.status = ?"
        params.append(status_filter)
    if priority and priority != "All":
        sql += " AND r.priority = ?"
        params.append(priority)
    if case_id:
        sql += " AND c.case_id = ?"
        params.append(case_id)
    if search:
        like = f"%{search.strip()}%"
        sql += " AND (r.request_ref LIKE ? OR c.case_id LIKE ? OR c.title LIKE ? OR r.examination_scope LIKE ? OR COALESCE(r.examination_title,'') LIKE ?)"
        params.extend([like, like, like, like, like])
    sql += " ORDER BY r.created_at DESC"
    return [dict(r) for r in db.execute(sql, params).fetchall()]


def get_examination_request_detail(user, req_id: int) -> Optional[Dict[str, Any]]:
    db = get_db()
    row = db.execute(
        """
        SELECT r.*, c.case_id, c.title AS case_title, c.department, c.investigator_id, c.examiner_id,
               ui.full_name AS investigator_name, ue.full_name AS examiner_name
        FROM examination_requests r
        JOIN cases c ON r.case_db_id = c.id
        JOIN users ui ON r.requested_by = ui.id
        LEFT JOIN users ue ON c.examiner_id = ue.id
        WHERE r.id = ?
        """,
        (req_id,),
    ).fetchone()
    if not row:
        return None
    if user["id"] not in (row["examiner_id"], row["investigator_id"], row["requested_by"]):
        return None
    clarifications = db.execute(
        """
        SELECT ec.*, u.full_name AS sender_name
        FROM examination_clarifications ec
        JOIN users u ON ec.sender_id = u.id
        WHERE ec.request_db_id = ?
        ORDER BY ec.created_at ASC
        """,
        (req_id,),
    ).fetchall()
    d = dict(row)
    d["clarifications"] = [dict(c) for c in clarifications]
    return d


def accept_examination_request(examiner_user, req_id: int, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    row = db.execute(
        "SELECT r.*, c.case_id, c.title AS case_title, c.examiner_id, c.investigator_id, c.status AS case_status FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE r.id = ?",
        (req_id,),
    ).fetchone()
    if not row or row["examiner_id"] != examiner_user["id"]:
        raise ExaminerServiceError("Unauthorized or missing examination request.", 403)
    if row["status"] not in ("Pending", "Clarification Responded", "Re-examination"):
        raise ExaminerServiceError(f"Request {row['request_ref']} cannot be accepted in status '{row['status']}'.", 400)

    now = utc_now_iso()
    db.execute(
        "UPDATE examination_requests SET status = 'Accepted', examiner_id = ?, accepted_at = ?, updated_at = ? WHERE id = ?",
        (examiner_user["id"], now, now, req_id),
    )
    if row["case_status"] in ("Assigned", "Investigation", "Created"):
        db.execute("UPDATE cases SET status = 'Examination', updated_at = ? WHERE id = ?", (now, row["case_db_id"]))

    complete_pending_tasks_for_record("EXAMINATION_REQUEST", row["request_ref"])
    _append_case_history(db, row["case_db_id"], "EXAMINATION_ACCEPTED", f"Examiner {examiner_user['full_name']} accepted {row['request_ref']}", examiner_user["id"])
    db.commit()

    create_notification(
        row["requested_by"],
        "Examination Request Accepted",
        f"{examiner_user['full_name']} accepted examination request {row['request_ref']} for {row['case_id']}.",
        "examiner",
        row["request_ref"],
        url_for("dashboard.investigator_examinations") if has_request_context() else "/investigator/examinations",
    )
    _audit(examiner_user, "EXAMINATION_REQUEST_ACCEPTED", row["request_ref"], f"Accepted for {row['case_id']}", "Success", session_token)
    return {"request_ref": row["request_ref"], "status": "Accepted"}


def request_clarification(examiner_user, req_id: int, reason_category: str, question_text: str, session_token: str = None) -> Dict[str, Any]:
    question = (question_text or "").strip()
    if not question:
        raise ExaminerServiceError("Detailed clarification question is required.", 400)
    db = get_db()
    row = db.execute(
        "SELECT r.*, c.case_id, c.examiner_id FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE r.id = ?",
        (req_id,),
    ).fetchone()
    if not row or row["examiner_id"] != examiner_user["id"]:
        raise ExaminerServiceError("Unauthorized or missing examination request.", 403)

    now = utc_now_iso()
    db.execute("UPDATE examination_requests SET status = 'Clarification Required', updated_at = ? WHERE id = ?", (now, req_id))
    db.execute(
        "INSERT INTO examination_clarifications (request_db_id, sender_id, sender_role, reason_category, message, created_at) VALUES (?,?,?,?,?,?)",
        (req_id, examiner_user["id"], "examiner", reason_category or "Other", question, now),
    )
    _append_case_history(db, row["case_db_id"], "EXAMINATION_CLARIFICATION_REQUESTED", f"Clarification requested on {row['request_ref']}: {reason_category}", examiner_user["id"])
    db.commit()

    create_notification(
        row["requested_by"],
        "Examination Clarification Required",
        f"Examiner requested clarification on {row['request_ref']} ({row['case_id']}): {question[:120]}",
        "examiner",
        row["request_ref"],
        url_for("dashboard.investigator_examinations") if has_request_context() else "/investigator/examinations",
    )
    _audit(examiner_user, "EXAMINATION_CLARIFICATION_REQUESTED", row["request_ref"], reason_category, "Success", session_token)
    return {"request_ref": row["request_ref"], "status": "Clarification Required"}


def respond_to_clarification(investigator_user, req_id: int, response_text: str, session_token: str = None) -> Dict[str, Any]:
    resp = (response_text or "").strip()
    if not resp:
        raise ExaminerServiceError("Clarification response cannot be empty.", 400)
    db = get_db()
    row = db.execute(
        "SELECT r.*, c.case_id, c.investigator_id, c.examiner_id FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE r.id = ?",
        (req_id,),
    ).fetchone()
    if not row or row["investigator_id"] != investigator_user["id"]:
        raise ExaminerServiceError("Unauthorized or missing examination request.", 403)

    now = utc_now_iso()
    db.execute("UPDATE examination_requests SET status = 'Clarification Responded', updated_at = ? WHERE id = ?", (now, req_id))
    db.execute(
        "INSERT INTO examination_clarifications (request_db_id, sender_id, sender_role, reason_category, message, created_at) VALUES (?,?,?,?,?,?)",
        (req_id, investigator_user["id"], "investigator", "Investigator Response", resp, now),
    )
    _append_case_history(db, row["case_db_id"], "EXAMINATION_CLARIFICATION_RESPONDED", f"Investigator responded on {row['request_ref']}", investigator_user["id"])
    db.commit()

    if row["examiner_id"]:
        create_notification(
            row["examiner_id"],
            "Clarification Response Received",
            f"Investigator responded to clarification for {row['request_ref']} ({row['case_id']}).",
            "investigator",
            row["request_ref"],
            url_for("dashboard.examiner_examinations") if has_request_context() else "/examiner/requests",
        )
    _audit(investigator_user, "EXAMINATION_CLARIFICATION_RESPONDED", row["request_ref"], "Investigator responded", "Success", session_token)
    return {"request_ref": row["request_ref"], "status": "Clarification Responded"}


def return_examination_request(examiner_user, req_id: int, reason: str, session_token: str = None) -> Dict[str, Any]:
    rsn = (reason or "").strip()
    if not rsn:
        raise ExaminerServiceError("Return reason is required.", 400)
    db = get_db()
    row = db.execute(
        "SELECT r.*, c.case_id, c.examiner_id FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE r.id = ?",
        (req_id,),
    ).fetchone()
    if not row or row["examiner_id"] != examiner_user["id"]:
        raise ExaminerServiceError("Unauthorized or missing examination request.", 403)

    now = utc_now_iso()
    db.execute("UPDATE examination_requests SET status = 'Returned', returned_reason = ?, updated_at = ? WHERE id = ?", (rsn, now, req_id))
    _append_case_history(db, row["case_db_id"], "EXAMINATION_RETURNED", f"Request {row['request_ref']} returned: {rsn}", examiner_user["id"])
    db.commit()

    create_notification(
        row["requested_by"],
        "Examination Request Returned",
        f"Examiner returned {row['request_ref']} ({row['case_id']}): {rsn[:120]}",
        "examiner",
        row["request_ref"],
        url_for("dashboard.investigator_examinations") if has_request_context() else "/investigator/examinations",
    )
    _audit(examiner_user, "EXAMINATION_REQUEST_RETURNED", row["request_ref"], rsn, "Success", session_token)
    return {"request_ref": row["request_ref"], "status": "Returned"}


def begin_examination_request(examiner_user, req_id: int, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    row = db.execute(
        "SELECT r.*, c.case_id, c.examiner_id FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE r.id = ?",
        (req_id,),
    ).fetchone()
    if not row or row["examiner_id"] != examiner_user["id"]:
        raise ExaminerServiceError("Unauthorized or missing examination request.", 403)
    if row["status"] != "Accepted":
        raise ExaminerServiceError("Only Accepted requests can be moved to In Progress.", 400)
    now = utc_now_iso()
    db.execute("UPDATE examination_requests SET status = 'In Progress', updated_at = ? WHERE id = ?", (now, req_id))
    _append_case_history(db, row["case_db_id"], "EXAMINATION_IN_PROGRESS", f"Examination {row['request_ref']} started", examiner_user["id"])
    db.commit()
    return {"request_ref": row["request_ref"], "status": "In Progress"}


def complete_examination_request(examiner_user, req_id: int, completion_notes: str = "", session_token: str = None) -> Dict[str, Any]:
    """Complete an accepted/in-progress examination request without altering evidence custody."""
    db = get_db()
    row = db.execute(
        "SELECT r.*, c.case_id, c.examiner_id, c.investigator_id, c.created_by FROM examination_requests r JOIN cases c ON r.case_db_id = c.id WHERE r.id = ?",
        (req_id,),
    ).fetchone()
    if not row or row["examiner_id"] != examiner_user["id"]:
        raise ExaminerServiceError("Unauthorized or missing examination request.", 403)
    if row["status"] not in ("Accepted", "In Progress"):
        raise ExaminerServiceError("Only Accepted or In Progress examination requests can be completed.", 400)

    ev_cnt = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE case_db_id = ?", (row["case_db_id"],)).fetchone()["cnt"]
    if ev_cnt == 0:
        raise ExaminerServiceError("Register at least one forensic evidence item before completing the examination.", 400)

    now = utc_now_iso()
    db.execute(
        "UPDATE examination_requests SET status = 'Completed', completed_at = ?, updated_at = ? WHERE id = ?",
        (now, now, req_id),
    )
    db.execute(
        """
        UPDATE pending_tasks
        SET status = 'Completed', completed_at = ?
        WHERE related_record_ref = ? AND status = 'Pending'
        """,
        (now, row["request_ref"]),
    )
    note_suffix = f" — {completion_notes.strip()}" if (completion_notes or "").strip() else ""
    _append_case_history(
        db,
        row["case_db_id"],
        "Examination Completed",
        f"Examination {row['request_ref']} completed by {examiner_user['full_name']}{note_suffix}",
        examiner_user["id"],
    )
    db.commit()
    if row["investigator_id"]:
        create_notification(
            row["investigator_id"],
            "Examination Completed",
            f"Examination {row['request_ref']} completed on {row['case_id']} by {examiner_user['full_name']}. Ready for handover & findings.",
            "examiner",
            row["request_ref"],
            url_for("dashboard.case_details", case_id=row["case_id"]) if has_request_context() else f"/cases/{row['case_id']}",
        )
    _audit(examiner_user, "EXAMINATION_COMPLETED", row["request_ref"], completion_notes or "Completed", "Success", session_token)
    return {"request_ref": row["request_ref"], "case_id": row["case_id"], "status": "Completed"}


def get_technical_findings(case_db_id: int, examiner_id: int) -> Optional[Dict[str, Any]]:
    db = get_db()
    row = db.execute(
        "SELECT * FROM technical_findings WHERE case_db_id = ? AND examiner_id = ? ORDER BY version_number DESC LIMIT 1",
        (case_db_id, examiner_id),
    ).fetchone()
    if not row:
        return None
    d = dict(row)
    revs = db.execute(
        "SELECT r.*, u.full_name AS editor_name FROM technical_findings_revisions r JOIN users u ON r.edited_by = u.id WHERE r.findings_id = ? ORDER BY r.version_number DESC",
        (row["id"],),
    ).fetchall()
    d["revisions"] = [dict(rv) for rv in revs]
    return d


def save_technical_findings(
    examiner_user,
    case_db_id: int,
    payload: Dict[str, str],
    publish: bool = False,
    amendment_reason: str = "",
    evidence_db_id: Optional[int] = None,
    session_token: str = None,
) -> Dict[str, Any]:
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ? AND examiner_id = ?", (case_db_id, examiner_user["id"])).fetchone()
    if not case_row:
        raise ExaminerServiceError("Unauthorized case for technical findings.", 403)

    fields = {k: (payload.get(k) or "").strip() for k, _ in TECH_FINDING_SECTIONS}
    completed_cnt = sum(1 for v in fields.values() if v)
    if publish and completed_cnt < len(TECH_FINDING_SECTIONS):
        raise ExaminerServiceError("All 7 technical sections must be completed before publishing.", 400)

    now = utc_now_iso()
    existing = db.execute(
        "SELECT * FROM technical_findings WHERE case_db_id = ? AND examiner_id = ? ORDER BY version_number DESC LIMIT 1",
        (case_db_id, examiner_user["id"]),
    ).fetchone()

    if existing and existing["status"] == "Published":
        if not (amendment_reason or "").strip():
            raise ExaminerServiceError("Published technical findings cannot be overwritten silently. Provide an amendment reason to create a new version.", 400)
        new_ver = existing["version_number"] + 1
        new_status = "Published" if publish else "Draft"
        fid = db.execute(
            """
            INSERT INTO technical_findings (
                case_db_id, evidence_db_id, examiner_id, status,
                examination_objective, evidence_identification, examination_environment,
                technical_methodology, technical_results, limitations_discrepancies, technical_conclusion,
                sections_completed, version_number, published_at, created_at, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_db_id, evidence_db_id or existing["evidence_db_id"], examiner_user["id"], new_status,
                fields["examination_objective"], fields["evidence_identification"], fields["examination_environment"],
                fields["technical_methodology"], fields["technical_results"], fields["limitations_discrepancies"], fields["technical_conclusion"],
                completed_cnt, new_ver, now if publish else None, now, now,
            ),
        ).lastrowid
    elif existing:
        fid = existing["id"]
        new_ver = existing["version_number"]
        new_status = "Published" if publish else "Draft"
        db.execute(
            """
            UPDATE technical_findings SET
                evidence_db_id=?, status=?,
                examination_objective=?, evidence_identification=?, examination_environment=?,
                technical_methodology=?, technical_results=?, limitations_discrepancies=?, technical_conclusion=?,
                sections_completed=?, published_at=?, updated_at=?
            WHERE id=?
            """,
            (
                evidence_db_id or existing["evidence_db_id"], new_status,
                fields["examination_objective"], fields["evidence_identification"], fields["examination_environment"],
                fields["technical_methodology"], fields["technical_results"], fields["limitations_discrepancies"], fields["technical_conclusion"],
                completed_cnt, now if publish else None, now, fid,
            ),
        )
    else:
        new_ver = 1
        new_status = "Published" if publish else "Draft"
        fid = db.execute(
            """
            INSERT INTO technical_findings (
                case_db_id, evidence_db_id, examiner_id, status,
                examination_objective, evidence_identification, examination_environment,
                technical_methodology, technical_results, limitations_discrepancies, technical_conclusion,
                sections_completed, version_number, published_at, created_at, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_db_id, evidence_db_id, examiner_user["id"], new_status,
                fields["examination_objective"], fields["evidence_identification"], fields["examination_environment"],
                fields["technical_methodology"], fields["technical_results"], fields["limitations_discrepancies"], fields["technical_conclusion"],
                completed_cnt, new_ver, now if publish else None, now, now,
            ),
        ).lastrowid

    db.execute(
        "INSERT INTO technical_findings_revisions (findings_id, version_number, edited_by, snapshot_json, amendment_reason, created_at) VALUES (?,?,?,?,?,?)",
        (fid, new_ver, examiner_user["id"], json.dumps(fields), amendment_reason.strip() if amendment_reason else ("Published" if publish else "Draft save"), now),
    )
    if publish and case_row["investigator_id"]:
        create_notification(
            case_row["investigator_id"],
            "Technical Findings Published",
            f"Examiner {examiner_user['full_name']} published technical findings v{new_ver} for {case_row['case_id']}.",
            "examiner",
            case_row["case_id"],
            url_for("dashboard.investigator_dashboard", case_id=case_row["case_id"]) if has_request_context() else "/investigator/dashboard",
        )
    _append_case_history(db, case_db_id, "TECHNICAL_FINDINGS_SAVED", f"Technical findings v{new_ver} ({new_status})", examiner_user["id"])
    db.commit()
    _audit(examiner_user, "TECHNICAL_FINDINGS_PUBLISHED" if publish else "TECHNICAL_FINDINGS_SAVED", case_row["case_id"], f"v{new_ver} ({completed_cnt}/7)", "Success", session_token)
    return {"findings_id": fid, "version": new_ver, "status": new_status, "sections_completed": completed_cnt}


def list_processing_jobs(examiner_user) -> List[Dict[str, Any]]:
    db = get_db()
    rows = db.execute(
        """
        SELECT pj.*, c.case_id, e.evidence_id AS ev_code, e.filename AS ev_filename
        FROM processing_jobs pj
        LEFT JOIN cases c ON pj.case_db_id = c.id
        LEFT JOIN evidence_items e ON pj.evidence_db_id = e.id
        WHERE pj.initiated_by = ? OR c.examiner_id = ?
        ORDER BY pj.created_at DESC
        """,
        (examiner_user["id"], examiner_user["id"]),
    ).fetchall()
    return [dict(r) for r in rows]


def cancel_processing_job(examiner_user, job_id: int, session_token: str = None) -> None:
    db = get_db()
    row = db.execute("SELECT * FROM processing_jobs WHERE id = ?", (job_id,)).fetchone()
    if not row:
        raise ExaminerServiceError("Processing job not found.", 404)
    if row["status"] not in ("Queued", "Processing"):
        raise ExaminerServiceError("Only Queued or Processing jobs can be cancelled.", 400)
    now = utc_now_iso()
    db.execute("UPDATE processing_jobs SET status = 'Cancelled', updated_at = ? WHERE id = ?", (now, job_id))
    db.commit()
    _audit(examiner_user, "PROCESSING_JOB_CANCELLED", row["job_ref"], "Cancelled by examiner", "Success", session_token)


def list_integrity_incidents(examiner_user) -> List[Dict[str, Any]]:
    db = get_db()
    rows = db.execute(
        """
        SELECT ii.*, c.case_id, e.evidence_id AS ev_code, e.filename, u.full_name AS responsible_name
        FROM integrity_incidents ii
        JOIN cases c ON ii.case_db_id = c.id
        JOIN evidence_items e ON ii.evidence_db_id = e.id
        LEFT JOIN users u ON ii.responsible_user_id = u.id
        WHERE c.examiner_id = ?
        ORDER BY ii.detected_at DESC
        """,
        (examiner_user["id"],),
    ).fetchall()
    return [dict(r) for r in rows]


def submit_incident_explanation(examiner_user, incident_id: int, explanation: str, session_token: str = None) -> None:
    exp = (explanation or "").strip()
    if not exp:
        raise ExaminerServiceError("Technical explanation is required.", 400)
    db = get_db()
    row = db.execute(
        "SELECT ii.*, c.case_id, c.examiner_id FROM integrity_incidents ii JOIN cases c ON ii.case_db_id = c.id WHERE ii.id = ?",
        (incident_id,),
    ).fetchone()
    if not row or row["examiner_id"] != examiner_user["id"]:
        raise ExaminerServiceError("Unauthorized or missing integrity incident.", 403)
    now = utc_now_iso()
    db.execute(
        "UPDATE integrity_incidents SET technical_explanation = ?, status = 'Under Investigation' WHERE id = ?",
        (exp, incident_id),
    )
    _append_case_history(db, row["case_db_id"], "INTEGRITY_INCIDENT_EXPLAINED", f"Examiner submitted technical explanation for {row['incident_ref']}", examiner_user["id"])
    db.commit()
    _audit(examiner_user, "INTEGRITY_INCIDENT_EXPLANATION", row["incident_ref"], exp[:120], "Success", session_token)


def list_lab_activity(examiner_user, search: str = "", event_type: str = "") -> List[Dict[str, Any]]:
    db = get_db()
    sql = """
        SELECT al.*
        FROM audit_logs al
        WHERE (al.actor_user_id = ? OR al.module = 'examiner')
    """
    params: List[Any] = [examiner_user["id"]]
    if event_type:
        sql += " AND al.action = ?"
        params.append(event_type)
    if search:
        like = f"%{search.strip()}%"
        sql += " AND (al.action LIKE ? OR COALESCE(al.record_ref,'') LIKE ? OR COALESCE(al.reason,'') LIKE ?)"
        params.extend([like, like, like])
    sql += " ORDER BY al.timestamp_utc DESC LIMIT 100"
    return [dict(r) for r in db.execute(sql, params).fetchall()]
