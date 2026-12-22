"""Independent Reviewer Service — Phase 09."""

from typing import Any, Dict, List, Optional

from flask import has_request_context, url_for

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.blockchain_monitor_service import poll_blockchain_status
from backend.services.case_service import _record_case_history
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import complete_pending_tasks_for_record, create_pending_task


class ReviewerServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


FINDING_CATEGORIES = (
    "Hash Mismatch",
    "Blockchain Inconsistency",
    "Custody Discrepancy",
    "Missing Documentation",
    "Incomplete Examination",
    "Incorrect Evidence Metadata",
    "Missing Digital Signature",
    "Unsupported Conclusion",
    "Investigation Quality Issue",
    "Other",
)

FINDING_SEVERITIES = ("Critical", "High", "Medium", "Low", "Observation")

REEXAM_REASONS = (
    "Evidence mismatch",
    "Incomplete hash processing",
    "Incorrect hashing scope",
    "Blockchain proof inconsistency",
    "Missing examination details",
    "Incomplete custody documentation",
    "Technical methodology concern",
    "Additional verification required",
)


def _audit_rev(user, action: str, record_ref: str = "", reason: str = "", result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        actor_user_id=user["id"] if user else None,
        actor_name=user["full_name"] if user else "System",
        actor_role=(user["assigned_role"] or user["requested_role"]) if user else "Reviewer",
        event_category="review",
        action=action,
        module="reviewer",
        record_ref=record_ref,
        reason=reason,
        result=result,
        session_token=session_token,
    )


def _next_finding_ref(db) -> str:
    cnt = db.execute("SELECT COUNT(*) AS c FROM review_findings").fetchone()["c"] or 0
    return f"FND-2026-{cnt + 1:05d}"


def _next_decision_ref(db) -> str:
    cnt = db.execute("SELECT COUNT(*) AS c FROM review_decisions_log").fetchone()["c"] or 0
    return f"DEC-2026-{cnt + 1:05d}"


def list_reviewer_submissions(reviewer_user, status_filter: str = "All", search: str = "", priority: str = "All") -> List[Dict[str, Any]]:
    db = get_db()
    sql = """
        SELECT rs.*, c.case_id, c.title AS case_title, c.priority, c.status AS case_status, c.deadline AS review_deadline_case,
               ui.full_name AS investigator_name, ue.full_name AS examiner_name,
               ir.report_id, rv.version_label, rv.sha256_digest, rv.status AS report_status,
               (SELECT COUNT(*) FROM evidence_items e WHERE e.case_db_id = c.id) AS evidence_count
        FROM review_submissions rs
        JOIN cases c ON rs.case_db_id = c.id
        JOIN report_versions rv ON rs.report_version_id = rv.id
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        LEFT JOIN users ui ON c.investigator_id = ui.id
        LEFT JOIN users ue ON c.examiner_id = ue.id
        WHERE rs.reviewer_id = ?
    """
    params: List[Any] = [reviewer_user["id"]]
    if status_filter and status_filter != "All":
        sql += " AND rs.status = ?"
        params.append(status_filter)
    if priority and priority != "All":
        sql += " AND c.priority = ?"
        params.append(priority)
    if search:
        like = f"%{search.strip()}%"
        sql += " AND (c.case_id LIKE ? OR c.title LIKE ? OR ir.report_id LIKE ? OR COALESCE(rs.review_ref,'') LIKE ?)"
        params.extend([like, like, like, like])
    sql += " ORDER BY rs.id DESC"
    rows = [dict(r) for r in db.execute(sql, params).fetchall()]
    for r in rows:
        if not r.get("review_ref"):
            r["review_ref"] = f"REV-{r['id']:05d}"
    return rows


def _compute_checklist_and_eligibility(db, reviewer_id: int, sub: Optional[Dict[str, Any]], case_row: Optional[Dict[str, Any]], evidence_items: List[Dict[str, Any]], bc_monitor: Dict[str, Any]) -> Dict[str, Any]:
    if not sub or not case_row:
        return {
            "completed_count": 0,
            "total_count": 3,
            "percentage": 0.0,
            "categories": [
                {"key": "evidence", "title": "Evidence Verification", "subtitle": "SHA-256 and SHA-512", "status": "Not Started", "action_label": "Compare Hashes", "endpoint": "dashboard.reviewer_verification"},
                {"key": "blockchain", "title": "Blockchain Proofs", "subtitle": bc_monitor.get("network_name", "Ganache"), "status": "Not Started", "action_label": "View Receipt", "endpoint": "dashboard.reviewer_blockchain_proofs"},
                {"key": "custody", "title": "Chain of Custody", "subtitle": "Check handover record", "status": "Not Started", "action_label": "Review Timeline", "endpoint": "dashboard.reviewer_custody_timeline"},
            ],
            "can_approve": False,
            "block_reason": "No submitted investigation selected.",
        }

    checklist_row = db.execute("SELECT * FROM review_checklists WHERE submission_id = ?", (sub["id"],)).fetchone()

    # Check 1: Independent Evidence Verification (never reuse Examiner's check as Reviewer's own)
    if not evidence_items:
        ev_status = "Pending"
    else:
        ind_rows = db.execute(
            "SELECT * FROM independent_verifications WHERE case_db_id = ? AND reviewer_id = ? ORDER BY verified_at DESC",
            (case_row["id"], reviewer_id),
        ).fetchall()
        by_ev = {}
        for ir in ind_rows:
            if ir["evidence_db_id"] not in by_ev:
                by_ev[ir["evidence_db_id"]] = ir["verification_result"]
        if any(v in ("Local Hash Mismatch", "Blockchain Proof Mismatch") for v in by_ev.values()):
            ev_status = "Failed"
        elif len(by_ev) >= len(evidence_items) and all(v == "Fully Verified" for v in by_ev.values()):
            ev_status = "Passed"
        else:
            ev_status = "Pending"

    # Check 2: Blockchain Proof Verification
    if not evidence_items:
        bc_status = "Pending"
    elif not (bc_monitor.get("connected") or bc_monitor.get("connection_status") == "Connected"):
        bc_status = "Unavailable"
    elif all((e.get("blockchain_status") or "").lower() in ("confirmed", "anchored") for e in evidence_items):
        bc_status = "Passed"
    else:
        bc_status = "Pending"

    # Check 3: Chain of Custody Review
    pending_transfers = db.execute("SELECT COUNT(*) AS c FROM custody_transfers WHERE case_db_id = ? AND status = 'Pending'", (case_row["id"],)).fetchone()["c"]
    if checklist_row and checklist_row["custody_check_status"] == "Passed" and pending_transfers == 0:
        cu_status = "Passed"
    elif pending_transfers > 0:
        cu_status = "Review Required"
    else:
        cu_status = "Pending"

    cats = [
        {"key": "evidence", "title": "Evidence Verification", "subtitle": "SHA-256 and SHA-512", "status": ev_status, "action_label": "Compare Hashes", "endpoint": "dashboard.reviewer_verification"},
        {"key": "blockchain", "title": "Blockchain Proofs", "subtitle": f"{bc_monitor.get('network_name', 'Ganache')} • Block {bc_monitor.get('latest_block') or '—'}", "status": bc_status, "action_label": "View Receipt", "endpoint": "dashboard.reviewer_blockchain_proofs"},
        {"key": "custody", "title": "Chain of Custody", "subtitle": "Check handover record", "status": cu_status, "action_label": "Review Timeline", "endpoint": "dashboard.reviewer_custody_timeline"},
    ]
    completed = sum(1 for c in cats if c["status"] == "Passed")
    pct = round((completed / 3.0) * 100.0, 1)

    open_blocking = db.execute(
        "SELECT COUNT(*) AS c FROM review_findings WHERE case_db_id = ? AND status IN ('Open','Awaiting Response','Reopened') AND severity IN ('Critical','High')",
        (case_row["id"],),
    ).fetchone()["c"]
    open_incidents = db.execute(
        "SELECT COUNT(*) AS c FROM integrity_incidents WHERE case_db_id = ? AND status = 'Open'",
        (case_row["id"],),
    ).fetchone()["c"]

    can_approve = True
    block_reason = ""
    if sub["status"] not in ("Pending", "In Review"):
        can_approve = False
        block_reason = f"Review already decided ({sub['status']})."
    elif reviewer_id in (case_row.get("investigator_id"), case_row.get("examiner_id")):
        can_approve = False
        block_reason = "Reviewer cannot approve their own investigation or examination."
    elif ev_status != "Passed":
        can_approve = False
        block_reason = "Approval blocked: Independent evidence verification required."
    elif bc_status != "Passed":
        can_approve = False
        block_reason = "Approval blocked: Blockchain proof confirmation required."
    elif cu_status != "Passed":
        can_approve = False
        block_reason = "Approval blocked: Custody review required."
    elif open_blocking > 0:
        can_approve = False
        block_reason = f"Approval blocked: {open_blocking} unresolved Critical/High review finding(s)."
    elif open_incidents > 0:
        can_approve = False
        block_reason = f"Approval blocked: {open_incidents} open integrity alert(s)."

    return {
        "completed_count": completed,
        "total_count": 3,
        "percentage": pct,
        "categories": cats,
        "can_approve": can_approve,
        "block_reason": block_reason,
    }


def get_reviewer_dashboard_context(reviewer_user, case_id_param: str = "", evidence_id_param: str = "") -> Dict[str, Any]:
    db = get_db()
    rid = reviewer_user["id"]
    submissions = list_reviewer_submissions(reviewer_user)
    selected_sub = next((s for s in submissions if s["case_id"] == case_id_param), submissions[0] if submissions else None)

    case_row = None
    evidence_items: List[Dict[str, Any]] = []
    selected_evidence = None
    if selected_sub:
        c_row = db.execute("SELECT * FROM cases WHERE id = ?", (selected_sub["case_db_id"],)).fetchone()
        case_row = dict(c_row) if c_row else None
        ev_rows = db.execute("SELECT * FROM evidence_items WHERE case_db_id = ? ORDER BY registered_at DESC", (selected_sub["case_db_id"],)).fetchall()
        evidence_items = [dict(e) for e in ev_rows]
        selected_evidence = next((e for e in evidence_items if e["evidence_id"] == evidence_id_param), evidence_items[0] if evidence_items else None)

    bc_monitor = poll_blockchain_status()
    checklist = _compute_checklist_and_eligibility(db, rid, selected_sub, case_row, evidence_items, bc_monitor)

    assigned_cnt = sum(1 for s in submissions if s["status"] in ("Pending", "In Review"))
    in_review_cnt = sum(1 for s in submissions if s["status"] == "In Review")
    completed_cnt = sum(1 for s in submissions if s["status"] in ("Approved", "Returned for Correction", "Re-examination Requested"))
    open_findings_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM review_findings WHERE reviewer_id = ? AND status IN ('Open','Awaiting Response','Reopened')",
        (rid,),
    ).fetchone()["c"]

    returned_cnt = sum(1 for s in submissions if s["status"] == "Returned for Correction")
    reexam_cnt = sum(1 for s in submissions if s["status"] == "Re-examination Requested")
    alerts_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM integrity_incidents ii JOIN cases c ON ii.case_db_id = c.id WHERE c.reviewer_id = ? AND ii.status = 'Open'",
        (rid,),
    ).fetchone()["c"]

    pending_reviews = [s for s in submissions if s["status"] in ("Pending", "In Review")][:6]

    return {
        "submissions": submissions,
        "selected_sub": selected_sub,
        "selected_case": case_row,
        "evidence_items": evidence_items,
        "selected_evidence": selected_evidence,
        "checklist": checklist,
        "blockchain_monitor": bc_monitor,
        "pending_reviews": pending_reviews,
        "primary_stats": [
            {"label": "Assigned Reviews", "value": assigned_cnt, "accent": "purple", "url": url_for("dashboard.reviewer_assigned") if has_request_context() else "/reviewer/reviews"},
            {"label": "In Review", "value": in_review_cnt, "accent": "cyan", "url": url_for("dashboard.reviewer_assigned", status="In Review") if has_request_context() else "/reviewer/reviews"},
            {"label": "Open Findings", "value": open_findings_cnt, "accent": "amber", "url": url_for("dashboard.reviewer_integrity_findings") if has_request_context() else "/reviewer/findings"},
            {"label": "Completed", "value": completed_cnt, "accent": "green", "url": url_for("dashboard.reviewer_completed") if has_request_context() else "/reviewer/completed"},
        ],
        "secondary_stats": [
            {"label": "Returned Investigations", "value": returned_cnt},
            {"label": "Re-examination Requests", "value": reexam_cnt},
            {"label": "Critical Integrity Alerts", "value": alerts_cnt},
            {"label": "Total Submissions", "value": len(submissions)},
        ],
    }


def start_review(reviewer_user, submission_id: int, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or sub["reviewer_id"] != reviewer_user["id"]:
        raise ReviewerServiceError("Unauthorized review assignment.", 403)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    if not case_row:
        raise ReviewerServiceError("Associated case not found.", 404)
    if reviewer_user["id"] in (case_row["investigator_id"], case_row["examiner_id"]):
        raise ReviewerServiceError("Reviewer cannot review their own investigation or examination.", 403)
    if sub["status"] not in ("Pending", "In Review"):
        raise ReviewerServiceError(f"Submission cannot be started in status '{sub['status']}'.", 400)

    now = utc_now_iso()
    rev_ref = sub["review_ref"] or f"REV-{sub['id']:05d}"
    db.execute(
        "UPDATE review_submissions SET status = 'In Review', review_ref = ?, started_at = COALESCE(started_at, ?) WHERE id = ?",
        (rev_ref, now, submission_id),
    )
    existing_cl = db.execute("SELECT id FROM review_checklists WHERE submission_id = ?", (submission_id,)).fetchone()
    if not existing_cl:
        db.execute(
            "INSERT INTO review_checklists (submission_id, case_db_id, reviewer_id, started_at, updated_at) VALUES (?,?,?,?,?)",
            (submission_id, case_row["id"], reviewer_user["id"], now, now),
        )
    _record_case_history(case_row["id"], case_row["case_id"], "Review Started", reviewer_user, new_value=rev_ref)
    db.commit()

    if case_row["investigator_id"]:
        create_notification(case_row["investigator_id"], f"Independent Review Started: {case_row['case_id']}", f"{reviewer_user['full_name']} started reviewing {rev_ref}.", "Review Center", case_row["case_id"])
    notify_active_admins("Independent Review Started", f"{reviewer_user['full_name']} started {rev_ref} ({case_row['case_id']}).", "Cases", case_row["case_id"])
    _audit_rev(reviewer_user, "REVIEW_STARTED", rev_ref, f"Started review for {case_row['case_id']}", "Success", session_token)
    return {"review_ref": rev_ref, "status": "In Review"}


def record_independent_verification(reviewer_user, evidence_db_id: int, recalculated_sha256: str, recalculated_sha512: str, remarks: str = "", session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    ev = db.execute("SELECT e.*, c.case_id, c.reviewer_id FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE e.id = ?", (evidence_db_id,)).fetchone()
    if not ev or ev["reviewer_id"] != reviewer_user["id"]:
        raise ReviewerServiceError("Unauthorized evidence item for independent verification.", 403)

    s256 = (recalculated_sha256 or "").strip().lower()
    s512 = (recalculated_sha512 or "").strip().lower()
    if not s256 and not s512:
        raise ReviewerServiceError("Provide recalculated SHA-256 or SHA-512 hash for comparison.", 400)

    if s256 == (ev["sha256_hash"] or "").lower() and (not s512 or s512 == (ev["sha512_hash"] or "").lower()):
        result = "Fully Verified"
    else:
        result = "Local Hash Mismatch"

    now = utc_now_iso()
    cnt = db.execute("SELECT COUNT(*) AS c FROM independent_verifications").fetchone()["c"] or 0
    vref = f"IVR-2026-{cnt + 1:05d}"
    db.execute(
        """
        INSERT INTO independent_verifications (verification_ref, case_db_id, evidence_db_id, reviewer_id, recalculated_sha256, recalculated_sha512, hashing_scope, verification_result, remarks, verified_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)
        """,
        (vref, ev["case_db_id"], evidence_db_id, reviewer_user["id"], s256, s512, ev["hashing_scope"] or "Full Container", result, (remarks or "").strip(), now),
    )
    _record_case_history(ev["case_db_id"], ev["case_id"], "Independent Evidence Verification", reviewer_user, new_value=f"{ev['evidence_id']}: {result}")
    db.commit()
    _audit_rev(reviewer_user, "INDEPENDENT_VERIFICATION_RECORDED", vref, f"{ev['evidence_id']} -> {result}", "Success", session_token)
    return {"verification_ref": vref, "result": result}


def complete_custody_review(reviewer_user, submission_id: int, remarks: str, session_token: str = None) -> None:
    rsn = (remarks or "").strip()
    if not rsn:
        raise ReviewerServiceError("Custody review remarks are required.", 400)
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or sub["reviewer_id"] != reviewer_user["id"]:
        raise ReviewerServiceError("Unauthorized review submission.", 403)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    pending_tr = db.execute("SELECT COUNT(*) AS c FROM custody_transfers WHERE case_db_id = ? AND status = 'Pending'", (sub["case_db_id"],)).fetchone()["c"]
    if pending_tr > 0:
        raise ReviewerServiceError("Cannot mark custody review complete while pending custody transfers remain unresolved.", 409)

    now = utc_now_iso()
    existing = db.execute("SELECT id FROM review_checklists WHERE submission_id = ?", (submission_id,)).fetchone()
    if existing:
        db.execute(
            "UPDATE review_checklists SET custody_check_status = 'Passed', custody_remarks = ?, custody_reviewed_at = ?, updated_at = ? WHERE submission_id = ?",
            (rsn, now, now, submission_id),
        )
    else:
        db.execute(
            "INSERT INTO review_checklists (submission_id, case_db_id, reviewer_id, custody_check_status, custody_remarks, custody_reviewed_at, started_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
            (submission_id, sub["case_db_id"], reviewer_user["id"], "Passed", rsn, now, now, now),
        )
    _record_case_history(case_row["id"], case_row["case_id"], "Custody Review Completed", reviewer_user, new_value="Passed", reason=rsn)
    db.commit()
    _audit_rev(reviewer_user, "CUSTODY_REVIEW_COMPLETED", case_row["case_id"], rsn, "Success", session_token)


def create_review_finding(reviewer_user, case_db_id: int, data: Dict[str, Any], submission_id: Optional[int] = None, session_token: str = None) -> str:
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ? AND reviewer_id = ?", (case_db_id, reviewer_user["id"])).fetchone()
    if not case_row:
        raise ReviewerServiceError("Unauthorized case for review finding.", 403)
    title = (data.get("title") or "").strip()
    desc = (data.get("description") or "").strip()
    action = (data.get("corrective_action") or "").strip()
    if not title or not desc or not action:
        raise ReviewerServiceError("Finding title, description, and required corrective action are required.", 400)

    now = utc_now_iso()
    fref = _next_finding_ref(db)
    db.execute(
        """
        INSERT INTO review_findings (
            finding_ref, submission_id, case_db_id, evidence_db_id, reviewer_id,
            title, category, severity, description, supporting_ref,
            corrective_action, responsible_role, resolution_deadline, status, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            fref, submission_id, case_db_id, data.get("evidence_db_id") or None, reviewer_user["id"],
            title, data.get("category") or "Other", data.get("severity") or "Medium", desc, (data.get("supporting_ref") or "").strip(),
            action, data.get("responsible_role") or "Investigator", (data.get("resolution_deadline") or "").strip(), "Open", now, now,
        ),
    )
    _record_case_history(case_db_id, case_row["case_id"], "Review Finding Created", reviewer_user, new_value=f"{fref}: {title}")
    db.commit()
    _audit_rev(reviewer_user, "REVIEW_FINDING_CREATED", fref, title, "Success", session_token)
    return fref


def resolve_review_finding(reviewer_user, finding_id: int, new_status: str, remarks: str = "", session_token: str = None) -> None:
    if new_status not in ("Resolved", "Reopened", "Under Re-evaluation", "Awaiting Response"):
        raise ReviewerServiceError("Invalid finding status.", 400)
    db = get_db()
    row = db.execute("SELECT * FROM review_findings WHERE id = ?", (finding_id,)).fetchone()
    if not row or row["reviewer_id"] != reviewer_user["id"]:
        raise ReviewerServiceError("Only the assigned Independent Reviewer can update finding resolution.", 403)
    now = utc_now_iso()
    db.execute(
        "UPDATE review_findings SET status = ?, resolution_remarks = ?, resolved_at = ?, updated_at = ? WHERE id = ?",
        (new_status, (remarks or "").strip(), now if new_status == "Resolved" else None, now, finding_id),
    )
    db.commit()
    _audit_rev(reviewer_user, "REVIEW_FINDING_UPDATED", row["finding_ref"], f"Status -> {new_status}", "Success", session_token)


def approve_review_decision(reviewer_user, submission_id: int, remarks: str, wallet_address: str = "", signature: str = "", session_token: str = None) -> str:
    rsn = (remarks or "").strip()
    if not rsn:
        raise ReviewerServiceError("Approval remarks are required.", 400)
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or sub["reviewer_id"] != reviewer_user["id"]:
        raise ReviewerServiceError("Unauthorized review approval.", 403)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    ev_rows = [dict(r) for r in db.execute("SELECT * FROM evidence_items WHERE case_db_id = ?", (sub["case_db_id"],)).fetchall()]
    bc_monitor = poll_blockchain_status()
    eligibility = _compute_checklist_and_eligibility(db, reviewer_user["id"], dict(sub), dict(case_row), ev_rows, bc_monitor)
    if not eligibility["can_approve"]:
        raise ReviewerServiceError(eligibility["block_reason"], 409)

    rv = db.execute("SELECT rv.*, ir.report_id FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE rv.id = ?", (sub["report_version_id"],)).fetchone()
    now = utc_now_iso()
    dref = _next_decision_ref(db)
    db.execute("UPDATE review_submissions SET status = 'Approved', reviewer_comments = ?, reviewed_at = ? WHERE id = ?", (rsn, now, submission_id))
    db.execute("UPDATE report_versions SET status = 'Approved', reviewer_comments = ? WHERE id = ?", (rsn, sub["report_version_id"]))
    db.execute("UPDATE investigation_reports SET status = 'Approved' WHERE id = ?", (rv["report_db_id"],))
    db.execute("UPDATE cases SET status = 'Awaiting Final Approval', updated_at = ? WHERE id = ?", (now, case_row["id"]))
    db.execute(
        """
        INSERT INTO review_decisions_log (decision_ref, submission_id, case_db_id, report_version_id, report_digest, reviewer_id, decision, remarks, wallet_address, signature, signed_at, created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (dref, submission_id, case_row["id"], sub["report_version_id"], rv["sha256_digest"], reviewer_user["id"], "Approved", rsn, wallet_address or None, signature or None, now if signature else None, now),
    )
    complete_pending_tasks_for_record("REVIEW_DECISION_PENDING", case_row["case_id"])
    _record_case_history(case_row["id"], case_row["case_id"], "Review Approved", reviewer_user, new_value=f"{rv['report_id']} v{rv['version_label']}", reason=rsn)
    db.commit()

    if case_row["investigator_id"]:
        create_notification(case_row["investigator_id"], f"Review Approved: {case_row['case_id']}", f"Independent Reviewer approved {rv['report_id']} v{rv['version_label']}.", "Review Center", case_row["case_id"])
    notify_active_admins("Case Ready for Final Closure", f"{case_row['case_id']} approved by Reviewer {reviewer_user['full_name']} ({dref}).", "Cases", case_row["case_id"])
    _audit_rev(reviewer_user, "REVIEW_APPROVED", dref, f"{case_row['case_id']} ({rv['report_id']} v{rv['version_label']})", "Success", session_token)
    return dref


def return_review_for_correction(reviewer_user, submission_id: int, required_corrections: str, remarks: str, session_token: str = None) -> str:
    corr = (required_corrections or "").strip()
    rsn = (remarks or "").strip()
    if not corr or not rsn:
        raise ReviewerServiceError("Required corrections and written reviewer remarks are mandatory.", 400)
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or sub["reviewer_id"] != reviewer_user["id"]:
        raise ReviewerServiceError("Unauthorized review decision.", 403)
    if sub["status"] not in ("Pending", "In Review"):
        raise ReviewerServiceError("Review submission already decided.", 409)

    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    rv = db.execute("SELECT rv.*, ir.report_id FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE rv.id = ?", (sub["report_version_id"],)).fetchone()
    now = utc_now_iso()
    dref = _next_decision_ref(db)
    db.execute(
        "UPDATE review_submissions SET status = 'Returned for Correction', reviewer_comments = ?, required_corrections = ?, reviewed_at = ? WHERE id = ?",
        (rsn, corr, now, submission_id),
    )
    db.execute("UPDATE report_versions SET status = 'Returned for Correction', reviewer_comments = ? WHERE id = ?", (rsn, sub["report_version_id"]))
    db.execute("UPDATE investigation_reports SET status = 'Returned for Correction' WHERE id = ?", (rv["report_db_id"],))
    db.execute("UPDATE cases SET status = 'Returned for Correction', updated_at = ? WHERE id = ?", (now, case_row["id"]))
    db.execute(
        """
        INSERT INTO review_decisions_log (decision_ref, submission_id, case_db_id, report_version_id, report_digest, reviewer_id, decision, remarks, created_at)
        VALUES (?,?,?,?,?,?,?,?,?)
        """,
        (dref, submission_id, case_row["id"], sub["report_version_id"], rv["sha256_digest"], reviewer_user["id"], "Returned for Correction", f"{corr} | {rsn}", now),
    )
    complete_pending_tasks_for_record("REVIEW_DECISION_PENDING", case_row["case_id"])
    ret_url = url_for("dashboard.investigator_returned") if has_request_context() else "/investigator/returned"
    if case_row["investigator_id"]:
        create_notification(case_row["investigator_id"], f"Investigation Returned: {case_row['case_id']}", f"Reviewer returned {rv['report_id']} v{rv['version_label']}: {corr[:120]}", "Review Center", case_row["case_id"], ret_url)
        create_pending_task("RETURNED_INVESTIGATION", "investigator", "Returned for Correction", f"Address corrections on {case_row['case_id']}: {corr[:80]}", ret_url, case_row["case_id"], case_row["priority"], assigned_user_id=case_row["investigator_id"], case_id=case_row["case_id"], case_title=case_row["title"])
    notify_active_admins("Investigation Returned by Reviewer", f"{case_row['case_id']} returned for correction ({dref}).", "Cases", case_row["case_id"])
    _record_case_history(case_row["id"], case_row["case_id"], "Investigation Returned for Correction", reviewer_user, new_value=dref, reason=rsn)
    db.commit()
    _audit_rev(reviewer_user, "REVIEW_RETURNED_FOR_CORRECTION", dref, corr[:120], "Success", session_token)
    return dref


def request_reexamination_from_review(reviewer_user, submission_id: int, reason: str, technical_concern: str, priority: str = "High", session_token: str = None) -> str:
    concern = (technical_concern or "").strip()
    if not concern:
        raise ReviewerServiceError("Technical concern details are required for re-examination.", 400)
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or sub["reviewer_id"] != reviewer_user["id"]:
        raise ReviewerServiceError("Unauthorized review submission.", 403)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    rv = db.execute("SELECT rv.*, ir.report_id FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE rv.id = ?", (sub["report_version_id"],)).fetchone()
    now = utc_now_iso()
    dref = _next_decision_ref(db)
    import uuid
    req_ref = f"EXM-{uuid.uuid4().hex[:8].upper()}"

    db.execute(
        "UPDATE review_submissions SET status = 'Re-examination Requested', reviewer_comments = ?, reviewed_at = ? WHERE id = ?",
        (f"{reason}: {concern}", now, submission_id),
    )
    db.execute("UPDATE cases SET status = 'Examination', updated_at = ? WHERE id = ?", (now, case_row["id"]))
    db.execute(
        """
        INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, examination_title, priority, status, created_at)
        VALUES (?,?,?,?,?,?,?,?,?)
        """,
        (req_ref, case_row["id"], reviewer_user["id"], case_row["examiner_id"], f"[Re-examination: {reason}] {concern}", f"Re-examination ({reason})", priority, "Re-examination", now),
    )
    db.execute(
        """
        INSERT INTO review_decisions_log (decision_ref, submission_id, case_db_id, report_version_id, report_digest, reviewer_id, decision, remarks, created_at)
        VALUES (?,?,?,?,?,?,?,?,?)
        """,
        (dref, submission_id, case_row["id"], sub["report_version_id"], rv["sha256_digest"], reviewer_user["id"], "Re-examination Requested", f"{reason}: {concern}", now),
    )
    if case_row["examiner_id"]:
        create_notification(case_row["examiner_id"], f"Re-examination Requested: {case_row['case_id']}", f"Reviewer requested re-examination ({req_ref}): {concern[:120]}", "Review Center", req_ref)
    if case_row["investigator_id"]:
        create_notification(case_row["investigator_id"], f"Re-examination Requested: {case_row['case_id']}", f"Reviewer requested technical re-examination ({req_ref}).", "Review Center", req_ref)
    notify_active_admins("Re-examination Requested", f"Reviewer requested re-examination {req_ref} on {case_row['case_id']}.", "Cases", case_row["case_id"])
    _record_case_history(case_row["id"], case_row["case_id"], "Re-examination Requested", reviewer_user, new_value=req_ref, reason=concern)
    db.commit()
    _audit_rev(reviewer_user, "REEXAMINATION_REQUESTED", req_ref, concern[:120], "Success", session_token)
    return req_ref
