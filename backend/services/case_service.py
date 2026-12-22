"""Complete Case Management Service: Sequence IDs, 4-Step Wizard, Drafts, Assignments, Priority, Deadlines, Closure & Archiving."""

import csv
import io
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

PKT_TZ = timezone(timedelta(hours=5))

from flask import has_request_context, url_for

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.case_workflow_service import (
    PRIORITY_LEVELS,
    compute_next_action,
    format_karachi_time,
)
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import complete_pending_tasks_for_record, create_pending_task


class CaseServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def parse_and_validate_incident_datetime(raw_val: Optional[str]) -> str:
    """Parse UTC ISO or Asia/Karachi local datetime, reject invalid/future timestamps, and return UTC ISO-8601."""
    val = (raw_val or "").strip()
    if not val:
        return ""

    dt_utc: Optional[datetime] = None
    # 1. Try ISO-8601 (with or without Z / offset)
    try:
        iso_candidate = val[:-1] + "+00:00" if val.endswith("Z") else val
        parsed = datetime.fromisoformat(iso_candidate)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=PKT_TZ)
        dt_utc = parsed.astimezone(timezone.utc)
    except ValueError:
        dt_utc = None

    # 2. Try Asia/Karachi display formats ("21 Dec 2026, 02:30 PM" or "2026-12-21 14:30")
    if dt_utc is None:
        for fmt in ("%d %b %Y, %I:%M %p", "%Y-%m-%d %H:%M", "%Y-%m-%d %I:%M %p"):
            try:
                parsed_local = datetime.strptime(val, fmt).replace(tzinfo=PKT_TZ)
                dt_utc = parsed_local.astimezone(timezone.utc)
                break
            except ValueError:
                continue

    if dt_utc is None:
        raise CaseServiceError("Invalid Incident Date / Time format.")

    if dt_utc > datetime.now(timezone.utc) + timedelta(seconds=60):
        raise CaseServiceError("Incident Date / Time cannot be in the future.")

    return dt_utc.replace(second=0, microsecond=0).isoformat()


def format_incident_datetime_display(utc_iso: Optional[str]) -> str:
    """Format stored UTC ISO incident timestamp as '21 Dec 2026, 02:30 PM' in Asia/Karachi."""
    val = (utc_iso or "").strip()
    if not val:
        return "—"
    try:
        iso_candidate = val[:-1] + "+00:00" if val.endswith("Z") else val
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        local_dt = dt.astimezone(PKT_TZ)
        return local_dt.strftime("%d %b %Y, %I:%M %p")
    except Exception:
        return val


def _record_case_history(
    case_db_id: int,
    case_id_str: str,
    event_type: str,
    actor_user,
    previous_value: Optional[str] = None,
    new_value: Optional[str] = None,
    reason: Optional[str] = None,
    related_ref: Optional[str] = None,
    result: str = "Success",
) -> str:
    db = get_db()
    ev_id = f"CHST-{uuid.uuid4().hex[:8].upper()}"
    role_str = actor_user["assigned_role"] or actor_user["requested_role"]
    cur = db.execute(
        """
        INSERT INTO case_history (
            event_id, case_db_id, case_id_str, event_type, actor_id,
            actor_name, actor_role, previous_value, new_value, reason,
            related_ref, result, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ev_id, case_db_id, case_id_str, event_type, actor_user["id"],
            actor_user["full_name"], role_str, previous_value, new_value,
            reason, related_ref, result, utc_now_iso(),
        ),
    )
    from backend.services.activity_timeline_service import record_lifecycle_event
    cat = (
        "CASE_RESPONSIBILITY"
        if any(k in (event_type or "").lower() for k in ("assign", "accept", "reject", "forward", "submit", "approv", "reopen", "close", "created", "exam"))
        else "FORENSIC_ACTIVITY"
    )
    record_lifecycle_event(
        case_db_id=case_db_id,
        case_id_str=case_id_str,
        category=cat,
        event_type=event_type,
        title=event_type,
        description=reason or f"{previous_value or '—'} -> {new_value or '—'}",
        stage_name=new_value or "",
        actor_user=actor_user,
        reference_id=related_ref or ev_id,
        blockchain_status="Blockchain Not Required",
        source_table="case_history",
        source_record_id=str(cur.lastrowid),
        commit=False,
    )
    return ev_id


def _generate_next_case_id(db) -> str:
    """Generate concurrency-safe CASE-YYYY-00001 identifier using case_sequences."""
    year = datetime.now(timezone.utc).year
    db.execute("INSERT OR IGNORE INTO case_sequences (seq_year, last_seq) VALUES (?, 0)", (year,))
    db.execute("UPDATE case_sequences SET last_seq = last_seq + 1 WHERE seq_year = ?", (year,))
    seq = db.execute("SELECT last_seq FROM case_sequences WHERE seq_year = ?", (year,)).fetchone()["last_seq"]
    return f"CASE-{year}-{seq:05d}"


def get_case_directory_counts() -> Dict[str, int]:
    db = get_db()
    row = db.execute(
        """
        SELECT
            SUM(CASE WHEN status != 'Archived' THEN 1 ELSE 0 END) AS total_cases,
            SUM(CASE WHEN status != 'Archived' AND (investigator_id IS NULL OR examiner_id IS NULL OR reviewer_id IS NULL) THEN 1 ELSE 0 END) AS awaiting_team,
            SUM(CASE WHEN status IN ('Submitted for Review', 'Under Review') THEN 1 ELSE 0 END) AS under_review,
            SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END) AS closed_cases,
            SUM(CASE WHEN status = 'Archived' THEN 1 ELSE 0 END) AS archived_cases,
            SUM(CASE WHEN status != 'Archived' AND priority = 'Critical' THEN 1 ELSE 0 END) AS critical_cases
        FROM cases
        """
    ).fetchone()
    return {
        "total_cases": row["total_cases"] or 0,
        "awaiting_team": row["awaiting_team"] or 0,
        "under_review": row["under_review"] or 0,
        "closed_cases": row["closed_cases"] or 0,
        "archived_cases": row["archived_cases"] or 0,
        "critical_cases": row["critical_cases"] or 0,
    }


def list_cases_paginated(
    user,
    search: str = "",
    stage_filter: str = "",
    priority_filter: str = "",
    department_filter: str = "",
    unassigned_only: bool = False,
    overdue_only: bool = False,
    archived_only: bool = False,
    sort_by: str = "updated_desc",
    page: int = 1,
    per_page: int = 10,
) -> Tuple[List[Dict[str, Any]], int]:
    db = get_db()
    role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])
    where = []
    params: List[Any] = []

    if archived_only:
        where.append("c.status = 'Archived'")
    else:
        where.append("c.status != 'Archived'")

    # Record-level authorization: non-admins only see assigned cases
    if role_id == "investigator":
        where.append("c.investigator_id = ?")
        params.append(user["id"])
    elif role_id == "examiner":
        where.append("c.examiner_id = ?")
        params.append(user["id"])
    elif role_id == "reviewer":
        where.append("c.reviewer_id = ?")
        params.append(user["id"])

    if search:
        like = f"%{search.strip().lower()}%"
        where.append(
            "(LOWER(c.case_id) LIKE ? OR LOWER(c.title) LIKE ? OR LOWER(COALESCE(c.external_reference, '')) LIKE ? "
            "OR LOWER(COALESCE(c.category, '')) LIKE ? OR LOWER(c.department) LIKE ? "
            "OR LOWER(COALESCE(ui.full_name, '')) LIKE ? OR LOWER(COALESCE(ue.full_name, '')) LIKE ? OR LOWER(COALESCE(ur.full_name, '')) LIKE ?)"
        )
        params.extend([like] * 8)

    if stage_filter:
        if stage_filter == "awaiting_team":
            where.append("(c.investigator_id IS NULL OR c.examiner_id IS NULL OR c.reviewer_id IS NULL)")
        else:
            where.append("c.status = ?")
            params.append(stage_filter)

    if priority_filter:
        where.append("c.priority = ?")
        params.append(priority_filter)

    if department_filter:
        where.append("LOWER(c.department) LIKE ?")
        params.append(f"%{department_filter.strip().lower()}%")

    if unassigned_only:
        where.append("(c.investigator_id IS NULL OR c.examiner_id IS NULL OR c.reviewer_id IS NULL)")

    if overdue_only:
        where.append("c.deadline IS NOT NULL AND c.deadline < ? AND c.status NOT IN ('Closed', 'Archived')")
        params.append(utc_now_iso()[:10])

    where_sql = " AND ".join(where) if where else "1=1"
    order_map = {
        "updated_desc": "c.updated_at DESC, c.id DESC",
        "newest": "c.id DESC",
        "oldest": "c.id ASC",
        "priority": "CASE c.priority WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, c.id DESC",
        "deadline": "CASE WHEN c.deadline IS NULL THEN 1 ELSE 0 END, c.deadline ASC",
        "case_id": "c.case_id ASC",
    }
    order_sql = order_map.get(sort_by, "c.updated_at DESC, c.id DESC")

    base_from = """
        FROM cases c
        LEFT JOIN users ui ON c.investigator_id = ui.id
        LEFT JOIN users ue ON c.examiner_id = ue.id
        LEFT JOIN users ur ON c.reviewer_id = ur.id
    """
    total = db.execute(f"SELECT COUNT(*) AS cnt {base_from} WHERE {where_sql}", params).fetchone()["cnt"]
    offset = max(0, (page - 1) * per_page)
    rows = db.execute(
        f"""
        SELECT c.*, ui.full_name AS investigator_name, ue.full_name AS examiner_name, ur.full_name AS reviewer_name
        {base_from}
        WHERE {where_sql}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        params + [per_page, offset],
    ).fetchall()

    enriched = []
    for r in rows:
        d = dict(r)
        d["next_info"] = compute_next_action(r)
        enriched.append(d)
    return enriched, total


def save_case_draft(admin_user, step: int, step_data: Dict[str, Any], draft_ref: Optional[str] = None) -> str:
    db = get_db()
    now_iso = utc_now_iso()
    cleaned_step = dict(step_data or {})
    if cleaned_step.get("incident_datetime"):
        cleaned_step["incident_datetime"] = parse_and_validate_incident_datetime(cleaned_step["incident_datetime"])
    if draft_ref:
        existing = db.execute("SELECT id FROM case_drafts WHERE draft_ref = ? AND created_by = ?", (draft_ref, admin_user["id"])).fetchone()
        if existing:
            db.execute(
                "UPDATE case_drafts SET current_step = ?, step_data_json = ?, updated_at = ? WHERE id = ?",
                (step, json.dumps(cleaned_step), now_iso, existing["id"]),
            )
            db.commit()
            return draft_ref

    new_ref = f"DRF-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        "INSERT INTO case_drafts (draft_ref, created_by, current_step, step_data_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        (new_ref, admin_user["id"], step, json.dumps(cleaned_step), now_iso, now_iso),
    )
    db.commit()
    return new_ref


def create_full_case(admin_user, data: Dict[str, Any], draft_ref: Optional[str] = None, session_token: str = None) -> Dict[str, Any]:
    """Create a complete or partially-assigned forensic case atomically with CASE-YYYY-00001 ID."""
    title = (data.get("title") or "").strip()
    category = (data.get("category") or "").strip()
    if category == "Other" and (data.get("custom_category") or "").strip():
        category = data["custom_category"].strip()
    description = (data.get("description") or "").strip()
    priority = (data.get("priority") or "Medium").strip()
    department = (data.get("department") or "").strip()
    reporting_date = (data.get("reporting_date") or utc_now_iso()[:10]).strip()
    objective = (data.get("investigation_objective") or description).strip()
    incident_dt_utc = parse_and_validate_incident_datetime(data.get("incident_datetime"))

    if len(title) < 3:
        raise CaseServiceError("Case title must be at least 3 characters.")
    if len(description) < 5:
        raise CaseServiceError("Case description must be at least 5 characters.")
    if len(department) < 2:
        raise CaseServiceError("Department is required.")
    if priority not in PRIORITY_LEVELS:
        raise CaseServiceError("Priority must be Critical, High, Medium, or Low.")

    def _int_or_none(v):
        try:
            iv = int(v)
            return iv if iv > 0 else None
        except (TypeError, ValueError):
            return None

    inv_id = _int_or_none(data.get("investigator_id"))
    exa_id = _int_or_none(data.get("examiner_id"))
    rev_id = _int_or_none(data.get("reviewer_id"))

    if inv_id and rev_id and inv_id == rev_id:
        raise CaseServiceError("Self-review prohibited: Investigator and Reviewer must be different users.")
    if exa_id and rev_id and exa_id == rev_id:
        raise CaseServiceError("Self-review prohibited: Examiner and Reviewer must be different users.")

    db = get_db()
    now_iso = utc_now_iso()

    try:
        db.execute("BEGIN IMMEDIATE")
        for uid, expected in [(inv_id, "investigator"), (exa_id, "examiner"), (rev_id, "reviewer")]:
            if uid is not None:
                u = db.execute("SELECT * FROM users WHERE id = ? AND account_status = 'Active'", (uid,)).fetchone()
                if not u:
                    raise CaseServiceError(f"Selected {expected} is not an active eligible user.", 400)
                if resolve_role_id(u["assigned_role"] or u["requested_role"]) != expected:
                    raise CaseServiceError(f"User {u['full_name']} does not hold the {expected} role.", 400)

        case_id_str = _generate_next_case_id(db)
        initial_status = "Awaiting Acceptance" if inv_id else "Unassigned"

        cur = db.execute(
            """
            INSERT INTO cases (
                case_id, title, category, description, priority, department,
                external_reference, reporting_date, reporting_officer,
                investigation_objective, investigation_location, confidentiality,
                additional_notes, incident_datetime, incident_location, incident_summary,
                suspected_device_type, expected_evidence_format, expected_evidence_qty,
                acquisition_status, evidence_source, authorization_ref,
                examination_requirements, deadline, status, investigator_id,
                examiner_id, reviewer_id, version_number, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (
                case_id_str, title, category or "Other", description, priority, department,
                (data.get("external_reference") or "").strip(),
                reporting_date,
                (data.get("reporting_officer") or "").strip(),
                objective,
                (data.get("investigation_location") or "").strip(),
                (data.get("confidentiality") or "Restricted").strip(),
                (data.get("additional_notes") or "").strip(),
                incident_dt_utc,
                (data.get("incident_location") or "").strip(),
                (data.get("incident_summary") or "").strip(),
                (data.get("suspected_device_type") or "").strip(),
                (data.get("expected_evidence_format") or "Not Yet Acquired").strip(),
                int(data.get("expected_evidence_qty") or 1),
                (data.get("acquisition_status") or "Not Yet Acquired").strip(),
                (data.get("evidence_source") or "").strip(),
                (data.get("authorization_ref") or "").strip(),
                (data.get("examination_requirements") or "").strip(),
                (data.get("deadline") or "").strip() or None,
                initial_status, inv_id, exa_id, rev_id, admin_user["id"], now_iso, now_iso,
            ),
        )
        case_db_id = cur.lastrowid

        snapshot = {"case_id": case_id_str, "title": title, "category": category, "priority": priority, "department": department, "status": initial_status, "version_number": 1}
        db.execute(
            "INSERT INTO record_versions (record_type, record_id, version_number, previous_version_id, metadata_snapshot, requires_reanchor, created_by, created_at) VALUES ('case', ?, 1, NULL, ?, 0, ?, ?)",
            (case_db_id, json.dumps(snapshot), admin_user["id"], now_iso),
        )

        _record_case_history(case_db_id, case_id_str, "Case Created", admin_user, new_value=title)

        case_url = url_for("dashboard.case_details", case_id=case_id_str) if has_request_context() else f"/cases/{case_id_str}"
        for uid, role_name, msg in [
            (inv_id, "Investigator", f"New investigation case {case_id_str} assigned to you."),
            (exa_id, "Forensic Examiner", f"You have been assigned to forensic case {case_id_str}."),
            (rev_id, "Reviewer", f"You have been assigned as Reviewer for case {case_id_str}."),
        ]:
            if uid:
                db.execute(
                    "INSERT INTO case_assignments (case_db_id, user_id, assigned_role, assigned_by, assigned_at, status, assignment_reason) VALUES (?, ?, ?, ?, ?, 'Active', 'Initial case assignment')",
                    (case_db_id, uid, role_name, admin_user["id"], now_iso),
                )
                create_notification(uid, f"Case Assigned: {case_id_str}", msg, "Cases", case_id_str, case_url)

        if inv_id and exa_id and rev_id:
            _record_case_history(case_db_id, case_id_str, "Team Assigned", admin_user, new_value=f"Inv:{inv_id}, Exm:{exa_id}, Rev:{rev_id}")
        else:
            assign_url = url_for("dashboard.admin_team_assignment") if has_request_context() else "/admin/team-assignment"
            create_pending_task("TEAM_ASSIGNMENT_REQUIRED", "admin", initial_status, f"Assign investigation team for {case_id_str}: {title}", assign_url, case_id_str, priority, case_id=case_id_str, case_title=title)

        if inv_id:
            create_pending_task("ACCEPT_ASSIGNED_CASE", "investigator", "Awaiting Acceptance", f"Accept investigation case {case_id_str}: {title}", case_url, case_id_str, priority, assigned_user_id=inv_id, case_id=case_id_str, case_title=title)

        if draft_ref:
            db.execute("DELETE FROM case_drafts WHERE draft_ref = ?", (draft_ref,))

        record_audit_event(admin_user["id"], admin_user["full_name"], admin_user["assigned_role"] or admin_user["requested_role"], "Cases", "Case created", "Cases", case_id_str, new_value=title, result="Success", session_token=session_token)
        db.commit()
    except CaseServiceError:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        raise CaseServiceError(f"Failed to create case: {exc}", 500)

    return {"id": case_db_id, "case_id": case_id_str, "title": title, "status": initial_status}


def create_case(admin_user, title: str, description: str, department: str, session_token: str = None) -> Dict[str, Any]:
    """Backwards-compatible Phase 04 helper delegating to create_full_case."""
    return create_full_case(admin_user, {"title": title, "description": description, "department": department}, session_token=session_token)


def assign_case_team(
    admin_user,
    case_db_id: int,
    investigator_id: int,
    examiner_id: int,
    reviewer_id: int,
    reason: str = "Team assignment",
    session_token: str = None,
) -> Dict[str, Any]:
    """Assign or reassign Investigator, Examiner, and Reviewer with full history & task sync."""
    if investigator_id == reviewer_id or examiner_id == reviewer_id:
        raise CaseServiceError("Reviewer must be independent from Investigator and Examiner.")

    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise CaseServiceError("Case not found.", 404)
    if case_row["status"] in ("Closed", "Archived"):
        raise CaseServiceError("Cannot modify team on a closed or archived case.", 409)

    for uid, expected in [(investigator_id, "investigator"), (examiner_id, "examiner"), (reviewer_id, "reviewer")]:
        u = db.execute("SELECT * FROM users WHERE id = ? AND account_status = 'Active'", (uid,)).fetchone()
        if not u:
            raise CaseServiceError(f"Selected {expected} is not an active user.")
        if resolve_role_id(u["assigned_role"] or u["requested_role"]) != expected:
            raise CaseServiceError(f"User {u['full_name']} does not hold the {expected} role.")

    now_iso = utc_now_iso()
    case_url = url_for("dashboard.case_details", case_id=case_row["case_id"]) if has_request_context() else f"/cases/{case_row['case_id']}"

    old_map = {"Investigator": case_row["investigator_id"], "Forensic Examiner": case_row["examiner_id"], "Reviewer": case_row["reviewer_id"]}
    new_map = {"Investigator": investigator_id, "Forensic Examiner": examiner_id, "Reviewer": reviewer_id}

    for role_label, new_uid in new_map.items():
        old_uid = old_map[role_label]
        if old_uid != new_uid:
            if old_uid:
                db.execute("UPDATE case_assignments SET status = 'Reassigned', ended_at = ? WHERE case_db_id = ? AND assigned_role = ? AND status = 'Active'", (now_iso, case_db_id, role_label))
                create_notification(old_uid, f"Reassigned from {case_row['case_id']}", f"You have been reassigned from {role_label} on {case_row['case_id']}. Reason: {reason}", "Cases", case_row["case_id"], case_url)
                ev_name = f"{'Examiner' if 'Examiner' in role_label else role_label} Reassigned"
                _record_case_history(case_db_id, case_row["case_id"], ev_name, admin_user, previous_value=str(old_uid), new_value=str(new_uid), reason=reason)
            db.execute("INSERT INTO case_assignments (case_db_id, user_id, assigned_role, assigned_by, assigned_at, status, assignment_reason) VALUES (?, ?, ?, ?, ?, 'Active', ?)", (case_db_id, new_uid, role_label, admin_user["id"], now_iso, reason))
            create_notification(new_uid, f"Assigned to {case_row['case_id']}", f"You have been assigned as {role_label} on '{case_row['title']}'.", "Cases", case_row["case_id"], case_url)

    new_status = "Awaiting Acceptance" if case_row["status"] in ("Created", "Unassigned") else case_row["status"]
    db.execute(
        "UPDATE cases SET investigator_id = ?, examiner_id = ?, reviewer_id = ?, status = ?, updated_at = ? WHERE id = ?",
        (investigator_id, examiner_id, reviewer_id, new_status, now_iso, case_db_id),
    )
    complete_pending_tasks_for_record("TEAM_ASSIGNMENT_REQUIRED", case_row["case_id"])
    if new_status == "Awaiting Acceptance":
        create_pending_task("ACCEPT_ASSIGNED_CASE", "investigator", "Awaiting Acceptance", f"Accept investigation case {case_row['case_id']}: {case_row['title']}", case_url, case_row["case_id"], case_row["priority"], assigned_user_id=investigator_id, case_id=case_row["case_id"], case_title=case_row["title"])

    _record_case_history(case_db_id, case_row["case_id"], "Team Assigned", admin_user, new_value=f"Inv:{investigator_id}, Exm:{examiner_id}, Rev:{reviewer_id}", reason=reason)
    record_audit_event(admin_user["id"], admin_user["full_name"], admin_user["assigned_role"] or admin_user["requested_role"], "Cases", "Team assignment changed", "Cases", case_row["case_id"], new_value=f"Inv:{investigator_id}, Exm:{examiner_id}, Rev:{reviewer_id}", reason=reason, result="Success", session_token=session_token)
    db.commit()
    return {"case_id": case_row["case_id"], "status": new_status}


def accept_investigation(investigator_user, case_db_id: int, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise CaseServiceError("Case not found.", 404)
    if case_row["investigator_id"] != investigator_user["id"]:
        raise CaseServiceError("Only the assigned Investigator can accept this case.", 403)
    if case_row["status"] not in ("Team Assigned", "Awaiting Acceptance"):
        raise CaseServiceError("Case is not awaiting acceptance.", 409)

    now_iso = utc_now_iso()
    db.execute("UPDATE cases SET status = 'Investigation Active', accepted_at = ?, updated_at = ? WHERE id = ?", (now_iso, now_iso, case_db_id))
    db.execute("UPDATE case_assignments SET accepted_at = ? WHERE case_db_id = ? AND user_id = ? AND status = 'Active'", (now_iso, case_db_id, investigator_user["id"]))
    complete_pending_tasks_for_record("ACCEPT_ASSIGNED_CASE", case_row["case_id"])

    case_url = url_for("dashboard.case_details", case_id=case_row["case_id"]) if has_request_context() else f"/cases/{case_row['case_id']}"
    notify_active_admins("Investigation Accepted", f"Investigation {case_row['case_id']} accepted by {investigator_user['full_name']}.", "Cases", case_row["case_id"], case_url)
    _record_case_history(case_db_id, case_row["case_id"], "Case Accepted", investigator_user, previous_value=case_row["status"], new_value="Investigation Active")
    record_audit_event(investigator_user["id"], investigator_user["full_name"], "Investigator", "Cases", "Case accepted", "Cases", case_row["case_id"], result="Success", session_token=session_token)
    db.commit()
    return {"case_id": case_row["case_id"], "status": "Investigation Active"}


def change_case_priority(admin_user, case_db_id: int, new_priority: str, reason: str, remarks: str = "", session_token: str = None) -> None:
    if new_priority not in PRIORITY_LEVELS:
        raise CaseServiceError("Invalid priority level.")
    reason_c = (reason or "").strip()
    if not reason_c:
        raise CaseServiceError("A documented reason is required for priority changes.")

    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise CaseServiceError("Case not found.", 404)
    if case_row["status"] in ("Closed", "Archived"):
        raise CaseServiceError("Cannot change priority on a closed or archived case.", 409)

    old_p = case_row["priority"]
    now_iso = utc_now_iso()
    db.execute("UPDATE cases SET priority = ?, updated_at = ? WHERE id = ?", (new_priority, now_iso, case_db_id))
    db.execute("INSERT INTO case_priority_history (case_db_id, previous_priority, new_priority, changed_by, reason, remarks, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (case_db_id, old_p, new_priority, admin_user["id"], reason_c, (remarks or "").strip(), now_iso))
    _record_case_history(case_db_id, case_row["case_id"], "Priority Changed", admin_user, previous_value=old_p, new_value=new_priority, reason=reason_c)

    case_url = url_for("dashboard.case_details", case_id=case_row["case_id"]) if has_request_context() else f"/cases/{case_row['case_id']}"
    for uid in (case_row["investigator_id"], case_row["examiner_id"], case_row["reviewer_id"]):
        if uid:
            create_notification(uid, f"Priority Updated: {case_row['case_id']}", f"Case priority changed from {old_p} to {new_priority}.", "Cases", case_row["case_id"], case_url)

    record_audit_event(admin_user["id"], admin_user["full_name"], "Administrator", "Cases", "Priority changed", "Cases", case_row["case_id"], previous_value=old_p, new_value=new_priority, reason=reason_c, result="Success", session_token=session_token)
    db.commit()


def request_priority_change(investigator_user, case_db_id: int, proposed_priority: str, reason: str) -> None:
    if proposed_priority not in PRIORITY_LEVELS or not (reason or "").strip():
        raise CaseServiceError("Valid proposed priority and reason are required.")
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row or case_row["investigator_id"] != investigator_user["id"]:
        raise CaseServiceError("Unauthorized priority change request.", 403)
    db.execute("INSERT INTO priority_change_requests (case_db_id, requested_by, current_priority, proposed_priority, reason, status, created_at) VALUES (?, ?, ?, ?, ?, 'Pending', ?)", (case_db_id, investigator_user["id"], case_row["priority"], proposed_priority, reason.strip(), utc_now_iso()))
    notify_active_admins("Priority Change Requested", f"{investigator_user['full_name']} requested {proposed_priority} priority for {case_row['case_id']}.", "Cases", case_row["case_id"])
    db.commit()


def update_case_deadline(admin_user, case_db_id: int, new_deadline: str, reason: str, session_token: str = None) -> None:
    reason_c = (reason or "").strip()
    if not reason_c:
        raise CaseServiceError("A reason is required when updating investigation deadline.")
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise CaseServiceError("Case not found.", 404)
    old_dl = case_row["deadline"]
    dl_val = (new_deadline or "").strip() or None
    now_iso = utc_now_iso()
    db.execute("UPDATE cases SET deadline = ?, updated_at = ? WHERE id = ?", (dl_val, now_iso, case_db_id))
    db.execute("INSERT INTO case_deadline_history (case_db_id, previous_deadline, new_deadline, changed_by, reason, changed_at) VALUES (?, ?, ?, ?, ?, ?)", (case_db_id, old_dl, dl_val, admin_user["id"], reason_c, now_iso))
    _record_case_history(case_db_id, case_row["case_id"], "Deadline Updated", admin_user, previous_value=old_dl or "None", new_value=dl_val or "Removed", reason=reason_c)
    for uid in (case_row["investigator_id"], case_row["examiner_id"], case_row["reviewer_id"]):
        if uid:
            create_notification(uid, f"Deadline Updated: {case_row['case_id']}", f"Deadline updated to {dl_val or 'None'}.", "Cases", case_row["case_id"])
    record_audit_event(admin_user["id"], admin_user["full_name"], "Administrator", "Cases", "Deadline updated", "Cases", case_row["case_id"], previous_value=old_dl, new_value=dl_val, reason=reason_c, result="Success", session_token=session_token)
    db.commit()


def edit_case_metadata(admin_user, case_db_id: int, expected_version: int, updates: Dict[str, Any], reason: str, session_token: str = None) -> None:
    reason_c = (reason or "").strip()
    if not reason_c:
        raise CaseServiceError("A modification reason is required.")
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise CaseServiceError("Case not found.", 404)
    if case_row["status"] in ("Closed", "Archived"):
        raise CaseServiceError("Closed or archived cases cannot be edited directly.", 409)
    if int(case_row["version_number"]) != int(expected_version):
        raise CaseServiceError("Concurrent edit conflict: case was updated by another user. Please refresh.", 409)

    title = (updates.get("title") or case_row["title"]).strip()
    desc = (updates.get("description") or case_row["description"]).strip()
    dept = (updates.get("department") or case_row["department"]).strip()
    cat = (updates.get("category") or case_row["category"]).strip()
    ext = (updates.get("external_reference") or "").strip()
    conf = (updates.get("confidentiality") or case_row["confidentiality"]).strip()
    inc_dt = (
        parse_and_validate_incident_datetime(updates.get("incident_datetime"))
        if "incident_datetime" in updates
        else case_row["incident_datetime"]
    )
    new_ver = int(case_row["version_number"]) + 1
    now_iso = utc_now_iso()

    db.execute(
        "UPDATE cases SET title = ?, description = ?, department = ?, category = ?, external_reference = ?, confidentiality = ?, incident_datetime = ?, version_number = ?, updated_at = ? WHERE id = ?",
        (title, desc, dept, cat, ext, conf, inc_dt, new_ver, now_iso, case_db_id),
    )
    prev_v = db.execute("SELECT id FROM record_versions WHERE record_type = 'case' AND record_id = ? ORDER BY version_number DESC LIMIT 1", (case_db_id,)).fetchone()
    snap = {"case_id": case_row["case_id"], "title": title, "description": desc, "department": dept, "category": cat, "version_number": new_ver}
    db.execute("INSERT INTO record_versions (record_type, record_id, version_number, previous_version_id, metadata_snapshot, requires_reanchor, created_by, created_at) VALUES ('case', ?, ?, ?, ?, 0, ?, ?)", (case_db_id, new_ver, prev_v["id"] if prev_v else None, json.dumps(snap), admin_user["id"], now_iso))

    _record_case_history(case_db_id, case_row["case_id"], "Case Edited", admin_user, previous_value=case_row["title"], new_value=title, reason=reason_c)
    record_audit_event(admin_user["id"], admin_user["full_name"], "Administrator", "Cases", "Case edited", "Cases", case_row["case_id"], previous_value=case_row["title"], new_value=title, reason=reason_c, result="Success", session_token=session_token)
    db.commit()


def check_case_closure_prerequisites(case_row) -> List[Dict[str, Any]]:
    db = get_db()
    cid = case_row["id"]
    ev_cnt = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE case_db_id = ?", (cid,)).fetchone()["cnt"]
    anch_cnt = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE case_db_id = ? AND blockchain_status = 'Anchored'", (cid,)).fetchone()["cnt"]
    ver_cnt = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE case_db_id = ? AND integrity_status = 'Verified'", (cid,)).fetchone()["cnt"]
    mis_cnt = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE case_db_id = ? AND integrity_status = 'Mismatch'", (cid,)).fetchone()["cnt"]
    pend_cor = db.execute("SELECT COUNT(*) AS cnt FROM correction_requests WHERE record_type = 'case' AND record_id = ? AND status = 'Pending'", (cid,)).fetchone()["cnt"]
    active_holds = db.execute("SELECT COUNT(*) AS cnt FROM evidence_protection_holds WHERE case_db_id = ? AND status = 'Active'", (cid,)).fetchone()["cnt"]
    open_inc = db.execute("SELECT COUNT(*) AS cnt FROM integrity_incidents WHERE case_db_id = ? AND status NOT IN ('Resolved', 'Closed')", (cid,)).fetchone()["cnt"]

    return [
        {"label": "Investigation team assigned", "passed": bool(case_row["investigator_id"] and case_row["examiner_id"] and case_row["reviewer_id"])},
        {"label": "Forensic evidence registered", "passed": ev_cnt > 0},
        {"label": "Blockchain proofs confirmed", "passed": ev_cnt > 0 and anch_cnt == ev_cnt},
        {"label": "Independent review & verification completed", "passed": ev_cnt > 0 and ver_cnt == ev_cnt},
        {"label": "No unresolved integrity mismatches or incidents", "passed": mis_cnt == 0 and open_inc == 0},
        {"label": "No active evidence protection holds", "passed": active_holds == 0},
        {"label": "No pending metadata corrections", "passed": pend_cor == 0},
    ]


def close_case(admin_user, case_db_id: int, remarks: str, session_token: str = None) -> None:
    remarks_c = (remarks or "").strip()
    if not remarks_c:
        raise CaseServiceError("Final closure remarks are required.")
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise CaseServiceError("Case not found.", 404)
    prereqs = check_case_closure_prerequisites(case_row)
    failed = [p["label"] for p in prereqs if not p["passed"]]
    if failed:
        raise CaseServiceError(f"Cannot close case; incomplete prerequisites: {', '.join(failed)}.", 409)

    now_iso = utc_now_iso()
    db.execute("UPDATE cases SET status = 'Closed', closed_by = ?, closed_at = ?, closure_reason = ?, updated_at = ? WHERE id = ?", (admin_user["id"], now_iso, remarks_c, now_iso, case_db_id))
    db.execute("INSERT INTO case_closure_records (case_db_id, action, actor_id, reason, stage_at_action, created_at) VALUES (?, 'Closed', ?, ?, ?, ?)", (case_db_id, admin_user["id"], remarks_c, case_row["status"], now_iso))
    _record_case_history(case_db_id, case_row["case_id"], "Case Closed", admin_user, previous_value=case_row["status"], new_value="Closed", reason=remarks_c)
    record_audit_event(admin_user["id"], admin_user["full_name"], "Administrator", "Cases", "Case closed", "Cases", case_row["case_id"], reason=remarks_c, result="Success", session_token=session_token)
    db.commit()


def reopen_case(admin_user, case_db_id: int, target_stage: str, justification: str, session_token: str = None) -> None:
    just_c = (justification or "").strip()
    if not just_c:
        raise CaseServiceError("A mandatory justification is required to reopen a closed case.")
    if target_stage not in ("Investigation Active", "Examination Pending", "Under Review"):
        target_stage = "Investigation Active"
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row or case_row["status"] != "Closed":
        raise CaseServiceError("Only closed cases can be reopened.", 409)

    now_iso = utc_now_iso()
    db.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (target_stage, now_iso, case_db_id))
    db.execute("INSERT INTO case_closure_records (case_db_id, action, actor_id, reason, stage_at_action, created_at) VALUES (?, 'Reopened', ?, ?, ?, ?)", (case_db_id, admin_user["id"], just_c, target_stage, now_iso))
    _record_case_history(case_db_id, case_row["case_id"], "Case Reopened", admin_user, previous_value="Closed", new_value=target_stage, reason=just_c)
    record_audit_event(admin_user["id"], admin_user["full_name"], "Administrator", "Cases", "Case reopened", "Cases", case_row["case_id"], new_value=target_stage, reason=just_c, result="Success", session_token=session_token)
    db.commit()


def archive_case(admin_user, case_db_id: int, reason: str, session_token: str = None) -> None:
    reason_c = (reason or "").strip()
    if not reason_c:
        raise CaseServiceError("Archive reason is required.")
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise CaseServiceError("Case not found.", 404)
    if case_row["status"] != "Closed":
        raise CaseServiceError("Only closed cases may be archived.", 409)
    now_iso = utc_now_iso()
    db.execute("UPDATE cases SET status = 'Archived', pre_archive_status = 'Closed', archived_at = ?, archived_by = ?, archive_reason = ?, updated_at = ? WHERE id = ?", (now_iso, admin_user["id"], reason_c, now_iso, case_db_id))
    _record_case_history(case_db_id, case_row["case_id"], "Case Archived", admin_user, previous_value="Closed", new_value="Archived", reason=reason_c)
    record_audit_event(admin_user["id"], admin_user["full_name"], "Administrator", "Cases", "Case archived", "Cases", case_row["case_id"], reason=reason_c, result="Success", session_token=session_token)
    db.commit()


def restore_case(admin_user, case_db_id: int, reason: str, session_token: str = None) -> None:
    reason_c = (reason or "").strip() or "Restored to Closed archive view"
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row or case_row["status"] != "Archived":
        raise CaseServiceError("Only archived cases can be restored.", 409)
    now_iso = utc_now_iso()
    restored_status = case_row["pre_archive_status"] or "Closed"
    db.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (restored_status, now_iso, case_db_id))
    _record_case_history(case_db_id, case_row["case_id"], "Case Restored", admin_user, previous_value="Archived", new_value=restored_status, reason=reason_c)
    record_audit_event(admin_user["id"], admin_user["full_name"], "Administrator", "Cases", "Case restored", "Cases", case_row["case_id"], new_value=restored_status, reason=reason_c, result="Success", session_token=session_token)
    db.commit()


def export_cases_csv(cases_rows: List[Dict[str, Any]]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Case ID", "Title", "Category", "Priority", "Stage", "Department", "Investigator", "Examiner", "Reviewer", "Deadline", "Created At"])
    for c in cases_rows:
        writer.writerow([
            c["case_id"], c["title"], c.get("category", ""), c.get("priority", ""),
            c["status"], c["department"], c.get("investigator_name") or "Unassigned",
            c.get("examiner_name") or "Unassigned", c.get("reviewer_name") or "Unassigned",
            c.get("deadline") or "", c["created_at"],
        ])
    return output.getvalue()
