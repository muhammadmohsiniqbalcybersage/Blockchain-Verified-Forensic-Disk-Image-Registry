"""Examination Requests, Investigation Notes & Deadline Extension Service."""

import uuid
from flask import has_request_context, url_for
from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.case_service import _record_case_history
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import create_pending_task


def add_investigation_note(user, case_db_id: int, title: str, content: str, session_token: str = None) -> str:
    db = get_db()
    note_ref = f"NOTE-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        "INSERT INTO investigation_notes (note_ref, case_db_id, author_id, title, content, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (note_ref, case_db_id, user["id"], title.strip(), content.strip(), utc_now_iso()),
    )
    record_audit_event(user["id"], user["full_name"], user["assigned_role"] or user["requested_role"], "Investigation", "Investigation note added", "Investigation Notes", note_ref, result="Success", session_token=session_token)
    db.commit()
    return note_ref


def create_examination_request(investigator_user, case_row, scope: str, priority: str = "Medium", session_token: str = None) -> str:
    db = get_db()
    req_ref = f"EXM-{uuid.uuid4().hex[:8].upper()}"
    now_iso = utc_now_iso()
    db.execute(
        "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'Pending', ?)",
        (req_ref, case_row["id"], investigator_user["id"], case_row["examiner_id"], scope.strip(), priority, now_iso),
    )
    _record_case_history(case_row["id"], case_row["case_id"], "Examination Requested", investigator_user, new_value=req_ref, reason=scope.strip())
    if case_row["examiner_id"]:
        dest = url_for("dashboard.examiner_examinations") if has_request_context() else "/examiner/examinations"
        create_notification(case_row["examiner_id"], f"New Examination Request: {case_row['case_id']}", f"{investigator_user['full_name']} requested forensic examination ({req_ref}).", "Examinations", req_ref, dest)
        create_pending_task("EXAMINATION_REQUEST_RECEIVED", "examiner", "Examination Requested", f"Accept examination request {req_ref} ({case_row['case_id']})", dest, req_ref, priority, assigned_user_id=case_row["examiner_id"], case_id=case_row["case_id"], case_title=case_row["title"])
    record_audit_event(investigator_user["id"], investigator_user["full_name"], "Investigator", "Examinations", "Examination requested", "Examination Requests", req_ref, result="Success", session_token=session_token)
    db.commit()
    return req_ref


def request_deadline_extension(investigator_user, case_row, requested_deadline: str, justification: str, session_token: str = None) -> None:
    db = get_db()
    db.execute(
        "INSERT INTO deadline_extension_requests (case_db_id, requested_by, requested_deadline, justification, status, created_at) VALUES (?, ?, ?, ?, 'Pending', ?)",
        (case_row["id"], investigator_user["id"], requested_deadline.strip(), justification.strip(), utc_now_iso()),
    )
    notify_active_admins("Deadline Extension Requested", f"{investigator_user['full_name']} requested deadline {requested_deadline} for {case_row['case_id']}.", "Cases", case_row["case_id"])
    record_audit_event(investigator_user["id"], investigator_user["full_name"], "Investigator", "Cases", "Deadline extension requested", "Cases", case_row["case_id"], new_value=requested_deadline, reason=justification.strip(), result="Success", session_token=session_token)
    db.commit()
