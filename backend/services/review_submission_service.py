"""Submit Investigation for Review & Returned Investigations Workflow Service."""

from flask import has_request_context, url_for
from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.case_service import _record_case_history
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.readiness_service import compute_case_readiness
from backend.services.task_service import complete_pending_tasks_for_record, create_pending_task


class SubmissionError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def submit_for_review(investigator_user, case_row, report_version_id: int, session_token: str = None) -> None:
    if case_row["investigator_id"] != investigator_user["id"]:
        raise SubmissionError("Only the assigned Investigator can submit this case for review.", 403)
    if not case_row["reviewer_id"]:
        raise SubmissionError("Cannot submit: no independent Reviewer is assigned to this case.", 409)
    if case_row["reviewer_id"] == investigator_user["id"]:
        raise SubmissionError("Investigators cannot approve or review their own investigation.", 403)

    readiness = compute_case_readiness(case_row)
    if not readiness["is_ready_for_review"]:
        missing_titles = [r["title"] for r in readiness["remaining"]]
        raise SubmissionError(f"Submission blocked; incomplete requirements: {', '.join(missing_titles)}.", 409)

    db = get_db()
    rv = db.execute(
        "SELECT rv.*, ir.case_db_id, ir.report_id FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE rv.id = ?",
        (report_version_id,),
    ).fetchone()
    if not rv or rv["case_db_id"] != case_row["id"]:
        raise SubmissionError("Selected report version does not belong to this case.", 404)

    now_iso = utc_now_iso()
    new_rv_status = "Resubmitted" if rv["previous_version_id"] else "Submitted"
    db.execute("UPDATE report_versions SET status = ? WHERE id = ?", (new_rv_status, report_version_id))
    db.execute("UPDATE investigation_reports SET status = ? WHERE id = ?", (new_rv_status, rv["report_db_id"]))
    db.execute("UPDATE cases SET status = 'Under Review', updated_at = ? WHERE id = ?", (now_iso, case_row["id"]))
    db.execute("UPDATE investigation_findings SET status = 'Submitted' WHERE case_db_id = ?", (case_row["id"],))
    db.execute(
        "INSERT INTO review_submissions (case_db_id, report_version_id, submitted_by, reviewer_id, status, submitted_at) VALUES (?, ?, ?, ?, 'Pending', ?)",
        (case_row["id"], report_version_id, investigator_user["id"], case_row["reviewer_id"], now_iso),
    )

    complete_pending_tasks_for_record("RETURNED_INVESTIGATION", case_row["case_id"])
    rev_url = url_for("dashboard.reviewer_assigned") if has_request_context() else "/reviewer/assigned"
    create_notification(case_row["reviewer_id"], f"Investigation Submitted: {case_row['case_id']}", f"{investigator_user['full_name']} submitted {rv['report_id']} v{rv['version_label']} for independent review.", "Review Center", case_row["case_id"], rev_url)
    create_pending_task("REVIEW_DECISION_PENDING", "reviewer", "Under Review", f"Review submitted report {rv['report_id']} v{rv['version_label']} ({case_row['case_id']})", rev_url, case_row["case_id"], case_row["priority"], assigned_user_id=case_row["reviewer_id"], case_id=case_row["case_id"], case_title=case_row["title"])
    notify_active_admins("Investigation Submitted for Review", f"{case_row['case_id']} submitted by {investigator_user['full_name']}.", "Cases", case_row["case_id"])
    _record_case_history(case_row["id"], case_row["case_id"], "Investigation Submitted", investigator_user, new_value=f"{rv['report_id']} v{rv['version_label']}")
    record_audit_event(investigator_user["id"], investigator_user["full_name"], "Investigator", "Review", "Investigation submitted", "Submit for Review", case_row["case_id"], new_value=rv["report_id"], result="Success", session_token=session_token)
    db.commit()


def process_review_decision(reviewer_user, submission_id: int, decision: str, comments: str, required_corrections: str = "", session_token: str = None) -> None:
    if decision not in ("Approved", "Returned for Correction"):
        raise SubmissionError("Invalid review decision.")
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or sub["reviewer_id"] != reviewer_user["id"]:
        raise SubmissionError("Unauthorized review decision.", 403)
    if sub["status"] != "Pending":
        raise SubmissionError("Review submission already decided.", 409)

    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    rv = db.execute("SELECT rv.*, ir.report_id FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE rv.id = ?", (sub["report_version_id"],)).fetchone()
    now_iso = utc_now_iso()

    db.execute(
        "UPDATE review_submissions SET status = ?, reviewer_comments = ?, required_corrections = ?, reviewed_at = ? WHERE id = ?",
        (decision, comments.strip(), required_corrections.strip(), now_iso, submission_id),
    )
    db.execute("UPDATE report_versions SET status = ?, reviewer_comments = ? WHERE id = ?", (decision, comments.strip(), sub["report_version_id"]))
    db.execute("UPDATE investigation_reports SET status = ? WHERE id = ?", (decision, rv["report_db_id"]))

    complete_pending_tasks_for_record("REVIEW_DECISION_PENDING", case_row["case_id"])

    if decision == "Approved":
        db.execute("UPDATE cases SET status = 'Awaiting Final Approval', updated_at = ? WHERE id = ?", (now_iso, case_row["id"]))
        _record_case_history(case_row["id"], case_row["case_id"], "Review Approved", reviewer_user, new_value=f"{rv['report_id']} v{rv['version_label']}", reason=comments.strip())
        create_notification(case_row["investigator_id"], f"Review Approved: {case_row['case_id']}", f"Reviewer approved {rv['report_id']} v{rv['version_label']}.", "Review Center", case_row["case_id"])
        notify_active_admins("Case Ready for Final Closure", f"{case_row['case_id']} review approved by {reviewer_user['full_name']}.", "Cases", case_row["case_id"])
    else:
        db.execute("UPDATE cases SET status = 'Returned for Correction', updated_at = ? WHERE id = ?", (now_iso, case_row["id"]))
        _record_case_history(case_row["id"], case_row["case_id"], "Investigation Returned", reviewer_user, new_value=f"{rv['report_id']} v{rv['version_label']}", reason=comments.strip())
        ret_url = url_for("dashboard.investigator_returned") if has_request_context() else "/investigator/returned"
        create_notification(case_row["investigator_id"], f"Investigation Returned: {case_row['case_id']}", f"Reviewer returned {rv['report_id']} v{rv['version_label']}: {comments.strip()}", "Review Center", case_row["case_id"], ret_url)
        create_pending_task("RETURNED_INVESTIGATION", "investigator", "Returned for Correction", f"Address reviewer feedback for {case_row['case_id']}", ret_url, case_row["case_id"], "High", assigned_user_id=case_row["investigator_id"], case_id=case_row["case_id"], case_title=case_row["title"])

    record_audit_event(reviewer_user["id"], reviewer_user["full_name"], "Reviewer", "Review", f"Review {decision.lower()}", "Review Center", case_row["case_id"], reason=comments.strip(), result="Success", session_token=session_token)
    db.commit()
