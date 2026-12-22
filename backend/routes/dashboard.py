"""Role-based workspaces, Phase 04 Administrator Dashboard, Corrections, Audit Logs, and RBAC routes."""

import math
import uuid
from pathlib import Path
from flask import Blueprint, Response, current_app, g, jsonify, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash

from backend.models.database import get_db, utc_now_iso
from backend.security.auth_middleware import ALLOWED_PUBLIC_ROLES
from backend.security.decorators import permission_required, role_required
from backend.security.permissions import ROLE_PERMISSIONS
from backend.services.audit_service import export_audit_logs_csv, query_audit_logs, record_audit_event
from backend.services.blockchain_monitor_service import (
    get_active_network_config,
    get_recent_monitor_samples,
    invalidate_monitor_cache,
    poll_blockchain_status,
)
from backend.services.blockchain_service import (
    BlockchainServiceError,
    anchor_evidence_on_ganache,
    compare_dual_network_proofs,
    estimate_eip1559_fees,
    get_block_detail,
    get_blockchain_dashboard_data,
    get_blocks_window,
    get_transaction_detail,
    manage_registrar_role,
    prepare_metamask_tx,
    verify_and_record_submitted_tx,
    verify_evidence_on_blockchain,
)
from backend.services.case_service import (
    CaseServiceError,
    accept_investigation,
    archive_case,
    assign_case_team,
    change_case_priority,
    check_case_closure_prerequisites,
    close_case,
    create_case,
    create_full_case,
    edit_case_metadata,
    export_cases_csv,
    format_incident_datetime_display,
    get_case_directory_counts,
    list_cases_paginated,
    reopen_case,
    request_priority_change,
    restore_case,
    save_case_draft,
    update_case_deadline,
)
from backend.services.case_workflow_service import (
    ACQUISITION_STATUSES,
    CASE_CATEGORIES,
    CONFIDENTIALITY_LEVELS,
    DEVICE_TYPES,
    EXPECTED_EVIDENCE_FORMATS,
    PRIORITY_LEVELS,
    compute_next_action,
    compute_progress_tracker,
    format_karachi_time,
    get_case_details_context,
)
from backend.services.correction_service import CorrectionError, review_correction_request, submit_correction_request
from backend.services.custody_service import (
    CustodyError,
    accept_custody_transfer,
    cancel_custody_transfer,
    create_custody_wallet_challenge,
    detect_custody_anomalies,
    get_custody_workspace_context,
    initiate_custody_transfer,
    raise_custody_dispute,
    reject_custody_transfer,
    resolve_custody_dispute,
    run_pre_transfer_integrity_check,
    sync_custody_outbox,
    verify_custody_event_on_chain,
    verify_custody_wallet_acknowledgement,
)
from backend.services.dashboard_service import (
    get_admin_dashboard_metrics,
    get_dashboard_data,
    search_workspace_records,
)
from backend.services.evidence_registry_service import (
    DEVICE_TYPES as EV_DEVICE_TYPES,
    EvidenceRegistryError,
    cancel_import_job,
    finalize_import_job,
    get_evidence_detail_bundle,
    get_evidence_registry_overview,
    list_eligible_examiner_cases,
    retry_import_job,
    start_import_job,
    write_import_chunk,
)
from backend.services.examination_note_service import add_investigation_note, create_examination_request, request_deadline_extension
from backend.services.examiner_service import (
    CLARIFICATION_REASONS,
    TECH_FINDING_SECTIONS,
    ExaminerServiceError,
    accept_examination_request,
    begin_examination_request,
    cancel_processing_job,
    complete_examination_request,
    get_examination_request_detail,
    get_examiner_laboratory_context,
    get_technical_findings,
    list_examination_requests,
    list_integrity_incidents,
    list_lab_activity,
    list_processing_jobs,
    request_clarification,
    respond_to_clarification,
    return_examination_request,
    save_technical_findings,
    submit_incident_explanation,
)
from backend.services.findings_service import get_findings_for_case, save_findings
from backend.services.hash_engine_service import (
    OPERATION_MODES as HASH_OP_MODES,
    HashEngineError,
    cancel_hash_job,
    compare_evidence_hashes,
    get_hash_engine_overview,
    retry_hash_job,
    start_hash_job,
)
from backend.services.handover_signature_service import (
    HandoverSignatureError,
    create_handover_request,
    create_signing_challenge,
    get_handover_workspace_context,
    reject_handover_request,
    reverify_signature_from_artifacts,
    submit_eip712_signature,
    update_handover_terms,
)
from backend.services.health_service import get_system_health
from backend.services.integrity_verification_service import (
    IntegrityVerificationError,
    cancel_verification_job,
    execute_three_way_verification,
    get_integrity_verification_context,
    record_verification_finding,
    start_verification_job,
)
from backend.services.monitoring_incident_service import (
    MonitoringIncidentError,
    add_incident_finding,
    assign_incident,
    create_or_update_policy,
    get_command_center_context,
    register_or_deduplicate_incident,
    run_full_monitoring_verification,
    run_lightweight_metadata_check,
    start_background_scheduler_once,
    transition_incident_status,
)
from backend.services.navigation_service import build_workspace_context
from backend.services.review_workflow_service import (
    ReviewWorkflowError,
    assign_independent_reviewer,
    compute_submission_readiness,
    create_closure_challenge,
    create_correction_request_v2,
    create_review_decision_challenge,
    declare_review_conflict,
    finalize_admin_case_closure,
    reassess_correction_request,
    reopen_closed_case_v2,
    submit_case_for_review_v2,
    submit_correction_response,
    submit_signed_review_decision,
)
from backend.services.notification_service import (
    create_notification,
    get_user_notifications,
    mark_all_notifications_read,
    mark_notification_read,
)
from backend.services.readiness_service import compute_case_readiness
from backend.services.report_service import generate_pdf_report
from backend.services.review_submission_service import SubmissionError, process_review_decision, submit_for_review
from backend.services.reviewer_service import (
    FINDING_CATEGORIES,
    FINDING_SEVERITIES,
    REEXAM_REASONS,
    ReviewerServiceError,
    approve_review_decision,
    complete_custody_review,
    create_review_finding,
    get_reviewer_dashboard_context,
    list_reviewer_submissions,
    record_independent_verification,
    request_reexamination_from_review,
    resolve_review_finding,
    return_review_for_correction,
    start_review,
)
from backend.services.role_assignment_service import change_user_role, compare_role_permissions
from backend.services.session_history_service import (
    export_login_history_csv,
    list_active_sessions,
    list_login_history,
    mark_login_logout,
)
from backend.services.task_service import complete_pending_tasks_for_record, get_pending_tasks_for_user
from backend.services.user_management_service import (
    UserManagementError,
    archive_user_account,
    create_user_invitation,
    edit_user_profile,
    get_user_directory_counts,
    initiate_password_reset,
    list_users_paginated,
    reactivate_user_account,
    revoke_or_reissue_invitation,
    suspend_user_account,
)
from backend.services.wallet_change_service import (
    create_wallet_replacement_challenge,
    review_wallet_change_request,
    submit_wallet_change_request,
)
from backend.services.dashboard_analytics_service import (
    get_admin_analytics,
    get_examiner_analytics,
    get_investigator_analytics,
    get_reviewer_analytics,
)
from backend.services.demo_wallet_service import (
    DemoWalletError,
    assign_demo_wallet,
    get_ganache_balances_map,
    get_live_ganache_accounts,
    remove_demo_wallet,
)
from backend.services.wallet_service import (
    WalletVerificationError,
    create_admin_wallet_challenge,
    log_wallet_audit,
    shorten_wallet,
    verify_admin_wallet_signature,
)

dashboard_bp = Blueprint("dashboard", __name__)


def _get_admin_badges():
    db = get_db()
    pa = db.execute("SELECT COUNT(*) AS c FROM users WHERE account_status = 'Pending' AND requested_role != 'Administrator'").fetchone()["c"] or 0
    pc = db.execute("SELECT COUNT(*) AS c FROM correction_requests WHERE status = 'Pending'").fetchone()["c"] or 0
    return {"pending_approvals": pa, "pending_corrections": pc}


def _render_workspace(template: str, current_module: str, breadcrumbs=None, **extra):
    user = g.current_user
    tab_token = g.tab_token
    role_str = (user["assigned_role"] or user["requested_role"]).lower()
    badges = _get_admin_badges() if "admin" in role_str else None
    ctx = build_workspace_context(user, tab_token, current_module, breadcrumbs, badges=badges)
    ctx["notif_data"] = get_user_notifications(user["id"])
    ctx["pending_tasks"] = get_pending_tasks_for_user(user)
    ctx.update(extra)
    return render_template(template, **ctx)


def _render_upcoming(title: str, description: str, required_permission: str, action_label: str, group_label: str):
    return _render_workspace(
        "workspace/upcoming_module.html",
        current_module=title,
        breadcrumbs=[group_label, title],
        module_title=title,
        module_description=description,
        required_permission=required_permission,
        disabled_action_label=action_label,
    )


# =========================================================
# FOUR INDEPENDENT ROLE DASHBOARDS
# =========================================================
@dashboard_bp.route("/admin/dashboard")
@role_required(["admin"])
def admin_dashboard():
    """Live Administration Center Dashboard."""
    days = request.args.get("days", 30, type=int)
    if days not in (7, 30, 90):
        days = 30
    metrics = get_admin_dashboard_metrics(days=days)
    bm_status = poll_blockchain_status(force_refresh=False)
    samples = get_recent_monitor_samples(12)
    recent_audit, _ = query_audit_logs(page=1, per_page=6)
    health = get_system_health(bm_status)

    return _render_workspace(
        "admin/dashboard.html",
        "Dashboard",
        breadcrumbs=["Workspace", "Dashboard"],
        admin_metrics=metrics,
        blockchain_status_data=bm_status,
        monitor_samples=samples,
        recent_audit_events=recent_audit,
        system_health=health,
    )


@dashboard_bp.route("/api/admin/blockchain/status")
@permission_required("blockchain.read")
def api_blockchain_status():
    """JSON endpoint for live 15s blockchain monitor polling and manual refresh."""
    force = request.args.get("force") == "1"
    return jsonify(poll_blockchain_status(force_refresh=force)), 200


@dashboard_bp.route("/investigator/dashboard")
@role_required(["investigator"])
def investigator_dashboard():
    db = get_db()
    uid = g.current_user["id"]
    assigned_cases, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    req_case_id = (request.args.get("case_id") or "").strip()
    selected_case = next((c for c in assigned_cases if c["case_id"] == req_case_id), assigned_cases[0] if assigned_cases else None)

    inv_stats = {
        "assigned_cases": len(assigned_cases),
        "awaiting_acceptance": sum(1 for c in assigned_cases if c["status"] in ("Team Assigned", "Awaiting Acceptance")),
        "custody_inbox": db.execute("SELECT COUNT(*) AS c FROM custody_transfers WHERE to_user_id = ? AND status = 'Pending'", (uid,)).fetchone()["c"] or 0,
        "returned_cases": sum(1 for c in assigned_cases if c["status"] == "Returned for Correction"),
    }

    readiness = None
    findings = None
    latest_transfer = None
    latest_report = None
    if selected_case:
        cid = selected_case["id"]
        readiness = compute_case_readiness(selected_case)
        findings = get_findings_for_case(cid)
        latest_transfer = db.execute(
            """
            SELECT ct.*, e.evidence_id, e.filename, uf.full_name AS from_name, ut.full_name AS to_name
            FROM custody_transfers ct
            JOIN evidence_items e ON ct.evidence_db_id = e.id
            JOIN users uf ON ct.from_user_id = uf.id
            JOIN users ut ON ct.to_user_id = ut.id
            WHERE ct.case_db_id = ?
            ORDER BY ct.id DESC LIMIT 1
            """,
            (cid,),
        ).fetchone()
        latest_report = db.execute(
            """
            SELECT rv.id AS version_id, rv.version_label, rv.status, ir.report_id, ir.report_type
            FROM report_versions rv
            JOIN investigation_reports ir ON rv.report_db_id = ir.id
            WHERE ir.case_db_id = ?
            ORDER BY rv.id DESC LIMIT 1
            """,
            (cid,),
        ).fetchone()
        from backend.services.activity_timeline_service import query_unified_timeline, reconstruct_case_timeline
        reconstruct_case_timeline(cid, commit=True)
        case_recent_activities = query_unified_timeline(g.current_user, {"case_id": str(cid), "sort": "desc"})["events"][:4]
    else:
        case_recent_activities = []

    return _render_workspace(
        "investigator/dashboard.html",
        "Dashboard",
        breadcrumbs=["Workspace", "Dashboard"],
        assigned_cases=assigned_cases,
        selected_case=selected_case,
        inv_stats=inv_stats,
        readiness=readiness,
        findings=findings,
        latest_transfer=latest_transfer,
        latest_report=latest_report,
        case_recent_activities=case_recent_activities,
    )


@dashboard_bp.route("/examiner/dashboard")
@role_required(["examiner"])
def examiner_dashboard():
    data = get_dashboard_data(g.current_user, g.tab_token)
    lab = get_examiner_laboratory_context(
        g.current_user,
        request.args.get("case_id", ""),
        request.args.get("evidence_id", ""),
    )
    return _render_workspace(
        "examiner/dashboard.html",
        "Forensic Laboratory",
        breadcrumbs=["Workspace", "Forensic Laboratory"],
        dashboard_data=data,
        lab=lab,
    )


@dashboard_bp.route("/reviewer/dashboard")
@role_required(["reviewer"])
def reviewer_dashboard():
    data = get_dashboard_data(g.current_user, g.tab_token)
    rev = get_reviewer_dashboard_context(
        g.current_user,
        request.args.get("case_id", ""),
        request.args.get("evidence_id", ""),
    )
    return _render_workspace(
        "reviewer/dashboard.html",
        "Independent Review",
        breadcrumbs=["Workspace", "Independent Review"],
        dashboard_data=data,
        rev=rev,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


# =========================================================
# SHARED WORKSPACE ROUTES (PROFILE, NOTIFICATIONS, SEARCH)
# =========================================================
@dashboard_bp.route("/workspace/profile")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def workspace_profile():
    from backend.services.profile_preferences_service import (
        NOTIFICATION_CATEGORIES,
        get_notification_preferences,
        get_user_preferences,
        get_user_sessions_safe,
    )
    db = get_db()
    linked_wallet = db.execute(
        "SELECT * FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (g.current_user["id"],),
    ).fetchone()
    wallet_history = [
        dict(r)
        for r in db.execute(
            "SELECT display_wallet_address AS wallet_address, wallet_status, verified_at FROM user_wallets WHERE user_id = ? ORDER BY id DESC LIMIT 10",
            (g.current_user["id"],),
        ).fetchall()
    ]
    active_sessions = db.execute(
        "SELECT * FROM tab_sessions WHERE user_id = ? AND revoked_at IS NULL ORDER BY id DESC",
        (g.current_user["id"],),
    ).fetchall()
    login_history = [
        dict(r)
        for r in db.execute(
            "SELECT browser_info, device_type, result AS login_result, login_at FROM login_history WHERE user_id = ? ORDER BY id DESC LIMIT 20",
            (g.current_user["id"],),
        ).fetchall()
    ]
    return _render_workspace(
        "workspace/profile.html",
        "My Profile",
        linked_wallet=linked_wallet,
        wallet_history=wallet_history,
        active_sessions=active_sessions,
        safe_sessions=get_user_sessions_safe(g.current_user["id"], g.tab_token),
        user_prefs=get_user_preferences(g.current_user["id"]),
        notif_prefs=get_notification_preferences(g.current_user["id"]),
        notif_categories=NOTIFICATION_CATEGORIES,
        login_history=login_history,
    )


@dashboard_bp.route("/workspace/logout-all", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def logout_all_sessions():
    db = get_db()
    db.execute(
        "UPDATE tab_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        (utc_now_iso(), g.current_user["id"]),
    )
    record_audit_event(
        actor_user_id=g.current_user["id"],
        actor_name=g.current_user["full_name"],
        actor_role=g.current_user["assigned_role"] or g.current_user["requested_role"],
        event_category="Authentication",
        action="Logout all sessions",
        module="Authentication",
        result="Success",
        session_token=g.tab_token,
    )
    db.commit()
    return redirect(url_for("auth.login"))


@dashboard_bp.route("/workspace/notifications")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def workspace_notifications():
    return _render_workspace("workspace/notifications.html", "Notifications")


@dashboard_bp.route("/api/workspace/notifications/read-all", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def mark_all_notifications_read_route():
    mark_all_notifications_read(g.current_user["id"])
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"ok": True}), 200
    return redirect(url_for("dashboard.workspace_notifications", tab=g.tab_token))


@dashboard_bp.route("/api/workspace/notifications/<int:notif_id>/read", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def mark_single_notification_read_route(notif_id: int):
    ok = mark_notification_read(g.current_user, notif_id)
    if not ok:
        return jsonify({"error": "FORBIDDEN", "message": "Notification not found or unauthorized."}), 403
    return jsonify({"ok": True}), 200


@dashboard_bp.route("/api/workspace/search")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_workspace_search():
    q = request.args.get("q", "")
    return jsonify({"results": search_workspace_records(g.current_user, q, g.tab_token)}), 200


# =========================================================
# APPROVAL CENTER
# =========================================================
@dashboard_bp.route("/admin/approvals")
@dashboard_bp.route("/admin/approvals/pending", endpoint="admin_approvals_pending")
@permission_required("users.approve")
def admin_approvals():
    db = get_db()
    search = (request.args.get("q") or "").strip().lower()
    role_filter = (request.args.get("role") or "").strip()
    status_filter = (request.args.get("status") or "").strip()
    if request.endpoint == "dashboard.admin_approvals_pending" and not status_filter:
        status_filter = "Pending"

    counts = db.execute(
        """
        SELECT
            COUNT(*) AS total_requests,
            SUM(CASE WHEN account_status = 'Pending' THEN 1 ELSE 0 END) AS pending_requests,
            SUM(CASE WHEN account_status = 'Active' THEN 1 ELSE 0 END) AS approved_requests,
            SUM(CASE WHEN account_status = 'Rejected' THEN 1 ELSE 0 END) AS rejected_requests
        FROM users
        WHERE requested_role != 'Administrator'
        """
    ).fetchone()

    query = """
        SELECT u.*, uw.display_wallet_address, uw.verified_at AS wallet_verified_at
        FROM users u
        LEFT JOIN user_wallets uw ON u.id = uw.user_id AND uw.wallet_status = 'Active'
        WHERE u.requested_role != 'Administrator'
    """
    params = []
    if search:
        query += " AND (LOWER(u.full_name) LIKE ? OR LOWER(u.email) LIKE ? OR LOWER(u.department) LIKE ? OR LOWER(COALESCE(uw.display_wallet_address, '')) LIKE ?)"
        like = f"%{search}%"
        params.extend([like, like, like, like])
    if role_filter:
        query += " AND (u.requested_role = ? OR u.assigned_role = ?)"
        params.extend([role_filter, role_filter])
    if status_filter:
        query += " AND u.account_status = ?"
        params.append(status_filter)

    query += " ORDER BY CASE WHEN u.account_status = 'Pending' THEN 0 ELSE 1 END, u.id DESC"
    requests_list = db.execute(query, params).fetchall()

    return _render_workspace(
        "dashboards/admin_approvals.html",
        "Registration Approvals",
        breadcrumbs=["Approval Center", "Registration Approvals"],
        counts=counts,
        requests_list=requests_list,
        search=search,
        role_filter=role_filter,
        status_filter=status_filter,
        allowed_roles=ALLOWED_PUBLIC_ROLES,
        shorten_wallet=shorten_wallet,
    )


@dashboard_bp.route("/admin/approvals/<int:target_user_id>")
@permission_required("users.approve")
def admin_review_request(target_user_id: int):
    db = get_db()
    applicant = db.execute(
        """
        SELECT u.*, uw.display_wallet_address, uw.verified_at AS wallet_verified_at, uw.verification_method
        FROM users u
        LEFT JOIN user_wallets uw ON u.id = uw.user_id
        WHERE u.id = ? AND u.requested_role != 'Administrator'
        ORDER BY uw.id DESC LIMIT 1
        """,
        (target_user_id,),
    ).fetchone()
    if not applicant:
        return redirect(url_for("dashboard.admin_approvals", tab=g.tab_token))

    db.execute("UPDATE admin_notifications SET is_read = 1 WHERE related_user_id = ?", (target_user_id,))
    db.commit()

    parts = applicant["full_name"].split()
    initials = "".join(p[0].upper() for p in parts[:2]) if parts else "U"

    return _render_workspace(
        "dashboards/admin_review.html",
        "Review Request",
        breadcrumbs=["Approval Center", "Registration Approvals", applicant["full_name"]],
        applicant=applicant,
        initials=initials,
        allowed_roles=ALLOWED_PUBLIC_ROLES,
        error=request.args.get("error"),
    )


@dashboard_bp.route("/admin/approvals/<int:target_user_id>/approve", methods=["POST"])
@permission_required("users.approve")
def admin_approve_account(target_user_id: int):
    assigned_role = (request.form.get("assigned_role") or "").strip()
    if assigned_role not in ALLOWED_PUBLIC_ROLES:
        return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="Invalid role selected."))

    db = get_db()
    now_iso = utc_now_iso()
    try:
        db.execute("BEGIN IMMEDIATE")
        applicant = db.execute(
            """
            SELECT u.*, uw.display_wallet_address, uw.verified_at AS wallet_verified_at
            FROM users u
            LEFT JOIN user_wallets uw ON u.id = uw.user_id AND uw.wallet_status = 'Active'
            WHERE u.id = ? AND u.requested_role != 'Administrator'
            """,
            (target_user_id,),
        ).fetchone()

        if not applicant:
            db.rollback()
            return redirect(url_for("dashboard.admin_approvals", tab=g.tab_token))
        if applicant["account_status"] != "Pending":
            db.rollback()
            return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="This request has already been processed."))
        if not applicant["wallet_verified_at"]:
            db.rollback()
            return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="Cannot approve: wallet signature is not verified."))

        cur = db.execute(
            """
            UPDATE users
            SET assigned_role = ?, account_status = 'Active', approved_by = ?, approved_at = ?, updated_at = ?
            WHERE id = ? AND account_status = 'Pending'
            """,
            (assigned_role, g.current_user["id"], now_iso, now_iso, target_user_id),
        )
        if cur.rowcount != 1:
            db.rollback()
            return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="Concurrent approval conflict detected."))

        if applicant["registration_reference"]:
            complete_pending_tasks_for_record("NEW_REGISTRATION_APPROVAL", applicant["registration_reference"])

        create_notification(
            recipient_user_id=target_user_id,
            title="Account Approved",
            description=f"Your Forensic Registry account was approved as {assigned_role}. You may now sign in.",
            related_module="Account Approvals",
            related_record_ref=applicant["registration_reference"],
        )
        log_wallet_audit(applicant["user_reference"], "ACCOUNT_APPROVED", applicant["display_wallet_address"], "APPROVED", f"Approved as {assigned_role}.")
        record_audit_event(
            actor_user_id=g.current_user["id"],
            actor_name=g.current_user["full_name"],
            actor_role=g.current_user["assigned_role"] or g.current_user["requested_role"],
            event_category="User Governance",
            action="Account approved",
            module="Registration Approvals",
            record_ref=applicant["user_reference"],
            previous_value="Pending",
            new_value=assigned_role,
            result="Success",
            session_token=g.tab_token,
        )
        db.commit()
    except Exception:
        db.rollback()
        return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="Database error while approving account."))

    return redirect(url_for("dashboard.admin_approvals", tab=g.tab_token))


@dashboard_bp.route("/admin/approvals/<int:target_user_id>/reject", methods=["POST"])
@permission_required("users.approve")
def admin_reject_account(target_user_id: int):
    reason = (request.form.get("rejection_reason") or "").strip()
    if not reason:
        return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="A rejection reason is required."))

    db = get_db()
    now_iso = utc_now_iso()
    try:
        db.execute("BEGIN IMMEDIATE")
        applicant = db.execute("SELECT * FROM users WHERE id = ? AND requested_role != 'Administrator'", (target_user_id,)).fetchone()
        if not applicant or applicant["account_status"] != "Pending":
            db.rollback()
            return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="This request is no longer pending."))

        db.execute(
            """
            UPDATE users
            SET account_status = 'Rejected', rejected_by = ?, rejected_at = ?, rejection_reason = ?, updated_at = ?
            WHERE id = ? AND account_status = 'Pending'
            """,
            (g.current_user["id"], now_iso, reason, now_iso, target_user_id),
        )
        db.execute("UPDATE user_wallets SET wallet_status = 'Revoked' WHERE user_id = ?", (target_user_id,))
        if applicant["registration_reference"]:
            complete_pending_tasks_for_record("NEW_REGISTRATION_APPROVAL", applicant["registration_reference"])

        log_wallet_audit(applicant["user_reference"], "ACCOUNT_REJECTED", None, "REJECTED", reason)
        record_audit_event(
            actor_user_id=g.current_user["id"],
            actor_name=g.current_user["full_name"],
            actor_role=g.current_user["assigned_role"] or g.current_user["requested_role"],
            event_category="User Governance",
            action="Account rejected",
            module="Registration Approvals",
            record_ref=applicant["user_reference"],
            previous_value="Pending",
            new_value="Rejected",
            reason=reason,
            result="Success",
            session_token=g.tab_token,
        )
        db.commit()
    except Exception:
        db.rollback()
        return redirect(url_for("dashboard.admin_review_request", target_user_id=target_user_id, tab=g.tab_token, error="Database error while rejecting account."))

    return redirect(url_for("dashboard.admin_approvals", tab=g.tab_token))


# =========================================================
# CORRECTION REQUESTS & VERSION HISTORY
# =========================================================
def _render_corrections(status_filter: str):
    db = get_db()
    rows = db.execute(
        """
        SELECT cr.*, u.full_name AS requester_name
        FROM correction_requests cr
        JOIN users u ON cr.requested_by = u.id
        WHERE cr.status = ?
        ORDER BY cr.id DESC
        """,
        (status_filter,),
    ).fetchall()
    cases_list = db.execute("SELECT id, case_id, title, version_number FROM cases ORDER BY id DESC").fetchall()
    return _render_workspace(
        "admin/corrections.html",
        f"{status_filter} Corrections",
        breadcrumbs=["Correction Requests", status_filter],
        corrections=rows,
        status_filter=status_filter,
        cases_list=cases_list,
        error=request.args.get("error"),
        success=request.args.get("success"),
    )


@dashboard_bp.route("/admin/corrections")
@permission_required("cases.view_all")
def admin_corrections():
    return _render_corrections("Pending")


@dashboard_bp.route("/admin/corrections/approved")
@permission_required("cases.view_all")
def admin_corrections_approved():
    return _render_corrections("Approved")


@dashboard_bp.route("/admin/corrections/rejected")
@permission_required("cases.view_all")
def admin_corrections_rejected():
    return _render_corrections("Rejected")


@dashboard_bp.route("/admin/corrections/submit", methods=["POST"])
@permission_required("cases.view_all")
def admin_submit_correction():
    try:
        res = submit_correction_request(
            requester_user=g.current_user,
            record_type=request.form.get("record_type", "case"),
            record_id=int(request.form.get("record_id", 0)),
            field_name=request.form.get("field_name", ""),
            proposed_value=request.form.get("proposed_value", ""),
            request_reason=request.form.get("request_reason", ""),
            session_token=g.tab_token,
        )
        return redirect(url_for("dashboard.admin_corrections", tab=g.tab_token, success=f"Correction {res['public_id']} submitted."))
    except CorrectionError as exc:
        return redirect(url_for("dashboard.admin_corrections", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/corrections/<int:correction_db_id>/decide", methods=["POST"])
@permission_required("cases.assign")
def admin_decide_correction(correction_db_id: int):
    decision = request.form.get("decision", "")
    reason = request.form.get("decision_reason", "")
    try:
        res = review_correction_request(
            admin_user=g.current_user,
            correction_db_id=correction_db_id,
            decision=decision,
            decision_reason=reason,
            session_token=g.tab_token,
        )
        return redirect(url_for("dashboard.admin_corrections", tab=g.tab_token, success=f"Correction {res['public_id']} marked {res['status']}."))
    except CorrectionError as exc:
        return redirect(url_for("dashboard.admin_corrections", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/version-history")
@permission_required("cases.view_all")
def admin_version_history():
    db = get_db()
    versions = db.execute("SELECT * FROM record_versions ORDER BY id DESC LIMIT 100").fetchall()
    return _render_workspace(
        "admin/version_history.html",
        "Version History",
        breadcrumbs=["Correction Requests", "Version History"],
        versions=versions,
    )


# =========================================================
# CASES, 4-STEP WIZARD, DETAILS, LIFECYCLE & ARCHIVING
# =========================================================
def _load_eligible_team():
    db = get_db()
    def _q(role_sql):
        return db.execute(
            f"""
            SELECT u.id, u.full_name, u.user_reference, u.department,
                   (SELECT COUNT(*) FROM cases c WHERE (c.investigator_id = u.id OR c.examiner_id = u.id OR c.reviewer_id = u.id) AND c.status NOT IN ('Closed', 'Archived')) AS workload
            FROM users u
            WHERE u.account_status = 'Active' AND LOWER(COALESCE(u.assigned_role, u.requested_role)) IN ({role_sql})
            ORDER BY u.full_name ASC
            """
        ).fetchall()
    return _q("'investigator'"), _q("'examiner', 'forensic examiner'"), _q("'reviewer'")


@dashboard_bp.route("/admin/cases")
@dashboard_bp.route("/admin/cases/archived", endpoint="admin_archived_cases")
@permission_required("cases.view_all")
def admin_cases():
    db = get_db()
    active_tab = (request.args.get("tab_name") or "all").strip()
    if request.endpoint == "dashboard.admin_archived_cases":
        active_tab = "archived"
    if active_tab not in ("all", "team", "history", "archived"):
        active_tab = "all"

    counts = get_case_directory_counts()
    filters = {
        "q": request.args.get("q", ""),
        "stage": request.args.get("stage", ""),
        "priority": request.args.get("priority", ""),
        "sort": request.args.get("sort", "updated_desc"),
    }
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 10
    cases_list, total_filtered = list_cases_paginated(
        user=g.current_user,
        search=filters["q"],
        stage_filter=filters["stage"],
        priority_filter=filters["priority"],
        archived_only=(active_tab == "archived"),
        sort_by=filters["sort"],
        page=page,
        per_page=per_page,
    )
    total_pages = max(1, math.ceil(total_filtered / per_page))
    inv, exa, rev = _load_eligible_team()
    history_rows = db.execute("SELECT * FROM case_history ORDER BY id DESC LIMIT 100").fetchall() if active_tab == "history" else []

    return _render_workspace(
        "admin/cases.html",
        "Case Management",
        breadcrumbs=["Workspace", "Cases"],
        active_tab=active_tab,
        counts=counts,
        filters=filters,
        cases_list=cases_list,
        total_filtered=total_filtered,
        page=page,
        total_pages=total_pages,
        priority_levels=PRIORITY_LEVELS,
        investigators=inv,
        examiners=exa,
        reviewers=rev,
        history_rows=history_rows,
        format_karachi=format_karachi_time,
        error=request.args.get("error"),
        success=request.args.get("success"),
    )


@dashboard_bp.route("/admin/cases/export")
@permission_required("cases.view_all")
def admin_cases_export():
    rows, _ = list_cases_paginated(
        user=g.current_user,
        search=request.args.get("q", ""),
        stage_filter=request.args.get("stage", ""),
        priority_filter=request.args.get("priority", ""),
        page=1,
        per_page=1000,
    )
    return Response(
        export_cases_csv(rows),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=forensic_registry_cases.csv"},
    )


@dashboard_bp.route("/admin/cases/create", methods=["GET", "POST"])
@permission_required("cases.create")
def admin_create_case():
    inv, exa, rev = _load_eligible_team()
    draft_ref = (request.args.get("draft") or request.form.get("draft_ref") or "").strip()
    form_data = {}

    if request.method == "GET" and draft_ref:
        import json as _json
        row = get_db().execute("SELECT * FROM case_drafts WHERE draft_ref = ? AND created_by = ?", (draft_ref, g.current_user["id"])).fetchone()
        if row:
            form_data = _json.loads(row["step_data_json"])

    if request.method == "POST":
        action = request.form.get("wizard_action", "create")
        payload = request.form.to_dict()
        if action == "draft":
            try:
                new_ref = save_case_draft(g.current_user, 1, payload, draft_ref or None)
                return redirect(url_for("dashboard.admin_create_case", tab=g.tab_token, draft=new_ref, success=f"Draft {new_ref} saved."))
            except CaseServiceError as exc:
                return redirect(url_for("dashboard.admin_create_case", tab=g.tab_token, draft=draft_ref, error=exc.message))
        try:
            res = create_full_case(g.current_user, payload, draft_ref=draft_ref or None, session_token=g.tab_token)
            return redirect(url_for("dashboard.case_details", case_id=res["case_id"], tab=g.tab_token, success=f"Case {res['case_id']} created successfully."))
        except CaseServiceError as exc:
            return render_template(
                "cases/create_wizard.html",
                **build_workspace_context(g.current_user, g.tab_token, "Create New Case", ["Cases", "Create New Case"], badges=_get_admin_badges()),
                notif_data=get_user_notifications(g.current_user["id"]),
                pending_tasks=get_pending_tasks_for_user(g.current_user),
                categories=CASE_CATEGORIES,
                priority_levels=PRIORITY_LEVELS,
                confidentiality_levels=CONFIDENTIALITY_LEVELS,
                device_types=DEVICE_TYPES,
                expected_formats=EXPECTED_EVIDENCE_FORMATS,
                acquisition_statuses=ACQUISITION_STATUSES,
                investigators=inv,
                examiners=exa,
                reviewers=rev,
                form_data=payload,
                incident_datetime_display=format_incident_datetime_display(payload.get("incident_datetime", "")),
                draft_ref=draft_ref,
                today_date=utc_now_iso()[:10],
                error=exc.message,
            )

    return _render_workspace(
        "cases/create_wizard.html",
        "Create New Case",
        breadcrumbs=["Cases", "Create New Case"],
        categories=CASE_CATEGORIES,
        priority_levels=PRIORITY_LEVELS,
        confidentiality_levels=CONFIDENTIALITY_LEVELS,
        device_types=DEVICE_TYPES,
        expected_formats=EXPECTED_EVIDENCE_FORMATS,
        acquisition_statuses=ACQUISITION_STATUSES,
        investigators=inv,
        examiners=exa,
        reviewers=rev,
        form_data=form_data,
        incident_datetime_display=format_incident_datetime_display(form_data.get("incident_datetime", "")),
        draft_ref=draft_ref,
        today_date=utc_now_iso()[:10],
        error=request.args.get("error"),
        success=request.args.get("success"),
    )


@dashboard_bp.route("/admin/team-assignment", methods=["GET", "POST"])
@permission_required("cases.assign")
def admin_team_assignment():
    if request.method == "POST":
        try:
            res = assign_case_team(
                admin_user=g.current_user,
                case_db_id=int(request.form.get("case_db_id", 0)),
                investigator_id=int(request.form.get("investigator_id", 0)),
                examiner_id=int(request.form.get("examiner_id", 0)),
                reviewer_id=int(request.form.get("reviewer_id", 0)),
                reason=request.form.get("reason", "Team assignment"),
                session_token=g.tab_token,
            )
            return redirect(url_for("dashboard.admin_cases", tab=g.tab_token, success=f"Team assigned for {res['case_id']}."))
        except (CaseServiceError, ValueError) as exc:
            msg = exc.message if isinstance(exc, CaseServiceError) else "Please select valid team members."
            return redirect(url_for("dashboard.admin_cases", tab=g.tab_token, tab_name="team", error=msg))
    return redirect(url_for("dashboard.admin_cases", tab=g.tab_token, tab_name="team"))


def _get_authorized_case_or_403(case_id: str):
    db = get_db()
    row = db.execute(
        """
        SELECT c.*, ui.full_name AS investigator_name, ue.full_name AS examiner_name, ur.full_name AS reviewer_name
        FROM cases c
        LEFT JOIN users ui ON c.investigator_id = ui.id
        LEFT JOIN users ue ON c.examiner_id = ue.id
        LEFT JOIN users ur ON c.reviewer_id = ur.id
        WHERE c.case_id = ?
        """,
        (case_id,),
    ).fetchone()
    if not row:
        return None, 404
    role_str = (g.current_user["assigned_role"] or g.current_user["requested_role"]).lower()
    if "admin" in role_str:
        return row, 200
    uid = g.current_user["id"]
    if uid in (row["investigator_id"], row["examiner_id"], row["reviewer_id"]):
        return row, 200
    return None, 403


@dashboard_bp.route("/cases/<case_id>")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def case_details(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code == 404:
        return render_template("errors/404.html"), 404
    if code == 403:
        return render_template("errors/403.html"), 403

    db = get_db()
    ctab = (request.args.get("ctab") or "overview").strip()
    history_rows = db.execute("SELECT * FROM case_history WHERE case_db_id = ? ORDER BY id DESC", (case_row["id"],)).fetchall()
    tracker = compute_progress_tracker(case_row, history_rows)
    next_info = compute_next_action(case_row)
    closure_prereqs = check_case_closure_prerequisites(case_row)
    case_ctx = get_case_details_context(case_row)

    from backend.services.case_service import format_incident_datetime_display
    from backend.services.activity_timeline_service import get_current_responsibility_panel, query_unified_timeline, reconstruct_case_timeline
    from backend.services.verification_timeline_service import query_verification_timeline
    reconstruct_case_timeline(case_row["id"], commit=True)
    case_responsibility = get_current_responsibility_panel(case_row["id"])
    case_timeline_preview = query_unified_timeline(g.current_user, {"case_id": str(case_row["id"]), "sort": "desc"})["events"][:6]
    vt_case = query_verification_timeline(g.current_user, {"case_id": str(case_row["id"])})
    return _render_workspace(
        "cases/details.html",
        case_row["case_id"],
        breadcrumbs=["Cases", case_row["case_id"]],
        case=case_row,
        ctab=ctab,
        history_rows=history_rows,
        tracker=tracker,
        next_info=next_info,
        closure_prereqs=closure_prereqs,
        case_ctx=case_ctx,
        case_responsibility=case_responsibility,
        case_timeline_preview=case_timeline_preview,
        vt=vt_case,
        priority_levels=PRIORITY_LEVELS,
        format_karachi=format_karachi_time,
        incident_datetime_display=format_incident_datetime_display(case_row["incident_datetime"]),
        error=request.args.get("error"),
        success=request.args.get("success"),
    )


@dashboard_bp.route("/cases/<case_id>/accept", methods=["POST"])
@permission_required("cases.accept")
def case_accept(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        accept_investigation(g.current_user, case_row["id"], g.tab_token)
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success="Investigation accepted and activated."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/priority", methods=["POST"])
@permission_required("cases.assign")
def case_change_priority(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        change_case_priority(g.current_user, case_row["id"], request.form.get("priority", ""), request.form.get("reason", ""), session_token=g.tab_token)
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success="Case priority updated."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/priority-request", methods=["POST"])
@permission_required("cases.accept")
def case_request_priority(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        request_priority_change(g.current_user, case_row["id"], request.form.get("proposed_priority", ""), request.form.get("reason", ""))
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success="Priority change request submitted to Administrator."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/deadline", methods=["POST"])
@permission_required("cases.assign")
def case_update_deadline(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        update_case_deadline(g.current_user, case_row["id"], request.form.get("deadline", ""), request.form.get("reason", ""), g.tab_token)
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success="Investigation deadline updated."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/edit", methods=["POST"])
@permission_required("cases.create")
def case_edit(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        edit_case_metadata(g.current_user, case_row["id"], int(request.form.get("version_number", case_row["version_number"])), request.form.to_dict(), request.form.get("reason", ""), g.tab_token)
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success="Case information updated."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/close", methods=["POST"])
@permission_required("cases.close")
def case_close(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        close_case(g.current_user, case_row["id"], request.form.get("remarks", ""), g.tab_token)
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success="Case closed."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/reopen", methods=["POST"])
@permission_required("cases.reopen")
def case_reopen(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        reopen_case(g.current_user, case_row["id"], request.form.get("target_stage", "Investigation Active"), request.form.get("justification", ""), g.tab_token)
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success="Case reopened."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/archive", methods=["POST"])
@permission_required("cases.close")
def case_archive(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        archive_case(g.current_user, case_row["id"], request.form.get("reason", ""), g.tab_token)
        return redirect(url_for("dashboard.admin_cases", tab=g.tab_token, tab_name="archived", success=f"Case {case_id} archived."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/cases/<case_id>/restore", methods=["POST"])
@permission_required("cases.close")
def case_restore(case_id: str):
    case_row, code = _get_authorized_case_or_403(case_id)
    if code != 200:
        return render_template("errors/403.html"), 403
    try:
        restore_case(g.current_user, case_row["id"], request.form.get("reason", "Restored"), g.tab_token)
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, success=f"Case {case_id} restored (Closed state preserved)."))
    except CaseServiceError as exc:
        return redirect(url_for("dashboard.case_details", case_id=case_id, tab=g.tab_token, error=exc.message))


# =========================================================
# USER MANAGEMENT, ROLES, WALLETS, SESSIONS & LOGIN HISTORY
# =========================================================
@dashboard_bp.route("/admin/users", endpoint="admin_users")
@dashboard_bp.route("/admin/users", endpoint="admin_users_tab")
@dashboard_bp.route("/admin/users/suspended", endpoint="admin_suspended_users")
@permission_required("users.view")
def admin_users():
    db = get_db()
    active_tab = (request.args.get("tab_name") or "all").strip()
    if active_tab not in ("all", "roles", "wallets", "sessions", "history"):
        active_tab = "all"

    counts = get_user_directory_counts()
    filters = {
        "q": request.args.get("q", ""),
        "role": request.args.get("role", ""),
        "status": "Suspended" if request.endpoint == "dashboard.admin_suspended_users" else request.args.get("status", ""),
        "wallet": request.args.get("wallet", ""),
    }
    page = max(1, request.args.get("page", 1, type=int))
    per_page = request.args.get("per_page", 10, type=int)
    if per_page not in (10, 25, 50):
        per_page = 10

    users_list, total_filtered = list_users_paginated(
        search=filters["q"],
        role_filter=filters["role"],
        status_filter=filters["status"],
        wallet_filter=filters["wallet"],
        page=page,
        per_page=per_page,
    )
    total_pages = max(1, math.ceil(total_filtered / per_page))

    active_sessions_total = db.execute("SELECT COUNT(*) AS c FROM tab_sessions WHERE revoked_at IS NULL").fetchone()["c"] or 0
    sessions_list = list_active_sessions() if active_tab == "sessions" else []
    login_history_rows, _ = list_login_history(page=1, per_page=25) if active_tab == "history" else ([], 0)

    wallets_list = []
    wallet_change_requests = db.execute(
        """
        SELECT wcr.*, u.full_name AS user_name
        FROM wallet_change_requests wcr
        JOIN users u ON wcr.user_id = u.id
        WHERE wcr.status = 'Pending'
        ORDER BY wcr.id DESC
        """
    ).fetchall()
    if active_tab == "wallets":
        wallets_list = db.execute(
            """
            SELECT uw.*, u.full_name, u.user_reference, u.assigned_role, u.requested_role
            FROM user_wallets uw
            JOIN users u ON uw.user_id = u.id
            ORDER BY uw.id DESC
            """
        ).fetchall()

    # Role cards & permission matrix for Roles & Permissions tab
    all_perms = sorted(set().union(*ROLE_PERMISSIONS.values()))
    permission_matrix = [
        {
            "permission": p,
            "admin": p in ROLE_PERMISSIONS["admin"],
            "investigator": p in ROLE_PERMISSIONS["investigator"],
            "examiner": p in ROLE_PERMISSIONS["examiner"],
            "reviewer": p in ROLE_PERMISSIONS["reviewer"],
        }
        for p in all_perms
    ]
    role_cards = [
        {"name": "Administrator", "accent": "#60A5FA", "perm_count": len(ROLE_PERMISSIONS["admin"]), "user_count": db.execute("SELECT COUNT(*) AS c FROM users WHERE LOWER(COALESCE(assigned_role, requested_role)) LIKE 'admin%' AND account_status='Active'").fetchone()["c"], "desc": "Governance & approvals"},
        {"name": "Investigator", "accent": "#34D399", "perm_count": len(ROLE_PERMISSIONS["investigator"]), "user_count": db.execute("SELECT COUNT(*) AS c FROM users WHERE LOWER(COALESCE(assigned_role, requested_role)) = 'investigator' AND account_status='Active'").fetchone()["c"], "desc": "Case investigations"},
        {"name": "Forensic Examiner", "accent": "#22D3EE", "perm_count": len(ROLE_PERMISSIONS["examiner"]), "user_count": db.execute("SELECT COUNT(*) AS c FROM users WHERE LOWER(COALESCE(assigned_role, requested_role)) LIKE '%examiner' AND account_status='Active'").fetchone()["c"], "desc": "Hashing & anchoring"},
        {"name": "Reviewer", "accent": "#A78BFA", "perm_count": len(ROLE_PERMISSIONS["reviewer"]), "user_count": db.execute("SELECT COUNT(*) AS c FROM users WHERE LOWER(COALESCE(assigned_role, requested_role)) = 'reviewer' AND account_status='Active'").fetchone()["c"], "desc": "Independent verification"},
    ]

    return _render_workspace(
        "admin/users.html",
        "User Management",
        breadcrumbs=["Workspace", "Users"],
        active_tab=active_tab,
        counts=counts,
        filters=filters,
        users_list=users_list,
        demo_balances_map=get_ganache_balances_map([r["demo_wallet_address"] for r in users_list if r["demo_wallet_address"]]),
        total_users_filtered=total_filtered,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        active_sessions_total=active_sessions_total,
        sessions_list=sessions_list,
        login_history_rows=login_history_rows,
        wallets_list=wallets_list,
        wallet_change_requests=wallet_change_requests,
        role_cards=role_cards,
        permission_matrix=permission_matrix,
        allowed_roles=ALLOWED_PUBLIC_ROLES,
        generated_invite_url=request.args.get("invite_url"),
        error=request.args.get("error"),
        success=request.args.get("success"),
    )


@dashboard_bp.route("/admin/users/invite", methods=["POST"])
@permission_required("users.approve")
def admin_invite_user():
    try:
        res = create_user_invitation(
            admin_user=g.current_user,
            full_name=request.form.get("full_name", ""),
            email=request.form.get("email", ""),
            department=request.form.get("department", ""),
            assigned_role=request.form.get("assigned_role", ""),
            employee_id=request.form.get("employee_id", ""),
            phone=request.form.get("phone", ""),
            designation=request.form.get("designation", ""),
            session_token=g.tab_token,
        )
        invite_url = url_for("auth.accept_invitation", raw_token=res["raw_token"], _external=True)
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, success=f"Invitation {res['invitation_ref']} created.", invite_url=invite_url))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/users/<int:target_user_id>/invite/revoke", methods=["POST"])
@permission_required("users.approve")
def admin_revoke_invite(target_user_id: int):
    try:
        revoke_or_reissue_invitation(g.current_user, target_user_id, reissue=False, session_token=g.tab_token)
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, success="Invitation revoked."))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/users/<int:target_user_id>/invite/reissue", methods=["POST"])
@permission_required("users.approve")
def admin_reissue_invite(target_user_id: int):
    try:
        res = revoke_or_reissue_invitation(g.current_user, target_user_id, reissue=True, session_token=g.tab_token)
        invite_url = url_for("auth.accept_invitation", raw_token=res["raw_token"], _external=True)
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, success=f"Replacement invitation {res['invitation_ref']} generated.", invite_url=invite_url))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/users/<public_user_id>")
@permission_required("users.view")
def admin_user_profile(public_user_id: str):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE user_reference = ?", (public_user_id,)).fetchone()
    if not target:
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, error="User not found."))
    wallet = db.execute("SELECT * FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1", (target["id"],)).fetchone()
    active_sessions = db.execute("SELECT * FROM tab_sessions WHERE user_id = ? AND revoked_at IS NULL", (target["id"],)).fetchall()
    parts = target["full_name"].split()
    initials = "".join(p[0].upper() for p in parts[:2]) if parts else "U"
    return _render_workspace(
        "admin/user_profile.html",
        target["full_name"],
        breadcrumbs=["Users", target["full_name"]],
        target=target,
        wallet=wallet,
        active_sessions=active_sessions,
        initials=initials,
        allowed_roles=ALLOWED_PUBLIC_ROLES,
        reset_url=request.args.get("reset_url"),
        error=request.args.get("error"),
        success=request.args.get("success"),
    )


@dashboard_bp.route("/admin/users/<int:target_user_id>/edit", methods=["POST"])
@permission_required("users.approve")
def admin_edit_user(target_user_id: int):
    db = get_db()
    target = db.execute("SELECT user_reference FROM users WHERE id = ?", (target_user_id,)).fetchone()
    ref = target["user_reference"] if target else ""
    try:
        edit_user_profile(
            admin_user=g.current_user,
            target_user_id=target_user_id,
            full_name=request.form.get("full_name", ""),
            department=request.form.get("department", ""),
            designation=request.form.get("designation", ""),
            phone=request.form.get("phone", ""),
            employee_id=request.form.get("employee_id", ""),
            reason=request.form.get("reason", ""),
            session_token=g.tab_token,
        )
        return redirect(url_for("dashboard.admin_user_profile", public_user_id=ref, tab=g.tab_token, success="Profile updated."))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_user_profile", public_user_id=ref, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/users/<int:target_user_id>/role", methods=["POST"])
@permission_required("users.approve")
def admin_change_user_role(target_user_id: int):
    db = get_db()
    target = db.execute("SELECT user_reference FROM users WHERE id = ?", (target_user_id,)).fetchone()
    ref = target["user_reference"] if target else ""
    try:
        res = change_user_role(g.current_user, target_user_id, request.form.get("new_role", ""), request.form.get("reason", ""), g.tab_token)
        return redirect(url_for("dashboard.admin_user_profile", public_user_id=ref, tab=g.tab_token, success=f"Role changed from {res['previous_role']} to {res['new_role']}."))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_user_profile", public_user_id=ref, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/api/admin/roles/compare")
@permission_required("users.view")
def api_admin_roles_compare():
    return jsonify(compare_role_permissions(request.args.get("current", ""), request.args.get("proposed", ""))), 200


@dashboard_bp.route("/admin/users/<int:target_user_id>/password-reset", methods=["POST"])
@permission_required("users.suspend")
def admin_initiate_reset(target_user_id: int):
    db = get_db()
    target = db.execute("SELECT user_reference FROM users WHERE id = ?", (target_user_id,)).fetchone()
    ref = target["user_reference"] if target else ""
    try:
        res = initiate_password_reset(g.current_user, target_user_id, g.tab_token)
        reset_url = url_for("auth.reset_password_token", raw_token=res["raw_token"], _external=True)
        return redirect(url_for("dashboard.admin_user_profile", public_user_id=ref, tab=g.tab_token, success=f"Reset {res['reset_ref']} initiated.", reset_url=reset_url))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_user_profile", public_user_id=ref, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/users/<int:target_user_id>/revoke-sessions", methods=["POST"])
@permission_required("users.suspend")
def admin_revoke_user_sessions(target_user_id: int):
    db = get_db()
    target = db.execute("SELECT user_reference FROM users WHERE id = ?", (target_user_id,)).fetchone()
    db.execute("UPDATE tab_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (utc_now_iso(), target_user_id))
    record_audit_event(
        actor_user_id=g.current_user["id"],
        actor_name=g.current_user["full_name"],
        actor_role=g.current_user["assigned_role"] or g.current_user["requested_role"],
        event_category="Security",
        action="All user sessions revoked",
        module="Security",
        record_ref=target["user_reference"] if target else str(target_user_id),
        result="Success",
        session_token=g.tab_token,
    )
    db.commit()
    return redirect(url_for("dashboard.admin_user_profile", public_user_id=target["user_reference"], tab=g.tab_token, success="All sessions for this user have been revoked."))


@dashboard_bp.route("/admin/users/<int:target_user_id>/suspend", methods=["POST"])
@permission_required("users.suspend")
def admin_suspend_user(target_user_id: int):
    try:
        suspend_user_account(
            admin_user=g.current_user,
            target_user_id=target_user_id,
            category=request.form.get("category", "Policy Violation"),
            reason=request.form.get("reason", "Administrative suspension"),
            session_token=g.tab_token,
        )
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, success="Account suspended and active sessions revoked."))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/users/<int:target_user_id>/reactivate", methods=["POST"])
@permission_required("users.suspend")
def admin_reactivate_user(target_user_id: int):
    try:
        reactivate_user_account(
            admin_user=g.current_user,
            target_user_id=target_user_id,
            reason=request.form.get("reason", "Administrative reactivation"),
            session_token=g.tab_token,
        )
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, success="Account reactivated."))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/users/<int:target_user_id>/archive", methods=["POST"])
@permission_required("users.suspend")
def admin_archive_user(target_user_id: int):
    db = get_db()
    target = db.execute("SELECT user_reference FROM users WHERE id = ?", (target_user_id,)).fetchone()
    ref = target["user_reference"] if target else ""
    try:
        archive_user_account(g.current_user, target_user_id, request.form.get("reason", ""), g.tab_token)
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, success="Account archived safely (audit history preserved)."))
    except UserManagementError as exc:
        return redirect(url_for("dashboard.admin_user_profile", public_user_id=ref, tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/admin/wallets/<int:req_id>/decide", methods=["POST"])
@permission_required("users.approve")
def admin_decide_wallet_change(req_id: int):
    try:
        res = review_wallet_change_request(
            g.current_user,
            req_id,
            request.form.get("decision", ""),
            request.form.get("decision_reason", "Reviewed by Administrator"),
            g.tab_token,
        )
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, tab_name="wallets", success=f"Wallet change {res['request_ref']} {res['status'].lower()}."))
    except WalletVerificationError as exc:
        return redirect(url_for("dashboard.admin_users", tab=g.tab_token, tab_name="wallets", error=exc.message))


@dashboard_bp.route("/admin/login-history/export")
@permission_required("audit.view")
def admin_login_history_export():
    rows, _ = list_login_history(page=1, per_page=1000)
    return Response(
        export_login_history_csv(rows),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=forensic_registry_login_history.csv"},
    )


@dashboard_bp.route("/admin/sessions")
@permission_required("users.suspend")
def admin_sessions():
    return redirect(url_for("dashboard.admin_users", tab=g.tab_token, tab_name="sessions"))


@dashboard_bp.route("/admin/sessions/<int:session_id>/revoke", methods=["POST"])
@permission_required("users.suspend")
def admin_revoke_session(session_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM tab_sessions WHERE id = ?", (session_id,)).fetchone()
    if row and row["session_token"] != g.tab_token and row["revoked_at"] is None:
        mark_login_logout(row["session_token"], "Administrator Forced Logout")
        db.execute("UPDATE tab_sessions SET revoked_at = ? WHERE id = ?", (utc_now_iso(), session_id))
        record_audit_event(
            actor_user_id=g.current_user["id"],
            actor_name=g.current_user["full_name"],
            actor_role=g.current_user["assigned_role"] or g.current_user["requested_role"],
            event_category="Security",
            action="Session revoked",
            module="Security",
            record_ref=f"tab_{row['session_token'][:6]}...",
            result="Success",
            session_token=g.tab_token,
        )
        db.commit()
    return redirect(url_for("dashboard.admin_users", tab=g.tab_token, tab_name="sessions", success="Selected session revoked."))


@dashboard_bp.route("/api/analytics/admin")
@role_required(["admin"])
def api_analytics_admin():
    days = request.args.get("days", 30, type=int)
    network = request.args.get("network", "all")
    return jsonify(get_admin_analytics(days=days, network=network))


@dashboard_bp.route("/api/analytics/investigator")
@role_required(["investigator"])
def api_analytics_investigator():
    days = request.args.get("days", 30, type=int)
    return jsonify(get_investigator_analytics(g.current_user["id"], days=days))


@dashboard_bp.route("/api/analytics/examiner")
@role_required(["examiner"])
def api_analytics_examiner():
    days = request.args.get("days", 30, type=int)
    return jsonify(get_examiner_analytics(g.current_user["id"], days=days))


@dashboard_bp.route("/api/analytics/reviewer")
@role_required(["reviewer"])
def api_analytics_reviewer():
    days = request.args.get("days", 30, type=int)
    return jsonify(get_reviewer_analytics(g.current_user["id"], days=days))


@dashboard_bp.route("/api/admin/users/demo-wallets/ganache-accounts")
@role_required(["admin"])
def api_admin_ganache_accounts():
    try:
        return jsonify(get_live_ganache_accounts())
    except DemoWalletError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@dashboard_bp.route("/api/admin/users/<int:target_user_id>/demo-wallet/assign", methods=["POST"])
@role_required(["admin"])
def api_admin_assign_demo_wallet(target_user_id: int):
    data = request.get_json(silent=True) or {}
    try:
        res = assign_demo_wallet(
            user_id=target_user_id,
            wallet_address=data.get("wallet_address"),
            preferred_index=data.get("preferred_index"),
            actor_user=g.current_user,
            session_token=g.tab_token,
        )
        return jsonify(res)
    except DemoWalletError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@dashboard_bp.route("/api/admin/users/<int:target_user_id>/demo-wallet/remove", methods=["POST"])
@role_required(["admin"])
def api_admin_remove_demo_wallet(target_user_id: int):
    try:
        res = remove_demo_wallet(
            user_id=target_user_id,
            actor_user=g.current_user,
            session_token=g.tab_token,
        )
        return jsonify(res)
    except DemoWalletError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@dashboard_bp.route("/api/workspace/wallet-change/challenge", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_wallet_change_challenge():
    payload = request.get_json(silent=True) or {}
    if not check_password_hash(g.current_user["password_hash"], payload.get("current_password") or ""):
        return jsonify({"error": "INVALID_PASSWORD", "message": "Current password confirmation failed."}), 403
    try:
        res = create_wallet_replacement_challenge(g.current_user, payload.get("wallet_address", ""), g.tab_token, int(payload.get("chain_id", 1)))
        return jsonify(res), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@dashboard_bp.route("/api/workspace/wallet-change/submit", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_wallet_change_submit():
    payload = request.get_json(silent=True) or {}
    try:
        res = submit_wallet_change_request(
            g.current_user,
            payload.get("challenge_reference", ""),
            payload.get("wallet_address", ""),
            payload.get("signature", ""),
            payload.get("reason", ""),
            payload.get("recovery_notes", ""),
            g.tab_token,
            g.tab_token,
        )
        return jsonify(res), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


# =========================================================
# CENTRALIZED AUDIT LOGS
# =========================================================
@dashboard_bp.route("/admin/audit-logs")
@permission_required("audit.view")
def admin_audit_logs():
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 15
    filters = {
        "q": request.args.get("q", ""),
        "role": request.args.get("role", ""),
        "module": request.args.get("module", ""),
        "status": request.args.get("status", ""),
    }
    events, total = query_audit_logs(
        search=filters["q"],
        role_filter=filters["role"],
        module_filter=filters["module"],
        status_filter=filters["status"],
        page=page,
        per_page=per_page,
    )
    total_pages = max(1, math.ceil(total / per_page))
    return _render_workspace(
        "admin/audit_logs.html",
        "Audit Logs",
        breadcrumbs=["Governance", "Audit Logs"],
        events=events,
        filters=filters,
        page=page,
        total_pages=total_pages,
    )


@dashboard_bp.route("/admin/audit-logs/export")
@permission_required("audit.view")
def admin_audit_export():
    events, _ = query_audit_logs(
        search=request.args.get("q", ""),
        role_filter=request.args.get("role", ""),
        module_filter=request.args.get("module", ""),
        status_filter=request.args.get("status", ""),
        page=1,
        per_page=1000,
    )
    csv_data = export_audit_logs_csv(events)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=forensic_registry_audit_logs.csv"},
    )


# =========================================================
# BLOCKCHAIN NETWORK CONFIG & SYSTEM SETTINGS
# =========================================================
@dashboard_bp.route("/admin/network-config", methods=["GET", "POST"])
@permission_required("settings.manage")
def admin_network_config():
    db = get_db()
    error = None
    success = None

    if request.method == "POST":
        from backend.routes.settings_bp import _validate_rpc_endpoint, _probe_rpc
        network_key = (request.form.get("network_key") or "ganache").strip().lower()
        rpc_url = (request.form.get("rpc_url") or "").strip()
        contract_addr = (request.form.get("contract_address") or "").strip()
        expected_chain = 1337 if network_key == "ganache" else 11155111
        try:
            validated_rpc = _validate_rpc_endpoint(network_key, rpc_url)
            probe = _probe_rpc(db, network_key, validated_rpc, expected_chain, contract_addr)
            db.execute("UPDATE blockchain_network_config SET is_active = 0")
            db.execute(
                """
                UPDATE blockchain_network_config
                SET rpc_url = ?, expected_chain_id = ?, contract_address = ?, is_active = 1, updated_at = ?
                WHERE network_key = ?
                """,
                (probe["resolved_rpc"], probe["actual_chain_id"], probe["contract_address"], utc_now_iso(), network_key),
            )
            record_audit_event(
                actor_user_id=g.current_user["id"],
                actor_name=g.current_user["full_name"],
                actor_role=g.current_user["assigned_role"] or g.current_user["requested_role"],
                event_category="Configuration",
                action="System settings changed",
                module="Blockchain",
                record_ref=network_key,
                new_value=probe["contract_address"] or probe["resolved_rpc"],
                result="Success",
                session_token=g.tab_token,
            )
            db.commit()
            invalidate_monitor_cache()
            status = poll_blockchain_status(force_refresh=True)
            success = f"Saved {status['network_name']}. Connection: {probe['connection_status']} (Chain {probe['actual_chain_id']}, Block #{probe['latest_block']}) | Contract: {probe['contract_status']}."
        except Exception as exc:
            error = f"{exc} Previous configuration preserved."

    networks = db.execute("SELECT * FROM blockchain_network_config ORDER BY id ASC").fetchall()
    active_net = get_active_network_config()
    return _render_workspace(
        "admin/network_config.html",
        "Network Configuration",
        breadcrumbs=["Blockchain", "Network Configuration"],
        networks=networks,
        active_net=active_net,
        error=error,
        success=success,
    )


@dashboard_bp.route("/admin/system-health")
@permission_required("settings.manage")
def admin_system_health():
    return redirect(url_for("settings_bp.admin_system_settings", tab=g.tab_token, tab_view="health"))


@dashboard_bp.route("/admin/settings")
@permission_required("settings.manage")
def admin_settings():
    return redirect(url_for("settings_bp.admin_system_settings", tab=g.tab_token, tab_view="general"))


@dashboard_bp.route("/admin/wallet-settings")
@permission_required("settings.manage")
def admin_wallet_settings():
    db = get_db()
    admin_wallet = db.execute(
        "SELECT * FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active'",
        (g.current_user["id"],),
    ).fetchone()
    return _render_workspace(
        "dashboards/admin_wallet_settings.html",
        "Wallet Settings",
        breadcrumbs=["System Settings", "Wallet Settings"],
        admin_wallet=admin_wallet,
    )


@dashboard_bp.route("/api/admin/wallet/challenge", methods=["POST"])
@permission_required("settings.manage")
def api_admin_wallet_challenge():
    payload = request.get_json(silent=True) or {}
    current_password = payload.get("current_password") or ""
    wallet_address = (payload.get("wallet_address") or "").strip()
    tab_binding_id = (payload.get("tab_binding_id") or g.tab_token or "").strip()
    chain_id = int(payload.get("chain_id", 1))

    if not check_password_hash(g.current_user["password_hash"], current_password):
        return jsonify({"error": "INVALID_PASSWORD", "message": "Current password confirmation failed."}), 403
    try:
        res = create_admin_wallet_challenge(
            user_id=g.current_user["id"],
            user_reference=g.current_user["user_reference"],
            tab_binding_id=tab_binding_id,
            wallet_address=wallet_address,
            chain_id=chain_id,
        )
        return jsonify(res), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@dashboard_bp.route("/api/admin/wallet/verify", methods=["POST"])
@permission_required("settings.manage")
def api_admin_wallet_verify():
    payload = request.get_json(silent=True) or {}
    try:
        res = verify_admin_wallet_signature(
            user_id=g.current_user["id"],
            user_reference=g.current_user["user_reference"],
            tab_binding_id=(payload.get("tab_binding_id") or g.tab_token or "").strip(),
            challenge_reference=(payload.get("challenge_reference") or "").strip(),
            wallet_address=(payload.get("wallet_address") or "").strip(),
            signature=(payload.get("signature") or "").strip(),
        )
        return jsonify(res), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


# =========================================================
# SCHEDULED / UPCOMING MODULE ROUTES (PERMISSION-ENFORCED)
# =========================================================
@dashboard_bp.route("/admin/final-approvals")
@permission_required("cases.close")
def admin_final_approvals():
    return redirect(url_for("dashboard.admin_cases", tab=g.tab_token, stage="Review Approved"))


@dashboard_bp.route("/admin/cases/history")
@permission_required("cases.view_all")
def admin_case_history():
    return redirect(url_for("dashboard.admin_cases", tab=g.tab_token, tab_name="history"))


@dashboard_bp.route("/admin/evidence")
@permission_required("evidence.view")
def admin_evidence():
    db = get_db()
    items = db.execute(
        """
        SELECT ei.evidence_id, c.case_id, ei.filename, ei.evidence_format, ei.integrity_status, ei.blockchain_status, ei.registered_at
        FROM evidence_items ei JOIN cases c ON ei.case_db_id = c.id
        ORDER BY ei.id DESC LIMIT 100
        """
    ).fetchall()
    rows = [[r["evidence_id"], r["case_id"], r["filename"], r["evidence_format"], r["integrity_status"], r["blockchain_status"], r["registered_at"]] for r in items]
    return _render_workspace(
        "admin/evidence_oversight.html",
        "Evidence Registry Oversight",
        breadcrumbs=["Forensic Evidence", "Evidence Registry"],
        module_title="Evidence Registry Oversight",
        module_subtitle="Read-only administrative oversight of all registered E01 and DD forensic disk images.",
        columns=["Evidence ID", "Case ID", "Filename", "Format", "Integrity", "Blockchain", "Registered UTC"],
        rows=rows,
    )


@dashboard_bp.route("/admin/evidence/hashes")
@permission_required("evidence.view")
def admin_hash_records():
    db = get_db()
    items = db.execute(
        """
        SELECT hr.record_ref, ei.evidence_id, hr.algorithm, hr.sha256_hash, hr.hashing_scope, hr.created_at
        FROM hash_records hr JOIN evidence_items ei ON hr.evidence_db_id = ei.id
        ORDER BY hr.id DESC LIMIT 100
        """
    ).fetchall()
    rows = [[r["record_ref"], r["evidence_id"], r["algorithm"], r["sha256_hash"], r["hashing_scope"], r["created_at"]] for r in items]
    return _render_workspace(
        "admin/evidence_oversight.html",
        "Cryptographic Hash Records",
        breadcrumbs=["Forensic Evidence", "Hash Records"],
        module_title="Cryptographic Hash Records",
        module_subtitle="Authoritative SHA-256 and SHA-512 forensic hash records calculated by Python hashlib.",
        columns=["Hash Ref", "Evidence ID", "Algorithm", "SHA-256 Digest", "Hashing Scope", "Completed UTC"],
        rows=rows,
    )


@dashboard_bp.route("/admin/evidence/verifications")
@permission_required("evidence.view")
def admin_verification_history():
    iv = get_integrity_verification_context(
        g.current_user,
        request.args.get("case_id", ""),
        request.args.get("evidence_id", ""),
        request.args.get("net", "ganache"),
        request.args.get("q", ""),
        request.args.get("result", "All"),
        request.args.get("mode", "All"),
    )
    return _render_workspace(
        "shared/integrity_verification.html",
        "Verification History & Integrity",
        breadcrumbs=["Forensic Evidence", "Verification History"],
        iv=iv,
        vtab=request.args.get("vtab", "history"),
    )


@dashboard_bp.route("/admin/custody")
@permission_required("custody.view")
def admin_custody():
    coc = get_custody_workspace_context(
        g.current_user,
        request.args.get("filter", "all"),
        request.args.get("q", ""),
        request.args.get("etype", "All"),
    )
    return _render_workspace(
        "shared/chain_of_custody.html",
        "Chain of Custody",
        breadcrumbs=["Forensic Evidence", "Chain of Custody"],
        coc=coc,
        ctab=request.args.get("ctab", "overview"),
    )


@dashboard_bp.route("/admin/evidence/certificates")
@permission_required("reports.view")
def admin_certificates():
    return redirect(url_for("reports.admin_reports_center", tab=g.tab_token, tab_view="certificates"))


@dashboard_bp.route("/admin/blockchain")
@role_required(["admin"])
def admin_blockchain():
    from backend.services.blockchain_control_service import get_blockchain_control_center_data
    net = (request.args.get("net") or "").strip().lower() or None
    bcc = get_blockchain_control_center_data(g.current_user, network_key=net)
    return _render_workspace(
        "admin/blockchain_control.html",
        "Blockchain Control Center",
        breadcrumbs=["Administration", "Blockchain Control Center"],
        bcc=bcc,
        btab=request.args.get("btab", "overview"),
    )


@dashboard_bp.route("/admin/blockchain/transactions")
@permission_required("blockchain.read")
def admin_transactions():
    db = get_db()
    txs = db.execute(
        "SELECT tx_ref, network_name, tx_hash, block_number, status, submitted_at FROM blockchain_transactions ORDER BY id DESC LIMIT 100"
    ).fetchall()
    rows = [[r["tx_ref"], r["network_name"], r["tx_hash"] or "Pending", r["block_number"] or "—", r["status"], r["submitted_at"]] for r in txs]
    return _render_workspace(
        "admin/evidence_oversight.html",
        "Blockchain Transaction History",
        breadcrumbs=["Blockchain", "Transaction History"],
        module_title="Blockchain Transaction History",
        module_subtitle="Confirmed, pending, and failed smart contract transactions across configured networks.",
        columns=["Tx Ref", "Network", "Transaction Hash", "Block", "Status", "Timestamp UTC"],
        rows=rows,
    )


@dashboard_bp.route("/admin/blockchain/contract")
@permission_required("blockchain.deploy")
def admin_smart_contract():
    return redirect(url_for("settings_bp.admin_system_settings", tab=g.tab_token, tab_view="blockchain"))


@dashboard_bp.route("/admin/blockchain/failed")
@permission_required("blockchain.read")
def admin_failed_txs():
    db = get_db()
    txs = db.execute(
        "SELECT tx_ref, network_name, error_message, status, submitted_at FROM blockchain_transactions WHERE status IN ('Failed', 'Pending') ORDER BY id DESC LIMIT 100"
    ).fetchall()
    rows = [[r["tx_ref"], r["network_name"], r["error_message"] or "Awaiting retry", r["status"], r["submitted_at"]] for r in txs]
    return _render_workspace(
        "admin/evidence_oversight.html",
        "Failed & Pending Blockchain Transactions",
        breadcrumbs=["Blockchain", "Failed Transactions"],
        module_title="Failed & Pending Blockchain Transactions",
        module_subtitle="Diagnostic ledger of failed or pending blockchain anchoring attempts.",
        columns=["Tx Ref", "Network", "Diagnostic / Error", "Status", "Timestamp UTC"],
        rows=rows,
    )


@dashboard_bp.route("/admin/users/add")
@permission_required("users.approve")
def admin_add_user():
    return redirect(url_for("dashboard.admin_users", tab=g.tab_token))


@dashboard_bp.route("/admin/roles-permissions")
@permission_required("users.view")
def admin_roles_permissions():
    return redirect(url_for("dashboard.admin_users", tab=g.tab_token, tab_name="roles"))


@dashboard_bp.route("/admin/wallets")
@permission_required("users.view")
def admin_wallet_management():
    return redirect(url_for("dashboard.admin_users", tab=g.tab_token, tab_name="wallets"))


@dashboard_bp.route("/admin/alerts")
@dashboard_bp.route("/admin/integrity-alerts")
@permission_required("audit.view")
def admin_alerts():
    cc = get_command_center_context(
        g.current_user,
        request.args.get("q", ""),
        request.args.get("severity", "All"),
        request.args.get("status", "All"),
        request.args.get("category", "All"),
        request.args.get("incident", ""),
    )
    return _render_workspace(
        "shared/integrity_command_center.html",
        "Evidence Integrity Command Center",
        breadcrumbs=["Governance", "Integrity Alerts"],
        cc=cc,
        ctab=request.args.get("ctab", "overview"),
    )


@dashboard_bp.route("/admin/reports")
@permission_required("reports.view")
def admin_reports():
    return redirect(url_for("reports.admin_reports_center", tab=g.tab_token, tab_view="overview"))


@dashboard_bp.route("/admin/reports/evidence")
@permission_required("reports.view")
def admin_evidence_reports():
    return redirect(url_for("reports.admin_reports_center", tab=g.tab_token, tab_view="my_reports"))


@dashboard_bp.route("/admin/reports/blockchain")
@permission_required("reports.view")
def admin_blockchain_reports():
    return redirect(url_for("reports.admin_reports_center", tab=g.tab_token, tab_view="proofs"))


@dashboard_bp.route("/admin/reports/custody")
@permission_required("reports.view")
def admin_custody_reports():
    coc = get_custody_workspace_context(g.current_user)
    return _render_workspace(
        "shared/chain_of_custody.html",
        "Chain of Custody Reports",
        breadcrumbs=["Reports", "Custody Reports"],
        coc=coc,
        ctab="history",
    )


@dashboard_bp.route("/admin/reports/security")
@permission_required("reports.view")
def admin_security_reports():
    return redirect(url_for("reports.admin_reports_center", tab=g.tab_token, tab_view="history"))


@dashboard_bp.route("/admin/settings/security")
@permission_required("settings.manage")
def admin_security_settings():
    return redirect(url_for("settings_bp.admin_system_settings", tab=g.tab_token, tab_view="security"))


@dashboard_bp.route("/admin/settings/notifications")
@permission_required("settings.manage")
def admin_notification_settings():
    return redirect(url_for("settings_bp.admin_system_settings", tab=g.tab_token, tab_view="notifications"))


@dashboard_bp.route("/admin/settings/storage")
@permission_required("settings.manage")
def admin_storage_settings():
    return redirect(url_for("settings_bp.admin_system_settings", tab=g.tab_token, tab_view="storage"))


@dashboard_bp.route("/admin/settings/backups")
@permission_required("settings.manage")
def admin_backups():
    return redirect(url_for("settings_bp.admin_system_settings", tab=g.tab_token, tab_view="backups"))


# Investigator Assigned Cases
@dashboard_bp.route("/investigator/cases")
@permission_required("cases.view_assigned")
def investigator_cases():
    rows, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    return _render_workspace("cases/assigned_list.html", "My Assigned Cases", breadcrumbs=["Investigation Center", "My Assigned Cases"], page_heading="My Assigned Cases", cases_list=rows)


@dashboard_bp.route("/investigator/examinations", methods=["GET", "POST"])
@permission_required("examinations.request")
def investigator_examinations():
    db = get_db()
    assigned_cases, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    req_case_id = request.args.get("case_id", "")
    selected_case = next((c for c in assigned_cases if c["case_id"] == req_case_id), assigned_cases[0] if assigned_cases else None)
    if request.method == "POST":
        cid = request.form.get("case_db_id", type=int)
        crow = db.execute("SELECT * FROM cases WHERE id = ? AND investigator_id = ?", (cid, g.current_user["id"])).fetchone()
        if not crow:
            return render_template("errors/403.html"), 403
        ref = create_examination_request(g.current_user, crow, request.form.get("scope", ""), request.form.get("priority", "Medium"), g.tab_token)
        return redirect(url_for("dashboard.investigator_examinations", tab=g.tab_token, success=f"Examination request {ref} submitted."))

    items = db.execute(
        """
        SELECT er.id AS req_id, er.request_ref AS ref, 'Examination Request' AS kind, c.case_id, er.examination_scope || ' (' || er.status || ')' AS summary, er.created_at
        FROM examination_requests er JOIN cases c ON er.case_db_id = c.id
        WHERE c.investigator_id = ?
        ORDER BY er.id DESC
        """,
        (g.current_user["id"],),
    ).fetchall()
    return _render_workspace("investigator/notes_exams.html", "Examination Requests", breadcrumbs=["Workspace", "Examination Requests"], page_heading="Examination Requests", assigned_cases=assigned_cases, selected_case=selected_case, timeline_items=items, error=request.args.get("error"), success=request.args.get("success"))


@dashboard_bp.route("/investigator/notes", methods=["GET", "POST"])
@permission_required("investigation.notes")
def investigator_notes():
    db = get_db()
    assigned_cases, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    req_case_id = request.args.get("case_id", "")
    selected_case = next((c for c in assigned_cases if c["case_id"] == req_case_id), assigned_cases[0] if assigned_cases else None)
    if request.method == "POST":
        cid = request.form.get("case_db_id", type=int)
        crow = db.execute("SELECT * FROM cases WHERE id = ? AND investigator_id = ?", (cid, g.current_user["id"])).fetchone()
        if not crow:
            return render_template("errors/403.html"), 403
        ref = add_investigation_note(g.current_user, cid, request.form.get("title", ""), request.form.get("content", ""), g.tab_token)
        return redirect(url_for("dashboard.investigator_notes", tab=g.tab_token, success=f"Investigation note {ref} saved."))

    items = db.execute(
        """
        SELECT n.note_ref AS ref, 'Note' AS kind, c.case_id, n.title || ': ' || n.content AS summary, n.created_at
        FROM investigation_notes n JOIN cases c ON n.case_db_id = c.id
        WHERE c.investigator_id = ?
        ORDER BY n.id DESC
        """,
        (g.current_user["id"],),
    ).fetchall()
    return _render_workspace("investigator/notes_exams.html", "Investigation Notes", breadcrumbs=["Workspace", "Investigation Notes"], page_heading="Investigation Notes", assigned_cases=assigned_cases, selected_case=selected_case, timeline_items=items, error=request.args.get("error"), success=request.args.get("success"))


@dashboard_bp.route("/investigator/custody", endpoint="investigator_custody")
@dashboard_bp.route("/investigator/custody-inbox", endpoint="investigator_custody_inbox")
@dashboard_bp.route("/investigator/evidence", endpoint="investigator_evidence")
@permission_required("evidence.view")
def investigator_custody():
    if request.endpoint == "dashboard.investigator_evidence":
        ctab = "my_custody"
    elif request.endpoint == "dashboard.investigator_custody_inbox":
        ctab = "incoming"
    else:
        ctab = (request.args.get("ctab") or "overview").strip()
    coc = get_custody_workspace_context(
        g.current_user,
        request.args.get("filter", "all"),
        request.args.get("q", ""),
        request.args.get("etype", "All"),
    )
    return _render_workspace(
        "shared/chain_of_custody.html",
        "Chain of Custody",
        breadcrumbs=["Evidence & Custody", "Chain of Custody"],
        coc=coc,
        ctab=ctab,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/investigator/custody/transfer", methods=["POST"])
@dashboard_bp.route("/examiner/custody/transfer", methods=["POST"], endpoint="examiner_initiate_transfer")
@permission_required("evidence.view")
def investigator_initiate_transfer():
    dest_ep = "dashboard.examiner_custody" if request.endpoint == "dashboard.examiner_initiate_transfer" else "dashboard.investigator_custody"
    try:
        res = initiate_custody_transfer(
            sender_user=g.current_user,
            evidence_db_id=request.form.get("evidence_db_id", type=int),
            to_user_id=request.form.get("to_user_id", type=int),
            purpose=request.form.get("purpose", "Return for examination"),
            location=request.form.get("location", "Digital Forensics Lab"),
            method=request.form.get("method", "Logical Handover"),
            condition_at_send=request.form.get("condition_at_send", "Intact"),
            seal_ref=request.form.get("seal_ref", ""),
            remarks=request.form.get("remarks", ""),
            session_token=g.tab_token,
        )
        return redirect(url_for(dest_ep, tab=g.tab_token, ctab="outgoing", success=f"Transfer {res['transfer_ref']} initiated."))
    except CustodyError as exc:
        return redirect(url_for(dest_ep, tab=g.tab_token, ctab="outgoing", error=exc.message))


@dashboard_bp.route("/investigator/custody/<int:transfer_id>/accept", methods=["POST"])
@permission_required("custody.accept")
def investigator_accept_custody(transfer_id: int):
    try:
        res = accept_custody_transfer(g.current_user, transfer_id, request.form.get("condition", "Intact"), request.form.get("remarks", ""), g.tab_token)
        return redirect(url_for("dashboard.investigator_custody_inbox", tab=g.tab_token, success=f"Custody {res['transfer_ref']} accepted."))
    except CustodyError as exc:
        return redirect(url_for("dashboard.investigator_custody_inbox", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/investigator/custody/<int:transfer_id>/reject", methods=["POST"])
@permission_required("custody.reject")
def investigator_reject_custody(transfer_id: int):
    try:
        res = reject_custody_transfer(g.current_user, transfer_id, request.form.get("reason", ""), g.tab_token)
        return redirect(url_for("dashboard.investigator_custody_inbox", tab=g.tab_token, success=f"Custody {res['transfer_ref']} rejected."))
    except CustodyError as exc:
        return redirect(url_for("dashboard.investigator_custody_inbox", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/api/custody/<int:transfer_id>/ack/challenge", methods=["POST"])
@role_required(["investigator", "examiner"])
def api_custody_ack_challenge(transfer_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        return jsonify(create_custody_wallet_challenge(g.current_user, transfer_id, payload.get("wallet_address", ""), g.tab_token, int(payload.get("chain_id", 1)))), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/<int:transfer_id>/ack/verify", methods=["POST"])
@role_required(["investigator", "examiner"])
def api_custody_ack_verify(transfer_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        return jsonify(verify_custody_wallet_acknowledgement(g.current_user, transfer_id, payload.get("challenge_reference", ""), payload.get("wallet_address", ""), payload.get("signature", ""))), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@dashboard_bp.route("/investigator/readiness")
@permission_required("cases.view_assigned")
def investigator_readiness():
    assigned_cases, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    req_case_id = request.args.get("case_id", "")
    selected_case = next((c for c in assigned_cases if c["case_id"] == req_case_id), assigned_cases[0] if assigned_cases else None)
    readiness = compute_case_readiness(selected_case) if selected_case else None
    return _render_workspace("investigator/readiness.html", "Case Readiness", breadcrumbs=["Workspace", "Case Readiness"], selected_case=selected_case, readiness=readiness)


@dashboard_bp.route("/investigator/findings", methods=["GET", "POST"])
@permission_required("investigation.notes")
def investigator_findings():
    assigned_cases, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    req_case_id = request.args.get("case_id") or request.form.get("case_id") or ""
    selected_case = next((c for c in assigned_cases if c["case_id"] == req_case_id), assigned_cases[0] if assigned_cases else None)
    if request.method == "POST" and selected_case:
        save_findings(g.current_user, selected_case["id"], request.form.to_dict(), request.form.get("amendment_note", ""), g.tab_token)
        return redirect(url_for("dashboard.investigator_findings", tab=g.tab_token, case_id=selected_case["case_id"], success="Investigation findings saved."))

    findings = get_findings_for_case(selected_case["id"]) if selected_case else None
    return _render_workspace("investigator/findings.html", "Findings", breadcrumbs=["Review", "Findings"], assigned_cases=assigned_cases, selected_case=selected_case, findings=findings, error=request.args.get("error"), success=request.args.get("success"))


@dashboard_bp.route("/investigator/integrity")
@permission_required("evidence.view")
def investigator_integrity():
    iv = get_integrity_verification_context(
        g.current_user,
        request.args.get("case_id", ""),
        request.args.get("evidence_id", ""),
        request.args.get("net", "ganache"),
        request.args.get("q", ""),
        request.args.get("result", "All"),
        request.args.get("mode", "All"),
    )
    return _render_workspace(
        "shared/integrity_verification.html",
        "Integrity Results",
        breadcrumbs=["Evidence & Custody", "Integrity Results"],
        iv=iv,
        vtab=request.args.get("vtab", "overview"),
    )


@dashboard_bp.route("/investigator/case-history")
@permission_required("cases.view_assigned")
def investigator_case_history():
    db = get_db()
    rows = db.execute("SELECT ch.* FROM case_history ch JOIN cases c ON ch.case_db_id = c.id WHERE c.investigator_id = ? ORDER BY ch.id DESC LIMIT 100", (g.current_user["id"],)).fetchall()
    return _render_workspace("investigator/custody.html", "Case History", breadcrumbs=["Records", "Case History"], ctab="timeline", custody_counts={"held": 0, "incoming": 0, "accepted": 0, "rejected": 0}, incoming_transfers=[], held_evidence=[], custody_timeline=[{"event_id": r["event_id"], "event_type": r["event_type"], "actor_name": r["actor_name"], "remarks": r["reason"] or r["new_value"], "timestamp": r["timestamp"]} for r in rows], eligible_recipients=[])


@dashboard_bp.route("/investigator/submit-review", methods=["GET", "POST"])
@permission_required("investigation.submit")
def investigator_submit_review():
    db = get_db()
    assigned_cases, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    req_case_id = request.args.get("case_id") or ""
    selected_case = next((c for c in assigned_cases if c["case_id"] == req_case_id), assigned_cases[0] if assigned_cases else None)

    if request.method == "POST":
        cid = request.form.get("case_db_id", type=int)
        crow = db.execute("SELECT * FROM cases WHERE id = ? AND investigator_id = ?", (cid, g.current_user["id"])).fetchone()
        if not crow:
            return render_template("errors/403.html"), 403
        try:
            submit_for_review(g.current_user, crow, request.form.get("report_version_id", type=int), g.tab_token)
            return redirect(url_for("dashboard.investigator_submit_review", tab=g.tab_token, case_id=crow["case_id"], success=f"Case {crow['case_id']} submitted for independent review."))
        except SubmissionError as exc:
            return redirect(url_for("dashboard.investigator_submit_review", tab=g.tab_token, case_id=crow["case_id"], error=exc.message))

    readiness = compute_case_readiness(selected_case) if selected_case else None
    case_reports = []
    if selected_case:
        case_reports = db.execute(
            "SELECT rv.id AS version_id, rv.version_label, rv.status, ir.report_id, ir.report_type FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE ir.case_db_id = ? ORDER BY rv.id DESC",
            (selected_case["id"],),
        ).fetchall()
    return _render_workspace("investigator/submit_review.html", "Submit for Review", breadcrumbs=["Review", "Submit for Review"], selected_case=selected_case, readiness=readiness, case_reports=case_reports, error=request.args.get("error"), success=request.args.get("success"))


@dashboard_bp.route("/investigator/returned")
@permission_required("cases.view_assigned")
def investigator_returned():
    db = get_db()
    rows = db.execute(
        """
        SELECT c.case_id, c.title, u.full_name AS reviewer_name, ir.id AS report_db_id, ir.report_id,
               rv.version_label, rs.reviewer_comments
        FROM review_submissions rs
        JOIN cases c ON rs.case_db_id = c.id
        JOIN users u ON rs.reviewer_id = u.id
        JOIN report_versions rv ON rs.report_version_id = rv.id
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        WHERE c.investigator_id = ? AND rs.status = 'Returned for Correction'
        ORDER BY rs.id DESC
        """,
        (g.current_user["id"],),
    ).fetchall()
    return _render_workspace("investigator/returned.html", "Returned Cases", breadcrumbs=["Review", "Returned Cases"], returned_rows=rows)


@dashboard_bp.route("/reviewer/submissions/<int:submission_id>/decide", methods=["POST"])
@permission_required("review.approve")
def reviewer_decide_submission(submission_id: int):
    try:
        process_review_decision(
            g.current_user,
            submission_id,
            request.form.get("decision", ""),
            request.form.get("comments", ""),
            request.form.get("required_corrections", ""),
            g.tab_token,
        )
        return redirect(url_for("dashboard.reviewer_assigned", tab=g.tab_token, success="Review decision recorded."))
    except SubmissionError as exc:
        return redirect(url_for("dashboard.reviewer_assigned", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/investigator/examinations/<int:req_id>/respond", methods=["POST"])
@permission_required("examinations.request")
def investigator_respond_clarification(req_id: int):
    try:
        res = respond_to_clarification(g.current_user, req_id, request.form.get("response_text", ""), g.tab_token)
        return redirect(url_for("dashboard.investigator_examinations", tab=g.tab_token, success=f"Clarification response sent for {res['request_ref']}."))
    except ExaminerServiceError as exc:
        return redirect(url_for("dashboard.investigator_examinations", tab=g.tab_token, error=exc.message))


# Forensic Examiner Laboratory Routes (Phase 08)
@dashboard_bp.route("/examiner/requests")
@dashboard_bp.route("/examiner/examinations", endpoint="examiner_examinations")
@permission_required("examinations.accept")
def examiner_examinations():
    status_tab = request.args.get("status", "All")
    priority = request.args.get("priority", "All")
    search = request.args.get("q", "")
    case_id = request.args.get("case_id", "")
    reqs = list_examination_requests(g.current_user, status_tab, priority, search, case_id)
    req_detail = None
    sel_id = request.args.get("req_id", type=int)
    if sel_id:
        req_detail = get_examination_request_detail(g.current_user, sel_id)
    elif reqs:
        req_detail = get_examination_request_detail(g.current_user, reqs[0]["id"])
    return _render_workspace(
        "examiner/requests.html",
        "Examination Requests",
        breadcrumbs=["Forensic Laboratory", "Examination Requests"],
        requests_list=reqs,
        selected_req=req_detail,
        status_tab=status_tab,
        priority_filter=priority,
        search_q=search,
        clarification_reasons=CLARIFICATION_REASONS,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/examiner/requests/<int:req_id>/accept", methods=["POST"])
@permission_required("examinations.accept")
def examiner_accept_request(req_id: int):
    try:
        res = accept_examination_request(g.current_user, req_id, g.tab_token)
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, success=f"Request {res['request_ref']} accepted."))
    except ExaminerServiceError as exc:
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, error=exc.message))


@dashboard_bp.route("/examiner/requests/<int:req_id>/begin", methods=["POST"])
@permission_required("examinations.accept")
def examiner_begin_request(req_id: int):
    try:
        res = begin_examination_request(g.current_user, req_id, g.tab_token)
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, success=f"Examination {res['request_ref']} is now In Progress."))
    except ExaminerServiceError as exc:
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, error=exc.message))


@dashboard_bp.route("/examiner/requests/<int:req_id>/complete", methods=["POST"])
@permission_required("examinations.accept")
def examiner_complete_request(req_id: int):
    next_url = (request.form.get("next_url") or "").strip()
    try:
        res = complete_examination_request(
            g.current_user,
            req_id,
            request.form.get("completion_notes", ""),
            g.tab_token,
        )
        msg = f"Examination {res['request_ref']} marked Completed. Investigator notified."
        if next_url and next_url.startswith("/"):
            sep = "&" if "?" in next_url else "?"
            return redirect(f"{next_url}{sep}success={msg}")
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, success=msg))
    except ExaminerServiceError as exc:
        if next_url and next_url.startswith("/"):
            sep = "&" if "?" in next_url else "?"
            return redirect(f"{next_url}{sep}error={exc.message}")
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, error=exc.message))


@dashboard_bp.route("/examiner/requests/<int:req_id>/clarify", methods=["POST"])
@permission_required("examinations.accept")
def examiner_clarify_request(req_id: int):
    try:
        res = request_clarification(
            g.current_user,
            req_id,
            request.form.get("reason_category", "Other"),
            request.form.get("question_text", ""),
            g.tab_token,
        )
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, success=f"Clarification requested on {res['request_ref']}."))
    except ExaminerServiceError as exc:
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, error=exc.message))


@dashboard_bp.route("/examiner/requests/<int:req_id>/return", methods=["POST"])
@permission_required("examinations.accept")
def examiner_return_request(req_id: int):
    try:
        res = return_examination_request(g.current_user, req_id, request.form.get("reason", ""), g.tab_token)
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, success=f"Request {res['request_ref']} returned to Investigator."))
    except ExaminerServiceError as exc:
        return redirect(url_for("dashboard.examiner_examinations", tab=g.tab_token, req_id=req_id, error=exc.message))


@dashboard_bp.route("/examiner/cases")
@permission_required("cases.view_assigned")
def examiner_cases():
    rows, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    return _render_workspace("cases/assigned_list.html", "Assigned Cases", breadcrumbs=["Forensic Laboratory", "Assigned Cases"], page_heading="Assigned Examination Cases", cases_list=rows)


@dashboard_bp.route("/examiner/evidence")
@dashboard_bp.route("/examiner/evidence-registry", endpoint="examiner_evidence_registry")
@permission_required("evidence.register")
def examiner_evidence_registry():
    etab = request.args.get("etab", "registered")
    search = request.args.get("q", "")
    fmt = request.args.get("fmt", "All")
    case_id = request.args.get("case_id", "")
    overview = get_evidence_registry_overview(g.current_user, search, fmt, case_id)
    if request.args.get("export") == "csv":
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Evidence ID", "Filename", "Format", "Size Bytes", "Case ID", "Hash Status", "Blockchain Status", "Integrity Status", "Registered At"])
        for it in overview["items"]:
            w.writerow([it["evidence_id"], it["filename"], it["evidence_format"], it.get("file_size_bytes", 0), it["case_id"], it.get("hash_status", "Pending"), it["blockchain_status"], it["integrity_status"], it["registered_at"]])
        return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=evidence_registry.csv"})
    return _render_workspace(
        "examiner/evidence.html",
        "Evidence Registry",
        breadcrumbs=["Forensic Laboratory", "Evidence Registry"],
        etab=etab,
        overview=overview,
        search_q=search,
        fmt_filter=fmt,
        case_filter=case_id,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/examiner/evidence/register")
@permission_required("evidence.register")
def examiner_evidence_register():
    eligible_cases = list_eligible_examiner_cases(g.current_user)
    req_case_id = request.args.get("case_id", "")
    selected_case = next((c for c in eligible_cases if c["case_id"] == req_case_id), eligible_cases[0] if eligible_cases else None)
    return _render_workspace(
        "examiner/evidence_register.html",
        "Register Evidence",
        breadcrumbs=["Forensic Laboratory", "Evidence Registry", "Register Evidence"],
        eligible_cases=eligible_cases,
        selected_case=selected_case,
        device_types=EV_DEVICE_TYPES,
        ewf_status=get_evidence_registry_overview(g.current_user)["ewf_status"],
    )


@dashboard_bp.route("/examiner/evidence/<evidence_id>")
@permission_required("evidence.view")
def examiner_evidence_detail(evidence_id: str):
    bundle = get_evidence_detail_bundle(g.current_user, evidence_id)
    if not bundle:
        return render_template("errors/403.html"), 403
    dtab = request.args.get("dtab", "overview")
    return _render_workspace(
        "examiner/evidence_detail.html",
        f"Evidence {evidence_id}",
        breadcrumbs=["Forensic Laboratory", "Evidence Registry", evidence_id],
        bundle=bundle,
        dtab=dtab,
    )


@dashboard_bp.route("/api/examiner/evidence/import/start", methods=["POST"])
@permission_required("evidence.register")
def api_evidence_import_start():
    payload = request.get_json(silent=True) or {}
    try:
        res = start_import_job(
            g.current_user,
            int(payload.get("case_db_id") or 0),
            int(payload.get("examination_request_id") or 0) or None,
            payload.get("storage_mode", "MANAGED_LOCAL_IMPORT"),
            payload.get("filenames") or [],
            int(payload.get("total_bytes") or 0),
            payload.get("metadata") or {},
            g.tab_token,
        )
        return jsonify(res), 200
    except EvidenceRegistryError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/examiner/evidence/import/<job_ref>/chunk", methods=["POST"])
@permission_required("evidence.register")
def api_evidence_import_chunk(job_ref: str):
    seg_idx = int(request.form.get("segment_index") or request.args.get("segment_index") or 1)
    offset = int(request.form.get("offset") or request.args.get("offset") or 0)
    if "chunk" in request.files:
        chunk_bytes = request.files["chunk"].read()
    else:
        chunk_bytes = request.get_data() or b""
    try:
        res = write_import_chunk(g.current_user, job_ref, seg_idx, offset, chunk_bytes)
        return jsonify(res), 200
    except EvidenceRegistryError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/examiner/evidence/import/<job_ref>/status")
@permission_required("evidence.register")
def api_evidence_import_status(job_ref: str):
    job = get_db().execute("SELECT job_ref, status, current_stage, processed_bytes, total_bytes, current_segment, segment_count, error_message FROM evidence_import_jobs WHERE job_ref = ? AND examiner_id = ?", (job_ref, g.current_user["id"])).fetchone()
    if not job:
        return jsonify({"error": "Import job not found."}), 404
    d = dict(job)
    d["percent"] = round((d["processed_bytes"] / d["total_bytes"]) * 100.0, 1) if d["total_bytes"] else 0.0
    return jsonify(d), 200


@dashboard_bp.route("/api/examiner/evidence/import/<job_ref>/cancel", methods=["POST"])
@permission_required("evidence.register")
def api_evidence_import_cancel(job_ref: str):
    try:
        cancel_import_job(g.current_user, job_ref, g.tab_token)
        return jsonify({"status": "Cancelled"}), 200
    except EvidenceRegistryError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/examiner/evidence/import/<job_ref>/retry", methods=["POST"])
@permission_required("evidence.register")
def api_evidence_import_retry(job_ref: str):
    try:
        retry_import_job(g.current_user, job_ref, g.tab_token)
        return jsonify({"status": "Queued"}), 200
    except EvidenceRegistryError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/examiner/evidence/import/<job_ref>/finalize", methods=["POST"])
@permission_required("evidence.register")
def api_evidence_import_finalize(job_ref: str):
    try:
        res = finalize_import_job(g.current_user, job_ref, g.tab_token)
        return jsonify(res), 200
    except EvidenceRegistryError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/examiner/hash-engine")
@permission_required("evidence.hash")
def examiner_hash_engine():
    htab = request.args.get("htab", "calculate")
    case_id = request.args.get("case_id", "")
    ev_id = request.args.get("evidence_id", "")
    search = request.args.get("q", "")
    algo = request.args.get("algo", "All")
    res_f = request.args.get("res", "All")
    overview = get_hash_engine_overview(g.current_user, case_id, ev_id, search, algo, res_f)
    if request.args.get("export") == "csv":
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Record Ref", "Evidence ID", "Case ID", "Algorithm", "SHA-256", "SHA-512", "Scope", "Operation", "Result", "Calculated By", "Date"])
        for h in overview["history"]:
            w.writerow([h["record_ref"], h["ev_code"], h["case_id"], h["algorithm"], h.get("sha256_hash") or "", h.get("sha512_hash") or "", h["hashing_scope"], h["operation_type"], h["verification_result"], h["calculated_by_name"], h["created_at"]])
        return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=hash_history.csv"})
    return _render_workspace(
        "examiner/hash_engine.html",
        "Hash Engine",
        breadcrumbs=["Forensic Laboratory", "Hash Engine"],
        htab=htab,
        overview=overview,
        op_modes=HASH_OP_MODES,
        search_q=search,
        algo_filter=algo,
        res_filter=res_f,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/api/examiner/hash/start", methods=["POST"])
@permission_required("evidence.hash")
def api_examiner_hash_start():
    payload = request.get_json(silent=True) or {}
    try:
        res = start_hash_job(
            g.current_user,
            int(payload.get("evidence_db_id") or 0),
            payload.get("algorithm", "BOTH"),
            payload.get("operation_mode", "Initial Evidence Hashing"),
            int(payload.get("chunk_size_bytes") or 4 * 1024 * 1024),
            synchronous=bool(payload.get("synchronous", False)),
            session_token=g.tab_token,
        )
        return jsonify(res), 200
    except HashEngineError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/examiner/hash/jobs/<job_ref>/status")
@permission_required("evidence.hash")
def api_examiner_hash_status(job_ref: str):
    row = get_db().execute(
        "SELECT hj.*, e.evidence_id AS ev_code, e.filename FROM hash_jobs hj JOIN evidence_items e ON hj.evidence_db_id = e.id WHERE hj.job_ref = ?",
        (job_ref,),
    ).fetchone()
    if not row:
        return jsonify({"error": "Hash job not found."}), 404
    d = dict(row)
    d["percent"] = round((d["processed_bytes"] / d["total_bytes"]) * 100.0, 1) if d["total_bytes"] else 0.0
    d["remaining_bytes"] = max(0, (d["total_bytes"] or 0) - (d["processed_bytes"] or 0))
    return jsonify(d), 200


@dashboard_bp.route("/api/examiner/hash/jobs/<job_ref>/cancel", methods=["POST"])
@permission_required("evidence.hash")
def api_examiner_hash_cancel(job_ref: str):
    try:
        cancel_hash_job(g.current_user, job_ref, g.tab_token)
        return jsonify({"status": "Cancelled"}), 200
    except HashEngineError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/examiner/hash/jobs/<job_ref>/retry", methods=["POST"])
@permission_required("evidence.hash")
def api_examiner_hash_retry(job_ref: str):
    try:
        res = retry_hash_job(g.current_user, job_ref, session_token=g.tab_token)
        return jsonify(res), 200
    except HashEngineError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/examiner/hash/compare", methods=["POST"])
@permission_required("evidence.verify")
def api_examiner_hash_compare():
    payload = request.get_json(silent=True) or {}
    try:
        res = compare_evidence_hashes(
            g.current_user,
            int(payload.get("evidence_db_id") or 0),
            payload.get("expected_sha256", ""),
            payload.get("expected_sha512", ""),
            payload.get("expected_scope", ""),
            g.tab_token,
        )
        return jsonify(res), 200
    except HashEngineError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/examiner/processing-queue")
@permission_required("evidence.hash")
def examiner_processing_queue():
    jobs = list_processing_jobs(g.current_user)
    return _render_workspace(
        "examiner/processing_queue.html",
        "Processing Queue",
        breadcrumbs=["Forensic Laboratory", "Processing Queue"],
        jobs=jobs,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/examiner/processing-queue/<int:job_id>/cancel", methods=["POST"])
@permission_required("evidence.hash")
def examiner_cancel_job(job_id: int):
    try:
        cancel_processing_job(g.current_user, job_id, g.tab_token)
        return redirect(url_for("dashboard.examiner_processing_queue", tab=g.tab_token, success="Processing job cancelled."))
    except ExaminerServiceError as exc:
        return redirect(url_for("dashboard.examiner_processing_queue", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/examiner/blockchain")
@permission_required("blockchain.anchor")
def examiner_blockchain():
    from backend.services.blockchain_control_service import get_authoritative_network_config, get_blockchain_overview_analytics
    bc_tab = request.args.get("btab", "overview")
    net = (request.args.get("net") or "").strip().lower() or get_authoritative_network_config()["network_key"]
    highlight_block = request.args.get("block", "")
    highlight_tx = request.args.get("tx", "")
    try:
        bc = get_blockchain_dashboard_data(g.current_user, network=net)
    except BlockchainServiceError as exc:
        return render_template("errors/403.html"), exc.status_code
    overview = get_blockchain_overview_analytics(g.current_user, network_key=net)
    dual_list = [compare_dual_network_proofs(e["id"]) for e in bc["evidence_list"][:20]]
    return _render_workspace(
        "examiner/blockchain.html",
        "Blockchain Registry & Explorer",
        breadcrumbs=["Forensic Laboratory", "Blockchain Registry"],
        bc=bc,
        overview=overview,
        bc_tab=bc_tab,
        net=bc["network_key"],
        dual_list=dual_list,
        highlight_block=highlight_block,
        highlight_tx=highlight_tx,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/api/blockchain/anchor", methods=["POST"])
@permission_required("blockchain.anchor")
def api_blockchain_anchor():
    payload = request.get_json(silent=True) or {}
    try:
        res = anchor_evidence_on_ganache(g.current_user, int(payload.get("evidence_db_id") or 0), g.tab_token)
        return jsonify(res), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/blockchain/verify", methods=["POST"])
@permission_required("blockchain.read")
def api_blockchain_verify():
    payload = request.get_json(silent=True) or {}
    try:
        res = verify_evidence_on_blockchain(g.current_user, int(payload.get("evidence_db_id") or 0), g.tab_token)
        return jsonify(res), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/blockchain/blocks")
@permission_required("blockchain.read")
def api_blockchain_blocks():
    limit = min(50, max(1, request.args.get("limit", default=10, type=int)))
    start_b = request.args.get("start", type=int)
    net = request.args.get("net", "ganache")
    try:
        return jsonify(get_blocks_window(limit=limit, start_block=start_b, network=net)), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/blockchain/block/<block_ref>")
@permission_required("blockchain.read")
def api_blockchain_block_detail(block_ref: str):
    net = request.args.get("net", "ganache")
    d = get_block_detail(block_ref, network=net)
    if not d:
        return jsonify({"error": "Block not found or RPC unavailable."}), 404
    return jsonify(d), 200


@dashboard_bp.route("/api/blockchain/fees")
@permission_required("blockchain.anchor")
def api_blockchain_fees():
    net = request.args.get("net", "sepolia")
    ev_id = request.args.get("evidence_db_id", type=int) or 0
    addr = request.args.get("address", "")
    try:
        return jsonify(estimate_eip1559_fees(net, ev_id, addr)), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/blockchain/prepare-tx", methods=["POST"])
@permission_required("blockchain.anchor")
def api_blockchain_prepare_tx():
    payload = request.get_json(silent=True) or {}
    try:
        res = prepare_metamask_tx(
            g.current_user,
            int(payload.get("evidence_db_id") or 0),
            payload.get("network", "sepolia"),
            payload.get("wallet_address", ""),
        )
        return jsonify(res), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/blockchain/verify-tx", methods=["POST"])
@permission_required("blockchain.anchor")
def api_blockchain_verify_tx():
    payload = request.get_json(silent=True) or {}
    try:
        res = verify_and_record_submitted_tx(
            g.current_user,
            int(payload.get("evidence_db_id") or 0),
            payload.get("network", "sepolia"),
            payload.get("tx_hash", ""),
            payload.get("wallet_address", ""),
            payload.get("signing_mode", "METAMASK_USER"),
            g.tab_token,
        )
        return jsonify(res), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/blockchain/dual-compare/<int:ev_id>")
@permission_required("blockchain.read")
def api_blockchain_dual_compare(ev_id: int):
    try:
        return jsonify(compare_dual_network_proofs(ev_id)), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/blockchain/tx/<tx_hash>")
@permission_required("blockchain.read")
def api_blockchain_tx_detail(tx_hash: str):
    d = get_transaction_detail(tx_hash)
    if not d:
        return jsonify({"error": "Transaction not found or RPC unavailable."}), 404
    return jsonify(d), 200


@dashboard_bp.route("/api/blockchain/overview-analytics")
@permission_required("blockchain.read")
def api_blockchain_overview_analytics():
    from backend.services.blockchain_control_service import get_blockchain_overview_analytics
    net = (request.args.get("net") or "").strip().lower() or None
    days = request.args.get("days", default=30, type=int)
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")
    return jsonify(get_blockchain_overview_analytics(g.current_user, network_key=net, days=days, date_from=date_from, date_to=date_to)), 200


@dashboard_bp.route("/api/blockchain/registrar", methods=["POST"])
@permission_required("blockchain.deploy")
def api_blockchain_registrar():
    payload = request.get_json(silent=True) or {}
    try:
        th = manage_registrar_role(g.current_user, payload.get("address", ""), payload.get("action", "grant"), g.tab_token)
        return jsonify({"tx_hash": th}), 200
    except BlockchainServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/examiner/integrity-verification")
@dashboard_bp.route("/examiner/verification")
@dashboard_bp.route("/examiner/integrity", endpoint="examiner_integrity")
@permission_required("evidence.verify")
def examiner_integrity():
    iv = get_integrity_verification_context(
        g.current_user,
        request.args.get("case_id", ""),
        request.args.get("evidence_id", ""),
        request.args.get("net", "ganache"),
        request.args.get("q", ""),
        request.args.get("result", "All"),
        request.args.get("mode", "All"),
    )
    return _render_workspace(
        "shared/integrity_verification.html",
        "Three-Way Integrity Verification",
        breadcrumbs=["Forensic Laboratory", "Integrity Verification"],
        iv=iv,
        vtab=request.args.get("vtab", "overview"),
    )


@dashboard_bp.route("/api/integrity/verify", methods=["POST"])
@permission_required("evidence.verify")
def api_integrity_verify():
    try:
        if request.content_type and "multipart/form-data" in request.content_type:
            ev_id = int(request.form.get("evidence_db_id") or 0)
            mode = request.form.get("mode", "MODE_02_COPY")
            network = request.form.get("network", "ganache")
            purpose = request.form.get("purpose", "Independent Copy Verification")
            up = request.files.get("copy_file")
            if not up or not up.filename:
                return jsonify({"error": "Independent copy file is required for MODE_02_COPY."}), 400
            tmp_dir = Path(current_app.config.get("EVIDENCE_STAGING_DIR") or (Path(current_app.root_path).parent / "storage" / "evidence" / "_staging")) / "verify_copies"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            safe_name = f"{uuid.uuid4().hex}_{Path(up.filename).name}"
            tmp_path = tmp_dir / safe_name
            up.save(str(tmp_path))
            res = {}
            try:
                res = execute_three_way_verification(
                    g.current_user, ev_id, mode=mode, network=network, purpose=purpose,
                    copy_file_path=str(tmp_path), copy_filename=Path(up.filename).name,
                    session_token=g.tab_token,
                )
            finally:
                if res.get("overall_result") != "FILE_INTEGRITY_MISMATCH":
                    tmp_path.unlink(missing_ok=True)
            return jsonify(res), 200

        payload = request.get_json(silent=True) or {}
        ev_id = int(payload.get("evidence_db_id") or 0)
        mode = payload.get("mode", "MODE_04_THREE_WAY")
        network = payload.get("network", "ganache")
        purpose = payload.get("purpose", "Routine Three-Way Integrity Verification")
        sync = bool(payload.get("synchronous", True))
        res = start_verification_job(
            current_app._get_current_object(),
            g.current_user,
            ev_id,
            mode=mode,
            network=network,
            purpose=purpose,
            synchronous=sync,
            session_token=g.tab_token,
        )
        return jsonify(res), 200
    except IntegrityVerificationError as exc:
        return jsonify({"error": exc.message}), exc.status_code



@dashboard_bp.route("/api/integrity/job/<job_ref>")
@permission_required("evidence.verify")
def api_integrity_job_status(job_ref: str):
    row = get_db().execute("SELECT * FROM verification_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not row:
        return jsonify({"error": "Verification job not found."}), 404
    d = dict(row)
    tot = d["total_bytes"] or 1
    d["progress_pct"] = round(min(100.0, (d["processed_bytes"] / tot) * 100.0), 1) if d["total_bytes"] else (100.0 if d["status"] == "Completed" else 0.0)
    return jsonify(d), 200


@dashboard_bp.route("/api/integrity/job/<job_ref>/cancel", methods=["POST"])
@permission_required("evidence.verify")
def api_integrity_job_cancel(job_ref: str):
    try:
        cancel_verification_job(g.current_user, job_ref)
        return jsonify({"status": "Cancelled"}), 200
    except IntegrityVerificationError as exc:
        return jsonify({"error": exc.message}), exc.status_code



@dashboard_bp.route("/api/integrity/finding", methods=["POST"])
@permission_required("evidence.verify")
def api_integrity_finding():
    payload = request.get_json(silent=True) or {}
    try:
        fref = record_verification_finding(
            g.current_user,
            payload.get("verification_ref", ""),
            payload.get("severity", "Medium"),
            payload.get("summary", ""),
            payload.get("details", ""),
        )
        return jsonify({"finding_ref": fref}), 200
    except IntegrityVerificationError as exc:
        return jsonify({"error": exc.message}), exc.status_code



@dashboard_bp.route("/api/integrity/report", methods=["POST"])
@permission_required("evidence.verify")
def api_integrity_report():
    payload = request.get_json(silent=True) or {}
    vref = payload.get("verification_ref", "")
    db = get_db()
    v = db.execute("SELECT * FROM three_way_verifications WHERE verification_ref = ?", (vref,)).fetchone()
    if not v:
        return jsonify({"error": "Verification record not found."}), 404
    if v["overall_result"] not in ("INTEGRITY_VERIFIED", "FILE_INTEGRITY_MISMATCH", "LOCAL_INTEGRITY_VERIFIED"):
        remarks = f"NON-CERTIFIED VERIFICATION REPORT ({v['overall_result']}): {v['result_summary']}"
    else:
        remarks = f"Verification {vref} ({v['overall_result']}) on {v['network']}: {v['result_summary']}"
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (v["case_db_id"],)).fetchone()
    try:
        pdf = generate_pdf_report(
            author_user=g.current_user,
            case_row=case_row,
            report_type="Three-Way Integrity Verification Report",
            title=f"Three-Way Integrity Report — {vref}",
            included_sections=["case_info", "evidence", "findings"],
            confidentiality="Restricted",
            remarks=remarks,
            draft_watermark=(v["overall_result"] != "INTEGRITY_VERIFIED"),
            session_token=g.tab_token,
        )
        return jsonify(pdf), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@dashboard_bp.route("/api/integrity/demo/<scenario>", methods=["POST"])
@permission_required("evidence.verify")
def api_integrity_demo(scenario: str):
    """Run real isolated synthetic demonstration scenarios (valid, mismatch, unavailable)."""
    import hashlib as _hl
    import io as _io
    from backend.services.blockchain_service import anchor_evidence_on_ganache
    from backend.services.hash_engine_service import start_hash_job

    db = get_db()
    now = utc_now_iso()
    sfx = uuid.uuid4().hex[:6].upper()
    uid = g.current_user["id"]
    case_db_id = db.execute(
        "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (f"DEMO-2026-{sfx}", f"Synthetic Demo ({scenario.upper()})", "Phase 14 Three-Way Demo", "Digital Forensics", "Examination", uid, uid, uid, now, now, "Medium"),
    ).lastrowid

    synth_dir = Path(current_app.config.get("EVIDENCE_STORAGE_DIR") or (Path(current_app.root_path).parent / "storage" / "evidence")) / "demo_synth"
    synth_dir.mkdir(parents=True, exist_ok=True)
    fpath = synth_dir / f"demo_{scenario}_{sfx}.dd"
    raw_bytes = f"FORENSIC_REGISTRY_PHASE_14_DEMO_{scenario}_{sfx}_".encode("utf-8") * 64
    fpath.write_bytes(raw_bytes)
    s256 = _hl.sha256(raw_bytes).hexdigest()
    s512 = _hl.sha512(raw_bytes).hexdigest()

    ev_code = f"EVD-DEMO-{sfx}"
    ev_uid = str(uuid.uuid4())
    ev_db_id = db.execute(
        """
        INSERT INTO evidence_items (
            evidence_id, evidence_uid, case_db_id, filename, evidence_format, description,
            file_size_bytes, sha256_hash, sha512_hash, hash_status, hashing_scope,
            blockchain_status, integrity_status, registered_by, registered_at
        ) VALUES (?, ?, ?, ?, 'DD', 'Synthetic Demo Disk Image', ?, ?, ?, 'Completed', 'RAW_FILE_BYTES', 'Unanchored', 'Pending', ?, ?)
        """,
        (ev_code, ev_uid, case_db_id, fpath.name, len(raw_bytes), s256, s512, uid, now),
    ).lastrowid
    db.execute(
        """
        INSERT INTO evidence_segments (
            evidence_db_id, segment_index, original_filename, stored_filename, stored_path, size_bytes, validation_status
        ) VALUES (?, 1, ?, ?, ?, ?, 'Validated')
        """,
        (ev_db_id, fpath.name, fpath.name, str(fpath), len(raw_bytes)),
    )
    db.commit()

    start_hash_job(g.current_user, ev_db_id, algorithm="BOTH", operation_mode="Initial Evidence Hashing", synchronous=True, session_token=g.tab_token)
    anchor_evidence_on_ganache(g.current_user, ev_db_id, session_token=g.tab_token)

    if scenario == "valid":
        res = execute_three_way_verification(g.current_user, ev_db_id, mode="MODE_04_THREE_WAY", network="ganache", purpose="Demo Scenario A — Valid Evidence", session_token=g.tab_token)
    elif scenario == "mismatch":
        copy_path = synth_dir / f"demo_modified_copy_{sfx}.dd"
        mod = bytearray(raw_bytes)
        mod[10] = (mod[10] + 1) % 256
        copy_path.write_bytes(bytes(mod))
        res = execute_three_way_verification(
            g.current_user, ev_db_id, mode="MODE_04_THREE_WAY", network="ganache",
            purpose="Demo Scenario B — 1-Byte Modified Copy",
            copy_file_path=str(copy_path), copy_filename=copy_path.name, session_token=g.tab_token,
        )
    elif scenario == "unavailable":
        res = execute_three_way_verification(g.current_user, ev_db_id, mode="MODE_04_THREE_WAY", network="sepolia", purpose="Demo Scenario C — Network Unavailable", session_token=g.tab_token)
    else:
        return jsonify({"error": "Unknown demo scenario."}), 400
    return jsonify(res), 200


@dashboard_bp.route("/examiner/integrity-alerts")
@permission_required("evidence.verify")
def examiner_integrity_alerts():
    cc = get_command_center_context(
        g.current_user,
        request.args.get("q", ""),
        request.args.get("severity", "All"),
        request.args.get("status", "All"),
        request.args.get("category", "All"),
        request.args.get("incident", ""),
    )
    return _render_workspace(
        "shared/integrity_command_center.html",
        "Evidence Integrity Command Center",
        breadcrumbs=["Forensic Laboratory", "Integrity Alerts"],
        cc=cc,
        ctab=request.args.get("ctab", "overview"),
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/investigator/integrity-alerts")
@permission_required("evidence.view")
def investigator_integrity_alerts():
    cc = get_command_center_context(
        g.current_user,
        request.args.get("q", ""),
        request.args.get("severity", "All"),
        request.args.get("status", "All"),
        request.args.get("category", "All"),
        request.args.get("incident", ""),
    )
    return _render_workspace(
        "shared/integrity_command_center.html",
        "Evidence Integrity Command Center",
        breadcrumbs=["Evidence & Custody", "Integrity Alerts"],
        cc=cc,
        ctab=request.args.get("ctab", "overview"),
    )


@dashboard_bp.route("/api/monitoring/check-metadata", methods=["POST"])
@permission_required("evidence.verify")
def api_monitoring_check_metadata():
    payload = request.get_json(silent=True) or {}
    try:
        res = run_lightweight_metadata_check(g.current_user, int(payload.get("evidence_db_id") or 0), trigger_source="ON_DEMAND", network=payload.get("network", "ganache"))
        return jsonify(res), 200
    except MonitoringIncidentError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/monitoring/verify-now", methods=["POST"])
@permission_required("evidence.verify")
def api_monitoring_verify_now():
    payload = request.get_json(silent=True) or {}
    try:
        res = run_full_monitoring_verification(g.current_user, int(payload.get("evidence_db_id") or 0), network=payload.get("network", "ganache"), trigger_source="ON_DEMAND")
        return jsonify(res), 200
    except MonitoringIncidentError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/monitoring/policy", methods=["POST"])
@permission_required("evidence.view")
def api_monitoring_policy():
    payload = request.get_json(silent=True) or {}
    try:
        pref = create_or_update_policy(
            g.current_user,
            payload.get("scope_type", "GLOBAL"),
            payload.get("scope_value", "ALL"),
            int(payload.get("metadata_interval_mins") or 15),
            int(payload.get("crypto_interval_mins") or 360),
            payload.get("network", "ganache"),
            bool(payload.get("enabled", True)),
            bool(payload.get("paused", False)),
            payload.get("reason", ""),
            g.tab_token,
        )
        return jsonify({"policy_ref": pref}), 200
    except MonitoringIncidentError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/incidents/<int:inc_id>/transition", methods=["POST"])
@permission_required("evidence.view")
def api_incident_transition(inc_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        transition_incident_status(
            g.current_user, inc_id,
            payload.get("new_status", ""),
            payload.get("reason", ""),
            payload.get("verification_ref", ""),
            payload.get("resolution_classification", ""),
            g.tab_token,
        )
        return jsonify({"status": payload.get("new_status")}), 200
    except MonitoringIncidentError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/incidents/<int:inc_id>/assign", methods=["POST"])
@permission_required("users.view")
def api_incident_assign(inc_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        assign_incident(
            g.current_user, inc_id,
            payload.get("investigator_id"), payload.get("examiner_id"), payload.get("reviewer_id"),
            payload.get("priority", "High"), payload.get("deadline", ""), payload.get("instructions", ""),
            g.tab_token,
        )
        return jsonify({"assigned": True}), 200
    except MonitoringIncidentError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/incidents/<int:inc_id>/finding", methods=["POST"])
@permission_required("evidence.view")
def api_incident_finding(inc_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        fref = add_incident_finding(g.current_user, inc_id, payload.get("finding_type", "Technical Note"), payload.get("summary", ""), payload.get("details", ""))
        return jsonify({"finding_ref": fref}), 200
    except MonitoringIncidentError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/incidents/<int:inc_id>/report", methods=["POST"])
@permission_required("evidence.view")
def api_incident_report(inc_id: int):
    db = get_db()
    inc = db.execute("SELECT * FROM integrity_incidents WHERE id = ?", (inc_id,)).fetchone()
    if not inc:
        return jsonify({"error": "Incident not found."}), 404
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (inc["case_db_id"],)).fetchone()
    pdf = generate_pdf_report(
        author_user=g.current_user,
        case_row=case_row,
        report_type="Forensic Evidence Integrity Incident Report",
        title=f"Integrity Incident Report — {inc['incident_ref']}",
        included_sections=["case_info", "evidence", "custody", "findings"],
        confidentiality="Restricted",
        remarks=f"{inc['incident_ref']} ({inc['severity']} / {inc['category']}): {inc['finding_summary']}",
        draft_watermark=(inc["status"] not in ("Resolved", "Closed")),
        session_token=g.tab_token,
    )
    return jsonify(pdf), 200


@dashboard_bp.route("/api/monitoring/demo/<scenario>", methods=["POST"])
@permission_required("evidence.verify")
def api_monitoring_demo(scenario: str):
    """Isolated synthetic Tamper Detection & Incident Management Demonstration Lab (Scenarios A-E)."""
    import hashlib as _hl
    from backend.services.blockchain_service import anchor_evidence_on_ganache
    from backend.services.hash_engine_service import start_hash_job

    db = get_db()
    now = utc_now_iso()
    sfx = uuid.uuid4().hex[:6].upper()
    uid = g.current_user["id"]
    case_db_id = db.execute(
        "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (f"MDEMO-2026-{sfx}", f"Monitoring Demo ({scenario.upper()})", "Phase 15 Tamper Detection Lab", "Digital Forensics", "Examination", uid, uid, uid, now, now, "High"),
    ).lastrowid

    synth_dir = Path(current_app.config.get("EVIDENCE_STORAGE_DIR") or (Path(current_app.root_path).parent / "storage" / "evidence")) / "demo_mon"
    synth_dir.mkdir(parents=True, exist_ok=True)
    fpath = synth_dir / f"mon_{scenario}_{sfx}.dd"
    raw_bytes = f"PHASE_15_TAMPER_LAB_{scenario}_{sfx}_".encode("utf-8") * 64
    fpath.write_bytes(raw_bytes)
    s256 = _hl.sha256(raw_bytes).hexdigest()
    s512 = _hl.sha512(raw_bytes).hexdigest()

    ev_db_id = db.execute(
        """INSERT INTO evidence_items (
               evidence_id, evidence_uid, case_db_id, filename, evidence_format, description,
               file_size_bytes, sha256_hash, sha512_hash, hash_status, hashing_scope,
               blockchain_status, integrity_status, registered_by, registered_at
           ) VALUES (?, ?, ?, ?, 'DD', 'Phase 15 Synthetic Lab Image', ?, ?, ?, 'Completed', 'RAW_FILE_BYTES', 'Unanchored', 'Pending', ?, ?)""",
        (f"EVD-MON-{sfx}", str(uuid.uuid4()), case_db_id, fpath.name, len(raw_bytes), s256, s512, uid, now),
    ).lastrowid
    db.execute(
        """INSERT INTO evidence_segments (
               evidence_db_id, segment_index, original_filename, stored_filename, stored_path, size_bytes, validation_status
           ) VALUES (?, 1, ?, ?, ?, ?, 'Validated')""",
        (ev_db_id, fpath.name, fpath.name, str(fpath), len(raw_bytes)),
    )
    db.commit()

    start_hash_job(g.current_user, ev_db_id, algorithm="BOTH", operation_mode="Initial Evidence Hashing", synchronous=True, session_token=g.tab_token)
    anchor_evidence_on_ganache(g.current_user, ev_db_id, session_token=g.tab_token)

    if scenario == "valid":
        res = run_full_monitoring_verification(g.current_user, ev_db_id, network="ganache", trigger_source="DEMO_LAB")
        return jsonify(res), 200
    if scenario == "one_byte":
        # Modify 1 byte in isolated synthetic test fixture and run lightweight check -> triggers Layer 3+4!
        run_lightweight_metadata_check(g.current_user, ev_db_id, trigger_source="DEMO_BASELINE", network="ganache")
        mod = bytearray(raw_bytes)
        mod[15] = (mod[15] + 1) % 256
        fpath.write_bytes(bytes(mod))
        res = run_lightweight_metadata_check(g.current_user, ev_db_id, trigger_source="DEMO_ONE_BYTE", network="ganache")
        return jsonify(res), 200
    if scenario == "missing":
        fpath.unlink(missing_ok=True)
        res = run_lightweight_metadata_check(g.current_user, ev_db_id, trigger_source="DEMO_MISSING", network="ganache")
        return jsonify(res), 200
    if scenario == "bc_unavail":
        res = run_full_monitoring_verification(g.current_user, ev_db_id, network="sepolia", trigger_source="DEMO_BC_UNAVAIL")
        return jsonify(res), 200
    return jsonify({"error": "Unknown monitoring demo scenario."}), 400


@dashboard_bp.route("/examiner/integrity-alerts/<int:incident_id>/explain", methods=["POST"])
@permission_required("evidence.verify")
def examiner_explain_incident(incident_id: int):
    try:
        submit_incident_explanation(g.current_user, incident_id, request.form.get("explanation", ""), g.tab_token)
        return redirect(url_for("dashboard.examiner_integrity_alerts", tab=g.tab_token, success="Technical explanation recorded."))
    except ExaminerServiceError as exc:
        return redirect(url_for("dashboard.examiner_integrity_alerts", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/examiner/custody")
@dashboard_bp.route("/examiner/handover", endpoint="examiner_handover")
@dashboard_bp.route("/examiner/custody-history", endpoint="examiner_custody_history")
@permission_required("custody.view")
def examiner_custody():
    ctab = "outgoing" if request.endpoint == "dashboard.examiner_handover" else ("history" if request.endpoint == "dashboard.examiner_custody_history" else request.args.get("ctab", "overview"))
    coc = get_custody_workspace_context(
        g.current_user,
        request.args.get("filter", "all"),
        request.args.get("q", ""),
        request.args.get("etype", "All"),
    )
    return _render_workspace(
        "shared/chain_of_custody.html",
        "Chain of Custody",
        breadcrumbs=["Forensic Laboratory", "Chain of Custody"],
        coc=coc,
        ctab=ctab,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/api/custody/transfer", methods=["POST"])
@permission_required("evidence.view")
def api_custody_transfer():
    payload = request.get_json(silent=True) or {}
    try:
        res = initiate_custody_transfer(
            g.current_user,
            int(payload.get("evidence_db_id") or 0),
            int(payload.get("to_user_id") or 0),
            payload.get("purpose", "Forensic Examination"),
            payload.get("location", "Forensic Lab"),
            payload.get("method", "Protected Digital Handover"),
            payload.get("condition_at_send", "Intact"),
            payload.get("seal_ref", ""),
            payload.get("remarks", ""),
            g.tab_token,
            transfer_type=payload.get("transfer_type", "Digital Evidence Handover"),
            source_location=payload.get("source_location", ""),
            destination_location=payload.get("destination_location", ""),
            expected_return_date=payload.get("expected_return_date", ""),
            require_integrity_check=bool(payload.get("require_integrity_check", True)),
        )
        return jsonify(res), 200
    except CustodyError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/transfer/<int:trf_id>/accept", methods=["POST"])
@permission_required("evidence.view")
def api_custody_accept(trf_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = accept_custody_transfer(
            g.current_user, trf_id,
            payload.get("acceptance_condition", "Intact"),
            payload.get("acceptance_remarks", ""),
            g.tab_token,
            receipt_location=payload.get("receipt_location", ""),
        )
        return jsonify(res), 200
    except CustodyError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/transfer/<int:trf_id>/reject", methods=["POST"])
@permission_required("evidence.view")
def api_custody_reject(trf_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = reject_custody_transfer(g.current_user, trf_id, payload.get("rejection_reason", ""), g.tab_token)
        return jsonify(res), 200
    except CustodyError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/transfer/<int:trf_id>/cancel", methods=["POST"])
@permission_required("evidence.view")
def api_custody_cancel(trf_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = cancel_custody_transfer(g.current_user, trf_id, payload.get("reason", ""), g.tab_token)
        return jsonify(res), 200
    except CustodyError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/pre-verify", methods=["POST"])
@permission_required("evidence.view")
def api_custody_pre_verify():
    payload = request.get_json(silent=True) or {}
    try:
        res = run_pre_transfer_integrity_check(g.current_user, int(payload.get("evidence_db_id") or 0), payload.get("network", "ganache"))
        return jsonify(res), 200
    except CustodyError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/sync-outbox", methods=["POST"])
@permission_required("evidence.view")
def api_custody_sync_outbox():
    payload = request.get_json(silent=True) or {}
    res = sync_custody_outbox(payload.get("evidence_db_id"), payload.get("network", "ganache"))
    return jsonify(res), 200


@dashboard_bp.route("/api/custody/verify-event/<event_id>")
@permission_required("evidence.view")
def api_custody_verify_event(event_id: str):
    return jsonify(verify_custody_event_on_chain(event_id, request.args.get("net", "ganache"))), 200


@dashboard_bp.route("/api/custody/dispute", methods=["POST"])
@permission_required("evidence.view")
def api_custody_dispute():
    payload = request.get_json(silent=True) or {}
    try:
        dref = raise_custody_dispute(
            g.current_user, int(payload.get("evidence_db_id") or 0),
            payload.get("category", "Incorrect metadata"),
            payload.get("description", ""),
            payload.get("related_event_id", ""),
            g.tab_token,
        )
        return jsonify({"dispute_ref": dref}), 200
    except CustodyError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/dispute/<int:dispute_id>/resolve", methods=["POST"])
@permission_required("evidence.view")
def api_custody_dispute_resolve(dispute_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        resolve_custody_dispute(g.current_user, dispute_id, payload.get("resolution_remarks", ""), g.tab_token)
        return jsonify({"status": "Resolved"}), 200
    except CustodyError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/custody/certificate", methods=["POST"])
@permission_required("evidence.view")
def api_custody_certificate():
    payload = request.get_json(silent=True) or {}
    ev_id = int(payload.get("evidence_db_id") or 0)
    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (ev_id,)).fetchone()
    if not ev:
        return jsonify({"error": "Evidence record not found."}), 404
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    pdf = generate_pdf_report(
        author_user=g.current_user,
        case_row=case_row,
        report_type="Forensic Chain of Custody Certificate",
        title=f"FORENSIC CHAIN OF CUSTODY CERTIFICATE — {ev['evidence_id']}",
        included_sections=["case_info", "evidence", "custody"],
        confidentiality="Restricted",
        remarks=f"Blockchain-verified Chain of Custody Certificate for {ev['evidence_id']} ({ev['filename']}). Does not automatically guarantee legal admissibility.",
        draft_watermark=False,
        session_token=g.tab_token,
    )
    return jsonify(pdf), 200


@dashboard_bp.route("/admin/handovers", endpoint="admin_handovers")
@dashboard_bp.route("/investigator/handovers", endpoint="investigator_handovers")
@dashboard_bp.route("/examiner/handovers", endpoint="examiner_handovers")
@dashboard_bp.route("/reviewer/handovers", endpoint="reviewer_handovers")
@permission_required("evidence.view")
def workspace_digital_handovers():
    htab = request.args.get("htab", "overview")
    ho = get_handover_workspace_context(g.current_user, htab, request.args.get("q", ""))
    return _render_workspace(
        "shared/digital_handovers.html",
        "Digital Evidence Handovers",
        breadcrumbs=["Chain of Custody", "Digital Handovers"],
        ho=ho,
        htab=htab,
    )


@dashboard_bp.route("/api/handovers/create", methods=["POST"])
@permission_required("evidence.view")
def api_handover_create():
    payload = request.get_json(silent=True) or {}
    try:
        res = create_handover_request(
            g.current_user,
            int(payload.get("evidence_db_id") or 0),
            int(payload.get("receiver_user_id") or 0),
            payload.get("purpose", "Forensic Examination"),
            payload.get("transfer_type", "Digital Evidence Handover"),
            payload.get("condition_at_send", "Intact"),
            payload.get("source_location", ""),
            payload.get("destination_location", ""),
            payload.get("expected_return_date", ""),
            payload.get("remarks", ""),
            payload.get("network", "ganache"),
            bool(payload.get("require_integrity_check", True)),
            g.tab_token,
        )
        return jsonify(res), 200
    except HandoverSignatureError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/handovers/<int:ho_id>/challenge", methods=["POST"])
@permission_required("evidence.view")
def api_handover_challenge(ho_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = create_signing_challenge(
            g.current_user, ho_id, payload.get("action_type", ""), payload.get("connected_wallet", "")
        )
        return jsonify(res), 200
    except HandoverSignatureError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/handovers/<int:ho_id>/sign", methods=["POST"])
@permission_required("evidence.view")
def api_handover_sign(ho_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = submit_eip712_signature(
            g.current_user, ho_id, payload.get("challenge_reference", ""), payload.get("signature", ""), g.tab_token
        )
        return jsonify(res), 200
    except HandoverSignatureError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/handovers/<int:ho_id>/reject", methods=["POST"])
@permission_required("evidence.view")
def api_handover_reject(ho_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        reject_handover_request(g.current_user, ho_id, payload.get("reason", ""), g.tab_token)
        return jsonify({"status": "Rejected"}), 200
    except HandoverSignatureError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/handovers/signature/<int:sig_id>/verify", methods=["POST"])
@permission_required("evidence.view")
def api_handover_reverify(sig_id: int):
    try:
        return jsonify(reverify_signature_from_artifacts(g.current_user, sig_id)), 200
    except HandoverSignatureError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/handovers/<int:ho_id>/certificate", methods=["POST"])
@permission_required("evidence.view")
def api_handover_certificate(ho_id: int):
    db = get_db()
    h = db.execute("SELECT * FROM handover_requests WHERE id = ?", (ho_id,)).fetchone()
    if not h:
        return jsonify({"error": "Handover not found."}), 404
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (h["case_db_id"],)).fetchone()
    pdf = generate_pdf_report(
        author_user=g.current_user,
        case_row=case_row,
        report_type="DIGITALLY SIGNED FORENSIC EVIDENCE HANDOVER CERTIFICATE",
        title=f"DIGITALLY SIGNED FORENSIC EVIDENCE HANDOVER CERTIFICATE — {h['handover_ref']}",
        included_sections=["case_info", "evidence", "custody"],
        confidentiality="Restricted",
        remarks=f"Handover {h['handover_ref']} | Sender Wallet: {h['sender_wallet']} | Receiver Wallet: {h['receiver_wallet']} | Blockchain: {h['blockchain_status']} ({h['tx_hash'] or 'Pending'}). Does not automatically guarantee legal admissibility.",
        draft_watermark=(h["blockchain_status"] != "Blockchain Confirmed"),
        session_token=g.tab_token,
    )
    return jsonify(pdf), 200


@dashboard_bp.route("/api/custody/export.csv")
@permission_required("evidence.view")
def api_custody_export_csv():
    import csv as _csv
    import io as _io
    coc = get_custody_workspace_context(g.current_user)
    buf = _io.StringIO()
    w = _csv.writer(buf)
    w.writerow(["Event ID", "Evidence ID", "Case ID", "Seq", "Event Type", "Actor", "Timestamp", "Commitment", "Blockchain Status", "Tx Hash"])
    for e in coc["timeline"]:
        w.writerow([e["event_id"], e["ev_code"], e["case_id"], e.get("seq_no"), e["event_type"], e["actor_name"], e["timestamp"], e.get("event_commitment") or "", e.get("proof_status") or e.get("blockchain_status"), e.get("proof_tx") or ""])
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=chain_of_custody.csv"})


@dashboard_bp.route("/examiner/findings", methods=["GET", "POST"])
@permission_required("examinations.accept")
def examiner_findings():
    lab = get_examiner_laboratory_context(g.current_user, request.args.get("case_id", ""), request.args.get("evidence_id", ""))
    selected_case = lab["selected_case"]
    if request.method == "POST":
        cid = request.form.get("case_db_id", type=int)
        publish = request.form.get("action") == "publish"
        try:
            res = save_technical_findings(
                g.current_user,
                cid,
                request.form,
                publish=publish,
                amendment_reason=request.form.get("amendment_reason", ""),
                evidence_db_id=request.form.get("evidence_db_id", type=int),
                session_token=g.tab_token,
            )
            msg = f"Technical findings v{res['version']} {'published' if publish else 'saved as draft'}."
            return redirect(url_for("dashboard.examiner_findings", tab=g.tab_token, case_id=selected_case["case_id"] if selected_case else "", success=msg))
        except ExaminerServiceError as exc:
            return redirect(url_for("dashboard.examiner_findings", tab=g.tab_token, case_id=selected_case["case_id"] if selected_case else "", error=exc.message))

    tf = get_technical_findings(selected_case["id"], g.current_user["id"]) if selected_case else None
    return _render_workspace(
        "examiner/findings.html",
        "Technical Findings",
        breadcrumbs=["Forensic Laboratory", "Technical Findings"],
        lab=lab,
        tf=tf,
        sections=TECH_FINDING_SECTIONS,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/examiner/activity")
@permission_required("cases.view_assigned")
def examiner_activity():
    q = request.args.get("q", "")
    ev_type = request.args.get("event_type", "")
    events = list_lab_activity(g.current_user, search=q, event_type=ev_type)
    return _render_workspace(
        "examiner/activity.html",
        "Lab Activity",
        breadcrumbs=["Forensic Laboratory", "Lab Activity"],
        events=events,
        search_q=q,
        event_type=ev_type,
    )


# Independent Reviewer Routes (Phase 09)
@dashboard_bp.route("/reviewer/reviews")
@dashboard_bp.route("/reviewer/assigned", endpoint="reviewer_assigned")
@permission_required("review.view_assigned")
def reviewer_assigned():
    status_tab = request.args.get("status", "All")
    priority = request.args.get("priority", "All")
    search = request.args.get("q", "")
    subs = list_reviewer_submissions(g.current_user, status_tab, search, priority)
    return _render_workspace(
        "reviewer/reviews.html",
        "Assigned Reviews",
        breadcrumbs=["Independent Review", "Assigned Reviews"],
        submissions=subs,
        status_tab=status_tab,
        priority_filter=priority,
        search_q=search,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/reviewer/reviews/<int:submission_id>")
@permission_required("review.view_assigned")
def reviewer_review_detail(submission_id: int):
    db = get_db()
    subs = list_reviewer_submissions(g.current_user)
    sub = next((s for s in subs if s["id"] == submission_id), None)
    if not sub:
        return render_template("errors/403.html"), 403
    rev = get_reviewer_dashboard_context(g.current_user, sub["case_id"])
    rtab = request.args.get("rtab", "overview")
    findings = db.execute("SELECT * FROM review_findings WHERE case_db_id = ? ORDER BY id DESC", (sub["case_db_id"],)).fetchall()
    custody = db.execute("SELECT ce.*, e.evidence_id AS ev_code FROM custody_events ce JOIN evidence_items e ON ce.evidence_db_id = e.id WHERE e.case_db_id = ? ORDER BY ce.id DESC", (sub["case_db_id"],)).fetchall()
    decisions = db.execute("SELECT dl.*, u.full_name AS reviewer_name FROM review_decisions_log dl JOIN users u ON dl.reviewer_id = u.id WHERE dl.submission_id = ? ORDER BY dl.id DESC", (submission_id,)).fetchall()
    tech_findings = db.execute("SELECT * FROM technical_findings WHERE case_db_id = ? ORDER BY version_number DESC LIMIT 1", (sub["case_db_id"],)).fetchone()
    return _render_workspace(
        "reviewer/review_detail.html",
        f"Review {sub['review_ref']}",
        breadcrumbs=["Independent Review", "Assigned Reviews", sub["review_ref"]],
        sub=sub,
        rev=rev,
        rtab=rtab,
        findings=findings,
        custody=custody,
        decisions=decisions,
        tech_findings=tech_findings,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/reviewer/reviews/<int:submission_id>/start", methods=["POST"])
@permission_required("review.perform")
def reviewer_start_review(submission_id: int):
    try:
        res = start_review(g.current_user, submission_id, g.tab_token)
        return redirect(url_for("dashboard.reviewer_review_detail", submission_id=submission_id, tab=g.tab_token, success=f"Review {res['review_ref']} started."))
    except ReviewerServiceError as exc:
        return redirect(url_for("dashboard.reviewer_assigned", tab=g.tab_token, error=exc.message))


@dashboard_bp.route("/reviewer/completed")
@permission_required("review.view_assigned")
def reviewer_completed():
    subs = [s for s in list_reviewer_submissions(g.current_user) if s["status"] in ("Approved", "Returned for Correction", "Re-examination Requested")]
    return _render_workspace("reviewer/reviews.html", "Completed Reviews", breadcrumbs=["Independent Review", "Completed Reviews"], submissions=subs, status_tab="Completed", priority_filter="All", search_q="")


@dashboard_bp.route("/reviewer/returned")
@permission_required("review.return")
def reviewer_returned():
    subs = [s for s in list_reviewer_submissions(g.current_user) if s["status"] in ("Returned for Correction", "Re-examination Requested")]
    return _render_workspace("reviewer/reviews.html", "Returned Cases", breadcrumbs=["Independent Review", "Returned Cases"], submissions=subs, status_tab="Returned", priority_filter="All", search_q="")


@dashboard_bp.route("/reviewer/evidence-verification", methods=["GET", "POST"])
@dashboard_bp.route("/reviewer/verification", methods=["GET", "POST"], endpoint="reviewer_verification")
@permission_required("evidence.verify")
def reviewer_verification():
    rev = get_reviewer_dashboard_context(g.current_user, request.args.get("case_id", ""), request.args.get("evidence_id", ""))
    if request.method == "POST":
        ev_id = request.form.get("evidence_db_id", type=int)
        try:
            res = record_independent_verification(
                g.current_user,
                ev_id,
                request.form.get("recalculated_sha256", ""),
                request.form.get("recalculated_sha512", ""),
                request.form.get("remarks", ""),
                g.tab_token,
            )
            return redirect(url_for("dashboard.reviewer_verification", tab=g.tab_token, case_id=rev["selected_case"]["case_id"] if rev["selected_case"] else "", success=f"Verification {res['verification_ref']}: {res['result']}"))
        except ReviewerServiceError as exc:
            return redirect(url_for("dashboard.reviewer_verification", tab=g.tab_token, error=exc.message))

    if request.args.get("vtab"):
        iv_ctx = get_integrity_verification_context(
            g.current_user,
            request.args.get("case_id", ""),
            request.args.get("evidence_id", ""),
            request.args.get("net", "ganache"),
        )
        return _render_workspace(
            "shared/integrity_verification.html",
            "Three-Way Integrity Verification",
            breadcrumbs=["Independent Review", "Evidence Verification"],
            iv=iv_ctx,
            vtab=request.args.get("vtab", "overview"),
        )

    db = get_db()
    history = []
    if rev["selected_case"]:
        history = db.execute(
            "SELECT iv.*, e.evidence_id AS ev_code FROM independent_verifications iv JOIN evidence_items e ON iv.evidence_db_id = e.id WHERE iv.case_db_id = ? AND iv.reviewer_id = ? ORDER BY iv.id DESC",
            (rev["selected_case"]["id"], g.current_user["id"]),
        ).fetchall()
    return _render_workspace(
        "reviewer/verification.html",
        "Evidence Verification",
        breadcrumbs=["Independent Review", "Evidence Verification"],
        rev=rev,
        history=history,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/reviewer/blockchain-proofs")
@permission_required("blockchain.read")
def reviewer_blockchain_proofs():
    rev = get_reviewer_dashboard_context(g.current_user, request.args.get("case_id", ""), request.args.get("evidence_id", ""))
    return _render_workspace(
        "reviewer/blockchain_proofs.html",
        "Blockchain Proofs",
        breadcrumbs=["Independent Review", "Blockchain Proofs"],
        rev=rev,
    )


@dashboard_bp.route("/reviewer/chain-of-custody", methods=["GET", "POST"])
@dashboard_bp.route("/reviewer/custody-timeline", methods=["GET", "POST"], endpoint="reviewer_custody_timeline")
@permission_required("custody.view")
def reviewer_custody_timeline():
    rev = get_reviewer_dashboard_context(g.current_user, request.args.get("case_id", ""), request.args.get("evidence_id", ""))
    if request.method == "POST":
        sub_id = request.form.get("submission_id", type=int)
        try:
            complete_custody_review(g.current_user, sub_id, request.form.get("remarks", ""), g.tab_token)
            return redirect(url_for("dashboard.reviewer_custody_timeline", tab=g.tab_token, case_id=rev["selected_case"]["case_id"] if rev["selected_case"] else "", success="Chain of custody review marked complete."))
        except ReviewerServiceError as exc:
            return redirect(url_for("dashboard.reviewer_custody_timeline", tab=g.tab_token, error=exc.message))

    coc = get_custody_workspace_context(
        g.current_user,
        request.args.get("filter", "all"),
        request.args.get("q", ""),
        request.args.get("etype", "All"),
    )
    return _render_workspace(
        "shared/chain_of_custody.html",
        "Chain of Custody",
        breadcrumbs=["Independent Review", "Chain of Custody"],
        coc=coc,
        ctab=request.args.get("ctab", "timeline"),
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/reviewer/integrity-alerts")
@permission_required("review.perform")
def reviewer_integrity_alerts():
    cc = get_command_center_context(
        g.current_user,
        request.args.get("q", ""),
        request.args.get("severity", "All"),
        request.args.get("status", "All"),
        request.args.get("category", "All"),
        request.args.get("incident", ""),
    )
    return _render_workspace(
        "shared/integrity_command_center.html",
        "Evidence Integrity Command Center",
        breadcrumbs=["Independent Review", "Integrity Alerts"],
        cc=cc,
        ctab=request.args.get("ctab", "incidents"),
    )


@dashboard_bp.route("/reviewer/findings", methods=["GET", "POST"])
@dashboard_bp.route("/reviewer/integrity-findings", methods=["GET", "POST"], endpoint="reviewer_integrity_findings")
@permission_required("review.perform")
def reviewer_integrity_findings():
    rev = get_reviewer_dashboard_context(g.current_user, request.args.get("case_id", ""), request.args.get("evidence_id", ""))
    if request.method == "POST":
        action = request.form.get("action", "create")
        try:
            if action == "resolve":
                resolve_review_finding(g.current_user, request.form.get("finding_id", type=int), request.form.get("new_status", "Resolved"), request.form.get("resolution_remarks", ""), g.tab_token)
                return redirect(url_for("dashboard.reviewer_integrity_findings", tab=g.tab_token, success="Finding status updated."))
            fref = create_review_finding(
                g.current_user,
                request.form.get("case_db_id", type=int),
                request.form,
                submission_id=request.form.get("submission_id", type=int),
                session_token=g.tab_token,
            )
            return redirect(url_for("dashboard.reviewer_integrity_findings", tab=g.tab_token, success=f"Review finding {fref} recorded."))
        except ReviewerServiceError as exc:
            return redirect(url_for("dashboard.reviewer_integrity_findings", tab=g.tab_token, error=exc.message))

    db = get_db()
    findings = db.execute(
        "SELECT rf.*, c.case_id, e.evidence_id AS ev_code FROM review_findings rf JOIN cases c ON rf.case_db_id = c.id LEFT JOIN evidence_items e ON rf.evidence_db_id = e.id WHERE rf.reviewer_id = ? ORDER BY rf.id DESC",
        (g.current_user["id"],),
    ).fetchall()
    return _render_workspace(
        "reviewer/findings.html",
        "Review Findings",
        breadcrumbs=["Independent Review", "Review Findings"],
        rev=rev,
        findings=findings,
        categories=FINDING_CATEGORIES,
        severities=FINDING_SEVERITIES,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/reviewer/decisions", methods=["GET", "POST"])
@permission_required("review.approve")
def reviewer_decisions():
    rev = get_reviewer_dashboard_context(g.current_user, request.args.get("case_id", ""), request.args.get("evidence_id", ""))
    if request.method == "POST":
        sub_id = request.form.get("submission_id", type=int)
        decision = request.form.get("decision", "")
        try:
            if decision == "approve":
                dref = approve_review_decision(g.current_user, sub_id, request.form.get("remarks", ""), session_token=g.tab_token)
                return redirect(url_for("dashboard.reviewer_decisions", tab=g.tab_token, success=f"Review approved ({dref}). Case moved to Awaiting Final Approval."))
            elif decision == "return":
                dref = return_review_for_correction(g.current_user, sub_id, request.form.get("required_corrections", ""), request.form.get("remarks", ""), g.tab_token)
                return redirect(url_for("dashboard.reviewer_decisions", tab=g.tab_token, success=f"Investigation returned for correction ({dref})."))
            elif decision == "reexamine":
                rref = request_reexamination_from_review(g.current_user, sub_id, request.form.get("reexam_reason", "Additional verification required"), request.form.get("technical_concern", ""), request.form.get("priority", "High"), g.tab_token)
                return redirect(url_for("dashboard.reviewer_decisions", tab=g.tab_token, success=f"Re-examination request {rref} sent to Examiner."))
        except ReviewerServiceError as exc:
            return redirect(url_for("dashboard.reviewer_decisions", tab=g.tab_token, case_id=rev["selected_case"]["case_id"] if rev["selected_case"] else "", error=exc.message))

    return _render_workspace(
        "reviewer/decisions.html",
        "Review Decisions",
        breadcrumbs=["Independent Review", "Review Decisions"],
        rev=rev,
        reexam_reasons=REEXAM_REASONS,
        success=request.args.get("success"),
        error=request.args.get("error"),
    )


@dashboard_bp.route("/reviewer/history")
@permission_required("review.view_assigned")
def reviewer_history():
    db = get_db()
    logs = db.execute(
        "SELECT dl.*, c.case_id, ir.report_id, rv.version_label FROM review_decisions_log dl JOIN cases c ON dl.case_db_id = c.id JOIN report_versions rv ON dl.report_version_id = rv.id JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE dl.reviewer_id = ? ORDER BY dl.id DESC",
        (g.current_user["id"],),
    ).fetchall()
    return _render_workspace("reviewer/history.html", "Review History", breadcrumbs=["Independent Review", "Review History"], logs=logs)


@dashboard_bp.route("/api/review/assign", methods=["POST"])
@permission_required("users.view")
def api_review_assign():
    payload = request.get_json(silent=True) or {}
    try:
        aref = assign_independent_reviewer(
            g.current_user,
            int(payload.get("case_db_id") or 0),
            int(payload.get("reviewer_id") or 0),
            payload.get("priority", "Normal"),
            payload.get("deadline", ""),
            payload.get("reason", ""),
            g.tab_token,
        )
        return jsonify({"assignment_ref": aref}), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/review/readiness/<int:case_db_id>")
@permission_required("cases.view_assigned")
def api_review_readiness(case_db_id: int):
    try:
        return jsonify(compute_submission_readiness(case_db_id)), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/review/submit", methods=["POST"])
@permission_required("cases.view_assigned")
def api_review_submit():
    payload = request.get_json(silent=True) or {}
    try:
        res = submit_case_for_review_v2(
            g.current_user, int(payload.get("case_db_id") or 0), payload.get("report_version_id"), g.tab_token
        )
        return jsonify(res), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/review/<int:sub_id>/conflict", methods=["POST"])
@permission_required("review.view_assigned")
def api_review_conflict(sub_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        declare_review_conflict(g.current_user, sub_id, payload.get("justification", ""), g.tab_token)
        return jsonify({"status": "Conflict Returned"}), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/review/<int:sub_id>/correction", methods=["POST"])
@permission_required("review.perform")
def api_review_correction_create(sub_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = create_correction_request_v2(
            g.current_user,
            sub_id,
            int(payload.get("responsible_user_id") or 0),
            payload.get("category", "Documentation"),
            payload.get("instructions", ""),
            payload.get("severity", "High"),
            payload.get("deadline", ""),
            payload.get("evidence_db_id"),
            payload.get("finding_id"),
            g.tab_token,
        )
        return jsonify(res), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/corrections/<int:cor_id>/respond", methods=["POST"])
@permission_required("cases.view_assigned")
def api_correction_respond(cor_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        submit_correction_response(g.current_user, cor_id, payload.get("response_text", ""), g.tab_token)
        return jsonify({"status": "Response Submitted"}), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/corrections/<int:cor_id>/reassess", methods=["POST"])
@permission_required("review.perform")
def api_correction_reassess(cor_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        st = reassess_correction_request(g.current_user, cor_id, bool(payload.get("accept", False)), payload.get("remarks", ""), g.tab_token)
        return jsonify({"status": st}), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/review/<int:sub_id>/decision-challenge", methods=["POST"])
@permission_required("review.approve")
def api_review_decision_challenge(sub_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = create_review_decision_challenge(
            g.current_user, sub_id, payload.get("decision", ""), payload.get("remarks", ""), payload.get("network", "ganache")
        )
        return jsonify(res), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/review/<int:sub_id>/decision-sign", methods=["POST"])
@permission_required("review.approve")
def api_review_decision_sign(sub_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = submit_signed_review_decision(
            g.current_user, sub_id, payload.get("challenge_reference", ""), payload.get("signature", ""), g.tab_token
        )
        return jsonify(res), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/cases/<int:case_db_id>/closure-challenge", methods=["POST"])
@permission_required("users.view")
def api_case_closure_challenge(case_db_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = create_closure_challenge(
            g.current_user, case_db_id, payload.get("closure_reason", ""), payload.get("network", "ganache")
        )
        return jsonify(res), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/cases/<int:case_db_id>/closure-sign", methods=["POST"])
@permission_required("users.view")
def api_case_closure_sign(case_db_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        res = finalize_admin_case_closure(
            g.current_user,
            case_db_id,
            payload.get("challenge_reference", ""),
            payload.get("signature", ""),
            payload.get("disposition_custodian", ""),
            payload.get("disposition_location", "Protected Forensic Archive"),
            payload.get("retention_instructions", "Retain read-only per institutional policy"),
            g.tab_token,
        )
        return jsonify(res), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message, "code": exc.code}), exc.status_code


@dashboard_bp.route("/api/cases/<int:case_db_id>/reopen-v2", methods=["POST"])
@permission_required("users.view")
def api_case_reopen_v2(case_db_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        rref = reopen_closed_case_v2(g.current_user, case_db_id, payload.get("justification", ""), g.tab_token)
        return jsonify({"reopen_ref": rref, "status": "Investigation Active"}), 200
    except ReviewWorkflowError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/review/<int:sub_id>/report", methods=["POST"])
@permission_required("review.view_assigned")
def api_review_report_generate(sub_id: int):
    payload = request.get_json(silent=True) or {}
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (sub_id,)).fetchone()
    if not sub:
        return jsonify({"error": "Review submission not found."}), 404
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    rtype = payload.get("report_type", "Independent Forensic Review Report")
    pdf = generate_pdf_report(
        author_user=g.current_user,
        case_row=case_row,
        report_type=rtype,
        title=f"{rtype} — {case_row['case_id']} (v{sub['revision_number'] or 1})",
        included_sections=["case_info", "evidence", "custody", "findings"],
        confidentiality="Restricted",
        remarks=f"Submission {sub['submission_ref'] or sub['id']} | Status: {sub['status']} | Manifest: {sub['manifest_commitment'] or '—'}",
        draft_watermark=(sub["status"] not in ("Approved", "Closed")),
        session_token=g.tab_token,
    )
    return jsonify(pdf), 200


@dashboard_bp.route("/api/timeline/events")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_timeline_events():
    from backend.services.activity_timeline_service import query_unified_timeline
    filters = {
        "category": request.args.get("category", "ALL"),
        "case_id": request.args.get("case_id", ""),
        "evidence_id": request.args.get("evidence_id", ""),
        "officer": request.args.get("officer", ""),
        "role": request.args.get("role", ""),
        "status": request.args.get("status", ""),
        "network": request.args.get("network", ""),
        "date_from": request.args.get("date_from", ""),
        "date_to": request.args.get("date_to", ""),
        "search": request.args.get("search", ""),
        "sort": request.args.get("sort", "desc"),
    }
    return jsonify(query_unified_timeline(g.current_user, filters)), 200


@dashboard_bp.route("/api/timeline/responsibility/<int:case_db_id>")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_timeline_responsibility(case_db_id: int):
    from backend.services.activity_timeline_service import get_current_responsibility_panel, reconstruct_case_timeline
    reconstruct_case_timeline(case_db_id, commit=True)
    return jsonify(get_current_responsibility_panel(case_db_id)), 200


@dashboard_bp.route("/api/timeline/case-pdf/<int:case_db_id>")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_timeline_case_pdf(case_db_id: int):
    from backend.services.activity_timeline_service import generate_case_activity_pdf
    pdf_bytes = generate_case_activity_pdf(case_db_id, g.current_user)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=case_{case_db_id}_activity_report.pdf"},
    )


@dashboard_bp.route("/api/timeline/evidence-pdf/<int:evidence_db_id>")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_timeline_evidence_pdf(evidence_db_id: int):
    from backend.services.activity_timeline_service import generate_evidence_custody_pdf
    pdf_bytes = generate_evidence_custody_pdf(evidence_db_id, g.current_user)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=evidence_{evidence_db_id}_custody_report.pdf"},
    )


def _extract_vt_filters() -> Dict[str, Any]:
    return {
        "status": request.args.get("status", "all"),
        "case_id": request.args.get("case_id", ""),
        "evidence_id": request.args.get("evidence_id", ""),
        "officer": request.args.get("officer", ""),
        "network": request.args.get("network", ""),
        "mode": request.args.get("mode", ""),
        "algorithm": request.args.get("algorithm", ""),
        "date_from": request.args.get("date_from", ""),
        "date_to": request.args.get("date_to", ""),
        "search": request.args.get("search", ""),
        "sort": request.args.get("sort", "desc"),
    }


@dashboard_bp.route("/api/verification-timeline/events")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_verification_timeline_events():
    from backend.services.verification_timeline_service import query_verification_timeline
    return jsonify(query_verification_timeline(g.current_user, _extract_vt_filters())), 200


@dashboard_bp.route("/api/verification-timeline/pdf")
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_verification_timeline_pdf():
    from backend.services.verification_timeline_service import generate_verification_timeline_pdf
    pdf_bytes = generate_verification_timeline_pdf(g.current_user, _extract_vt_filters())
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=verification_timeline_report.pdf"},
    )


@dashboard_bp.route("/api/verification-timeline/reverify", methods=["POST"])
@role_required(["admin", "examiner", "reviewer"])
def api_verification_timeline_reverify():
    payload = request.get_json(silent=True) or {}
    evidence_db_id = int(payload.get("evidence_db_id") or 0)
    mode = (payload.get("mode") or "MODE_04_THREE_WAY").strip()
    network = (payload.get("network") or "ganache").strip().lower()
    if not evidence_db_id:
        return jsonify({"error": "evidence_db_id is required."}), 400
    try:
        res = execute_three_way_verification(
            g.current_user,
            evidence_db_id,
            mode=mode,
            network=network,
            purpose="Timeline Reverification",
            session_token=g.tab_token,
        )
        return jsonify(res), 200
    except IntegrityVerificationError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/admin/blockchain/control-center")
@role_required(["admin"])
def api_admin_blockchain_control_center():
    from backend.services.blockchain_control_service import get_blockchain_control_center_data
    net = (request.args.get("net") or "").strip().lower() or None
    return jsonify(get_blockchain_control_center_data(g.current_user, network_key=net)), 200


@dashboard_bp.route("/api/admin/blockchain/permission/prepare", methods=["POST"])
@permission_required("blockchain.deploy")
def api_admin_blockchain_perm_prepare():
    from backend.services.blockchain_control_service import BlockchainControlError, prepare_permission_tx
    p = request.get_json(silent=True) or {}
    try:
        res = prepare_permission_tx(
            g.current_user,
            int(p.get("target_user_id") or 0),
            (p.get("contract_name") or "").strip(),
            (p.get("network_key") or "ganache").strip().lower(),
            (p.get("action") or "grant").strip().lower(),
            (p.get("admin_wallet") or "").strip(),
            reason=(p.get("reason") or "").strip(),
            admin_password=p.get("admin_password") or "",
        )
        return jsonify(res), 200
    except BlockchainControlError as exc:
        return jsonify({"error": exc.message}), exc.status_code



@dashboard_bp.route("/api/admin/blockchain/permission/confirm", methods=["POST"])
@permission_required("blockchain.deploy")
def api_admin_blockchain_perm_confirm():
    from backend.services.blockchain_control_service import BlockchainControlError, confirm_permission_tx
    p = request.get_json(silent=True) or {}
    try:
        res = confirm_permission_tx(
            g.current_user,
            int(p.get("target_user_id") or 0),
            (p.get("contract_name") or "").strip(),
            (p.get("network_key") or "ganache").strip().lower(),
            (p.get("action") or "grant").strip().lower(),
            (p.get("tx_hash") or "").strip(),
            (p.get("reason") or "").strip(),
            session_token=g.tab_token,
        )
        return jsonify(res), 200
    except BlockchainControlError as exc:
        return jsonify({"error": exc.message}), exc.status_code



@dashboard_bp.route("/api/blockchain/permission/request", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_blockchain_perm_request():
    from backend.services.blockchain_control_service import BlockchainControlError, submit_permission_request
    p = request.get_json(silent=True) or {}
    try:
        ref = submit_permission_request(
            g.current_user,
            (p.get("contract_name") or "EvidenceRegistry").strip(),
            (p.get("network_key") or "sepolia").strip().lower(),
            (p.get("reason") or "").strip(),
        )
        return jsonify({"request_ref": ref, "status": "Pending"}), 200
    except BlockchainControlError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/admin/blockchain/contract/prepare-deploy", methods=["POST"])
@role_required(["admin"])
def api_admin_blockchain_prepare_deploy():
    from backend.services.blockchain_control_service import BlockchainControlError, prepare_contract_deployment
    p = request.get_json(silent=True) or {}
    try:
        res = prepare_contract_deployment(
            g.current_user,
            (p.get("contract_name") or "").strip(),
            (p.get("network_key") or "sepolia").strip().lower(),
            (p.get("admin_wallet") or "").strip(),
        )
        return jsonify(res), 200
    except BlockchainControlError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@dashboard_bp.route("/api/admin/blockchain/contract/confirm-deploy", methods=["POST"])
@role_required(["admin"])
def api_admin_blockchain_confirm_deploy():
    from backend.services.blockchain_control_service import BlockchainControlError, confirm_contract_deployment
    p = request.get_json(silent=True) or {}
    try:
        res = confirm_contract_deployment(
            g.current_user,
            (p.get("contract_name") or "").strip(),
            (p.get("network_key") or "sepolia").strip().lower(),
            (p.get("tx_hash") or "").strip(),
            session_token=g.tab_token,
        )
        return jsonify(res), 200
    except BlockchainControlError as exc:
        return jsonify({"error": exc.message}), exc.status_code
