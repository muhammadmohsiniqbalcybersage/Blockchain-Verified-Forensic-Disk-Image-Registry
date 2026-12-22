"""Dynamic, permission-filtered sidebar navigation and breadcrumbs service."""

from typing import Dict, List, Any
from flask import request, url_for

from backend.security.permissions import has_permission
from backend.security.roles import get_role_meta, resolve_role_id


# Each item: (label, endpoint, permission, icon_key, implemented_bool)
ROLE_NAV_GROUPS: Dict[str, List[Dict[str, Any]]] = {
    "admin": [
        {
            "heading": "MAIN NAVIGATION",
            "collapsible": False,
            "items": [
                {"label": "Dashboard", "endpoint": "dashboard.admin_dashboard", "permission": "users.view", "icon": "dashboard", "implemented": True},
            ],
        },
        {
            "heading": "Approval Center",
            "collapsible": True,
            "badge_key": "pending_approvals",
            "items": [
                {"label": "Registration Approvals", "endpoint": "dashboard.admin_approvals", "permission": "users.approve", "icon": "user-check", "implemented": True},
                {"label": "Pending Decisions", "endpoint": "dashboard.admin_approvals_pending", "permission": "users.approve", "icon": "clock", "implemented": True},
                {"label": "Final Case Approvals", "endpoint": "dashboard.admin_final_approvals", "permission": "cases.close", "icon": "check-circle", "implemented": True},
            ],
        },
        {
            "heading": "Correction Requests",
            "collapsible": True,
            "badge_key": "pending_corrections",
            "items": [
                {"label": "Pending Corrections", "endpoint": "dashboard.admin_corrections", "permission": "cases.view_all", "icon": "notes", "implemented": True},
                {"label": "Approved Corrections", "endpoint": "dashboard.admin_corrections_approved", "permission": "cases.view_all", "icon": "check-circle", "implemented": True},
                {"label": "Rejected Corrections", "endpoint": "dashboard.admin_corrections_rejected", "permission": "cases.view_all", "icon": "alert", "implemented": True},
                {"label": "Version History", "endpoint": "dashboard.admin_version_history", "permission": "cases.view_all", "icon": "clock", "implemented": True},
            ],
        },
        {
            "heading": "Cases",
            "collapsible": True,
            "items": [
                {"label": "All Cases", "endpoint": "dashboard.admin_cases", "permission": "cases.view_all", "icon": "cases", "implemented": True},
                {"label": "Create New Case", "endpoint": "dashboard.admin_create_case", "permission": "cases.create", "icon": "cases", "implemented": True},
                {"label": "Team Assignment", "endpoint": "dashboard.admin_team_assignment", "permission": "cases.assign", "icon": "team", "implemented": True},
                {"label": "Case History", "endpoint": "dashboard.admin_case_history", "permission": "cases.view_all", "icon": "clock", "implemented": False},
                {"label": "Archived Cases", "endpoint": "dashboard.admin_archived_cases", "permission": "cases.view_all", "icon": "cases", "implemented": False},
            ],
        },
        {
            "heading": "Forensic Evidence",
            "collapsible": True,
            "items": [
                {"label": "Evidence Registry", "endpoint": "dashboard.admin_evidence", "permission": "evidence.view", "icon": "drive", "implemented": False},
                {"label": "Hash Records", "endpoint": "dashboard.admin_hash_records", "permission": "evidence.view", "icon": "hash", "implemented": False},
                {"label": "Verification History", "endpoint": "dashboard.admin_verification_history", "permission": "evidence.view", "icon": "shield-check", "implemented": True},
                {"label": "Chain of Custody", "endpoint": "dashboard.admin_custody", "permission": "custody.view", "icon": "chain", "implemented": True},
                {"label": "Digital Handovers", "endpoint": "dashboard.admin_handovers", "permission": "evidence.view", "icon": "swap", "implemented": True},
                {"label": "Evidence Certificates", "endpoint": "reports.admin_reports_center", "permission": "reports.view", "icon": "award", "implemented": True},
            ],
        },
        {
            "heading": "Blockchain",
            "collapsible": True,
            "items": [
                {"label": "Blockchain Overview", "endpoint": "dashboard.admin_blockchain", "permission": "blockchain.read", "icon": "cube", "implemented": True},
                {"label": "Transaction History", "endpoint": "dashboard.admin_transactions", "permission": "blockchain.read", "icon": "clock", "implemented": True},
                {"label": "Smart Contract", "endpoint": "dashboard.admin_smart_contract", "permission": "blockchain.deploy", "icon": "cube", "implemented": True},
                {"label": "Network Configuration", "endpoint": "dashboard.admin_network_config", "permission": "settings.manage", "icon": "settings", "implemented": True},
                {"label": "Failed Transactions", "endpoint": "dashboard.admin_failed_txs", "permission": "blockchain.read", "icon": "alert", "implemented": True},
            ],
        },
        {
            "heading": "User Management",
            "collapsible": True,
            "items": [
                {"label": "All Users", "endpoint": "dashboard.admin_users", "permission": "users.view", "icon": "users", "implemented": True},
                {"label": "Add User", "endpoint": "dashboard.admin_add_user", "permission": "users.approve", "icon": "user-check", "implemented": True},
                {"label": "Roles & Permissions", "endpoint": "dashboard.admin_roles_permissions", "permission": "users.view", "icon": "shield-check", "implemented": True},
                {"label": "Wallet Management", "endpoint": "dashboard.admin_wallet_management", "permission": "users.view", "icon": "cube", "implemented": True},
                {"label": "Active Sessions", "endpoint": "dashboard.admin_sessions", "permission": "users.suspend", "icon": "clock", "implemented": True},
                {"label": "Suspended Accounts", "endpoint": "dashboard.admin_suspended_users", "permission": "users.suspend", "icon": "alert", "implemented": True},
            ],
        },
        {
            "heading": "GOVERNANCE",
            "collapsible": False,
            "items": [
                {"label": "Integrity Alerts", "endpoint": "dashboard.admin_alerts", "permission": "audit.view", "icon": "alert", "implemented": True},
                {"label": "Audit Logs", "endpoint": "dashboard.admin_audit_logs", "permission": "audit.view", "icon": "clock", "implemented": True},
            ],
        },
        {
            "heading": "Reports",
            "collapsible": True,
            "items": [
                {"label": "Case Reports", "endpoint": "reports.admin_reports_center", "permission": "reports.view", "icon": "report", "implemented": True},
                {"label": "Evidence Reports", "endpoint": "dashboard.admin_evidence_reports", "permission": "reports.view", "icon": "report", "implemented": False},
                {"label": "Blockchain Reports", "endpoint": "dashboard.admin_blockchain_reports", "permission": "reports.view", "icon": "report", "implemented": False},
                {"label": "Custody Reports", "endpoint": "dashboard.admin_custody_reports", "permission": "reports.view", "icon": "report", "implemented": True},
                {"label": "Security Reports", "endpoint": "dashboard.admin_security_reports", "permission": "reports.view", "icon": "report", "implemented": False},
            ],
        },
        {
            "heading": "System Settings",
            "collapsible": True,
            "items": [
                {"label": "General Settings", "endpoint": "dashboard.admin_settings", "permission": "settings.manage", "icon": "settings", "implemented": True},
                {"label": "Security Settings", "endpoint": "dashboard.admin_security_settings", "permission": "settings.manage", "icon": "shield-check", "implemented": True},
                {"label": "Notification Settings", "endpoint": "dashboard.admin_notification_settings", "permission": "settings.manage", "icon": "settings", "implemented": True},
                {"label": "Evidence Storage", "endpoint": "dashboard.admin_storage_settings", "permission": "settings.manage", "icon": "drive", "implemented": True},
                {"label": "Backup & Restore", "endpoint": "dashboard.admin_backups", "permission": "settings.manage", "icon": "drive", "implemented": True},
                {"label": "System Health", "endpoint": "dashboard.admin_system_health", "permission": "settings.manage", "icon": "shield-check", "implemented": True},
            ],
        },
    ],
    "investigator": [
        {
            "heading": "WORKSPACE",
            "collapsible": False,
            "items": [
                {"label": "Dashboard", "endpoint": "dashboard.investigator_dashboard", "permission": "cases.view_assigned", "icon": "dashboard", "implemented": True},
                {"label": "My Assigned Cases", "endpoint": "dashboard.investigator_cases", "permission": "cases.view_assigned", "icon": "cases", "implemented": True},
                {"label": "Examination Requests", "endpoint": "dashboard.investigator_examinations", "permission": "examinations.request", "icon": "flask", "implemented": True},
                {"label": "Investigation Notes", "endpoint": "dashboard.investigator_notes", "permission": "investigation.notes", "icon": "notes", "implemented": True},
            ],
        },
        {
            "heading": "EVIDENCE & CUSTODY",
            "collapsible": False,
            "items": [
                {"label": "Custody Inbox", "endpoint": "dashboard.investigator_custody_inbox", "permission": "custody.accept", "icon": "inbox", "implemented": True},
                {"label": "Received Evidence", "endpoint": "dashboard.investigator_evidence", "permission": "evidence.view", "icon": "drive", "implemented": True},
                {"label": "Chain of Custody", "endpoint": "dashboard.investigator_custody", "permission": "evidence.view", "icon": "chain", "implemented": True},
                {"label": "Digital Handovers", "endpoint": "dashboard.investigator_handovers", "permission": "evidence.view", "icon": "swap", "implemented": True},
                {"label": "Integrity Results", "endpoint": "dashboard.investigator_integrity", "permission": "evidence.view", "icon": "shield-check", "implemented": True},
            ],
        },
        {
            "heading": "REVIEW",
            "collapsible": False,
            "items": [
                {"label": "Findings", "endpoint": "dashboard.investigator_findings", "permission": "investigation.notes", "icon": "notes", "implemented": True},
                {"label": "Submit for Review", "endpoint": "dashboard.investigator_submit_review", "permission": "investigation.submit", "icon": "send", "implemented": True},
                {"label": "Returned Cases", "endpoint": "dashboard.investigator_returned", "permission": "cases.view_assigned", "icon": "rotate", "implemented": True},
            ],
        },
        {
            "heading": "RECORDS",
            "collapsible": False,
            "items": [
                {"label": "Case History", "endpoint": "dashboard.investigator_case_history", "permission": "cases.view_assigned", "icon": "clock", "implemented": True},
                {"label": "Generate Report", "endpoint": "reports.generate_report_wizard", "permission": "reports.generate", "icon": "report", "implemented": True},
                {"label": "My Reports", "endpoint": "reports.my_reports", "permission": "reports.download", "icon": "report", "implemented": True},
                {"label": "Notifications", "endpoint": "dashboard.workspace_notifications", "permission": "cases.view_assigned", "icon": "clock", "implemented": True},
            ],
        },
    ],
    "examiner": [
        {
            "heading": "WORKSPACE",
            "collapsible": False,
            "items": [
                {"label": "Dashboard", "endpoint": "dashboard.examiner_dashboard", "permission": "examinations.accept", "icon": "dashboard", "implemented": True},
                {"label": "Examination Requests", "endpoint": "dashboard.examiner_examinations", "permission": "examinations.accept", "icon": "flask", "implemented": True},
                {"label": "Assigned Cases", "endpoint": "dashboard.examiner_cases", "permission": "cases.view_assigned", "icon": "cases", "implemented": True},
            ],
        },
        {
            "heading": "FORENSIC TOOLS",
            "collapsible": False,
            "items": [
                {"label": "Evidence Registry", "endpoint": "dashboard.examiner_evidence_registry", "permission": "evidence.register", "icon": "drive", "implemented": True},
                {"label": "Hash Engine", "endpoint": "dashboard.examiner_hash_engine", "permission": "evidence.hash", "icon": "hash", "implemented": True},
                {"label": "Processing Queue", "endpoint": "dashboard.examiner_processing_queue", "permission": "evidence.hash", "icon": "cube", "implemented": True},
                {"label": "Blockchain Registry", "endpoint": "dashboard.examiner_blockchain", "permission": "blockchain.anchor", "icon": "chain", "implemented": True},
                {"label": "Integrity Verification", "endpoint": "dashboard.examiner_integrity", "permission": "evidence.verify", "icon": "shield-check", "implemented": True},
                {"label": "Integrity Alerts", "endpoint": "dashboard.examiner_integrity_alerts", "permission": "evidence.verify", "icon": "alert", "implemented": True},
            ],
        },
        {
            "heading": "CUSTODY",
            "collapsible": False,
            "items": [
                {"label": "Chain of Custody", "endpoint": "dashboard.examiner_custody", "permission": "custody.view", "icon": "chain", "implemented": True},
                {"label": "Evidence Handover", "endpoint": "dashboard.examiner_handover", "permission": "custody.request", "icon": "swap", "implemented": True},
                {"label": "Digital Handovers", "endpoint": "dashboard.examiner_handovers", "permission": "evidence.view", "icon": "shield-check", "implemented": True},
            ],
        },
        {
            "heading": "REPORTING",
            "collapsible": False,
            "items": [
                {"label": "Technical Findings", "endpoint": "dashboard.examiner_findings", "permission": "examinations.accept", "icon": "clipboard", "implemented": True},
                {"label": "Generate Report", "endpoint": "reports.examiner_generate_report_wizard", "permission": "reports.generate", "icon": "report", "implemented": True},
                {"label": "My Reports", "endpoint": "reports.examiner_reports", "permission": "reports.download", "icon": "report", "implemented": True},
                {"label": "Lab Activity", "endpoint": "dashboard.examiner_activity", "permission": "cases.view_assigned", "icon": "clock", "implemented": True},
            ],
        },
    ],
    "reviewer": [
        {
            "heading": "WORKSPACE",
            "collapsible": False,
            "items": [
                {"label": "Dashboard", "endpoint": "dashboard.reviewer_dashboard", "permission": "review.view_assigned", "icon": "dashboard", "implemented": True},
                {"label": "Assigned Reviews", "endpoint": "dashboard.reviewer_assigned", "permission": "review.view_assigned", "icon": "clipboard", "implemented": True},
                {"label": "Returned Cases", "endpoint": "dashboard.reviewer_returned", "permission": "review.return", "icon": "rotate", "implemented": True},
            ],
        },
        {
            "heading": "VERIFICATION",
            "collapsible": False,
            "items": [
                {"label": "Evidence Verification", "endpoint": "dashboard.reviewer_verification", "permission": "evidence.verify", "icon": "shield-check", "implemented": True},
                {"label": "Blockchain Proofs", "endpoint": "dashboard.reviewer_blockchain_proofs", "permission": "blockchain.read", "icon": "cube", "implemented": True},
                {"label": "Chain of Custody", "endpoint": "dashboard.reviewer_custody_timeline", "permission": "custody.view", "icon": "chain", "implemented": True},
                {"label": "Digital Handovers", "endpoint": "dashboard.reviewer_handovers", "permission": "evidence.view", "icon": "swap", "implemented": True},
                {"label": "Integrity Alerts", "endpoint": "dashboard.reviewer_integrity_alerts", "permission": "review.perform", "icon": "alert", "implemented": True},
            ],
        },
        {
            "heading": "REVIEW",
            "collapsible": False,
            "items": [
                {"label": "Review Findings", "endpoint": "dashboard.reviewer_integrity_findings", "permission": "review.perform", "icon": "clipboard", "implemented": True},
                {"label": "Review Decisions", "endpoint": "dashboard.reviewer_decisions", "permission": "review.approve", "icon": "gavel", "implemented": True},
                {"label": "Completed Reviews", "endpoint": "dashboard.reviewer_completed", "permission": "review.view_assigned", "icon": "check-circle", "implemented": True},
            ],
        },
        {
            "heading": "REPORTING",
            "collapsible": False,
            "items": [
                {"label": "Generate Report", "endpoint": "reports.reviewer_generate_report_wizard", "permission": "reports.generate", "icon": "report", "implemented": True},
                {"label": "My Reports", "endpoint": "reports.reviewer_reports", "permission": "reports.download", "icon": "report", "implemented": True},
                {"label": "Review History", "endpoint": "dashboard.reviewer_history", "permission": "review.view_assigned", "icon": "clock", "implemented": True},
            ],
        },
    ],
}


def build_sidebar_navigation(raw_role: str, tab_token: str, badges: Dict[str, int] = None) -> List[Dict[str, Any]]:
    """Return permission-filtered navigation groups with resolved URLs, badges, and active state."""
    role_id = resolve_role_id(raw_role)
    groups = ROLE_NAV_GROUPS.get(role_id, [])
    current_endpoint = request.endpoint or ""
    badges = badges or {}
    result = []

    for group in groups:
        visible_items = []
        group_has_active = False
        for item in group["items"]:
            if not has_permission(role_id, item["permission"]):
                continue
            is_active = current_endpoint == item["endpoint"]
            if item["endpoint"] == "dashboard.admin_approvals" and current_endpoint == "dashboard.admin_review_request":
                is_active = True
            if item["endpoint"] == "dashboard.admin_settings" and current_endpoint == "dashboard.admin_wallet_settings":
                is_active = True
            if is_active:
                group_has_active = True

            visible_items.append({
                "label": item["label"],
                "endpoint": item["endpoint"],
                "url": url_for(item["endpoint"], tab=tab_token),
                "icon": item["icon"],
                "implemented": item["implemented"],
                "active": is_active,
            })

        if visible_items:
            badge_key = group.get("badge_key")
            result.append({
                "heading": group["heading"],
                "icon": group["items"][0].get("icon", "cases"),
                "collapsible": bool(group.get("collapsible", False)),
                "is_open": group_has_active or not group.get("collapsible", False),
                "badge_count": badges.get(badge_key, 0) if badge_key else 0,
                "items": visible_items,
            })

    return result


WELCOME_ACTIONS_BY_ROLE: Dict[str, List[Dict[str, str]]] = {
    "admin": [
        {"label": "Create New Case", "endpoint": "dashboard.admin_create_case", "icon": "plus"},
        {"label": "Pending Approvals", "endpoint": "dashboard.admin_approvals", "icon": "user-check"},
        {"label": "Blockchain Monitor", "endpoint": "dashboard.admin_blockchain_nodes", "icon": "chain"},
    ],
    "investigator": [
        {"label": "Assigned Cases", "endpoint": "dashboard.investigator_cases", "icon": "cases"},
        {"label": "Request Examination", "endpoint": "dashboard.investigator_examinations", "icon": "flask"},
        {"label": "Custody Inbox", "endpoint": "dashboard.investigator_custody_inbox", "icon": "inbox"},
    ],
    "examiner": [
        {"label": "Register Evidence", "endpoint": "dashboard.examiner_evidence_registry", "icon": "drive"},
        {"label": "Hash Engine", "endpoint": "dashboard.examiner_hash_engine", "icon": "hash"},
        {"label": "Blockchain Registry", "endpoint": "dashboard.examiner_blockchain", "icon": "chain"},
    ],
    "reviewer": [
        {"label": "Assigned Reviews", "endpoint": "dashboard.reviewer_assigned", "icon": "clipboard"},
        {"label": "Verify Evidence", "endpoint": "dashboard.reviewer_verification", "icon": "shield-check"},
        {"label": "Review Decisions", "endpoint": "dashboard.reviewer_decisions", "icon": "gavel"},
    ],
}


def build_welcome_actions(raw_role: str, tab_token: str) -> List[Dict[str, str]]:
    """Resolve role-specific quick actions for the post-login Welcome Card."""
    role_id = resolve_role_id(raw_role)
    actions = WELCOME_ACTIONS_BY_ROLE.get(role_id, [])
    resolved: List[Dict[str, str]] = []
    for act in actions:
        try:
            url = url_for(act["endpoint"], tab=tab_token)
        except Exception:
            url = "#"
        resolved.append({
            "label": act["label"],
            "url": url,
            "icon": act.get("icon", "arrow"),
        })
    return resolved


def build_workspace_context(user, tab_token: str, current_module: str, breadcrumbs=None, badges: Dict[str, int] = None) -> Dict[str, Any]:
    """Assemble shared workspace layout context (sidebar, role theme, breadcrumbs)."""
    from backend.services.blockchain_monitor_service import get_header_blockchain_badge

    effective_role = user["assigned_role"] or user["requested_role"]
    role_meta = get_role_meta(effective_role)
    parts = user["full_name"].split()
    initials = "".join(p[0].upper() for p in parts[:2]) if parts else "U"
    bc_badge = get_header_blockchain_badge(force_refresh=False)

    return {
        "user": user,
        "tab_token": tab_token,
        "role_meta": role_meta,
        "user_initials": initials,
        "sidebar_groups": build_sidebar_navigation(effective_role, tab_token, badges=badges),
        "welcome_actions": build_welcome_actions(effective_role, tab_token),
        "current_module": current_module,
        "breadcrumbs": breadcrumbs or ["Workspace", current_module],
        "blockchain_status": bc_badge["label"],
        "blockchain_badge": bc_badge,
    }
