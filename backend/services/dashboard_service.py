"""Role-specific dashboard statistics, Admin analytics, and permission-scoped global search."""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Any
from flask import url_for

from backend.models.database import get_db
from backend.security.permissions import has_permission
from backend.security.roles import resolve_role_id
from backend.services.navigation_service import ROLE_NAV_GROUPS


def get_admin_dashboard_metrics(days: int = 30) -> Dict[str, Any]:
    """Compute real Phase 04 Admin primary/secondary stats and genuine analytics charts."""
    db = get_db()

    total_cases = db.execute("SELECT COUNT(*) AS cnt FROM cases WHERE status != 'Archived'").fetchone()["cnt"] or 0
    pending_approvals = db.execute(
        "SELECT COUNT(*) AS cnt FROM users WHERE account_status = 'Pending' AND requested_role != 'Administrator'"
    ).fetchone()["cnt"] or 0
    pending_corrections = db.execute(
        "SELECT COUNT(*) AS cnt FROM correction_requests WHERE status = 'Pending'"
    ).fetchone()["cnt"] or 0
    integrity_alerts = db.execute(
        "SELECT COUNT(*) AS cnt FROM evidence_items WHERE integrity_status = 'Mismatch'"
    ).fetchone()["cnt"] or 0

    registered_evidence = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items").fetchone()["cnt"] or 0
    blockchain_anchored = db.execute(
        "SELECT COUNT(*) AS cnt FROM evidence_items WHERE blockchain_status = 'Anchored'"
    ).fetchone()["cnt"] or 0
    verified_evidence = db.execute(
        "SELECT COUNT(*) AS cnt FROM evidence_items WHERE integrity_status = 'Verified'"
    ).fetchone()["cnt"] or 0
    active_users = db.execute("SELECT COUNT(*) AS cnt FROM users WHERE account_status = 'Active'").fetchone()["cnt"] or 0

    primary_stats = [
        {"label": "Total Cases", "value": total_cases, "hint": "Active & created cases", "url_endpoint": "dashboard.admin_cases", "tone": "blue"},
        {"label": "Pending Approvals", "value": pending_approvals, "hint": "Awaiting admin decision", "url_endpoint": "dashboard.admin_approvals", "tone": "amber", "highlight": pending_approvals > 0},
        {"label": "Correction Requests", "value": pending_corrections, "hint": "Pending metadata review", "url_endpoint": "dashboard.admin_corrections", "tone": "cyan", "highlight": pending_corrections > 0},
        {"label": "Integrity Alerts", "value": integrity_alerts, "hint": "Hash mismatch incidents", "url_endpoint": "dashboard.admin_alerts", "tone": "red", "highlight": integrity_alerts > 0},
    ]

    secondary_stats = [
        {"label": "Registered Evidence", "value": registered_evidence, "hint": "Local E01/DD records", "url_endpoint": "dashboard.admin_evidence"},
        {"label": "Blockchain Anchored", "value": blockchain_anchored, "hint": "Confirmed on-chain proofs", "url_endpoint": "dashboard.admin_blockchain"},
        {"label": "Verified Evidence", "value": verified_evidence, "hint": "Matched integrity checks", "url_endpoint": "dashboard.admin_evidence"},
        {"label": "Active Users", "value": active_users, "hint": "Approved workspace accounts", "url_endpoint": "dashboard.admin_users"},
    ]

    # Analytics datasets from real SQLite records
    since_iso = (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()
    created_cases_window = db.execute(
        "SELECT COUNT(*) AS cnt FROM cases WHERE created_at >= ?", (since_iso,)
    ).fetchone()["cnt"] or 0
    closed_cases_window = db.execute(
        "SELECT COUNT(*) AS cnt FROM cases WHERE closed_at IS NOT NULL AND closed_at >= ?", (since_iso,)
    ).fetchone()["cnt"] or 0

    ev_pending = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE integrity_status = 'Pending'").fetchone()["cnt"] or 0
    tx_confirmed = blockchain_anchored
    tx_pending = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE blockchain_status = 'Pending'").fetchone()["cnt"] or 0
    tx_failed = db.execute("SELECT COUNT(*) AS cnt FROM evidence_items WHERE blockchain_status = 'Failed'").fetchone()["cnt"] or 0

    workload_rows = db.execute(
        """
        SELECT u.full_name, COUNT(c.id) AS assigned_cnt
        FROM users u
        LEFT JOIN cases c ON (c.investigator_id = u.id OR c.examiner_id = u.id OR c.reviewer_id = u.id) AND c.status != 'Closed'
        WHERE u.account_status = 'Active' AND u.requested_role != 'Administrator'
        GROUP BY u.id
        ORDER BY assigned_cnt DESC, u.full_name ASC
        LIMIT 6
        """
    ).fetchall()

    charts = {
        "days": days,
        "case_activity": {"created": created_cases_window, "closed": closed_cases_window},
        "evidence_integrity": {"verified": verified_evidence, "mismatch": integrity_alerts, "pending": ev_pending},
        "blockchain_tx": {"confirmed": tx_confirmed, "pending": tx_pending, "failed": tx_failed},
        "team_workload": [{"name": r["full_name"], "count": r["assigned_cnt"]} for r in workload_rows],
    }

    return {
        "primary_stats": primary_stats,
        "secondary_stats": secondary_stats,
        "charts": charts,
    }


def get_dashboard_data(user, tab_token: str) -> Dict[str, Any]:
    """Compute real database statistics and quick actions for Investigator, Examiner, and Reviewer."""
    role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])

    if role_id == "investigator":
        db = get_db()
        assigned = db.execute("SELECT COUNT(*) AS cnt FROM cases WHERE investigator_id = ?", (user["id"],)).fetchone()["cnt"] or 0
        stats = [
            {"label": "Assigned Cases", "value": assigned, "hint": "Cases assigned to you"},
            {"label": "Active Investigations", "value": assigned, "hint": "In progress"},
            {"label": "Awaiting Examination", "value": 0, "hint": "Examination module scheduled"},
            {"label": "Incoming Evidence", "value": 0, "hint": "Custody module scheduled"},
            {"label": "Returned Investigations", "value": 0, "hint": "Review module scheduled"},
        ]
        quick_actions = [
            {"label": "Accept Case", "url": url_for("dashboard.investigator_cases", tab=tab_token), "implemented": False, "primary": True},
            {"label": "Request Examination", "url": url_for("dashboard.investigator_examinations", tab=tab_token), "implemented": False},
            {"label": "Review Custody Request", "url": url_for("dashboard.investigator_custody_inbox", tab=tab_token), "implemented": False},
            {"label": "Submit Investigation", "url": url_for("dashboard.investigator_submit_review", tab=tab_token), "implemented": False},
        ]
    elif role_id == "examiner":
        db = get_db()
        assigned = db.execute("SELECT COUNT(*) AS cnt FROM cases WHERE examiner_id = ?", (user["id"],)).fetchone()["cnt"] or 0
        stats = [
            {"label": "Pending Examinations", "value": assigned, "hint": "Assigned examination cases"},
            {"label": "Registered Evidence", "value": 0, "hint": "Evidence module scheduled"},
            {"label": "Pending Hashing", "value": 0, "hint": "Hash engine scheduled"},
            {"label": "Blockchain Anchored", "value": 0, "hint": "Smart contract scheduled"},
            {"label": "Pending Handover", "value": 0, "hint": "Custody module scheduled"},
        ]
        quick_actions = [
            {"label": "Accept Examination", "url": url_for("dashboard.examiner_examinations", tab=tab_token), "implemented": False, "primary": True},
            {"label": "Register Evidence", "url": url_for("dashboard.examiner_evidence_registry", tab=tab_token), "implemented": False},
            {"label": "Calculate Hash", "url": url_for("dashboard.examiner_hash_engine", tab=tab_token), "implemented": False},
            {"label": "Anchor Proof", "url": url_for("dashboard.examiner_blockchain", tab=tab_token), "implemented": False},
            {"label": "Transfer Evidence", "url": url_for("dashboard.examiner_handover", tab=tab_token), "implemented": False},
        ]
    else:  # reviewer
        db = get_db()
        assigned = db.execute("SELECT COUNT(*) AS cnt FROM cases WHERE reviewer_id = ?", (user["id"],)).fetchone()["cnt"] or 0
        stats = [
            {"label": "Assigned Reviews", "value": assigned, "hint": "Cases assigned for review"},
            {"label": "Pending Reviews", "value": 0, "hint": "Review module scheduled"},
            {"label": "Verified Evidence", "value": 0, "hint": "Verification module scheduled"},
            {"label": "Integrity Findings", "value": 0, "hint": "Findings module scheduled"},
            {"label": "Completed Reviews", "value": 0, "hint": "Review module scheduled"},
        ]
        quick_actions = [
            {"label": "Start Review", "url": url_for("dashboard.reviewer_assigned", tab=tab_token), "implemented": False, "primary": True},
            {"label": "Verify Evidence", "url": url_for("dashboard.reviewer_verification", tab=tab_token), "implemented": False},
            {"label": "Inspect Blockchain Proof", "url": url_for("dashboard.reviewer_blockchain_proofs", tab=tab_token), "implemented": False},
            {"label": "Record Decision", "url": url_for("dashboard.reviewer_decisions", tab=tab_token), "implemented": False},
        ]

    return {"stats": stats, "quick_actions": quick_actions}


def search_workspace_records(user, query: str, tab_token: str) -> List[Dict[str, Any]]:
    """Permission-aware global search across modules, cases, users, wallets, and evidence."""
    q = (query or "").strip().lower()
    if not q:
        return []

    role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])
    results: List[Dict[str, Any]] = []
    db = get_db()
    like = f"%{q}%"

    for group in ROLE_NAV_GROUPS.get(role_id, []):
        for item in group["items"]:
            if has_permission(role_id, item["permission"]) and q in item["label"].lower():
                results.append({
                    "category": "Module",
                    "title": item["label"],
                    "subtitle": group["heading"],
                    "url": url_for(item["endpoint"], tab=tab_token),
                })

    if has_permission(role_id, "cases.view_all"):
        cases = db.execute(
            "SELECT id, case_id, title, status FROM cases WHERE LOWER(case_id) LIKE ? OR LOWER(title) LIKE ? LIMIT 5",
            (like, like),
        ).fetchall()
        for c in cases:
            results.append({
                "category": "Case",
                "title": f"{c['case_id']} — {c['title']}",
                "subtitle": f"Status: {c['status']}",
                "url": url_for("dashboard.admin_cases", tab=tab_token),
            })

    if has_permission(role_id, "users.view"):
        rows = db.execute(
            """
            SELECT u.id, u.full_name, u.email, u.requested_role, u.assigned_role, u.account_status
            FROM users u
            LEFT JOIN user_wallets uw ON u.id = uw.user_id AND uw.wallet_status = 'Active'
            WHERE u.requested_role != 'Administrator'
              AND (LOWER(u.full_name) LIKE ? OR LOWER(u.email) LIKE ? OR LOWER(COALESCE(uw.display_wallet_address, '')) LIKE ?)
            LIMIT 6
            """,
            (like, like, like),
        ).fetchall()
        for r in rows:
            results.append({
                "category": "User",
                "title": r["full_name"],
                "subtitle": f"{r['assigned_role'] or r['requested_role']} • {r['account_status']}",
                "url": url_for("dashboard.admin_review_request", target_user_id=r["id"], tab=tab_token),
            })

    if has_permission(role_id, "evidence.view"):
        ev_rows = db.execute(
            """
            SELECT evidence_id, filename, blockchain_status
            FROM evidence_items
            WHERE LOWER(evidence_id) LIKE ? OR LOWER(filename) LIKE ? OR LOWER(COALESCE(tx_hash, '')) LIKE ?
            LIMIT 5
            """,
            (like, like, like),
        ).fetchall()
        for ev in ev_rows:
            results.append({
                "category": "Evidence",
                "title": f"{ev['evidence_id']} — {ev['filename']}",
                "subtitle": f"Blockchain: {ev['blockchain_status']}",
                "url": url_for("dashboard.admin_evidence", tab=tab_token) if role_id == "admin" else url_for("dashboard.examiner_evidence_registry", tab=tab_token),
            })

    return results
