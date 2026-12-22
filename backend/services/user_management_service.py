"""Comprehensive User Management, Invitation, Suspension, Archiving & Password Reset Service."""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from werkzeug.security import generate_password_hash

from backend.models.database import get_db, utc_now_iso
from backend.security.auth_middleware import ALLOWED_PUBLIC_ROLES
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.notification_service import create_notification


class UserManagementError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def get_user_directory_counts() -> Dict[str, int]:
    db = get_db()
    row = db.execute(
        """
        SELECT
            COUNT(*) AS total_users,
            SUM(CASE WHEN account_status = 'Active' THEN 1 ELSE 0 END) AS active_users,
            SUM(CASE WHEN account_status = 'Pending' THEN 1 ELSE 0 END) AS pending_users,
            SUM(CASE WHEN account_status = 'Suspended' THEN 1 ELSE 0 END) AS suspended_users
        FROM users
        WHERE account_status != 'Archived'
        """
    ).fetchone()
    return {
        "total_users": row["total_users"] or 0,
        "active_users": row["active_users"] or 0,
        "pending_users": row["pending_users"] or 0,
        "suspended_users": row["suspended_users"] or 0,
    }


def list_users_paginated(
    search: str = "",
    role_filter: str = "",
    status_filter: str = "",
    wallet_filter: str = "",
    department_filter: str = "",
    sort_by: str = "id_desc",
    page: int = 1,
    per_page: int = 10,
) -> Tuple[List[Any], int]:
    db = get_db()
    where = ["1=1"]
    params: List[Any] = []

    if status_filter:
        where.append("u.account_status = ?")
        params.append(status_filter)
    else:
        where.append("u.account_status != 'Archived'")

    if search:
        like = f"%{search.strip().lower()}%"
        where.append(
            "(LOWER(u.full_name) LIKE ? OR LOWER(u.user_reference) LIKE ? OR LOWER(u.email) LIKE ? "
            "OR LOWER(u.department) LIKE ? OR LOWER(COALESCE(uw.display_wallet_address, '')) LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    if role_filter:
        where.append("LOWER(COALESCE(u.assigned_role, u.requested_role)) = ?")
        params.append(role_filter.strip().lower())

    if wallet_filter == "Verified":
        where.append("uw.verified_at IS NOT NULL")
    elif wallet_filter == "Unverified":
        where.append("(uw.verified_at IS NULL AND dw.id IS NULL)")
    elif wallet_filter == "Demo":
        where.append("dw.id IS NOT NULL")

    if department_filter:
        where.append("LOWER(u.department) LIKE ?")
        params.append(f"%{department_filter.strip().lower()}%")

    where_sql = " AND ".join(where)
    order_map = {
        "id_desc": "u.id DESC",
        "name_asc": "LOWER(u.full_name) ASC",
        "name_desc": "LOWER(u.full_name) DESC",
        "last_login": "COALESCE(u.last_login_at, '') DESC",
    }
    order_sql = order_map.get(sort_by, "u.id DESC")

    total = db.execute(
        f"""
        SELECT COUNT(DISTINCT u.id) AS cnt
        FROM users u
        LEFT JOIN user_wallets uw ON u.id = uw.user_id AND uw.wallet_status = 'Active'
        LEFT JOIN demo_wallets dw ON u.id = dw.user_id AND dw.is_active = 1
        WHERE {where_sql}
        """,
        params,
    ).fetchone()["cnt"]

    offset = max(0, (page - 1) * per_page)
    rows = db.execute(
        f"""
        SELECT u.*,
               uw.display_wallet_address,
               uw.verified_at AS wallet_verified_at,
               uw.wallet_status,
               dw.display_wallet_address AS demo_wallet_address,
               dw.wallet_type AS demo_wallet_type,
               dw.verification_type AS demo_verification_type,
               dw.network_key AS demo_network_key,
               dw.chain_id AS demo_chain_id,
               dw.ganache_account_index AS demo_account_index,
               dw.assigned_at AS demo_assigned_at,
               (SELECT COUNT(*) FROM tab_sessions ts WHERE ts.user_id = u.id AND ts.revoked_at IS NULL) AS active_sessions_count
        FROM users u
        LEFT JOIN user_wallets uw ON u.id = uw.user_id AND uw.wallet_status = 'Active'
        LEFT JOIN demo_wallets dw ON u.id = dw.user_id AND dw.is_active = 1
        WHERE {where_sql}
        GROUP BY u.id
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        params + [per_page, offset],
    ).fetchall()
    return rows, total


def create_user_invitation(
    admin_user,
    full_name: str,
    email: str,
    department: str,
    assigned_role: str,
    employee_id: str = "",
    phone: str = "",
    designation: str = "",
    session_token: str = None,
) -> Dict[str, Any]:
    full_name_c = (full_name or "").strip()
    email_c = (email or "").strip().lower()
    dept_c = (department or "").strip()
    role_c = (assigned_role or "").strip()

    if len(full_name_c) < 2 or not email_c or "@" not in email_c or len(dept_c) < 2:
        raise UserManagementError("Full name, valid official email, and department are required.")
    if role_c not in ALLOWED_PUBLIC_ROLES:
        raise UserManagementError("Only Forensic Examiner, Investigator, or Reviewer can be invited.")

    db = get_db()
    existing = db.execute("SELECT id, account_status FROM users WHERE email = ?", (email_c,)).fetchone()
    if existing:
        raise UserManagementError("An account with this email address already exists.", 409)

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()
    exp_iso = (now_dt + timedelta(hours=48)).isoformat()
    user_ref = f"USR-{uuid.uuid4().hex[:8].upper()}"
    inv_ref = f"INV-{uuid.uuid4().hex[:8].upper()}"
    raw_token = secrets.token_urlsafe(24)
    token_hash = _hash_token(raw_token)

    cur = db.execute(
        """
        INSERT INTO users (
            user_reference, full_name, email, department,
            requested_role, assigned_role, password_hash,
            account_status, employee_id, phone, designation,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'Invited', ?, ?, ?, ?, ?)
        """,
        (
            user_ref, full_name_c, email_c, dept_c,
            role_c, role_c, generate_password_hash(secrets.token_urlsafe(32)),
            (employee_id or "").strip(), (phone or "").strip(), (designation or "").strip(),
            now_iso, now_iso,
        ),
    )
    new_user_id = cur.lastrowid

    db.execute(
        """
        INSERT INTO user_invitations (
            invitation_ref, user_id, token_hash, invited_by, assigned_role,
            status, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, 'Pending', ?, ?)
        """,
        (inv_ref, new_user_id, token_hash, admin_user["id"], role_c, exp_iso, now_iso),
    )
    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="User Governance",
        action="User invited",
        module="User Management",
        record_ref=user_ref,
        new_value=f"{email_c} ({role_c})",
        result="Success",
        session_token=session_token,
    )
    db.commit()

    return {
        "user_id": new_user_id,
        "user_reference": user_ref,
        "invitation_ref": inv_ref,
        "raw_token": raw_token,
        "expires_at": exp_iso,
    }


def revoke_or_reissue_invitation(admin_user, target_user_id: int, reissue: bool = False, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not user or user["account_status"] != "Invited":
        raise UserManagementError("Only pending invited accounts can have invitations modified.")

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()
    db.execute(
        "UPDATE user_invitations SET status = 'Revoked', revoked_at = ? WHERE user_id = ? AND status = 'Pending'",
        (now_iso, target_user_id),
    )

    result: Dict[str, Any] = {"revoked": True}
    if reissue:
        inv_ref = f"INV-{uuid.uuid4().hex[:8].upper()}"
        raw_token = secrets.token_urlsafe(24)
        exp_iso = (now_dt + timedelta(hours=48)).isoformat()
        db.execute(
            """
            INSERT INTO user_invitations (
                invitation_ref, user_id, token_hash, invited_by, assigned_role,
                status, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 'Pending', ?, ?)
            """,
            (inv_ref, target_user_id, _hash_token(raw_token), admin_user["id"], user["assigned_role"], exp_iso, now_iso),
        )
        result["raw_token"] = raw_token
        result["invitation_ref"] = inv_ref

    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="User Governance",
        action="Invitation reissued" if reissue else "Invitation revoked",
        module="User Management",
        record_ref=user["user_reference"],
        result="Success",
        session_token=session_token,
    )
    db.commit()
    return result


def edit_user_profile(
    admin_user,
    target_user_id: int,
    full_name: str,
    department: str,
    designation: str,
    phone: str,
    employee_id: str,
    reason: str,
    session_token: str = None,
) -> None:
    full_name_c = (full_name or "").strip()
    dept_c = (department or "").strip()
    reason_c = (reason or "").strip()
    if len(full_name_c) < 2 or len(dept_c) < 2:
        raise UserManagementError("Full name and department are required.")
    if not reason_c:
        raise UserManagementError("A modification reason is required.")

    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not target:
        raise UserManagementError("User not found.", 404)

    prev_summary = f"{target['full_name']} | {target['department']}"
    new_summary = f"{full_name_c} | {dept_c}"

    db.execute(
        """
        UPDATE users
        SET full_name = ?, department = ?, designation = ?, phone = ?, employee_id = ?, updated_at = ?
        WHERE id = ?
        """,
        (full_name_c, dept_c, (designation or "").strip(), (phone or "").strip(), (employee_id or "").strip(), utc_now_iso(), target_user_id),
    )
    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="User Governance",
        action="Profile edited",
        module="User Management",
        record_ref=target["user_reference"],
        previous_value=prev_summary,
        new_value=new_summary,
        reason=reason_c,
        result="Success",
        session_token=session_token,
    )
    db.commit()


def _count_active_admins(db) -> int:
    rows = db.execute("SELECT id, assigned_role, requested_role FROM users WHERE account_status = 'Active'").fetchall()
    return sum(1 for r in rows if resolve_role_id(r["assigned_role"] or r["requested_role"]) == "admin")


def suspend_user_account(
    admin_user,
    target_user_id: int,
    category: str,
    reason: str,
    suspension_until: str = "",
    session_token: str = None,
) -> None:
    if int(target_user_id) == int(admin_user["id"]):
        raise UserManagementError("Administrators cannot suspend their own account.", 403)
    reason_c = (reason or "").strip()
    cat_c = (category or "Policy Violation").strip()
    if not reason_c:
        raise UserManagementError("A written suspension explanation is required.")

    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not target:
        raise UserManagementError("User not found.", 404)
    if target["account_status"] != "Active":
        raise UserManagementError("Only active accounts can be suspended.")
    if resolve_role_id(target["assigned_role"] or target["requested_role"]) == "admin" and _count_active_admins(db) <= 1:
        raise UserManagementError("Cannot suspend the last active Administrator.", 403)

    now_iso = utc_now_iso()
    db.execute(
        """
        UPDATE users
        SET account_status = 'Suspended', suspension_category = ?, suspension_reason = ?,
            suspended_by = ?, suspended_at = ?, suspension_until = ?, updated_at = ?
        WHERE id = ?
        """,
        (cat_c, reason_c, admin_user["id"], now_iso, (suspension_until or "").strip() or None, now_iso, target_user_id),
    )
    db.execute(
        "UPDATE tab_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        (now_iso, target_user_id),
    )
    db.execute(
        """
        INSERT INTO account_status_history (user_id, previous_status, new_status, category, reason, changed_by, changed_at)
        VALUES (?, 'Active', 'Suspended', ?, ?, ?, ?)
        """,
        (target_user_id, cat_c, reason_c, admin_user["id"], now_iso),
    )
    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="User Governance",
        action="Account suspended",
        module="User Management",
        record_ref=target["user_reference"],
        previous_value="Active",
        new_value="Suspended",
        reason=f"{cat_c}: {reason_c}",
        result="Success",
        session_token=session_token,
    )
    db.commit()


def reactivate_user_account(admin_user, target_user_id: int, reason: str, session_token: str = None) -> None:
    reason_c = (reason or "").strip()
    if not reason_c:
        raise UserManagementError("A documented reactivation reason is required.")

    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not target:
        raise UserManagementError("User not found.", 404)
    if target["account_status"] not in ("Suspended", "Archived"):
        raise UserManagementError("Account is not suspended or archived.")

    prev_status = target["account_status"]
    now_iso = utc_now_iso()
    db.execute(
        """
        UPDATE users
        SET account_status = 'Active', updated_at = ?
        WHERE id = ?
        """,
        (now_iso, target_user_id),
    )
    db.execute(
        """
        INSERT INTO account_status_history (user_id, previous_status, new_status, category, reason, changed_by, changed_at)
        VALUES (?, ?, 'Active', 'Reactivation', ?, ?, ?)
        """,
        (target_user_id, prev_status, reason_c, admin_user["id"], now_iso),
    )
    create_notification(
        recipient_user_id=target_user_id,
        title="Account Reactivated",
        description="Your Forensic Registry account has been reactivated. Please sign in again.",
        related_module="User Management",
        related_record_ref=target["user_reference"],
    )
    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="User Governance",
        action="Account restored" if prev_status == "Archived" else "Account reactivated",
        module="User Management",
        record_ref=target["user_reference"],
        previous_value=prev_status,
        new_value="Active",
        reason=reason_c,
        result="Success",
        session_token=session_token,
    )
    db.commit()


def archive_user_account(admin_user, target_user_id: int, reason: str, session_token: str = None) -> None:
    if int(target_user_id) == int(admin_user["id"]):
        raise UserManagementError("Administrators cannot archive their own account.", 403)
    reason_c = (reason or "").strip()
    if not reason_c:
        raise UserManagementError("A documented archive reason is required.")

    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not target:
        raise UserManagementError("User not found.", 404)
    if target["account_status"] == "Archived":
        raise UserManagementError("Account is already archived.")
    if resolve_role_id(target["assigned_role"] or target["requested_role"]) == "admin" and _count_active_admins(db) <= 1:
        raise UserManagementError("Cannot archive the last active Administrator.", 403)

    active_cases = db.execute(
        """
        SELECT COUNT(*) AS cnt FROM cases
        WHERE (investigator_id = ? OR examiner_id = ? OR reviewer_id = ?) AND status != 'Closed'
        """,
        (target_user_id, target_user_id, target_user_id),
    ).fetchone()["cnt"]
    if active_cases > 0:
        raise UserManagementError(
            f"Cannot archive: user has {active_cases} active case assignment(s). Reassign them first.",
            409,
        )

    now_iso = utc_now_iso()
    prev_status = target["account_status"]
    db.execute(
        """
        UPDATE users
        SET account_status = 'Archived', pre_archive_status = ?, archived_at = ?, archived_by = ?, archive_reason = ?, updated_at = ?
        WHERE id = ?
        """,
        (prev_status, now_iso, admin_user["id"], reason_c, now_iso, target_user_id),
    )
    db.execute("UPDATE tab_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (now_iso, target_user_id))
    db.execute(
        """
        INSERT INTO account_status_history (user_id, previous_status, new_status, category, reason, changed_by, changed_at)
        VALUES (?, ?, 'Archived', 'Archive', ?, ?, ?)
        """,
        (target_user_id, prev_status, reason_c, admin_user["id"], now_iso),
    )
    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="User Governance",
        action="Account archived",
        module="User Management",
        record_ref=target["user_reference"],
        previous_value=prev_status,
        new_value="Archived",
        reason=reason_c,
        result="Success",
        session_token=session_token,
    )
    db.commit()


def initiate_password_reset(admin_user, target_user_id: int, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not target:
        raise UserManagementError("User not found.", 404)

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()
    exp_iso = (now_dt + timedelta(hours=2)).isoformat()
    reset_ref = f"RST-{uuid.uuid4().hex[:8].upper()}"
    raw_token = secrets.token_urlsafe(24)

    db.execute(
        "UPDATE password_reset_requests SET status = 'Revoked' WHERE user_id = ? AND status = 'Pending'",
        (target_user_id,),
    )
    db.execute(
        """
        INSERT INTO password_reset_requests (reset_ref, user_id, token_hash, initiated_by, status, expires_at, created_at)
        VALUES (?, ?, ?, ?, 'Pending', ?, ?)
        """,
        (reset_ref, target_user_id, _hash_token(raw_token), admin_user["id"], exp_iso, now_iso),
    )
    create_notification(
        recipient_user_id=target_user_id,
        title="Password Reset Initiated",
        description="An Administrator initiated a password reset for your account.",
        related_module="Account Security",
        related_record_ref=reset_ref,
    )
    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="Security",
        action="Password reset initiated",
        module="Account Security",
        record_ref=target["user_reference"],
        result="Success",
        session_token=session_token,
    )
    db.commit()
    return {"reset_ref": reset_ref, "raw_token": raw_token, "expires_at": exp_iso}


def complete_password_reset(raw_token: str, new_password: str) -> None:
    if not new_password or len(new_password) < 8:
        raise UserManagementError("Password must be at least 8 characters long.")
    db = get_db()
    req = db.execute(
        "SELECT * FROM password_reset_requests WHERE token_hash = ? AND status = 'Pending'",
        (_hash_token(raw_token),),
    ).fetchone()
    if not req:
        raise UserManagementError("Invalid or already used password reset token.", 400)
    if datetime.fromisoformat(req["expires_at"]) < datetime.now(timezone.utc):
        raise UserManagementError("Password reset token has expired.", 410)

    now_iso = utc_now_iso()
    user = db.execute("SELECT * FROM users WHERE id = ?", (req["user_id"],)).fetchone()
    db.execute(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ? WHERE id = ?",
        (generate_password_hash(new_password), now_iso, now_iso, req["user_id"]),
    )
    db.execute(
        "UPDATE password_reset_requests SET status = 'Completed', completed_at = ? WHERE id = ?",
        (now_iso, req["id"]),
    )
    db.execute(
        "UPDATE tab_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        (now_iso, req["user_id"]),
    )
    record_audit_event(
        actor_user_id=user["id"],
        actor_name=user["full_name"],
        actor_role=user["assigned_role"] or user["requested_role"],
        event_category="Security",
        action="Password reset completed",
        module="Account Security",
        record_ref=user["user_reference"],
        result="Success",
    )
    db.commit()
