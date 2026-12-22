"""Advanced Role Assignment, Permission Comparison & Separation-of-Duties Service."""

from typing import Dict, Any, List
from backend.models.database import get_db, utc_now_iso
from backend.security.auth_middleware import ALLOWED_PUBLIC_ROLES
from backend.security.permissions import get_permissions_for_role
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.notification_service import create_notification
from backend.services.user_management_service import UserManagementError, _count_active_admins


def compare_role_permissions(current_role: str, proposed_role: str) -> Dict[str, List[str]]:
    curr = get_permissions_for_role(current_role)
    prop = get_permissions_for_role(proposed_role)
    return {
        "current": sorted(curr),
        "proposed": sorted(prop),
        "gained": sorted(prop - curr),
        "lost": sorted(curr - prop),
    }


def change_user_role(
    admin_user,
    target_user_id: int,
    new_role: str,
    reason: str,
    session_token: str = None,
) -> Dict[str, Any]:
    if int(target_user_id) == int(admin_user["id"]):
        raise UserManagementError("Administrators cannot change their own role.", 403)
    new_role_c = (new_role or "").strip()
    reason_c = (reason or "").strip()
    if new_role_c not in ALLOWED_PUBLIC_ROLES:
        raise UserManagementError("Proposed role must be Forensic Examiner, Investigator, or Reviewer.")
    if not reason_c:
        raise UserManagementError("A documented reason is required for role changes.")

    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    if not target:
        raise UserManagementError("User not found.", 404)

    current_role = target["assigned_role"] or target["requested_role"]
    if resolve_role_id(current_role) == resolve_role_id(new_role_c):
        raise UserManagementError("User already holds the selected role.")

    if resolve_role_id(current_role) == "admin" and _count_active_admins(db) <= 1:
        raise UserManagementError("Cannot demote the last active Administrator.", 403)

    active_cases = db.execute(
        """
        SELECT COUNT(*) AS cnt FROM cases
        WHERE (investigator_id = ? OR examiner_id = ? OR reviewer_id = ?) AND status != 'Closed'
        """,
        (target_user_id, target_user_id, target_user_id),
    ).fetchone()["cnt"]
    if active_cases > 0:
        raise UserManagementError(
            f"Separation-of-duties block: user has {active_cases} active case assignment(s). Reassign them before changing role.",
            409,
        )

    now_iso = utc_now_iso()
    db.execute(
        "UPDATE users SET assigned_role = ?, updated_at = ? WHERE id = ?",
        (new_role_c, now_iso, target_user_id),
    )
    db.execute(
        """
        INSERT INTO role_assignment_history (user_id, previous_role, new_role, reason, changed_by, changed_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (target_user_id, current_role, new_role_c, reason_c, admin_user["id"], now_iso),
    )
    db.execute(
        "UPDATE tab_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        (now_iso, target_user_id),
    )
    create_notification(
        recipient_user_id=target_user_id,
        title="Role Updated",
        description=f"Your role was changed from {current_role} to {new_role_c}. Please sign in again.",
        related_module="User Management",
        related_record_ref=target["user_reference"],
    )
    record_audit_event(
        actor_user_id=admin_user["id"],
        actor_name=admin_user["full_name"],
        actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
        event_category="User Governance",
        action="Role changed",
        module="User Management",
        record_ref=target["user_reference"],
        previous_value=current_role,
        new_value=new_role_c,
        reason=reason_c,
        result="Success",
        session_token=session_token,
    )
    db.commit()
    return {"previous_role": current_role, "new_role": new_role_c}
