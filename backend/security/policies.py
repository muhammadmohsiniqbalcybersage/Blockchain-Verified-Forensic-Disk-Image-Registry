"""Record-level authorization policies (default-deny)."""

from backend.security.permissions import has_permission
from backend.security.roles import resolve_role_id


def can_access_notification(user, notification_row) -> bool:
    """Verify the authenticated user is the exact recipient of the notification."""
    if not user or not notification_row:
        return False
    return int(notification_row["recipient_user_id"]) == int(user["id"])


def can_access_task(user, task_row) -> bool:
    """Verify a pending task belongs to the authenticated user or their authorized role queue."""
    if not user or not task_row:
        return False
    user_role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    if task_row["assigned_user_id"] is not None:
        return int(task_row["assigned_user_id"]) == int(user["id"])
    return resolve_role_id(task_row["assigned_role"]) == user_role


def can_review_registration(user) -> bool:
    """Verify user holds users.approve permission."""
    if not user:
        return False
    return has_permission(user["assigned_role"] or user["requested_role"], "users.approve")
