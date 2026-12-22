"""User-scoped notifications service."""

from typing import List, Dict, Any, Optional
from backend.models.database import get_db, utc_now_iso
from backend.security.policies import can_access_notification
from backend.security.roles import resolve_role_id


def create_notification(
    recipient_user_id: int,
    title: str,
    description: str,
    related_module: str,
    related_record_ref: Optional[str] = None,
    destination_url: Optional[str] = None,
) -> None:
    """Create a notification for a specific recipient user."""
    db = get_db()
    db.execute(
        """
        INSERT INTO notifications (
            recipient_user_id, title, description, related_module,
            related_record_ref, destination_url, is_read, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (recipient_user_id, title, description, related_module, related_record_ref, destination_url, utc_now_iso()),
    )


def notify_active_admins(
    title: str,
    description: str,
    related_module: str,
    related_record_ref: Optional[str] = None,
    destination_url: Optional[str] = None,
) -> None:
    """Deliver a notification to all active Administrator accounts."""
    db = get_db()
    admins = db.execute(
        "SELECT id, assigned_role, requested_role FROM users WHERE account_status = 'Active'"
    ).fetchall()
    for admin in admins:
        if resolve_role_id(admin["assigned_role"] or admin["requested_role"]) == "admin":
            create_notification(
                recipient_user_id=admin["id"],
                title=title,
                description=description,
                related_module=related_module,
                related_record_ref=related_record_ref,
                destination_url=destination_url,
            )


def get_user_notifications(user_id: int, limit: int = 15) -> Dict[str, Any]:
    """Return user-scoped notifications and unread count."""
    db = get_db()
    items = db.execute(
        "SELECT * FROM notifications WHERE recipient_user_id = ? ORDER BY id DESC LIMIT ?",
        (user_id, limit),
    ).fetchall()
    unread = db.execute(
        "SELECT COUNT(*) AS cnt FROM notifications WHERE recipient_user_id = ? AND is_read = 0",
        (user_id,),
    ).fetchone()["cnt"]
    return {"items": items, "unread_count": unread or 0}


def mark_notification_read(user, notification_id: int) -> bool:
    """Mark a single notification as read only if it belongs to the current user."""
    db = get_db()
    row = db.execute("SELECT * FROM notifications WHERE id = ?", (notification_id,)).fetchone()
    if not can_access_notification(user, row):
        return False
    db.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND recipient_user_id = ?", (notification_id, user["id"]))
    db.commit()
    return True


def mark_all_notifications_read(user_id: int) -> None:
    """Mark all notifications for the current user as read."""
    db = get_db()
    db.execute("UPDATE notifications SET is_read = 1 WHERE recipient_user_id = ? AND is_read = 0", (user_id,))
    db.commit()
