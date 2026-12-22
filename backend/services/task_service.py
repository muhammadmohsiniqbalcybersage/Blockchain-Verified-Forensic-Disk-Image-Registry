"""My Pending Tasks service — deduplicated, role/user-scoped actionable tasks."""

import uuid
from typing import List, Optional
from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id


def create_pending_task(
    task_type: str,
    assigned_role: str,
    current_stage: str,
    required_action: str,
    action_url: str,
    related_record_ref: str,
    priority: str = "High",
    assigned_user_id: Optional[int] = None,
    case_id: Optional[str] = None,
    case_title: Optional[str] = None,
) -> None:
    """Create a pending task if an identical pending task does not already exist."""
    db = get_db()
    role_id = resolve_role_id(assigned_role)
    existing = db.execute(
        """
        SELECT id FROM pending_tasks
        WHERE task_type = ? AND related_record_ref = ? AND assigned_role = ? AND status = 'Pending'
        """,
        (task_type, related_record_ref, role_id),
    ).fetchone()
    if existing:
        return

    task_id = f"TSK-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        """
        INSERT INTO pending_tasks (
            task_id, case_id, case_title, task_type, priority,
            assigned_user_id, assigned_role, current_stage, required_action,
            action_url, related_record_ref, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?)
        """,
        (
            task_id,
            case_id,
            case_title,
            task_type,
            priority,
            assigned_user_id,
            role_id,
            current_stage,
            required_action,
            action_url,
            related_record_ref,
            utc_now_iso(),
        ),
    )


def complete_pending_tasks_for_record(task_type: str, related_record_ref: str) -> None:
    """Mark matching pending tasks as completed."""
    db = get_db()
    db.execute(
        """
        UPDATE pending_tasks
        SET status = 'Completed', completed_at = ?
        WHERE task_type = ? AND related_record_ref = ? AND status = 'Pending'
        """,
        (utc_now_iso(), task_type, related_record_ref),
    )


def get_pending_tasks_for_user(user) -> List:
    """Return only pending tasks applicable to the authenticated user or their role queue."""
    db = get_db()
    role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])
    return db.execute(
        """
        SELECT * FROM pending_tasks
        WHERE status = 'Pending'
          AND (assigned_user_id = ? OR (assigned_user_id IS NULL AND assigned_role = ?))
        ORDER BY id DESC
        """,
        (user["id"], role_id),
    ).fetchall()
