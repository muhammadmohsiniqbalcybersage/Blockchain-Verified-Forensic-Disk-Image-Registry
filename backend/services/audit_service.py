"""Centralized append-only audit log service and safe CSV exporter."""

import csv
import io
import uuid
from typing import Any, Dict, List, Optional, Tuple

from backend.models.database import get_db, utc_now_iso


def mask_session_ref(token: Optional[str]) -> Optional[str]:
    """Return a non-secret session reference prefix."""
    if not token:
        return None
    if len(token) <= 8:
        return "tab_****"
    return f"tab_{token[:6]}..."


def record_audit_event(
    actor_user_id: Optional[int],
    actor_name: str,
    actor_role: str,
    event_category: str,
    action: str,
    module: str,
    record_ref: Optional[str] = None,
    previous_value: Optional[str] = None,
    new_value: Optional[str] = None,
    reason: Optional[str] = None,
    result: str = "Success",
    session_token: Optional[str] = None,
    commit: bool = False,
) -> str:
    """Append an immutable audit event to audit_logs."""
    db = get_db()
    event_id = f"EVT-{uuid.uuid4().hex[:10].upper()}"
    db.execute(
        """
        INSERT INTO audit_logs (
            event_id, timestamp_utc, actor_user_id, actor_name, actor_role,
            event_category, action, module, record_ref, previous_value,
            new_value, reason, result, session_ref
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            utc_now_iso(),
            actor_user_id,
            actor_name,
            actor_role,
            event_category,
            action,
            module,
            record_ref,
            previous_value,
            new_value,
            reason,
            result,
            mask_session_ref(session_token),
        ),
    )
    if commit:
        db.commit()
    return event_id


def query_audit_logs(
    search: str = "",
    user_filter: str = "",
    role_filter: str = "",
    module_filter: str = "",
    action_filter: str = "",
    status_filter: str = "",
    date_from: str = "",
    date_to: str = "",
    sort_dir: str = "DESC",
    page: int = 1,
    per_page: int = 20,
) -> Tuple[List[Any], int]:
    """Query audit logs with filters, sorting, and pagination."""
    db = get_db()
    where = ["1=1"]
    params: List[Any] = []

    if search:
        like = f"%{search.strip().lower()}%"
        where.append(
            "(LOWER(event_id) LIKE ? OR LOWER(actor_name) LIKE ? OR LOWER(action) LIKE ? "
            "OR LOWER(COALESCE(record_ref, '')) LIKE ? OR LOWER(COALESCE(reason, '')) LIKE ?)"
        )
        params.extend([like, like, like, like, like])
    if user_filter:
        where.append("LOWER(actor_name) LIKE ?")
        params.append(f"%{user_filter.strip().lower()}%")
    if role_filter:
        where.append("LOWER(actor_role) = ?")
        params.append(role_filter.strip().lower())
    if module_filter:
        where.append("module = ?")
        params.append(module_filter.strip())
    if action_filter:
        where.append("LOWER(action) LIKE ?")
        params.append(f"%{action_filter.strip().lower()}%")
    if status_filter:
        where.append("result = ?")
        params.append(status_filter.strip())
    if date_from:
        where.append("timestamp_utc >= ?")
        params.append(date_from.strip())
    if date_to:
        where.append("timestamp_utc <= ?")
        params.append(date_to.strip() + "T23:59:59Z")

    where_sql = " AND ".join(where)
    order = "ASC" if sort_dir.upper() == "ASC" else "DESC"

    total = db.execute(f"SELECT COUNT(*) AS cnt FROM audit_logs WHERE {where_sql}", params).fetchone()["cnt"]
    offset = max(0, (page - 1) * per_page)
    rows = db.execute(
        f"SELECT * FROM audit_logs WHERE {where_sql} ORDER BY id {order} LIMIT ? OFFSET ?",
        params + [per_page, offset],
    ).fetchall()
    return rows, total


def _csv_safe(val: Optional[Any]) -> str:
    """Neutralize CSV formula injection for spreadsheet safety."""
    text = "" if val is None else str(val)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_audit_logs_csv(rows: List[Any]) -> str:
    """Serialize filtered audit log rows into a safe CSV string."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Event ID", "Timestamp (UTC)", "User", "Role", "Category",
        "Action", "Module", "Reference", "Previous Value", "New Value", "Reason", "Result",
    ])
    for r in rows:
        writer.writerow([
            _csv_safe(r["event_id"]),
            _csv_safe(r["timestamp_utc"]),
            _csv_safe(r["actor_name"]),
            _csv_safe(r["actor_role"]),
            _csv_safe(r["event_category"]),
            _csv_safe(r["action"]),
            _csv_safe(r["module"]),
            _csv_safe(r["record_ref"]),
            _csv_safe(r["previous_value"]),
            _csv_safe(r["new_value"]),
            _csv_safe(r["reason"]),
            _csv_safe(r["result"]),
        ])
    return output.getvalue()
