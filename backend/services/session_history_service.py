"""Active Session Monitoring & Authentication Login History Service."""

import csv
import io
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import mask_session_ref


def parse_user_agent(ua: str) -> Tuple[str, str]:
    ua_l = (ua or "").lower()
    browser = "Browser"
    if "edg" in ua_l:
        browser = "Microsoft Edge"
    elif "chrome" in ua_l:
        browser = "Google Chrome"
    elif "firefox" in ua_l:
        browser = "Mozilla Firefox"
    elif "safari" in ua_l:
        browser = "Safari"
    device = "Mobile" if any(k in ua_l for k in ("mobile", "android", "iphone")) else "Desktop"
    return browser, device


def record_login_event(
    user_id: Optional[int],
    user_name: str,
    user_role: str,
    email: str,
    event_type: str,
    result: str,
    details: str = "",
    session_token: Optional[str] = None,
    browser_info: str = "Browser",
    device_type: str = "Desktop",
    commit: bool = False,
) -> str:
    db = get_db()
    ev_id = f"LGN-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        """
        INSERT INTO login_history (
            event_id, user_id, user_name, user_role, email, event_type,
            browser_info, device_type, login_at, result, details, session_ref
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ev_id, user_id, user_name, user_role, email, event_type,
            browser_info, device_type, utc_now_iso(), result, details, mask_session_ref(session_token),
        ),
    )
    if commit:
        db.commit()
    return ev_id


def mark_login_logout(session_token: Optional[str], event_type: str = "Manual Logout") -> None:
    if not session_token:
        return
    ref = mask_session_ref(session_token)
    db = get_db()
    row = db.execute(
        "SELECT id, login_at FROM login_history WHERE session_ref = ? AND logout_at IS NULL ORDER BY id DESC LIMIT 1",
        (ref,),
    ).fetchone()
    if row:
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        try:
            dur = int((now_dt - datetime.fromisoformat(row["login_at"])).total_seconds())
        except Exception:
            dur = None
        db.execute(
            "UPDATE login_history SET logout_at = ?, duration_seconds = ?, details = COALESCE(details, '') || ? WHERE id = ?",
            (now_dt.isoformat(), dur, f" [{event_type}]", row["id"]),
        )


def list_active_sessions(search: str = "", role_filter: str = "", status_filter: str = "") -> List[Any]:
    db = get_db()
    where = ["1=1"]
    params: List[Any] = []
    if search:
        like = f"%{search.strip().lower()}%"
        where.append("(LOWER(u.full_name) LIKE ? OR LOWER(u.email) LIKE ?)")
        params.extend([like, like])
    if role_filter:
        where.append("LOWER(ts.role) = ?")
        params.append(role_filter.strip().lower())
    if status_filter == "Active":
        where.append("ts.revoked_at IS NULL AND ts.expires_at >= ?")
        params.append(utc_now_iso())
    elif status_filter == "Revoked":
        where.append("ts.revoked_at IS NOT NULL")

    return db.execute(
        f"""
        SELECT ts.*, u.full_name, u.email, u.user_reference
        FROM tab_sessions ts
        JOIN users u ON ts.user_id = u.id
        WHERE {' AND '.join(where)}
        ORDER BY ts.id DESC
        LIMIT 100
        """,
        params,
    ).fetchall()


def list_login_history(
    search: str = "",
    role_filter: str = "",
    event_filter: str = "",
    page: int = 1,
    per_page: int = 15,
) -> Tuple[List[Any], int]:
    db = get_db()
    where = ["1=1"]
    params: List[Any] = []
    if search:
        like = f"%{search.strip().lower()}%"
        where.append("(LOWER(user_name) LIKE ? OR LOWER(email) LIKE ? OR LOWER(event_id) LIKE ?)")
        params.extend([like, like, like])
    if role_filter:
        where.append("LOWER(user_role) = ?")
        params.append(role_filter.strip().lower())
    if event_filter:
        where.append("event_type = ?")
        params.append(event_filter)

    where_sql = " AND ".join(where)
    total = db.execute(f"SELECT COUNT(*) AS cnt FROM login_history WHERE {where_sql}", params).fetchone()["cnt"]
    offset = max(0, (page - 1) * per_page)
    rows = db.execute(
        f"SELECT * FROM login_history WHERE {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [per_page, offset],
    ).fetchall()
    return rows, total


def export_login_history_csv(rows: List[Any]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Event ID", "User", "Role", "Event Type", "Browser", "Device", "Login Time", "Logout Time", "Result"])
    for r in rows:
        writer.writerow([
            r["event_id"], r["user_name"], r["user_role"], r["event_type"],
            r["browser_info"], r["device_type"], r["login_at"], r["logout_at"] or "", r["result"],
        ])
    return output.getvalue()
