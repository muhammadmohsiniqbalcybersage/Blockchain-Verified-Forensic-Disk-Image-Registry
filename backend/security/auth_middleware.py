"""Independent multi-tab session management and role-based authorization."""

import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Optional, Iterable

from flask import current_app, g, redirect, request, url_for, jsonify, render_template

from backend.models.database import get_db, utc_now_iso

ALLOWED_PUBLIC_ROLES = ("Forensic Examiner", "Investigator", "Reviewer")

ROLE_DASHBOARDS = {
    "Administrator": "dashboard.admin_dashboard",
    "Forensic Examiner": "dashboard.examiner_dashboard",
    "Investigator": "dashboard.investigator_dashboard",
    "Reviewer": "dashboard.reviewer_dashboard",
}


def get_tab_token() -> Optional[str]:
    """Extract the per-tab session token from query string, form body, or header."""
    token = request.args.get("tab") or request.form.get("tab_token") or request.headers.get("X-Tab-Session")
    if token:
        return token.strip()
    return None


def create_tab_session(user_id: int, role: str) -> str:
    """Create a new independent tab session token in SQLite with browser/device info."""
    from backend.services.session_history_service import parse_user_agent

    db = get_db()
    token = secrets.token_urlsafe(32)
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()
    exp_dt = now_dt + timedelta(hours=int(current_app.config.get("SESSION_EXPIRY_HOURS", 12)))
    ua = request.headers.get("User-Agent", "") if request else ""
    browser_info, device_type = parse_user_agent(ua)
    db.execute(
        """
        INSERT INTO tab_sessions (
            session_token, user_id, role, browser_info, device_type,
            last_activity_at, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (token, user_id, role, browser_info, device_type, now_iso, now_iso, exp_dt.isoformat()),
    )
    db.commit()
    return token


def revoke_tab_session(token: Optional[str]) -> None:
    """Revoke only the specified tab session token without affecting other tabs."""
    if not token:
        return
    db = get_db()
    db.execute(
        "UPDATE tab_sessions SET revoked_at = ? WHERE session_token = ? AND revoked_at IS NULL",
        (utc_now_iso(), token),
    )
    db.commit()


def get_current_user():
    """Return the authenticated user row for the current tab token, or None."""
    if hasattr(g, "current_user"):
        return g.current_user

    token = get_tab_token()
    if not token:
        g.current_user = None
        g.tab_token = None
        return None

    db = get_db()
    row = db.execute(
        """
        SELECT u.*, ts.session_token, ts.expires_at AS session_expires_at, ts.revoked_at
        FROM tab_sessions ts
        JOIN users u ON ts.user_id = u.id
        WHERE ts.session_token = ?
        """,
        (token,),
    ).fetchone()

    if not row or row["revoked_at"] is not None:
        g.current_user = None
        g.tab_token = None
        return None

    if datetime.fromisoformat(row["session_expires_at"]) < datetime.now(timezone.utc):
        g.current_user = None
        g.tab_token = None
        return None

    if row["account_status"] != "Active":
        g.current_user = None
        g.tab_token = None
        return None

    # Do not extend idle activity during background polling
    if not request.path.startswith("/api/admin/blockchain/status"):
        db.execute("UPDATE tab_sessions SET last_activity_at = ? WHERE session_token = ?", (utc_now_iso(), token))
        db.commit()

    g.current_user = row
    g.tab_token = token
    return row


def require_auth(allowed_roles: Optional[Iterable[str]] = None):
    """Decorator enforcing per-tab authentication and server-side role authorization."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            wants_json = request.path.startswith("/api/") or request.is_json
            if not user:
                if wants_json:
                    return jsonify({"error": "SESSION_EXPIRED", "message": "Authentication required for this tab."}), 401
                return redirect(url_for("auth.login"))

            effective_role = user["assigned_role"] or user["requested_role"]
            if allowed_roles and effective_role not in allowed_roles:
                if wants_json:
                    return jsonify({"error": "FORBIDDEN", "message": "You are not authorized to access this resource."}), 403
                return render_template("errors/403.html", user=user, tab_token=g.tab_token), 403

            return view_func(*args, **kwargs)

        return wrapped

    return decorator
