"""Flask authorization decorators enforcing server-side session & RBAC permissions."""

from functools import wraps
from typing import Iterable, Optional

from flask import g, jsonify, redirect, render_template, request, url_for

from backend.security.auth_middleware import get_current_user
from backend.security.permissions import has_permission
from backend.security.roles import get_role_meta, resolve_role_id


def _deny_unauthenticated():
    wants_json = request.path.startswith("/api/") or request.is_json
    if wants_json:
        return jsonify({"error": "UNAUTHORIZED", "message": "Active tab authentication required."}), 401
    return redirect(url_for("auth.login"))


def _deny_forbidden(user, message: str = "You do not have permission to perform this action."):
    wants_json = request.path.startswith("/api/") or request.is_json
    if wants_json:
        return jsonify({"error": "FORBIDDEN", "message": message}), 403
    role_meta = get_role_meta(user["assigned_role"] or user["requested_role"])
    return render_template("errors/403.html", user=user, tab_token=g.tab_token, role_meta=role_meta), 403


def permission_required(permission: str):
    """Enforce server-side session authentication and granular RBAC permission."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if not user:
                return _deny_unauthenticated()
            effective_role = user["assigned_role"] or user["requested_role"]
            if not has_permission(effective_role, permission):
                return _deny_forbidden(user, f"Missing required permission: {permission}")
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


def role_required(allowed_roles: Optional[Iterable[str]] = None):
    """Enforce server-side session authentication and canonical role membership."""

    normalized_allowed = {resolve_role_id(r) for r in (allowed_roles or [])}

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if not user:
                return _deny_unauthenticated()
            role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])
            if normalized_allowed and role_id not in normalized_allowed:
                return _deny_forbidden(user)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator
