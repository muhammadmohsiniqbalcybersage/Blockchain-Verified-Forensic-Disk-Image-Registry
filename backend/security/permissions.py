"""Centralized default-deny RBAC permission matrix."""

from typing import Dict, FrozenSet
from backend.security.roles import resolve_role_id

ROLE_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    "admin": frozenset({
        "users.view",
        "users.approve",
        "users.suspend",
        "cases.create",
        "cases.assign",
        "cases.view_all",
        "cases.close",
        "cases.reopen",
        "evidence.view",
        "blockchain.deploy",
        "blockchain.read",
        "custody.view",
        "reports.view",
        "reports.generate",
        "reports.download",
        "settings.manage",
        "audit.view",
    }),
    "investigator": frozenset({
        "cases.view_assigned",
        "cases.accept",
        "examinations.request",
        "evidence.view",
        "custody.accept",
        "custody.reject",
        "investigation.notes",
        "investigation.submit",
        "reports.generate",
        "reports.download",
    }),
    "examiner": frozenset({
        "cases.view_assigned",
        "examinations.accept",
        "evidence.register",
        "evidence.view",
        "evidence.hash",
        "evidence.verify",
        "blockchain.anchor",
        "blockchain.read",
        "custody.request",
        "custody.view",
        "reports.generate",
        "reports.download",
    }),
    "reviewer": frozenset({
        "review.view_assigned",
        "evidence.view",
        "evidence.verify",
        "blockchain.read",
        "custody.view",
        "review.perform",
        "review.approve",
        "review.return",
        "reports.generate",
        "reports.download",
    }),
}


def get_permissions_for_role(raw_role: str) -> FrozenSet[str]:
    """Return the immutable set of permissions granted to a role (default-deny)."""
    role_id = resolve_role_id(raw_role)
    return ROLE_PERMISSIONS.get(role_id, frozenset())


def has_permission(raw_role: str, permission: str) -> bool:
    """Check whether a role holds the requested granular permission."""
    return permission in get_permissions_for_role(raw_role)
