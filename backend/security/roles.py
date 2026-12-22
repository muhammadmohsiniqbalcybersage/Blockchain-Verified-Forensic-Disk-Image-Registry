"""Canonical role definitions, legacy-to-internal mapping, and role workspace metadata."""

from typing import Dict, Any

CANONICAL_ROLES = ("admin", "investigator", "examiner", "reviewer")

ROLE_ALIASES: Dict[str, str] = {
    "admin": "admin",
    "administrator": "admin",
    "investigator": "investigator",
    "examiner": "examiner",
    "forensic examiner": "examiner",
    "reviewer": "reviewer",
}

ROLE_METADATA: Dict[str, Dict[str, Any]] = {
    "admin": {
        "id": "admin",
        "display_name": "Administrator",
        "workspace_name": "Administration Center",
        "dashboard_endpoint": "dashboard.admin_dashboard",
        "dashboard_path": "/admin/dashboard",
        "accent_hex": "#2563EB",
        "theme_class": "role-admin",
    },
    "investigator": {
        "id": "investigator",
        "display_name": "Investigator",
        "workspace_name": "Investigation Center",
        "dashboard_endpoint": "dashboard.investigator_dashboard",
        "dashboard_path": "/investigator/dashboard",
        "accent_hex": "#10B981",
        "theme_class": "role-investigator",
    },
    "examiner": {
        "id": "examiner",
        "display_name": "Forensic Examiner",
        "workspace_name": "Forensic Laboratory",
        "dashboard_endpoint": "dashboard.examiner_dashboard",
        "dashboard_path": "/examiner/dashboard",
        "accent_hex": "#06B6D4",
        "theme_class": "role-examiner",
    },
    "reviewer": {
        "id": "reviewer",
        "display_name": "Reviewer",
        "workspace_name": "Review Center",
        "dashboard_endpoint": "dashboard.reviewer_dashboard",
        "dashboard_path": "/reviewer/dashboard",
        "accent_hex": "#8B5CF6",
        "theme_class": "role-reviewer",
    },
}


def resolve_role_id(raw_role: str) -> str:
    """Map database role string safely to one of the four canonical role identifiers."""
    if not raw_role:
        return ""
    return ROLE_ALIASES.get(raw_role.strip().lower(), "")


def get_role_meta(raw_role: str) -> Dict[str, Any]:
    """Return workspace metadata for a given role identifier or display name."""
    role_id = resolve_role_id(raw_role)
    return ROLE_METADATA.get(role_id, {})
