"""Persistent System Settings, Versioning, Secret Masking & Configuration Audit Service."""

import json
import secrets
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import current_app

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event

DEFAULT_SETTINGS: Dict[str, Dict[str, Any]] = {
    "general": {
        "app_display_name": "FORENSIC REGISTRY",
        "organization_name": "Digital Forensics & Chain of Custody Lab",
        "organization_logo": "/static/icons/shield-check-logo.svg",
        "app_description": "Blockchain-Verified Forensic Disk Image Registry",
        "contact_email": "forensics-admin@forensicregistry.edu",
        "default_timezone": "Asia/Karachi",
        "date_format": "YYYY-MM-DD",
        "time_format": "24h",
        "default_language": "en",
        "records_per_page": 25,
        "report_branding": "FORENSIC REGISTRY — OFFICIAL FORENSIC REPORT",
        "default_confidentiality": "Restricted",
    },
    "hash_engine": {
        "mandatory_sha256": True,
        "enable_sha512": True,
        "chunk_size_mb": 4,
        "max_concurrent_jobs": 2,
        "background_processing": True,
        "progress_interval_ms": 500,
        "verify_before_transfer": True,
        "verify_before_review": True,
        "verify_before_closure": True,
        "retry_policy": "manual",
    },
    "security": {
        "min_password_length": 10,
        "require_complexity": True,
        "max_failed_logins": 5,
        "lockout_minutes": 15,
        "session_idle_minutes": 60,
        "session_max_hours": 12,
        "require_reauth_sensitive": True,
        "require_admin_approval": True,
        "require_wallet_registration": True,
        "login_alerts": True,
    },
    "notifications": {
        "in_app_enabled": True,
        "browser_notifications": False,
        "email_notifications": False,
        "smtp_configured": False,
        "sound_enabled": False,
        "critical_alerts_enforced": True,
        "group_similar": True,
    },
    "reports": {
        "report_org_name": "Forensic Registry Laboratory",
        "report_logo": "/static/icons/shield-check-logo.svg",
        "report_header": "FORENSIC REGISTRY | BLOCKCHAIN-VERIFIED EVIDENCE",
        "report_footer": "Cryptographically Verified — Tamper-Evident A4 Document",
        "default_confidentiality": "Restricted",
        "default_page_size": "A4",
        "report_number_format": "RPT-{YEAR}-{SEQ:05d}",
        "cert_number_format": "CERT-{YEAR}-{SEQ:05d}",
        "trusted_verification_url": "http://127.0.0.1:5050",
        "show_qr_code": True,
        "require_issuer_signature": False,
        "report_storage_dir": "storage/reports",
    },
}

SECRET_KEYS = {"rpc_api_key", "smtp_password", "backup_encryption_key", "private_key", "secret"}


class SettingsServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def mask_secret_value(key: str, value: Any) -> str:
    s = str(value or "")
    low = key.lower()
    if any(sk in low for sk in SECRET_KEYS):
        return "***MASKED***"
    if "http" in s and ("@" in s or "/v2/" in s or "/v3/" in s or "apikey" in s.lower()):
        parts = s.split("/")
        if len(parts) > 3:
            return "/".join(parts[:3]) + "/***MASKED***"
    return s


def get_settings_by_category(category: str) -> Dict[str, Any]:
    """Return effective settings for a category (DB values overriding defaults)."""
    if category not in DEFAULT_SETTINGS:
        raise SettingsServiceError(f"Unknown settings category: {category}", 404)
    result = dict(DEFAULT_SETTINGS[category])
    db = get_db()
    prefix = f"{category}."
    rows = db.execute("SELECT setting_key, setting_value FROM system_settings WHERE setting_key LIKE ?", (f"{prefix}%",)).fetchall()
    for r in rows:
        k = r["setting_key"][len(prefix):]
        if k in result:
            try:
                result[k] = json.loads(r["setting_value"])
            except Exception:
                result[k] = r["setting_value"]
    return result


def get_all_settings() -> Dict[str, Dict[str, Any]]:
    return {cat: get_settings_by_category(cat) for cat in DEFAULT_SETTINGS}


def _record_config_audit(
    db,
    category: str,
    setting_name: str,
    prev_val: Any,
    new_val: Any,
    actor_user,
    reason: str,
    result: str = "Success",
) -> None:
    audit_id = f"CFG-{uuid.uuid4().hex[:10].upper()}"
    db.execute(
        """
        INSERT INTO configuration_audit_events (
            audit_id, category, setting_name, previous_value, new_value,
            changed_by, actor_name, actor_role, change_reason, result, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            audit_id,
            category,
            setting_name,
            mask_secret_value(setting_name, prev_val),
            mask_secret_value(setting_name, new_val),
            actor_user["id"],
            actor_user["full_name"],
            actor_user["assigned_role"] or actor_user["requested_role"],
            reason,
            result,
            utc_now_iso(),
        ),
    )


def _validate_category_updates(category: str, updates: Dict[str, Any]) -> Dict[str, Any]:
    cleaned = {}
    defaults = DEFAULT_SETTINGS[category]
    for k, v in updates.items():
        if k not in defaults:
            continue
        if category == "hash_engine":
            if k == "mandatory_sha256" and not bool(v):
                raise SettingsServiceError("Mandatory SHA-256 hashing cannot be disabled.")
            if k == "verify_before_transfer" and not bool(v):
                raise SettingsServiceError("Mandatory integrity verification before transfer cannot be disabled.")
            if k == "chunk_size_mb":
                iv = int(v)
                if iv < 1 or iv > 64:
                    raise SettingsServiceError("Chunk size must be between 1 MB and 64 MB.")
                v = iv
            elif k == "max_concurrent_jobs":
                iv = int(v)
                if iv < 1 or iv > 8:
                    raise SettingsServiceError("Concurrent hash jobs must be between 1 and 8.")
                v = iv
        elif category == "security":
            if k == "min_password_length":
                iv = int(v)
                if iv < 8 or iv > 64:
                    raise SettingsServiceError("Minimum password length must be 8–64.")
                v = iv
            elif k == "max_failed_logins":
                iv = int(v)
                if iv < 3 or iv > 20:
                    raise SettingsServiceError("Max failed logins must be 3–20.")
                v = iv
            elif k == "session_idle_minutes":
                iv = int(v)
                if iv < 5 or iv > 1440:
                    raise SettingsServiceError("Session idle timeout must be 5–1440 minutes.")
                v = iv
            elif k == "require_admin_approval" and not bool(v):
                raise SettingsServiceError("Administrator account approval policy cannot be disabled.")
        elif category == "general":
            if k == "records_per_page":
                iv = int(v)
                if iv < 10 or iv > 200:
                    raise SettingsServiceError("Records per page must be between 10 and 200.")
                v = iv
            elif k == "contact_email" and "@" not in str(v):
                raise SettingsServiceError("Contact email must be a valid email address.")
        elif category == "reports":
            if k == "trusted_verification_url":
                u = str(v).strip()
                if not (u.startswith("http://") or u.startswith("https://")):
                    raise SettingsServiceError("Trusted verification URL must use http:// or https://.")
                v = u.rstrip("/")
        elif category == "notifications":
            if k == "critical_alerts_enforced" and not bool(v):
                raise SettingsServiceError("Critical integrity and security alerts cannot be disabled.")
        cleaned[k] = v
    return cleaned


def update_settings_category(
    category: str,
    updates: Dict[str, Any],
    actor_user,
    reason: str = "Administrator configuration update",
    session_token: str = None,
) -> Dict[str, Any]:
    if category not in DEFAULT_SETTINGS:
        raise SettingsServiceError(f"Unknown category: {category}", 404)

    current = get_settings_by_category(category)
    cleaned = _validate_category_updates(category, updates)
    if not cleaned:
        return current

    db = get_db()
    now_iso = utc_now_iso()
    changed_keys = []
    for k, new_val in cleaned.items():
        if current.get(k) != new_val:
            db.execute(
                """
                INSERT INTO system_settings (setting_key, setting_value, updated_at, updated_by)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    setting_value = excluded.setting_value,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (f"{category}.{k}", json.dumps(new_val), now_iso, actor_user["id"]),
            )
            _record_config_audit(db, category, k, current.get(k), new_val, actor_user, reason)
            changed_keys.append(k)

    if changed_keys:
        updated = get_settings_by_category(category)
        ver_row = db.execute("SELECT COALESCE(MAX(version_number), 0) AS v FROM settings_versions WHERE category = ?", (category,)).fetchone()
        next_ver = (ver_row["v"] or 0) + 1
        db.execute(
            """
            INSERT INTO settings_versions (category, version_number, snapshot_json, changed_by, change_reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (category, next_ver, json.dumps(updated), actor_user["id"], reason, now_iso),
        )
        record_audit_event(
            actor_user["id"],
            actor_user["full_name"],
            actor_user["assigned_role"] or actor_user["requested_role"],
            "Settings",
            f"Updated {category} settings",
            "System Settings",
            category,
            new_value=", ".join(changed_keys),
            result="Success",
            session_token=session_token,
        )
        db.commit()
        return updated
    return current


def reset_category_defaults(category: str, actor_user, session_token: str = None) -> Dict[str, Any]:
    if category not in DEFAULT_SETTINGS:
        raise SettingsServiceError("Unknown category.", 404)
    return update_settings_category(
        category,
        DEFAULT_SETTINGS[category],
        actor_user,
        reason=f"Reset {category} section to defaults",
        session_token=session_token,
    )


def restore_settings_version(version_id: int, actor_user, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    row = db.execute("SELECT * FROM settings_versions WHERE id = ?", (version_id,)).fetchone()
    if not row:
        raise SettingsServiceError("Settings version not found.", 404)
    snap = json.loads(row["snapshot_json"])
    return update_settings_category(
        row["category"],
        snap,
        actor_user,
        reason=f"Restored {row['category']} settings to version #{row['version_number']}",
        session_token=session_token,
    )


def list_configuration_audit(category: str = "", limit: int = 100) -> List[Dict[str, Any]]:
    db = get_db()
    if category:
        rows = db.execute(
            "SELECT * FROM configuration_audit_events WHERE category = ? ORDER BY id DESC LIMIT ?",
            (category, limit),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM configuration_audit_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def save_branding_logo(file_storage, actor_user, target: str = "general") -> str:
    """Validate and store an organization/report logo image safely under static/uploads/branding."""
    if not file_storage or not file_storage.filename:
        raise SettingsServiceError("No logo file selected.")
    ext = Path(file_storage.filename).suffix.lower()
    if ext not in {".png", ".jpg", ".jpeg", ".svg"}:
        raise SettingsServiceError("Unsupported logo format. Allowed: PNG, JPG, SVG.")
    raw = file_storage.read()
    if len(raw) > 2 * 1024 * 1024:
        raise SettingsServiceError("Logo exceeds 2 MB maximum size.")
    if ext == ".png" and not raw.startswith(b"\x89PNG"):
        raise SettingsServiceError("Invalid PNG file header.")
    if ext in {".jpg", ".jpeg"} and not raw.startswith(b"\xff\xd8"):
        raise SettingsServiceError("Invalid JPEG file header.")
    if ext == ".svg" and b"<script" in raw.lower():
        raise SettingsServiceError("SVG contains disallowed script content.")

    dest_dir = Path(current_app.root_path).parent / "frontend" / "static" / "uploads" / "branding"
    dest_dir.mkdir(parents=True, exist_ok=True)
    fname = f"logo_{target}_{secrets.token_hex(8)}{ext}"
    (dest_dir / fname).write_bytes(raw)
    rel_url = f"/static/uploads/branding/{fname}"
    key = "organization_logo" if target == "general" else "report_logo"
    update_settings_category(target, {key: rel_url}, actor_user, reason=f"Uploaded {target} branding logo")
    return rel_url
