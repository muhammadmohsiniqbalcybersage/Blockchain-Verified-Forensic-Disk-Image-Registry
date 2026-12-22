"""Personal Profile, Password Security, Preferences, Notification Preferences & Active Session Service."""

import io
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List

from flask import current_app
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event

NOTIFICATION_CATEGORIES = (
    "Account Approval",
    "Case Assignment",
    "Investigation Acceptance",
    "Examination Request",
    "Evidence Registration",
    "Hash Processing",
    "Integrity Failure",
    "Blockchain Confirmation",
    "Blockchain Failure",
    "Custody Transfer",
    "Digital Signature Request",
    "Independent Review",
    "Correction Request",
    "Review Decision",
    "Case Closure",
    "PDF Report Generation",
    "Certificate Revocation",
    "Backup Completion",
    "Backup Failure",
    "Storage Warning",
    "Security Alert",
)


class ProfileServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def get_user_preferences(user_id: int) -> Dict[str, Any]:
    db = get_db()
    row = db.execute("SELECT * FROM user_preferences WHERE user_id = ?", (user_id,)).fetchone()
    if row:
        return dict(row)
    return {
        "user_id": user_id,
        "timezone": "Asia/Karachi",
        "date_format": "YYYY-MM-DD",
        "time_format": "24h",
        "records_per_page": 25,
        "profile_picture_path": "",
        "processing_chunk_mb": 4,
    }


def update_user_preferences(user_id: int, updates: Dict[str, Any]) -> Dict[str, Any]:
    cur = get_user_preferences(user_id)
    tz = str(updates.get("timezone") or cur["timezone"]).strip() or "Asia/Karachi"
    df = str(updates.get("date_format") or cur["date_format"]).strip()
    tf = str(updates.get("time_format") or cur["time_format"]).strip()
    rpp = max(10, min(200, int(updates.get("records_per_page") or cur["records_per_page"])))
    chunk = max(1, min(32, int(updates.get("processing_chunk_mb") or cur["processing_chunk_mb"])))
    now_iso = utc_now_iso()
    db = get_db()
    db.execute(
        """
        INSERT INTO user_preferences (user_id, timezone, date_format, time_format, records_per_page, profile_picture_path, processing_chunk_mb, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            timezone = excluded.timezone,
            date_format = excluded.date_format,
            time_format = excluded.time_format,
            records_per_page = excluded.records_per_page,
            processing_chunk_mb = excluded.processing_chunk_mb,
            updated_at = excluded.updated_at
        """,
        (user_id, tz, df, tf, rpp, cur.get("profile_picture_path", ""), chunk, now_iso),
    )
    db.commit()
    return get_user_preferences(user_id)


def update_personal_profile(user, full_name: str, department: str, designation: str = "", phone: str = "", session_token: str = None) -> Dict[str, Any]:
    fn = (full_name or "").strip()
    dept = (department or "").strip()
    if len(fn) < 2 or len(dept) < 2:
        raise ProfileServiceError("Full name and department are required.")
    db = get_db()
    now_iso = utc_now_iso()
    db.execute(
        "UPDATE users SET full_name = ?, department = ?, designation = ?, phone = ?, updated_at = ? WHERE id = ?",
        (fn, dept, (designation or "").strip(), (phone or "").strip(), now_iso, user["id"]),
    )
    record_audit_event(
        user["id"], fn, user["assigned_role"] or user["requested_role"],
        "Profile", "Updated personal profile", "Profile", user["user_reference"],
        result="Success", session_token=session_token,
    )
    db.commit()
    return {"full_name": fn, "department": dept, "designation": designation, "phone": phone}


def change_personal_password(user, current_password: str, new_password: str, confirm_password: str, session_token: str = None) -> None:
    if not check_password_hash(user["password_hash"], current_password or ""):
        raise ProfileServiceError("Current password is incorrect.", 403)
    if new_password != confirm_password:
        raise ProfileServiceError("New password and confirmation do not match.")
    if len(new_password or "") < 10:
        raise ProfileServiceError("New password must be at least 10 characters long.")
    now_iso = utc_now_iso()
    db = get_db()
    db.execute(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ? WHERE id = ?",
        (generate_password_hash(new_password), now_iso, now_iso, user["id"]),
    )
    record_audit_event(
        user["id"], user["full_name"], user["assigned_role"] or user["requested_role"],
        "Security", "Changed personal password", "Profile", user["user_reference"],
        result="Success", session_token=session_token,
    )
    db.commit()


def save_profile_picture(user, file_storage) -> str:
    if not file_storage or not file_storage.filename:
        raise ProfileServiceError("No image file selected.")
    ext = Path(file_storage.filename).suffix.lower()
    if ext not in {".png", ".jpg", ".jpeg", ".webp"}:
        raise ProfileServiceError("Allowed profile picture formats: JPG, JPEG, PNG, WEBP.")
    raw = file_storage.read()
    if not raw:
        raise ProfileServiceError("Uploaded image file is empty.")
    if len(raw) > 2 * 1024 * 1024:
        raise ProfileServiceError("Profile picture must be <= 2 MB.")

    try:
        with Image.open(io.BytesIO(raw)) as probe:
            probe.verify()
        with Image.open(io.BytesIO(raw)) as img:
            img = ImageOps.exif_transpose(img)
            w, h = img.size
            if w < 32 or h < 32 or w > 4096 or h > 4096:
                raise ProfileServiceError("Image dimensions must be between 32x32 and 4096x4096 pixels.")

            out_buf = io.BytesIO()
            if ext in {".jpg", ".jpeg"}:
                clean_img = img.convert("RGB")
                clean_img.save(out_buf, format="JPEG", quality=90, optimize=True)
            elif ext == ".webp":
                clean_img = img.convert("RGBA" if "A" in img.getbands() else "RGB")
                clean_img.save(out_buf, format="WEBP", quality=90)
            else:
                clean_img = img.convert("RGBA" if "A" in img.getbands() else "RGB")
                clean_img.save(out_buf, format="PNG", optimize=True)
            clean_bytes = out_buf.getvalue()
    except ProfileServiceError:
        raise
    except (UnidentifiedImageError, OSError, ValueError):
        raise ProfileServiceError("Invalid or corrupted image file. Please upload a valid JPG, PNG, or WEBP image.")

    dest_dir = Path(current_app.root_path).parent / "frontend" / "static" / "uploads" / "avatars"
    dest_dir.mkdir(parents=True, exist_ok=True)
    fname = f"avatar_{user['id']}_{secrets.token_hex(6)}{ext}"
    (dest_dir / fname).write_bytes(clean_bytes)
    ver = int(time.time() * 1000)
    rel_url = f"/static/uploads/avatars/{fname}?v={ver}"
    db = get_db()
    db.execute("UPDATE users SET profile_picture_path = ?, updated_at = ? WHERE id = ?", (rel_url, utc_now_iso(), user["id"]))
    db.commit()
    return rel_url


def remove_profile_picture(user) -> None:
    db = get_db()
    db.execute("UPDATE users SET profile_picture_path = '', updated_at = ? WHERE id = ?", (utc_now_iso(), user["id"]))
    db.commit()


def get_notification_preferences(user_id: int) -> List[Dict[str, Any]]:
    db = get_db()
    rows = db.execute("SELECT * FROM notification_preferences WHERE user_id = ?", (user_id,)).fetchall()
    existing = {r["category"]: dict(r) for r in rows}
    result = []
    for cat in NOTIFICATION_CATEGORIES:
        if cat in existing:
            result.append(existing[cat])
        else:
            result.append({
                "user_id": user_id,
                "category": cat,
                "in_app_enabled": 1,
                "browser_enabled": 0,
                "email_enabled": 0,
                "sound_enabled": 0,
            })
    return result


def save_notification_preferences(user_id: int, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    db = get_db()
    now_iso = utc_now_iso()
    enforced_cats = {"Integrity Failure", "Security Alert"}
    for item in items:
        cat = item.get("category")
        if cat not in NOTIFICATION_CATEGORIES:
            continue
        in_app = 1 if (cat in enforced_cats or item.get("in_app_enabled", True)) else 0
        browser = 1 if item.get("browser_enabled") else 0
        email = 1 if item.get("email_enabled") else 0
        sound = 1 if item.get("sound_enabled") else 0
        db.execute(
            """
            INSERT INTO notification_preferences (user_id, category, in_app_enabled, browser_enabled, email_enabled, sound_enabled, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, category) DO UPDATE SET
                in_app_enabled = excluded.in_app_enabled,
                browser_enabled = excluded.browser_enabled,
                email_enabled = excluded.email_enabled,
                sound_enabled = excluded.sound_enabled,
                updated_at = excluded.updated_at
            """,
            (user_id, cat, in_app, browser, email, sound, now_iso),
        )
    db.commit()
    return get_notification_preferences(user_id)


def get_user_sessions_safe(user_id: int, current_tab_token: str) -> List[Dict[str, Any]]:
    """Return active sessions for user WITHOUT exposing raw tab_token."""
    db = get_db()
    rows = db.execute(
        "SELECT id, browser_info, device_type, created_at, last_activity_at, expires_at, session_token FROM tab_sessions WHERE user_id = ? AND revoked_at IS NULL ORDER BY id DESC",
        (user_id,),
    ).fetchall()
    out = []
    for r in rows:
        out.append({
            "session_id": r["id"],
            "browser_info": r["browser_info"] or "Browser",
            "device_type": r["device_type"] or "Desktop",
            "created_at": r["created_at"],
            "last_activity_at": r["last_activity_at"] or r["created_at"],
            "expires_at": r["expires_at"],
            "is_current": r["session_token"] == current_tab_token,
        })
    return out


def revoke_own_session(user_id: int, session_id: int, current_tab_token: str) -> bool:
    db = get_db()
    row = db.execute("SELECT id, tab_token FROM tab_sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL", (session_id, user_id)).fetchone()
    if not row:
        return False
    db.execute("UPDATE tab_sessions SET revoked_at = ? WHERE id = ?", (utc_now_iso(), session_id))
    db.commit()
    return True
