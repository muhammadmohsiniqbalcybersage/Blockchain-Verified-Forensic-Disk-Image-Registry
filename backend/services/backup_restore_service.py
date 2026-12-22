"""Consistent SQLite Online Backup, Encrypted Archives, Validation, Scheduling & Staged Restore Service."""

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app
from werkzeug.security import check_password_hash

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event

BACKUP_TYPES = ("DATABASE", "APPLICATION", "FULL_FORENSIC")


class BackupServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _backups_dir() -> Path:
    d = (Path(current_app.root_path).parent / "storage" / "backups").resolve()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _db_path() -> Path:
    return Path(current_app.config["DATABASE_PATH"]).resolve()


def _collect_record_counts(conn: sqlite3.Connection) -> Dict[str, int]:
    tables = [
        "users", "cases", "evidence_items", "custody_events",
        "handover_requests", "investigation_reports", "report_versions",
        "blockchain_proofs", "audit_logs",
    ]
    counts: Dict[str, int] = {}
    for t in tables:
        try:
            counts[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        except sqlite3.Error:
            counts[t] = 0
    return counts


def run_database_health_checks() -> Dict[str, Any]:
    """Run real PRAGMA integrity_check, PRAGMA foreign_key_check, and table counts."""
    db_file = _db_path()
    db = get_db()
    integrity_rows = [r[0] for r in db.execute("PRAGMA integrity_check").fetchall()]
    fk_rows = [dict(zip(["table", "rowid", "parent", "fkid"], r)) for r in db.execute("PRAGMA foreign_key_check").fetchall()]
    integrity_ok = len(integrity_rows) == 1 and integrity_rows[0] == "ok"
    fk_ok = len(fk_rows) == 0
    counts = _collect_record_counts(db)
    last_backup = db.execute("SELECT backup_id, backup_type, status, size_bytes, created_at FROM backup_records ORDER BY id DESC LIMIT 1").fetchone()
    last_restore = db.execute("SELECT restore_ref, backup_id, status, restored_at FROM restore_history ORDER BY id DESC LIMIT 1").fetchone()
    return {
        "engine": f"SQLite {sqlite3.sqlite_version}",
        "database_size_bytes": db_file.stat().st_size if db_file.exists() else 0,
        "integrity_ok": integrity_ok,
        "integrity_messages": integrity_rows,
        "foreign_key_ok": fk_ok,
        "foreign_key_errors": fk_rows[:25],
        "health_status": "Operational" if (integrity_ok and fk_ok) else "Degraded",
        "record_counts": counts,
        "last_backup": dict(last_backup) if last_backup else None,
        "last_restore": dict(last_restore) if last_restore else None,
    }


def _sqlite_online_snapshot(src_path: Path, dst_path: Path) -> None:
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(str(src_path), timeout=20.0)
    dst_conn = sqlite3.connect(str(dst_path), timeout=20.0)
    try:
        with dst_conn:
            src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def create_consistent_backup(
    backup_type: str,
    actor_user,
    encrypt: bool = False,
    encryption_key: Optional[str] = None,
    is_scheduled: bool = False,
    session_token: str = None,
) -> Dict[str, Any]:
    """Create a consistent SQLite + optional artifacts ZIP backup with SHA-256 manifest and optional Fernet encryption."""
    btype = (backup_type or "DATABASE").upper()
    if btype not in BACKUP_TYPES:
        raise BackupServiceError(f"Unsupported backup type: {btype}")

    db_file = _db_path()
    if not db_file.exists():
        raise BackupServiceError("Active database file not found.", 404)

    backup_id = f"BKP-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    now_iso = utc_now_iso()
    bdir = _backups_dir()

    generated_key: Optional[str] = None
    fernet_obj: Optional[Fernet] = None
    if encrypt:
        if encryption_key:
            fernet_obj = Fernet(encryption_key.encode("utf-8"))
        else:
            generated_key = Fernet.generate_key().decode("utf-8")
            fernet_obj = Fernet(generated_key.encode("utf-8"))

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp_dir = Path(tmp_str)
        snap_db = tmp_dir / "forensic_registry.db"
        _sqlite_online_snapshot(db_file, snap_db)

        snap_conn = sqlite3.connect(str(snap_db))
        try:
            counts = _collect_record_counts(snap_conn)
        finally:
            snap_conn.close()

        inventory: List[Dict[str, Any]] = [
            {"arcname": "database/forensic_registry.db", "src": snap_db, "sha256": _sha256_file(snap_db), "size": snap_db.stat().st_size}
        ]

        app_root = Path(current_app.root_path).parent
        if btype in ("APPLICATION", "FULL_FORENSIC"):
            rep_dir = Path(current_app.config.get("REPORTS_STORAGE_DIR", app_root / "storage" / "reports")).resolve()
            if rep_dir.exists():
                for p in rep_dir.rglob("*"):
                    if p.is_file():
                        rel = p.relative_to(rep_dir).as_posix()
                        inventory.append({"arcname": f"reports/{rel}", "src": p, "sha256": _sha256_file(p), "size": p.stat().st_size})

        if btype == "FULL_FORENSIC":
            ev_dir = Path(current_app.config.get("EVIDENCE_STORAGE_DIR", app_root / "storage" / "evidence")).resolve()
            if ev_dir.exists():
                for p in ev_dir.rglob("*"):
                    if p.is_file():
                        rel = p.relative_to(ev_dir).as_posix()
                        inventory.append({"arcname": f"evidence/{rel}", "src": p, "sha256": _sha256_file(p), "size": p.stat().st_size})

        manifest = {
            "backup_id": backup_id,
            "backup_type": btype,
            "created_at": now_iso,
            "created_by": actor_user["full_name"] if actor_user else "System Scheduler",
            "schema_version": "phase_20",
            "record_counts": counts,
            "files": [{"path": item["arcname"], "sha256": item["sha256"], "size": item["size"]} for item in inventory],
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

        zip_tmp = tmp_dir / f"{backup_id}.zip"
        with zipfile.ZipFile(zip_tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", manifest_bytes)
            for item in inventory:
                zf.write(item["src"], arcname=item["arcname"])

        if fernet_obj:
            out_path = bdir / f"{backup_id}.frbak.enc"
            out_path.write_bytes(fernet_obj.encrypt(zip_tmp.read_bytes()))
        else:
            out_path = bdir / f"{backup_id}.zip"
            shutil.copy2(zip_tmp, out_path)

    archive_sha256 = _sha256_file(out_path)
    size_bytes = out_path.stat().st_size

    db = get_db()
    db.execute(
        """
        INSERT INTO backup_records (
            backup_id, backup_type, file_path, manifest_json, manifest_sha256,
            archive_sha256, encrypted, size_bytes, record_counts_json,
            status, is_scheduled, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Validated', ?, ?, ?)
        """,
        (
            backup_id, btype, str(out_path), json.dumps(manifest), manifest_sha256,
            archive_sha256, 1 if encrypt else 0, size_bytes, json.dumps(counts),
            1 if is_scheduled else 0, actor_user["id"] if actor_user else None, now_iso,
        ),
    )
    if actor_user:
        record_audit_event(
            actor_user["id"], actor_user["full_name"], actor_user["assigned_role"] or actor_user["requested_role"],
            "Backup", f"Created {btype} backup", "Backup & Recovery", backup_id,
            new_value=f"{size_bytes} bytes | sha256:{archive_sha256[:16]}", result="Success", session_token=session_token,
        )
    db.commit()

    return {
        "backup_id": backup_id,
        "backup_type": btype,
        "file_path": str(out_path),
        "manifest_sha256": manifest_sha256,
        "archive_sha256": archive_sha256,
        "encrypted": encrypt,
        "recovery_key": generated_key,
        "size_bytes": size_bytes,
        "record_counts": counts,
        "created_at": now_iso,
    }


def _extract_and_validate_zip(archive_path: Path, decrypt_key: Optional[str], stage_dir: Path) -> Dict[str, Any]:
    """Validate archive format, safe entry paths, manifest checksums, and SQLite PRAGMA integrity."""
    if not archive_path.exists():
        raise BackupServiceError("Backup archive file not found.", 404)

    raw = archive_path.read_bytes()
    if archive_path.name.endswith(".enc"):
        if not decrypt_key:
            raise BackupServiceError("Decryption key is required for encrypted backup archives.", 400)
        try:
            raw = Fernet(decrypt_key.encode("utf-8")).decrypt(raw)
        except InvalidToken:
            raise BackupServiceError("Invalid backup decryption key or corrupted encrypted archive.", 400)

    zip_path = stage_dir / "decrypted.zip"
    zip_path.write_bytes(raw)

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
            if "manifest.json" not in names or "database/forensic_registry.db" not in names:
                raise BackupServiceError("Backup archive is missing manifest.json or database snapshot.")

            for info in zf.infolist():
                # Reject path traversal and symlinks
                if info.filename.startswith("/") or ".." in Path(info.filename).parts:
                    raise BackupServiceError(f"Unsafe archive entry path detected: {info.filename}")
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise BackupServiceError(f"Symbolic link rejected in backup archive: {info.filename}")

            manifest_bytes = zf.read("manifest.json")
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            zf.extractall(stage_dir / "extracted")
    except zipfile.BadZipFile:
        raise BackupServiceError("Corrupted backup archive (invalid ZIP format).")

    extracted_root = stage_dir / "extracted"
    for fentry in manifest.get("files", []):
        target_f = extracted_root / fentry["path"]
        if not target_f.exists():
            raise BackupServiceError(f"Missing expected file in backup: {fentry['path']}")
        actual_sha = _sha256_file(target_f)
        if actual_sha != fentry["sha256"]:
            raise BackupServiceError(f"Checksum mismatch for {fentry['path']} (corrupted or tampered backup).")

    staged_db = extracted_root / "database" / "forensic_registry.db"
    conn = sqlite3.connect(str(staged_db))
    try:
        integ = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        if not (len(integ) == 1 and integ[0] == "ok"):
            raise BackupServiceError(f"Staged SQLite integrity check failed: {integ}")
        fks = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fks:
            raise BackupServiceError(f"Staged SQLite foreign key check failed ({len(fks)} violations).")
        counts = _collect_record_counts(conn)
    finally:
        conn.close()

    return {
        "valid": True,
        "manifest": manifest,
        "staged_db": str(staged_db),
        "staged_counts": counts,
    }


def validate_backup_record(backup_id: str, actor_user=None, decrypt_key: Optional[str] = None) -> Dict[str, Any]:
    db = get_db()
    rec = db.execute("SELECT * FROM backup_records WHERE backup_id = ?", (backup_id,)).fetchone()
    if not rec:
        raise BackupServiceError("Backup record not found.", 404)

    now_iso = utc_now_iso()
    with tempfile.TemporaryDirectory() as tmp_str:
        try:
            res = _extract_and_validate_zip(Path(rec["file_path"]), decrypt_key, Path(tmp_str))
            db.execute(
                """
                INSERT INTO backup_validation_history (backup_id, validation_result, integrity_ok, details_json, validated_by, validated_at)
                VALUES (?, 'Valid', 1, ?, ?, ?)
                """,
                (backup_id, json.dumps(res["staged_counts"]), actor_user["id"] if actor_user else None, now_iso),
            )
            db.commit()
            return {"valid": True, "backup_id": backup_id, "manifest": res["manifest"], "record_counts": res["staged_counts"]}
        except Exception as exc:
            db.execute(
                """
                INSERT INTO backup_validation_history (backup_id, validation_result, integrity_ok, details_json, validated_by, validated_at)
                VALUES (?, 'Failed', 0, ?, ?, ?)
                """,
                (backup_id, json.dumps({"error": str(exc)}), actor_user["id"] if actor_user else None, now_iso),
            )
            db.commit()
            return {"valid": False, "backup_id": backup_id, "error": str(exc)}


def preview_restore(backup_id: str, decrypt_key: Optional[str] = None) -> Dict[str, Any]:
    db = get_db()
    rec = db.execute("SELECT * FROM backup_records WHERE backup_id = ?", (backup_id,)).fetchone()
    if not rec:
        raise BackupServiceError("Backup record not found.", 404)
    current_counts = _collect_record_counts(db)
    with tempfile.TemporaryDirectory() as tmp_str:
        val = _extract_and_validate_zip(Path(rec["file_path"]), decrypt_key, Path(tmp_str))
    return {
        "backup_id": backup_id,
        "backup_type": rec["backup_type"],
        "created_at": rec["created_at"],
        "current_counts": current_counts,
        "backup_counts": val["staged_counts"],
        "manifest": val["manifest"],
        "blockchain_note": "Restoring local SQLite does not modify or reverse Ethereum/Ganache blockchain proofs.",
    }


def execute_staged_restore(
    backup_id: str,
    actor_user,
    reason: str,
    current_password: str,
    target_db_path: Optional[Path] = None,
    decrypt_key: Optional[str] = None,
    session_token: str = None,
) -> Dict[str, Any]:
    """Perform safe staged restore with admin reauthentication, safety backup, integrity check, and session revocation."""
    if not check_password_hash(actor_user["password_hash"], current_password or ""):
        raise BackupServiceError("Administrator password reauthentication failed.", 403)
    reason_c = (reason or "").strip()
    if len(reason_c) < 5:
        raise BackupServiceError("Mandatory restore reason must be at least 5 characters.")

    db = get_db()
    rec = db.execute("SELECT * FROM backup_records WHERE backup_id = ?", (backup_id,)).fetchone()
    if not rec:
        raise BackupServiceError("Backup record not found.", 404)

    restore_ref = f"RST-{uuid.uuid4().hex[:10].upper()}"
    now_iso = utc_now_iso()

    # Step 5: Create safety backup first
    safety = create_consistent_backup("DATABASE", actor_user, encrypt=False, session_token=session_token)

    with tempfile.TemporaryDirectory() as tmp_str:
        val = _extract_and_validate_zip(Path(rec["file_path"]), decrypt_key, Path(tmp_str))
        staged_db = Path(val["staged_db"])
        dest_db = Path(target_db_path) if target_db_path else _db_path()
        _sqlite_online_snapshot(staged_db, dest_db)

    # Verify activated target DB
    check_conn = sqlite3.connect(str(dest_db))
    try:
        integ = [r[0] for r in check_conn.execute("PRAGMA integrity_check").fetchall()]
        assert len(integ) == 1 and integ[0] == "ok"
        restored_counts = _collect_record_counts(check_conn)
    finally:
        check_conn.close()

    # If restoring the live DB, revoke prior sessions & record restore audit
    if not target_db_path:
        db.execute("UPDATE tab_sessions SET revoked_at = ? WHERE revoked_at IS NULL", (now_iso,))
    db.execute(
        """
        INSERT INTO restore_history (
            restore_ref, backup_id, safety_backup_id, reason, status,
            staged_checks_json, summary_json, restored_by, restored_at
        ) VALUES (?, ?, ?, ?, 'Completed', ?, ?, ?, ?)
        """,
        (
            restore_ref, backup_id, safety["backup_id"], reason_c,
            json.dumps({"integrity_ok": True, "foreign_key_ok": True}),
            json.dumps(restored_counts), actor_user["id"], now_iso,
        ),
    )
    record_audit_event(
        actor_user["id"], actor_user["full_name"], actor_user["assigned_role"] or actor_user["requested_role"],
        "Backup", "Database restore completed", "Backup & Recovery", restore_ref,
        new_value=f"Restored from {backup_id} (safety: {safety['backup_id']})", result="Success", session_token=session_token,
    )
    db.commit()
    return {
        "ok": True,
        "restore_ref": restore_ref,
        "backup_id": backup_id,
        "safety_backup_id": safety["backup_id"],
        "restored_counts": restored_counts,
        "target_db": str(dest_db),
    }


def get_backup_schedule() -> Dict[str, Any]:
    db = get_db()
    row = db.execute("SELECT * FROM backup_schedules WHERE schedule_key = 'default'").fetchone()
    if row:
        return dict(row)
    return {
        "schedule_key": "default",
        "enabled": 0,
        "frequency": "daily",
        "execution_time": "02:00",
        "backup_type": "DATABASE",
        "backup_location": str(_backups_dir()),
        "retention_days": 0,
        "notify_on_failure": 1,
        "last_run_at": None,
        "last_success_at": None,
        "next_run_at": None,
        "last_status": "Idle",
    }


def configure_backup_schedule(payload: Dict[str, Any], actor_user) -> Dict[str, Any]:
    db = get_db()
    now_iso = utc_now_iso()
    enabled = 1 if payload.get("enabled") else 0
    freq = payload.get("frequency", "daily")
    if freq not in ("daily", "weekly", "monthly"):
        raise BackupServiceError("Frequency must be daily, weekly, or monthly.")
    btype = (payload.get("backup_type") or "DATABASE").upper()
    if btype not in BACKUP_TYPES:
        raise BackupServiceError("Invalid backup type.")
    exec_time = str(payload.get("execution_time") or "02:00")
    retention = max(0, int(payload.get("retention_days") or 0))
    next_run = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat() if enabled else None

    db.execute(
        """
        INSERT INTO backup_schedules (
            schedule_key, enabled, frequency, execution_time, backup_type,
            backup_location, retention_days, notify_on_failure, next_run_at, updated_by, updated_at
        ) VALUES ('default', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(schedule_key) DO UPDATE SET
            enabled = excluded.enabled,
            frequency = excluded.frequency,
            execution_time = excluded.execution_time,
            backup_type = excluded.backup_type,
            backup_location = excluded.backup_location,
            retention_days = excluded.retention_days,
            notify_on_failure = excluded.notify_on_failure,
            next_run_at = excluded.next_run_at,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at
        """,
        (enabled, freq, exec_time, btype, str(_backups_dir()), retention, 1 if payload.get("notify_on_failure", True) else 0, next_run, actor_user["id"], now_iso),
    )
    db.commit()
    return get_backup_schedule()


def run_scheduled_backup_once(actor_user=None) -> Dict[str, Any]:
    """Execute one scheduled backup with an atomic lock guard preventing duplicate concurrent runs."""
    lock_file = _backups_dir() / ".scheduler.lock"
    try:
        fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
    except FileExistsError:
        return {"skipped": True, "reason": "Scheduled backup already running."}

    t0 = datetime.now(timezone.utc)
    try:
        sched = get_backup_schedule()
        res = create_consistent_backup(sched.get("backup_type", "DATABASE"), actor_user, encrypt=False, is_scheduled=True)
        dur_ms = int((datetime.now(timezone.utc) - t0).total_seconds() * 1000)
        db = get_db()
        now_iso = utc_now_iso()
        db.execute(
            """
            UPDATE backup_schedules
            SET last_run_at = ?, last_success_at = ?, last_duration_ms = ?,
                last_size_bytes = ?, last_status = 'Success', updated_at = ?
            WHERE schedule_key = 'default'
            """,
            (now_iso, now_iso, dur_ms, res["size_bytes"], now_iso),
        )
        db.commit()
        return {"skipped": False, "backup": res, "duration_ms": dur_ms}
    finally:
        if lock_file.exists():
            lock_file.unlink()


def list_backups() -> List[Dict[str, Any]]:
    db = get_db()
    return [dict(r) for r in db.execute("SELECT * FROM backup_records ORDER BY id DESC LIMIT 40").fetchall()]
