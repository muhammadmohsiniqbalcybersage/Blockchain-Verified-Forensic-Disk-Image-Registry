"""Evidence Storage Monitoring, Integrity Verification & Controlled Storage Migration Service."""

import hashlib
import json
import os
import shutil
import uuid
from pathlib import Path
from typing import Any, Dict, List

from flask import current_app

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event


class StorageServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _dir_size_bytes(path: Path) -> int:
    if not path.exists() or not path.is_dir():
        return 0
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += (Path(root) / f).stat().st_size
            except OSError:
                pass
    return total


def _approved_root() -> Path:
    return (Path(current_app.root_path).parent / "storage").resolve()


def _validate_approved_dir(dir_path: str) -> Path:
    if not dir_path or not dir_path.strip():
        raise StorageServiceError("Storage directory path is required.")
    candidate = Path(dir_path.strip())
    if not candidate.is_absolute():
        candidate = (Path(current_app.root_path).parent / candidate).resolve()
    else:
        candidate = candidate.resolve()
    app_root = Path(current_app.root_path).parent.resolve()
    if app_root not in candidate.parents and candidate != app_root:
        raise StorageServiceError("Storage directory must reside within the approved application storage root.")
    return candidate


def test_storage_access(dir_path: str) -> Dict[str, Any]:
    """Validate directory existence, read/write permissions, and disk capacity."""
    target = _validate_approved_dir(dir_path)
    target.mkdir(parents=True, exist_ok=True)
    probe = target / f".storage_probe_{uuid.uuid4().hex[:8]}.tmp"
    try:
        probe.write_bytes(b"ok")
        assert probe.read_bytes() == b"ok"
        probe.unlink()
        usage = shutil.disk_usage(target)
        return {
            "ok": True,
            "path": str(target),
            "disk_total_bytes": usage.total,
            "disk_used_bytes": usage.used,
            "disk_free_bytes": usage.free,
            "writable": True,
        }
    except Exception as exc:
        return {"ok": False, "path": str(target), "error": str(exc), "writable": False}


def get_storage_overview() -> Dict[str, Any]:
    """Compute real disk usage, category breakdown, and registered evidence availability."""
    root = _approved_root()
    root.mkdir(parents=True, exist_ok=True)
    ev_dir = Path(current_app.config.get("EVIDENCE_STORAGE_DIR", root / "evidence")).resolve()
    rep_dir = Path(current_app.config.get("REPORTS_STORAGE_DIR", root / "reports")).resolve()
    bak_dir = (root / "backups").resolve()
    tmp_dir = Path(current_app.config.get("EVIDENCE_STAGING_DIR", root / "staging")).resolve()
    working_dir = (root / "working").resolve()
    meta_dir = (root / "metadata").resolve()

    for d in (ev_dir, rep_dir, bak_dir, tmp_dir, working_dir, meta_dir):
        d.mkdir(parents=True, exist_ok=True)

    disk = shutil.disk_usage(root)
    ev_bytes = _dir_size_bytes(ev_dir)
    rep_bytes = _dir_size_bytes(rep_dir)
    bak_bytes = _dir_size_bytes(bak_dir)
    tmp_bytes = _dir_size_bytes(tmp_dir)
    work_bytes = _dir_size_bytes(working_dir)
    meta_bytes = _dir_size_bytes(meta_dir)

    db = get_db()
    ev_rows = db.execute("SELECT id, evidence_id, filename, evidence_format, sha256_hash, integrity_status FROM evidence_items ORDER BY id DESC").fetchall()
    # Check file references via evidence_acquisition_metadata or evidence_segments or standard storage folder
    acq_rows = db.execute("SELECT evidence_db_id, storage_location_ref FROM evidence_acquisition_metadata").fetchall()
    acq_map = {r["evidence_db_id"]: dict(r) for r in acq_rows}
    seg_rows = db.execute("SELECT evidence_db_id, stored_path FROM evidence_segments").fetchall()
    seg_map: Dict[int, List[str]] = {}
    for s in seg_rows:
        seg_map.setdefault(s["evidence_db_id"], []).append(s["stored_path"])

    accessible = 0
    missing_refs = []
    incomplete_e01 = []
    for ev in ev_rows:
        acq = acq_map.get(ev["id"], {})
        segs = seg_map.get(ev["id"], [])
        spath = segs[0] if segs else acq.get("storage_location_ref")
        if spath:
            p = Path(spath)
            if p.exists():
                accessible += 1
            else:
                missing_refs.append({"evidence_id": ev["evidence_id"], "filename": ev["filename"], "expected_path": spath})
        else:
            # Check standard evidence storage directory by filename
            cand = ev_dir / ev["filename"]
            if cand.exists():
                accessible += 1
            else:
                missing_refs.append({"evidence_id": ev["evidence_id"], "filename": ev["filename"], "expected_path": str(cand)})

        if (ev["evidence_format"] or "").upper() == "E01" and len(segs) > 1:
            missing_segs = [sp for sp in segs if not Path(sp).exists()]
            if missing_segs:
                incomplete_e01.append({"evidence_id": ev["evidence_id"], "missing_segments": len(missing_segs)})

    migrations = [dict(r) for r in db.execute("SELECT * FROM storage_migrations ORDER BY id DESC LIMIT 15").fetchall()]
    return {
        "evidence_root": str(ev_dir),
        "disk_total_bytes": disk.total,
        "disk_used_bytes": disk.used,
        "disk_free_bytes": disk.free,
        "categories": {
            "original_evidence_bytes": ev_bytes,
            "working_copies_bytes": work_bytes,
            "metadata_bytes": meta_bytes,
            "reports_bytes": rep_bytes,
            "backups_bytes": bak_bytes,
            "temp_bytes": tmp_bytes,
        },
        "total_managed_bytes": ev_bytes + work_bytes + meta_bytes + rep_bytes + bak_bytes + tmp_bytes,
        "registered_evidence_count": len(ev_rows),
        "accessible_evidence_count": accessible,
        "missing_evidence_count": len(missing_refs),
        "missing_evidence_refs": missing_refs[:25],
        "incomplete_e01_count": len(incomplete_e01),
        "incomplete_e01_sets": incomplete_e01[:25],
        "migrations": migrations,
    }


def preview_storage_migration(target_dir: str) -> Dict[str, Any]:
    """Preview non-destructive storage migration (copy + verify) without modifying originals."""
    target = _validate_approved_dir(target_dir)
    access = test_storage_access(str(target))
    if not access.get("ok"):
        raise StorageServiceError(f"Target directory failed access check: {access.get('error')}")
    source = Path(current_app.config.get("EVIDENCE_STORAGE_DIR", _approved_root() / "evidence")).resolve()
    files = [p for p in source.rglob("*") if p.is_file()] if source.exists() else []
    total_bytes = sum(p.stat().st_size for p in files)
    if total_bytes > access["disk_free_bytes"]:
        raise StorageServiceError("Insufficient free disk capacity at target storage location.")
    return {
        "source_path": str(source),
        "target_path": str(target),
        "file_count": len(files),
        "total_bytes": total_bytes,
        "disk_free_bytes": access["disk_free_bytes"],
        "ready": True,
    }


def execute_storage_migration(
    target_dir: str,
    actor_user,
    simulate_failure: bool = False,
    session_token: str = None,
) -> Dict[str, Any]:
    """Copy evidence files to approved target, verify SHA-256, and preserve originals on failure."""
    prev = preview_storage_migration(target_dir)
    source = Path(prev["source_path"])
    target = Path(prev["target_path"])
    mig_ref = f"MIG-{uuid.uuid4().hex[:10].upper()}"
    now_iso = utc_now_iso()
    db = get_db()

    files = [p for p in source.rglob("*") if p.is_file()] if source.exists() else []
    completed = 0
    failed = 0
    bytes_copied = 0
    verifications = []

    try:
        for idx, src_file in enumerate(files):
            if simulate_failure and idx == 0:
                raise IOError("Simulated I/O verification failure during controlled migration test.")
            rel = src_file.relative_to(source)
            dst_file = target / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)

            src_sha = hashlib.sha256(src_file.read_bytes()).hexdigest()
            dst_sha = hashlib.sha256(dst_file.read_bytes()).hexdigest()
            if src_sha != dst_sha:
                failed += 1
                raise ValueError(f"Checksum mismatch after copy for {rel}")
            completed += 1
            bytes_copied += dst_file.stat().st_size
            verifications.append({"file": str(rel), "sha256": dst_sha, "verified": True})

        status = "Completed"
        db.execute(
            """
            INSERT INTO storage_migrations (
                migration_ref, source_path, target_path, status, total_files,
                files_completed, files_failed, bytes_copied, verification_json,
                rollback_json, initiated_by, started_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mig_ref, str(source), str(target), status, len(files), completed, failed,
                bytes_copied, json.dumps(verifications),
                json.dumps({"previous_root": str(source), "originals_preserved": True}),
                actor_user["id"], now_iso, utc_now_iso(),
            ),
        )
        record_audit_event(
            actor_user["id"], actor_user["full_name"], actor_user["assigned_role"] or actor_user["requested_role"],
            "Storage", "Storage migration completed", "Evidence Storage", mig_ref,
            new_value=str(target), result="Success", session_token=session_token,
        )
        db.commit()
        return {"ok": True, "migration_ref": mig_ref, "status": status, "files_completed": completed, "bytes_copied": bytes_copied}
    except Exception as exc:
        db.execute(
            """
            INSERT INTO storage_migrations (
                migration_ref, source_path, target_path, status, total_files,
                files_completed, files_failed, bytes_copied, verification_json,
                rollback_json, initiated_by, started_at, completed_at
            ) VALUES (?, ?, ?, 'Failed', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mig_ref, str(source), str(target), len(files), completed, failed + 1,
                bytes_copied, json.dumps({"error": str(exc)}),
                json.dumps({"previous_root": str(source), "originals_preserved": True}),
                actor_user["id"], now_iso, utc_now_iso(),
            ),
        )
        record_audit_event(
            actor_user["id"], actor_user["full_name"], actor_user["assigned_role"] or actor_user["requested_role"],
            "Storage", "Storage migration failed", "Evidence Storage", mig_ref,
            new_value=str(exc), result="Failed", session_token=session_token,
        )
        db.commit()
        return {"ok": False, "migration_ref": mig_ref, "status": "Failed", "error": str(exc), "originals_preserved": True}
