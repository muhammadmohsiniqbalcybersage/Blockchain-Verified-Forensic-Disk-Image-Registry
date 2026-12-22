"""Advanced Evidence Registry Service — Phase 10 (Real E01 & DD File Handling)."""

import importlib.util
import json
import re
import secrets
import shutil
import struct
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from flask import current_app, has_request_context, url_for

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.case_service import _record_case_history
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import create_pending_task


EWF_SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
DEVICE_TYPES = (
    "Laptop",
    "Desktop Computer",
    "Hard Disk Drive",
    "Solid State Drive",
    "USB Flash Drive",
    "Memory Card",
    "External Storage",
    "Server Storage",
    "Other",
)


class EvidenceRegistryError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def get_ewf_tooling_status() -> Dict[str, Any]:
    pyewf_ok = importlib.util.find_spec("pyewf") is not None
    ewfinfo_path = shutil.which("ewfinfo")
    ewfverify_path = shutil.which("ewfverify")
    return {
        "pyewf_available": pyewf_ok,
        "ewfinfo_available": bool(ewfinfo_path),
        "ewfverify_available": bool(ewfverify_path),
        "container_header_parser": "Built-in EWF Signature & Section Parser (EVF)",
        "reconstructed_media_supported": bool(pyewf_ok or ewfinfo_path),
        "note": (
            "Full libewf/pyewf media reconstruction available."
            if (pyewf_ok or ewfinfo_path)
            else "pyewf/ewfinfo not installed on host; built-in EWF signature, segment sequence, and container structure validation active (E01_CONTAINER_BYTES scope). DD raw images (RAW_FILE_BYTES) fully supported."
        ),
    }


def _next_evidence_id(db) -> str:
    cnt = db.execute("SELECT COUNT(*) AS c FROM evidence_items").fetchone()["c"] or 0
    return f"EVD-2026-{cnt + 1:05d}"


def _next_job_ref() -> str:
    return f"IMP-{uuid.uuid4().hex[:10].upper()}"


def _audit_ev(user, action: str, record_ref: str = "", reason: str = "", result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        actor_user_id=user["id"] if user else None,
        actor_name=user["full_name"] if user else "System",
        actor_role=(user["assigned_role"] or user["requested_role"]) if user else "Examiner",
        event_category="evidence",
        action=action,
        module="evidence_registry",
        record_ref=record_ref,
        reason=reason,
        result=result,
        session_token=session_token,
    )


def validate_segment_set(filenames: List[str]) -> Tuple[str, List[str]]:
    """Validate extension, format consistency, and ordered E01 segments."""
    if not filenames:
        raise EvidenceRegistryError("No forensic image file selected.", 400)

    clean_names = [Path(f).name for f in filenames]
    if len(set(n.lower() for n in clean_names)) != len(clean_names):
        raise EvidenceRegistryError("Duplicate segment filenames detected.", 400)

    exts = [Path(n).suffix.lower() for n in clean_names]
    if all(e == ".dd" for e in exts):
        if len(clean_names) != 1:
            raise EvidenceRegistryError("DD raw image registration accepts one .dd file per evidence item.", 400)
        return "DD", clean_names

    # E01 or E01..E99 segment set
    e_pat = re.compile(r"^(.+)\.(e)(\d{2})$", re.IGNORECASE)
    parsed = []
    for n in clean_names:
        m = e_pat.match(n)
        if not m:
            raise EvidenceRegistryError(f"Unsupported file format '{Path(n).suffix or 'unknown'}'. Only .E01 (and ordered .E02+ segments) or .DD files are supported.", 400)
        parsed.append((m.group(1), int(m.group(3)), n))

    stems = {p[0].lower() for p in parsed}
    if len(stems) > 1:
        raise EvidenceRegistryError("Mixed evidence sets detected; all E01 segments must share the same base filename.", 400)

    parsed.sort(key=lambda x: x[1])
    nums = [p[1] for p in parsed]
    if nums[0] != 1:
        raise EvidenceRegistryError("E01 segment set must start with .E01.", 400)
    expected = list(range(1, len(nums) + 1))
    if nums != expected:
        raise EvidenceRegistryError(f"Missing or out-of-order E01 segment(s). Expected sequence {expected}, got {nums}.", 400)

    return "E01", [p[2] for p in parsed]


def validate_staged_file(file_path: Path, expected_format: str, segment_index: int = 1) -> Dict[str, Any]:
    """Read-only validation of DD raw stream or E01 EVF container signature & section header."""
    if not file_path.exists() or not file_path.is_file():
        raise EvidenceRegistryError(f"Staged segment #{segment_index} is missing or unreadable.", 400)
    size = file_path.stat().st_size
    if size <= 0:
        raise EvidenceRegistryError(f"Empty file rejected: {file_path.name} has 0 bytes.", 400)

    if expected_format == "DD":
        with open(file_path, "rb") as fh:
            _ = fh.read(min(4096, size))
        return {"format": "DD", "size_bytes": size, "hashing_scope": "RAW_FILE_BYTES", "ewf_sections": []}

    # E01 EVF validation
    if size < 13:
        raise EvidenceRegistryError(f"Invalid E01 container '{file_path.name}': file too small ({size} bytes) to contain EVF header.", 400)

    with open(file_path, "rb") as fh:
        hdr = fh.read(13)
        if hdr[:8] != EWF_SIGNATURE:
            raise EvidenceRegistryError(
                f"Invalid E01 container signature in '{file_path.name}'. File does not start with the EWF/EVF magic header (may be renamed or corrupted).",
                400,
            )
        seg_num = struct.unpack("<H", hdr[9:11])[0]
        if seg_num not in (0, segment_index):
            raise EvidenceRegistryError(f"E01 segment number mismatch in '{file_path.name}': header reports segment {seg_num}, expected {segment_index}.", 400)

        sections = []
        if size >= 13 + 76:
            sec = fh.read(76)
            sec_type = sec[:16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            if sec_type:
                sections.append(sec_type)

    return {
        "format": "E01",
        "size_bytes": size,
        "hashing_scope": "E01_CONTAINER_BYTES",
        "ewf_sections": sections,
    }


def list_eligible_examiner_cases(examiner_user) -> List[Dict[str, Any]]:
    db = get_db()
    rows = db.execute(
        """
        SELECT c.*, ui.full_name AS investigator_name, ur.full_name AS reviewer_name
        FROM cases c
        LEFT JOIN users ui ON c.investigator_id = ui.id
        LEFT JOIN users ur ON c.reviewer_id = ur.id
        WHERE c.examiner_id = ? AND c.status NOT IN ('Closed', 'Archived')
        ORDER BY c.updated_at DESC
        """,
        (examiner_user["id"],),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        reqs = db.execute(
            "SELECT * FROM examination_requests WHERE case_db_id = ? AND status IN ('Accepted', 'In Progress', 'Re-examination') ORDER BY id DESC",
            (r["id"],),
        ).fetchall()
        d["eligible_requests"] = [dict(q) for q in reqs]
        d["existing_evidence"] = [
            dict(e)
            for e in db.execute("SELECT evidence_id, filename, evidence_format, file_size_bytes, registration_status FROM evidence_items WHERE case_db_id = ? ORDER BY id DESC", (r["id"],)).fetchall()
        ]
        out.append(d)
    return out


def _validate_examiner_case_and_request(db, examiner_user, case_db_id: int, exam_req_id: Optional[int]):
    if examiner_user["account_status"] != "Active":
        raise EvidenceRegistryError("Examiner account is not active.", 403)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise EvidenceRegistryError("Selected case not found.", 404)
    if case_row["examiner_id"] != examiner_user["id"]:
        raise EvidenceRegistryError("Unauthorized: you are not the assigned Forensic Examiner for this case.", 403)
    if case_row["status"] in ("Closed", "Archived"):
        raise EvidenceRegistryError(f"Registration blocked: case {case_row['case_id']} is {case_row['status']}.", 409)

    if not exam_req_id:
        raise EvidenceRegistryError("An accepted examination request is required before registering evidence.", 400)
    req_row = db.execute("SELECT * FROM examination_requests WHERE id = ? AND case_db_id = ?", (exam_req_id, case_db_id)).fetchone()
    if not req_row or req_row["status"] not in ("Accepted", "In Progress", "Re-examination"):
        raise EvidenceRegistryError("Registration blocked: examination request is unauthorized or has not been accepted yet.", 409)
    return case_row, req_row


def get_evidence_registry_overview(examiner_user, search: str = "", fmt: str = "", case_id: str = "") -> Dict[str, Any]:
    db = get_db()
    eid = examiner_user["id"]
    sql = """
        SELECT e.*, c.case_id, c.title AS case_title, u.full_name AS registered_by_name,
               uc.full_name AS custodian_name
        FROM evidence_items e
        JOIN cases c ON e.case_db_id = c.id
        LEFT JOIN users u ON e.registered_by = u.id
        LEFT JOIN users uc ON e.current_custodian_id = uc.id
        WHERE c.examiner_id = ?
    """
    params: List[Any] = [eid]
    if fmt and fmt != "All":
        sql += " AND UPPER(e.evidence_format) = ?"
        params.append(fmt.upper())
    if case_id:
        sql += " AND c.case_id = ?"
        params.append(case_id)
    if search:
        like = f"%{search.strip()}%"
        sql += " AND (e.evidence_id LIKE ? OR e.filename LIKE ? OR c.case_id LIKE ? OR COALESCE(e.evidence_label,'') LIKE ?)"
        params.extend([like, like, like, like])
    sql += " ORDER BY e.id DESC"
    items = [dict(r) for r in db.execute(sql, params).fetchall()]

    all_rows = db.execute(
        "SELECT e.* FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE c.examiner_id = ?",
        (eid,),
    ).fetchall()
    total_bytes = sum((r["file_size_bytes"] or 0) for r in all_rows)
    stats = {
        "total": len(all_rows),
        "e01": sum(1 for r in all_rows if (r["evidence_format"] or "").upper() == "E01"),
        "dd": sum(1 for r in all_rows if (r["evidence_format"] or "").upper() == "DD"),
        "pending_hash": sum(1 for r in all_rows if (r["hash_status"] or "Pending") == "Pending"),
        "pending_anchor": sum(1 for r in all_rows if (r["blockchain_status"] or "").lower() in ("unanchored", "pending")),
        "verified": sum(1 for r in all_rows if (r["integrity_status"] or "").lower() == "verified"),
        "alerts": db.execute("SELECT COUNT(*) AS c FROM integrity_incidents ii JOIN cases c ON ii.case_db_id = c.id WHERE c.examiner_id = ? AND ii.status = 'Open'", (eid,)).fetchone()["c"],
        "total_bytes": total_bytes,
    }

    jobs = [
        dict(j)
        for j in db.execute(
            "SELECT pj.*, c.case_id FROM evidence_import_jobs pj JOIN cases c ON pj.case_db_id = c.id WHERE pj.examiner_id = ? ORDER BY pj.id DESC LIMIT 50",
            (eid,),
        ).fetchall()
    ]
    history = [
        dict(h)
        for h in db.execute(
            "SELECT erh.*, e.evidence_id AS ev_code, c.case_id FROM evidence_registration_history erh JOIN evidence_items e ON erh.evidence_db_id = e.id JOIN cases c ON e.case_db_id = c.id WHERE c.examiner_id = ? ORDER BY erh.id DESC LIMIT 50",
            (eid,),
        ).fetchall()
    ]
    return {
        "items": items,
        "stats": stats,
        "import_jobs": jobs,
        "history": history,
        "ewf_status": get_ewf_tooling_status(),
    }


def start_import_job(
    examiner_user,
    case_db_id: int,
    exam_req_id: Optional[int],
    storage_mode: str,
    filenames: List[str],
    total_bytes: int,
    metadata: Dict[str, Any],
    session_token: str = None,
) -> Dict[str, Any]:
    db = get_db()
    case_row, req_row = _validate_examiner_case_and_request(db, examiner_user, case_db_id, exam_req_id)
    fmt, ordered_names = validate_segment_set(filenames)

    if total_bytes <= 0:
        raise EvidenceRegistryError("Empty file rejected: total size must be greater than 0 bytes.", 400)

    max_import = int(current_app.config.get("MAX_EVIDENCE_IMPORT_BYTES", 200 * 1024 * 1024 * 1024))
    if total_bytes > max_import:
        raise EvidenceRegistryError(f"File exceeds configured maximum authorized import size ({max_import} bytes).", 413)

    staging_root = Path(current_app.config.get("EVIDENCE_STAGING_DIR", "storage/staging"))
    staging_root.mkdir(parents=True, exist_ok=True)
    free_bytes = shutil.disk_usage(str(staging_root)).free
    if free_bytes < total_bytes:
        raise EvidenceRegistryError("Insufficient local storage space for protected import.", 507)

    dup_warn = db.execute(
        "SELECT evidence_id FROM evidence_items WHERE case_db_id = ? AND filename = ? AND file_size_bytes = ?",
        (case_db_id, ordered_names[0], total_bytes),
    ).fetchone()

    job_ref = _next_job_ref()
    job_staging = staging_root / job_ref
    job_staging.mkdir(parents=True, exist_ok=True)
    now = utc_now_iso()

    db.execute(
        """
        INSERT INTO evidence_import_jobs (
            job_ref, examiner_id, case_db_id, examination_request_id, storage_mode,
            original_filename, file_format, segment_count, total_bytes, processed_bytes,
            current_stage, current_segment, status, staging_dir, metadata_json,
            created_at, started_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            job_ref, examiner_user["id"], case_db_id, req_row["id"],
            storage_mode or "MANAGED_LOCAL_IMPORT", ordered_names[0], fmt, len(ordered_names),
            total_bytes, 0, "Preparing Import", 1, "Processing", str(job_staging),
            json.dumps({"ordered_names": ordered_names, "metadata": metadata}),
            now, now, now,
        ),
    )
    db.commit()
    _audit_ev(examiner_user, "EVIDENCE_IMPORT_STARTED", job_ref, f"{ordered_names[0]} ({fmt}, {total_bytes} B)", "Success", session_token)
    return {
        "job_ref": job_ref,
        "format": fmt,
        "ordered_names": ordered_names,
        "duplicate_warning": f"Preliminary warning: {dup_warn['evidence_id']} has matching filename and size in this case." if dup_warn else None,
    }


def write_import_chunk(examiner_user, job_ref: str, segment_index: int, offset: int, chunk_bytes: bytes) -> Dict[str, Any]:
    db = get_db()
    job = db.execute("SELECT * FROM evidence_import_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not job or job["examiner_id"] != examiner_user["id"]:
        raise EvidenceRegistryError("Unauthorized or missing import job.", 403)
    if job["status"] in ("Cancelled", "Completed", "Failed"):
        raise EvidenceRegistryError(f"Import job {job_ref} is already {job['status']}.", 409)

    part_path = Path(job["staging_dir"]) / f"seg_{segment_index:03d}.part"
    part_path.parent.mkdir(parents=True, exist_ok=True)
    mode = "r+b" if part_path.exists() else "wb"
    with open(part_path, mode) as fh:
        fh.seek(offset)
        fh.write(chunk_bytes)

    new_processed = min(job["total_bytes"], (job["processed_bytes"] or 0) + len(chunk_bytes))
    now = utc_now_iso()
    db.execute(
        "UPDATE evidence_import_jobs SET processed_bytes = ?, current_stage = 'Importing Segments', current_segment = ?, updated_at = ? WHERE id = ?",
        (new_processed, segment_index, now, job["id"]),
    )
    db.commit()
    pct = round((new_processed / job["total_bytes"]) * 100.0, 1) if job["total_bytes"] > 0 else 0.0
    return {"job_ref": job_ref, "processed_bytes": new_processed, "total_bytes": job["total_bytes"], "percent": pct}


def cancel_import_job(examiner_user, job_ref: str, session_token: str = None) -> None:
    db = get_db()
    job = db.execute("SELECT * FROM evidence_import_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not job or job["examiner_id"] != examiner_user["id"]:
        raise EvidenceRegistryError("Unauthorized or missing import job.", 403)
    if job["status"] == "Completed":
        raise EvidenceRegistryError("Completed import cannot be cancelled.", 409)

    now = utc_now_iso()
    db.execute("UPDATE evidence_import_jobs SET status = 'Cancelled', current_stage = 'Cancelled', updated_at = ? WHERE id = ?", (now, job["id"]))
    db.commit()

    if job["staging_dir"]:
        shutil.rmtree(job["staging_dir"], ignore_errors=True)
    _audit_ev(examiner_user, "EVIDENCE_IMPORT_CANCELLED", job_ref, "Cancelled by examiner", "Success", session_token)


def retry_import_job(examiner_user, job_ref: str, session_token: str = None) -> None:
    db = get_db()
    job = db.execute("SELECT * FROM evidence_import_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not job or job["examiner_id"] != examiner_user["id"]:
        raise EvidenceRegistryError("Unauthorized or missing import job.", 403)
    if job["status"] not in ("Failed", "Cancelled", "Interrupted"):
        raise EvidenceRegistryError("Only Failed, Cancelled, or Interrupted jobs can be restarted.", 400)

    if job["staging_dir"]:
        shutil.rmtree(job["staging_dir"], ignore_errors=True)
        Path(job["staging_dir"]).mkdir(parents=True, exist_ok=True)
    now = utc_now_iso()
    db.execute(
        "UPDATE evidence_import_jobs SET status = 'Queued', processed_bytes = 0, current_stage = 'Preparing Import', error_message = NULL, updated_at = ? WHERE id = ?",
        (now, job["id"]),
    )
    db.commit()
    _audit_ev(examiner_user, "EVIDENCE_IMPORT_RETRIED", job_ref, "Reset for retry", "Success", session_token)


def finalize_import_job(examiner_user, job_ref: str, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    job = db.execute("SELECT * FROM evidence_import_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not job or job["examiner_id"] != examiner_user["id"]:
        raise EvidenceRegistryError("Unauthorized or missing import job.", 403)
    if job["status"] == "Completed":
        raise EvidenceRegistryError("Duplicate finalization prevented: job already completed.", 409)
    if job["status"] == "Cancelled":
        raise EvidenceRegistryError("Cannot finalize a cancelled import job.", 409)

    try:
        case_row, req_row = _validate_examiner_case_and_request(db, examiner_user, job["case_db_id"], job["examination_request_id"])
        meta_bundle = json.loads(job["metadata_json"] or "{}")
        ordered_names = meta_bundle.get("ordered_names") or [job["original_filename"]]
        md = meta_bundle.get("metadata") or {}

        db.execute("UPDATE evidence_import_jobs SET current_stage = 'Validating Files', status = 'Validating', updated_at = ? WHERE id = ?", (utc_now_iso(), job["id"]))
        db.commit()

        validated_segments = []
        actual_total_size = 0
        hashing_scope = "RAW_FILE_BYTES" if job["file_format"] == "DD" else "E01_CONTAINER_BYTES"
        for idx, orig_name in enumerate(ordered_names, start=1):
            part_path = Path(job["staging_dir"]) / f"seg_{idx:03d}.part"
            vres = validate_staged_file(part_path, job["file_format"], idx)
            hashing_scope = vres["hashing_scope"]
            actual_total_size += vres["size_bytes"]
            validated_segments.append((idx, orig_name, part_path, vres["size_bytes"]))

        ev_id_str = _next_evidence_id(db)
        ev_uid = secrets.token_hex(32)
        ev_root = Path(current_app.config.get("EVIDENCE_STORAGE_DIR", "storage/evidence")) / case_row["case_id"] / ev_id_str
        ev_root.mkdir(parents=True, exist_ok=True)

        now = utc_now_iso()
        ev_db_id = db.execute(
            """
            INSERT INTO evidence_items (
                evidence_id, evidence_uid, case_db_id, examination_request_id,
                filename, evidence_format, description, evidence_label, category,
                device_type, manufacturer, model, serial_number,
                acquisition_date, acquisition_tool, acquisition_examiner, acquisition_notes,
                sha256_hash, sha512_hash, hashing_scope, file_size_bytes, segment_count,
                storage_mode, protected_storage_reference, validation_status,
                registration_status, hash_status, integrity_status, blockchain_status,
                registered_by, current_custodian_id, registered_at, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                ev_id_str, ev_uid, case_row["id"], req_row["id"],
                ordered_names[0], job["file_format"], (md.get("description") or "Forensic Disk Image").strip(),
                (md.get("evidence_label") or ordered_names[0]).strip(), md.get("category") or "Disk Image",
                md.get("device_type") or "Other", md.get("manufacturer") or "", md.get("model") or "", md.get("serial_number") or "",
                md.get("acquisition_date") or "", md.get("acquisition_tool") or "", md.get("acquired_by") or examiner_user["full_name"], md.get("acquisition_notes") or "",
                "", "", hashing_scope, actual_total_size, len(validated_segments),
                job["storage_mode"], str(ev_root), "Validated",
                "Completed", "Pending", "Not Yet Verified", "Unanchored",
                examiner_user["id"], examiner_user["id"], now, now,
            ),
        ).lastrowid

        for idx, orig_name, part_path, seg_size in validated_segments:
            safe_stored = f"seg_{idx:03d}_{secrets.token_hex(4)}.dat"
            dest_path = ev_root / safe_stored
            shutil.move(str(part_path), str(dest_path))
            db.execute(
                "INSERT INTO evidence_segments (evidence_db_id, segment_index, original_filename, stored_filename, stored_path, size_bytes) VALUES (?,?,?,?,?,?)",
                (ev_db_id, idx, orig_name, safe_stored, str(dest_path), seg_size),
            )

        db.execute(
            "INSERT INTO evidence_device_metadata (evidence_db_id, device_type, manufacturer, model, serial_number, storage_capacity, asset_tag, device_condition, device_interface) VALUES (?,?,?,?,?,?,?,?,?)",
            (ev_db_id, md.get("device_type") or "", md.get("manufacturer") or "", md.get("model") or "", md.get("serial_number") or "", md.get("storage_capacity") or "", md.get("asset_tag") or "", md.get("device_condition") or "", md.get("device_interface") or ""),
        )
        db.execute(
            "INSERT INTO evidence_acquisition_metadata (evidence_db_id, acquired_by, acquisition_date, acquisition_time, acquisition_timezone, acquisition_location, acquisition_tool, acquisition_tool_version, acquisition_method, write_blocker_used, write_blocker_details, source_media_description, acquisition_notes, evidence_source, received_from, date_received, packaging_reference, seal_number, storage_location_ref, authorization_ref, custody_remarks) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                ev_db_id, md.get("acquired_by") or "", md.get("acquisition_date") or "", md.get("acquisition_time") or "", md.get("acquisition_timezone") or "",
                md.get("acquisition_location") or "", md.get("acquisition_tool") or "", md.get("acquisition_tool_version") or "", md.get("acquisition_method") or "",
                md.get("write_blocker_used") or "Unknown", md.get("write_blocker_details") or "", md.get("source_media_description") or "", md.get("acquisition_notes") or "",
                md.get("evidence_source") or "", md.get("received_from") or "", md.get("date_received") or "", md.get("packaging_reference") or "",
                md.get("seal_number") or "", md.get("storage_location_ref") or "", md.get("authorization_ref") or "", md.get("custody_remarks") or "",
            ),
        )
        db.execute(
            "INSERT INTO evidence_registration_history (evidence_db_id, event_type, actor_id, actor_name, details, timestamp_utc) VALUES (?,?,?,?,?,?)",
            (ev_db_id, "EVIDENCE_REGISTERED", examiner_user["id"], examiner_user["full_name"], f"Registered {ordered_names[0]} ({job['file_format']}, {actual_total_size} bytes, {len(validated_segments)} segment(s))", now),
        )
        db.execute(
            "UPDATE evidence_import_jobs SET status = 'Completed', current_stage = 'Registration Completed', evidence_db_id = ?, completed_at = ?, updated_at = ? WHERE id = ?",
            (ev_db_id, now, now, job["id"]),
        )
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_row["id"]))
        _record_case_history(case_row["id"], case_row["case_id"], "Evidence Registered", examiner_user, new_value=f"{ev_id_str} ({ordered_names[0]})")
        from backend.services.custody_service import _append_custody_event
        _append_custody_event(
            case_row["id"], ev_db_id, None, "Evidence Registered",
            examiner_user, None, examiner_user["id"],
            f"Initial custody on registration ({ordered_names[0]}, {job['file_format']}, {actual_total_size} B)",
        )
        db.commit()

        if job["staging_dir"]:
            shutil.rmtree(job["staging_dir"], ignore_errors=True)

        hash_url = url_for("dashboard.examiner_hash_engine") if has_request_context() else "/examiner/hash-engine"
        create_pending_task("HASH_CALCULATION", "examiner", "Hash Pending", f"Calculate SHA-256 & SHA-512 for {ev_id_str} ({ordered_names[0]})", hash_url, ev_id_str, case_row["priority"], assigned_user_id=examiner_user["id"], case_id=case_row["case_id"], case_title=case_row["title"])
        if case_row["investigator_id"]:
            create_notification(case_row["investigator_id"], f"Evidence Registered: {ev_id_str}", f"Examiner {examiner_user['full_name']} registered {ordered_names[0]} for {case_row['case_id']}.", "Evidence Registry", ev_id_str)
        notify_active_admins("Forensic Evidence Registered", f"{ev_id_str} ({ordered_names[0]}) registered on {case_row['case_id']}.", "Evidence", ev_id_str)
        _audit_ev(examiner_user, "EVIDENCE_REGISTERED", ev_id_str, f"{case_row['case_id']} • {ordered_names[0]} • {actual_total_size} B", "Success", session_token)

        return {
            "evidence_id": ev_id_str,
            "evidence_uid": ev_uid,
            "evidence_db_id": ev_db_id,
            "case_id": case_row["case_id"],
            "file_size_bytes": actual_total_size,
            "hashing_scope": hashing_scope,
        }
    except EvidenceRegistryError as exc:
        db.rollback()
        db.execute("UPDATE evidence_import_jobs SET status = 'Failed', current_stage = 'Validation Failed', error_message = ?, updated_at = ? WHERE id = ?", (exc.message, utc_now_iso(), job["id"]))
        db.commit()
        if job["staging_dir"]:
            shutil.rmtree(job["staging_dir"], ignore_errors=True)
        raise


def get_evidence_detail_bundle(user, evidence_id: str) -> Optional[Dict[str, Any]]:
    db = get_db()
    ev = db.execute(
        """
        SELECT e.*, c.case_id, c.title AS case_title, c.investigator_id, c.examiner_id, c.reviewer_id,
               er.request_ref AS exam_request_ref, ur.full_name AS registered_by_name, uc.full_name AS custodian_name
        FROM evidence_items e
        JOIN cases c ON e.case_db_id = c.id
        LEFT JOIN examination_requests er ON e.examination_request_id = er.id
        LEFT JOIN users ur ON e.registered_by = ur.id
        LEFT JOIN users uc ON e.current_custodian_id = uc.id
        WHERE e.evidence_id = ?
        """,
        (evidence_id,),
    ).fetchone()
    if not ev:
        return None
    role_str = (user["assigned_role"] or user["requested_role"] or "").lower()
    if "admin" not in role_str and user["id"] not in (ev["investigator_id"], ev["examiner_id"], ev["reviewer_id"]):
        return None

    dev = db.execute("SELECT * FROM evidence_device_metadata WHERE evidence_db_id = ?", (ev["id"],)).fetchone()
    acq = db.execute("SELECT * FROM evidence_acquisition_metadata WHERE evidence_db_id = ?", (ev["id"],)).fetchone()
    segs = db.execute("SELECT * FROM evidence_segments WHERE evidence_db_id = ? ORDER BY segment_index ASC", (ev["id"],)).fetchall()
    hist = db.execute("SELECT * FROM evidence_registration_history WHERE evidence_db_id = ? ORDER BY id DESC", (ev["id"],)).fetchall()
    custody = db.execute("SELECT * FROM custody_events WHERE evidence_db_id = ? ORDER BY id DESC", (ev["id"],)).fetchall()
    return {
        "evidence": dict(ev),
        "device": dict(dev) if dev else {},
        "acquisition": dict(acq) if acq else {},
        "segments": [dict(s) for s in segs],
        "reg_history": [dict(h) for h in hist],
        "custody": [dict(c) for c in custody],
    }
