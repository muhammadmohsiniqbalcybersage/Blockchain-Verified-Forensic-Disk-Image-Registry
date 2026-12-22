"""Phase 11 — Advanced Python hashlib Forensic Hashing Engine & Tamper Detection."""

import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from flask import current_app

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.case_service import _record_case_history
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import complete_pending_tasks_for_record, create_pending_task


DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
ALGORITHMS = ("SHA256", "SHA512", "BOTH")
OPERATION_MODES = (
    "Initial Evidence Hashing",
    "Independent Recalculation",
    "Integrity Verification",
    "External Hash Comparison",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_CANCEL_FLAGS: Dict[str, threading.Event] = {}
_LOCK = threading.Lock()


class HashEngineError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def compute_evidence_commitment(evidence_uid: str, sha256_hex: str, sha512_hex: str, file_size_bytes: int, hashing_scope: str) -> str:
    """Deterministic, versioned v1 commitment payload (no personal or confidential data)."""
    payload = f"FR_COMMITMENT_V1|{evidence_uid or ''}|{hashing_scope}|{file_size_bytes}|{(sha256_hex or '').lower()}|{(sha512_hex or '').lower()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _resolve_evidence_files(db, ev_row) -> Tuple[List[Dict[str, Any]], int]:
    """Resolve authorized segment file paths strictly from database records (never from browser input)."""
    segs = db.execute(
        "SELECT * FROM evidence_segments WHERE evidence_db_id = ? ORDER BY segment_index ASC",
        (ev_row["id"],),
    ).fetchall()
    if segs:
        files = []
        total = 0
        for s in segs:
            p = Path(s["stored_path"])
            if not p.exists() or not p.is_file():
                raise HashEngineError(f"Evidence segment file missing on local storage: {s['original_filename']}", 404)
            st = p.stat()
            files.append({"index": s["segment_index"], "name": s["original_filename"], "path": p, "size": st.st_size, "mtime": st.st_mtime_ns})
            total += st.st_size
        return files, total

    ref = ev_row["protected_storage_reference"] if "protected_storage_reference" in ev_row.keys() else None
    if ref:
        p = Path(ref)
        if p.is_file():
            st = p.stat()
            return [{"index": 1, "name": ev_row["filename"], "path": p, "size": st.st_size, "mtime": st.st_mtime_ns}], st.st_size
    raise HashEngineError("No local evidence image file is stored on disk for this evidence record.", 404)


def _audit_hash(user, action: str, record_ref: str, reason: str, result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        actor_user_id=user["id"] if user else None,
        actor_name=user["full_name"] if user else "System",
        actor_role=(user["assigned_role"] or user["requested_role"]) if user else "Examiner",
        event_category="hashing",
        action=action,
        module="hash_engine",
        record_ref=record_ref,
        reason=reason,
        result=result,
        session_token=session_token,
    )


def get_hash_engine_overview(user, case_id_param: str = "", evidence_id_param: str = "", search: str = "", algo_filter: str = "All", result_filter: str = "All") -> Dict[str, Any]:
    db = get_db()
    uid = user["id"]
    role_str = (user["assigned_role"] or user["requested_role"] or "").lower()
    if "admin" in role_str:
        ev_rows = db.execute("SELECT e.*, c.case_id, c.title AS case_title FROM evidence_items e JOIN cases c ON e.case_db_id = c.id ORDER BY e.id DESC").fetchall()
    else:
        ev_rows = db.execute(
            "SELECT e.*, c.case_id, c.title AS case_title FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?) ORDER BY e.id DESC",
            (uid, uid, uid),
        ).fetchall()

    evidence_list = [dict(r) for r in ev_rows]
    if case_id_param:
        filtered = [e for e in evidence_list if e["case_id"] == case_id_param]
        selected_ev = next((e for e in filtered if e["evidence_id"] == evidence_id_param), filtered[0] if filtered else (evidence_list[0] if evidence_list else None))
    else:
        selected_ev = next((e for e in evidence_list if e["evidence_id"] == evidence_id_param), evidence_list[0] if evidence_list else None)

    file_available = False
    baseline = None
    latest_job = None
    if selected_ev:
        try:
            _resolve_evidence_files(db, selected_ev)
            file_available = True
        except HashEngineError:
            file_available = False
        b_row = db.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (selected_ev["id"],)).fetchone()
        baseline = dict(b_row) if b_row else None
        j_row = db.execute("SELECT * FROM hash_jobs WHERE evidence_db_id = ? ORDER BY id DESC LIMIT 1", (selected_ev["id"],)).fetchone()
        latest_job = dict(j_row) if j_row else None

    jobs = [
        dict(j)
        for j in db.execute(
            """
            SELECT hj.*, e.evidence_id AS ev_code, e.filename, c.case_id, u.full_name AS requested_by_name
            FROM hash_jobs hj
            JOIN evidence_items e ON hj.evidence_db_id = e.id
            JOIN cases c ON hj.case_db_id = c.id
            JOIN users u ON hj.requested_by = u.id
            WHERE (c.examiner_id = ? OR hj.requested_by = ?)
            ORDER BY hj.id DESC LIMIT 40
            """,
            (uid, uid),
        ).fetchall()
    ]

    h_sql = """
        SELECT hr.*, e.evidence_id AS ev_code, e.filename, c.case_id
        FROM hash_records hr
        JOIN evidence_items e ON hr.evidence_db_id = e.id
        JOIN cases c ON hr.case_db_id = c.id
        WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)
    """
    h_params: List[Any] = [uid, uid, uid]
    if algo_filter and algo_filter != "All":
        h_sql += " AND hr.algorithm = ?"
        h_params.append(algo_filter)
    if result_filter and result_filter != "All":
        h_sql += " AND hr.verification_result = ?"
        h_params.append(result_filter)
    if search:
        like = f"%{search.strip()}%"
        h_sql += " AND (hr.record_ref LIKE ? OR e.evidence_id LIKE ? OR c.case_id LIKE ? OR COALESCE(hr.sha256_hash,'') LIKE ?)"
        h_params.extend([like, like, like, like])
    h_sql += " ORDER BY hr.id DESC LIMIT 60"
    history = [dict(h) for h in db.execute(h_sql, h_params).fetchall()]

    completed_cnt = sum(1 for e in evidence_list if (e.get("hash_status") or "") == "Completed" or (e.get("sha256_hash") and len(e["sha256_hash"]) == 64))
    active_jobs_cnt = sum(1 for j in jobs if j["status"] in ("Queued", "Processing"))
    mismatch_cnt = db.execute("SELECT COUNT(*) AS c FROM integrity_incidents ii JOIN cases c ON ii.case_db_id = c.id WHERE c.examiner_id = ? AND ii.status = 'Open'", (uid,)).fetchone()["c"]

    blockchain_readiness = "Hashing Required"
    if selected_ev:
        bc_st = (selected_ev.get("blockchain_status") or "Unanchored").lower()
        if bc_st in ("confirmed", "anchored"):
            blockchain_readiness = "Blockchain Confirmed"
        elif bc_st in ("pending", "submitted"):
            blockchain_readiness = "Anchor Pending"
        elif baseline or (selected_ev.get("sha256_hash") and len(selected_ev["sha256_hash"]) == 64):
            blockchain_readiness = "Ready for Anchoring"

    return {
        "evidence_list": evidence_list,
        "selected_ev": selected_ev,
        "file_available": file_available,
        "baseline": baseline,
        "latest_job": latest_job,
        "jobs": jobs,
        "history": history,
        "blockchain_readiness": blockchain_readiness,
        "stats": {
            "registered": len(evidence_list),
            "completed": completed_cnt,
            "active_jobs": active_jobs_cnt,
            "mismatches": mismatch_cnt,
        },
    }


def _record_mismatch_incident(conn: sqlite3.Connection, ev_row: sqlite3.Row, case_row: sqlite3.Row, actor_id: int, actor_name: str, details: str) -> str:
    now = utc_now_iso()
    inc_ref = f"INC-{uuid.uuid4().hex[:8].upper()}"
    conn.execute(
        "INSERT INTO integrity_incidents (incident_ref, case_db_id, evidence_db_id, severity, finding_summary, status, responsible_user_id, detected_at) VALUES (?,?,?,?,?,?,?,?)",
        (inc_ref, case_row["id"], ev_row["id"], "Critical", details, "Open", actor_id, now),
    )
    conn.execute("UPDATE evidence_items SET integrity_status = 'Mismatch', updated_at = ? WHERE id = ?", (now, ev_row["id"]))
    return inc_ref


def _execute_hash_worker(db_path: str, job_ref: str, actor_id: int, actor_name: str, actor_role: str, shared_conn: Optional[sqlite3.Connection] = None) -> None:
    cancel_ev = _CANCEL_FLAGS.get(job_ref)
    if shared_conn is not None:
        conn = shared_conn
        owns_conn = False
    else:
        conn = sqlite3.connect(db_path, timeout=20.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        owns_conn = True
    try:
        job = conn.execute("SELECT * FROM hash_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
        if not job or job["status"] == "Cancelled":
            return
        ev = conn.execute("SELECT * FROM evidence_items WHERE id = ?", (job["evidence_db_id"],)).fetchone()
        case_row = conn.execute("SELECT * FROM cases WHERE id = ?", (job["case_db_id"],)).fetchone()

        files, total_bytes = _resolve_evidence_files(conn, ev)
        if total_bytes <= 0:
            raise HashEngineError("Cannot hash empty 0-byte evidence file.", 400)

        now = utc_now_iso()
        conn.execute("UPDATE hash_jobs SET status = 'Processing', total_bytes = ?, started_at = ?, updated_at = ? WHERE id = ?", (total_bytes, now, now, job["id"]))
        conn.commit()

        algo = job["algorithm"]
        do_256 = algo in ("SHA256", "BOTH")
        do_512 = algo in ("SHA512", "BOTH")
        h256 = hashlib.sha256() if do_256 else None
        h512 = hashlib.sha512() if do_512 else None
        chunk_sz = max(65536, int(job["chunk_size_bytes"] or DEFAULT_CHUNK_SIZE))

        processed = 0
        t0 = time.monotonic()
        seg_hashes = []

        for fmeta in files:
            fpath: Path = fmeta["path"]
            s256 = hashlib.sha256() if do_256 else None
            s512 = hashlib.sha512() if do_512 else None
            with open(fpath, "rb") as fh:
                while True:
                    if cancel_ev and cancel_ev.is_set():
                        conn.execute("UPDATE hash_jobs SET status = 'Cancelled', updated_at = ? WHERE id = ?", (utc_now_iso(), job["id"]))
                        conn.commit()
                        return
                    chunk = fh.read(chunk_sz)
                    if not chunk:
                        break
                    if h256:
                        h256.update(chunk)
                        s256.update(chunk)
                    if h512:
                        h512.update(chunk)
                        s512.update(chunk)
                    processed += len(chunk)
                    elapsed = max(0.001, time.monotonic() - t0)
                    speed_mbps = round((processed / (1024 * 1024)) / elapsed, 2)
                    rem_bytes = max(0, total_bytes - processed)
                    eta_sec = int(rem_bytes / max(1.0, processed / elapsed)) if processed > 0 else 0
                    conn.execute(
                        "UPDATE hash_jobs SET processed_bytes = ?, speed_mbps = ?, eta_seconds = ?, updated_at = ? WHERE id = ?",
                        (processed, speed_mbps, eta_sec, utc_now_iso(), job["id"]),
                    )
                    conn.commit()

            # Before-and-after file stability check
            st_after = fpath.stat()
            if st_after.st_size != fmeta["size"] or st_after.st_mtime_ns != fmeta["mtime"]:
                raise HashEngineError(f"Source file changed during hashing: {fmeta['name']}", 409)

            seg_hashes.append({
                "segment": fmeta["index"],
                "filename": fmeta["name"],
                "sha256": s256.hexdigest() if s256 else None,
                "sha512": s512.hexdigest() if s512 else None,
            })

        duration = round(max(0.001, time.monotonic() - t0), 3)
        res_256 = h256.hexdigest() if h256 else None
        res_512 = h512.hexdigest() if h512 else None
        scope = ev["hashing_scope"] or ("RAW_FILE_BYTES" if (ev["evidence_format"] or "").upper() == "DD" else "E01_CONTAINER_BYTES")
        done_at = utc_now_iso()

        baseline = conn.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (ev["id"],)).fetchone()
        ver_result = "Baseline Recorded"

        if not baseline and job["operation_mode"] == "Initial Evidence Hashing" and "examiner" in actor_role.lower():
            bref = f"BSL-2026-{ev['id']:05d}"
            ev_uid = ev["evidence_uid"] if "evidence_uid" in ev.keys() else ""
            commitment = compute_evidence_commitment(ev_uid or ev["evidence_id"], res_256 or "", res_512 or "", total_bytes, scope)
            conn.execute(
                """
                INSERT INTO evidence_baselines (baseline_ref, evidence_db_id, case_db_id, sha256_hash, sha512_hash, hashing_scope, file_size_bytes, commitment_digest, calculated_by, processing_duration_sec, created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """,
                (bref, ev["id"], case_row["id"], res_256, res_512, scope, total_bytes, commitment, actor_id, duration, done_at),
            )
            conn.execute(
                "UPDATE evidence_items SET sha256_hash = COALESCE(?, sha256_hash), sha512_hash = COALESCE(?, sha512_hash), hash_status = 'Completed', integrity_status = 'Verified', last_verified_at = ?, updated_at = ? WHERE id = ?",
                (res_256, res_512, done_at, done_at, ev["id"]),
            )
            if shared_conn is not None:
                from backend.services.custody_service import _append_custody_event
                actor_u = conn.execute("SELECT * FROM users WHERE id = ?", (actor_id,)).fetchone()
                if actor_u:
                    _append_custody_event(
                        case_row["id"], ev["id"], None, "Hash Generated",
                        actor_u, None, None,
                        f"Baseline hashes computed ({scope}; SHA-256: {(res_256 or '')[:16]}...)",
                    )
        else:
            base_256 = (baseline["sha256_hash"] if baseline else ev["sha256_hash"]) or ""
            base_512 = (baseline["sha512_hash"] if baseline else ev["sha512_hash"]) or ""
            m256 = (not res_256 or not base_256 or res_256.lower() == base_256.lower())
            m512 = (not res_512 or not base_512 or res_512.lower() == base_512.lower())
            if m256 and m512:
                ver_result = "MATCH"
                conn.execute("UPDATE evidence_items SET last_verified_at = ?, updated_at = ? WHERE id = ?", (done_at, done_at, ev["id"]))
            else:
                ver_result = "MISMATCH"
                _record_mismatch_incident(
                    conn,
                    ev,
                    case_row,
                    actor_id,
                    actor_name,
                    f"Recalculated digest mismatch on {ev['evidence_id']} ({scope}). Baseline SHA-256: {base_256[:16]}... vs Recalculated: {(res_256 or '')[:16]}...",
                )

        rref = f"HSH-{uuid.uuid4().hex[:10].upper()}"
        conn.execute(
            """
            INSERT INTO hash_records (record_ref, evidence_db_id, case_db_id, job_id, algorithm, sha256_hash, sha512_hash, hashing_scope, operation_type, verification_result, segment_hashes_json, calculated_by, calculated_by_name, duration_sec, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (rref, ev["id"], case_row["id"], job["id"], algo, res_256, res_512, scope, job["operation_mode"], ver_result, json.dumps(seg_hashes), actor_id, actor_name, duration, done_at),
        )
        conn.execute(
            "UPDATE hash_jobs SET status = 'Completed', processed_bytes = ?, sha256_result = ?, sha512_result = ?, duration_sec = ?, completed_at = ?, updated_at = ? WHERE id = ?",
            (total_bytes, res_256, res_512, duration, done_at, done_at, job["id"]),
        )
        conn.execute("UPDATE pending_tasks SET status = 'Completed' WHERE related_record_ref = ? AND task_type = 'HASH_CALCULATION' AND status = 'Pending'", (ev["evidence_id"],))
        conn.commit()
    except Exception as exc:
        err_msg = exc.message if isinstance(exc, HashEngineError) else str(exc)
        conn.execute("UPDATE hash_jobs SET status = 'Failed', error_message = ?, updated_at = ? WHERE job_ref = ?", (err_msg, utc_now_iso(), job_ref))
        conn.commit()
    finally:
        if owns_conn:
            conn.close()
        _CANCEL_FLAGS.pop(job_ref, None)


def start_hash_job(user, evidence_db_id: int, algorithm: str = "BOTH", operation_mode: str = "Initial Evidence Hashing", chunk_size_bytes: int = DEFAULT_CHUNK_SIZE, synchronous: bool = False, session_token: str = None) -> Dict[str, Any]:
    if algorithm not in ALGORITHMS:
        raise HashEngineError("Invalid hashing algorithm selected.", 400)
    db = get_db()
    ev = db.execute("SELECT e.*, c.case_id, c.examiner_id, c.investigator_id, c.reviewer_id FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE e.id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise HashEngineError("Evidence record not found.", 404)
    role_str = (user["assigned_role"] or user["requested_role"] or "").lower()
    if "admin" not in role_str and user["id"] not in (ev["examiner_id"], ev["reviewer_id"]):
        raise HashEngineError("Unauthorized: only assigned Examiner or Reviewer can execute hashing.", 403)

    dup = db.execute("SELECT job_ref FROM hash_jobs WHERE evidence_db_id = ? AND status IN ('Queued', 'Processing')", (evidence_db_id,)).fetchone()
    if dup:
        raise HashEngineError(f"A hashing job ({dup['job_ref']}) is already active for this evidence.", 409)

    _, total_bytes = _resolve_evidence_files(db, ev)
    job_ref = f"HJOB-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now_iso()
    db.execute(
        """
        INSERT INTO hash_jobs (job_ref, evidence_db_id, case_db_id, requested_by, algorithm, operation_mode, chunk_size_bytes, total_bytes, status, created_at, updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """,
        (job_ref, ev["id"], ev["case_db_id"], user["id"], algorithm, operation_mode, chunk_size_bytes, total_bytes, "Queued", now, now),
    )
    db.commit()

    db_path = str(current_app.config["DATABASE_PATH"])
    actor_role = user["assigned_role"] or user["requested_role"]
    cancel_ev = threading.Event()
    _CANCEL_FLAGS[job_ref] = cancel_ev

    _audit_hash(user, "HASH_JOB_STARTED", job_ref, f"{ev['evidence_id']} • {algorithm} • {operation_mode}", "Success", session_token)

    if synchronous:
        _execute_hash_worker(db_path, job_ref, user["id"], user["full_name"], actor_role, shared_conn=db)
    else:
        t = threading.Thread(target=_execute_hash_worker, args=(db_path, job_ref, user["id"], user["full_name"], actor_role), daemon=True)
        t.start()

    return {"job_ref": job_ref, "evidence_id": ev["evidence_id"], "total_bytes": total_bytes}


def cancel_hash_job(user, job_ref: str, session_token: str = None) -> None:
    db = get_db()
    job = db.execute("SELECT * FROM hash_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not job:
        raise HashEngineError("Hash job not found.", 404)
    if job["status"] not in ("Queued", "Processing"):
        raise HashEngineError("Only Queued or Processing hash jobs can be cancelled.", 409)
    ev = _CANCEL_FLAGS.get(job_ref)
    if ev:
        ev.set()
    db.execute("UPDATE hash_jobs SET status = 'Cancelled', updated_at = ? WHERE id = ?", (utc_now_iso(), job["id"]))
    db.commit()
    _audit_hash(user, "HASH_JOB_CANCELLED", job_ref, "Cancelled by user", "Success", session_token)


def retry_hash_job(user, job_ref: str, synchronous: bool = False, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    job = db.execute("SELECT * FROM hash_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not job:
        raise HashEngineError("Hash job not found.", 404)
    if job["status"] not in ("Failed", "Cancelled", "Interrupted"):
        raise HashEngineError("Only Failed, Cancelled, or Interrupted jobs can be retried.", 400)
    return start_hash_job(user, job["evidence_db_id"], job["algorithm"], job["operation_mode"], job["chunk_size_bytes"], synchronous=synchronous, session_token=session_token)


def compare_evidence_hashes(user, evidence_db_id: int, expected_sha256: str = "", expected_sha512: str = "", expected_scope: str = "", session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    ev = db.execute("SELECT e.*, c.case_id, c.title AS case_title, c.examiner_id, c.investigator_id, c.reviewer_id FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE e.id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise HashEngineError("Evidence record not found.", 404)

    s256 = (expected_sha256 or "").strip().lower()
    s512 = (expected_sha512 or "").strip().lower()
    if not s256 and not s512:
        return {"result": "INVALID HASH", "detail": "Provide a SHA-256 (64 hex) or SHA-512 (128 hex) digest."}
    if s256 and not _HEX64_RE.match(s256):
        return {"result": "INVALID HASH", "detail": "SHA-256 must be exactly 64 hexadecimal characters."}
    if s512 and not _HEX128_RE.match(s512):
        return {"result": "INVALID HASH", "detail": "SHA-512 must be exactly 128 hexadecimal characters."}

    actual_scope = ev["hashing_scope"] or "RAW_FILE_BYTES"
    if expected_scope and expected_scope != actual_scope:
        return {"result": "INCOMPATIBLE SCOPE", "detail": f"Cannot compare {expected_scope} against {actual_scope}."}

    base_256 = (ev["sha256_hash"] or "").lower()
    base_512 = (ev["sha512_hash"] or "").lower()
    if (s256 and not base_256) or (s512 and not base_512):
        return {"result": "VERIFICATION INCOMPLETE", "detail": "Baseline hashes have not been calculated yet."}

    match_256 = (not s256) or (s256 == base_256)
    match_512 = (not s512) or (s512 == base_512)
    result = "MATCH" if (match_256 and match_512) else "MISMATCH"

    if result == "MISMATCH":
        case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
        inc_ref = _record_mismatch_incident(
            db,
            ev,
            case_row,
            user["id"],
            user["full_name"],
            f"Manual/external hash comparison mismatch on {ev['evidence_id']} ({actual_scope}).",
        )
        db.commit()
        if case_row["investigator_id"]:
            create_notification(case_row["investigator_id"], f"Integrity Mismatch: {ev['evidence_id']}", f"Hash mismatch detected on {ev['evidence_id']} ({inc_ref}).", "Integrity", inc_ref)
        if case_row["reviewer_id"]:
            create_notification(case_row["reviewer_id"], f"Integrity Mismatch: {ev['evidence_id']}", f"Hash mismatch detected on {ev['evidence_id']} ({inc_ref}).", "Integrity", inc_ref)
        notify_active_admins("Integrity Mismatch Detected", f"{ev['evidence_id']} ({case_row['case_id']}) failed hash comparison ({inc_ref}).", "Integrity", inc_ref)
        create_pending_task("REEXAMINATION", "examiner", "Mismatch Detected", f"Investigate hash mismatch on {ev['evidence_id']} ({inc_ref})", "/examiner/integrity-alerts", inc_ref, "Critical", assigned_user_id=case_row["examiner_id"], case_id=case_row["case_id"], case_title=case_row["title"])
        _record_case_history(case_row["id"], case_row["case_id"], "Hash Mismatch Detected", user, new_value=inc_ref)
        db.commit()

    _audit_hash(user, "HASH_COMPARISON", ev["evidence_id"], f"Result: {result}", "Success" if result == "MATCH" else "Mismatch", session_token)
    return {"result": result, "detail": "Digests match protected baseline." if result == "MATCH" else "Digest differs from protected baseline; integrity incident recorded."}
