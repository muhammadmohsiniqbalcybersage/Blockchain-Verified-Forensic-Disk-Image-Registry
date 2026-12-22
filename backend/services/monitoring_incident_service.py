"""Phase 15: Continuous Evidence Integrity Monitoring, Tamper Detection & Incident Management."""

import hashlib
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.custody_service import _append_custody_event
from backend.services.hash_engine_service import HashEngineError, _resolve_evidence_files
from backend.services.integrity_verification_service import (
    execute_three_way_verification,
)
from backend.services.notification_service import create_notification, notify_active_admins

INCIDENT_CATEGORIES = (
    "FILE_INTEGRITY_MISMATCH",
    "FILE_SIZE_DISCREPANCY",
    "FILE_MISSING",
    "FILE_ACCESS_FAILURE",
    "FILE_IDENTITY_CHANGE",
    "E01_SEGMENT_MISSING",
    "BASELINE_COMMITMENT_MISMATCH",
    "BLOCKCHAIN_PROOF_INVALID",
    "BLOCKCHAIN_PROOF_MISSING",
    "BLOCKCHAIN_NETWORK_UNAVAILABLE",
    "UNAUTHORIZED_OPERATION",
    "VERIFICATION_PROCESS_FAILURE",
    "MONITORING_POLICY_VIOLATION",
    "HASHING_SCOPE_INCOMPATIBLE",
)

RESOLUTION_CLASSIFICATIONS = (
    "Verified Original Evidence Restored",
    "Authorized Evidence Copy Verified",
    "Storage Access Restored",
    "Blockchain Connectivity Restored",
    "Blockchain Proof Reconciled",
    "Monitoring Configuration Corrected",
    "Preliminary Alert Not Confirmed",
    "Integrity Discrepancy Confirmed",
    "Cause Undetermined",
    "Referred for Further Investigation",
)

SEVERITY_RULES = {
    "FILE_INTEGRITY_MISMATCH": ("Critical", "RULE_CONFIRMED_HASH_MISMATCH"),
    "BASELINE_COMMITMENT_MISMATCH": ("Critical", "RULE_BASELINE_COMMITMENT_MISMATCH"),
    "BLOCKCHAIN_PROOF_INVALID": ("Critical", "RULE_INVALID_BLOCKCHAIN_PROOF"),
    "FILE_MISSING": ("High", "RULE_MISSING_CRITICAL_EVIDENCE"),
    "E01_SEGMENT_MISSING": ("High", "RULE_MISSING_E01_SEGMENT"),
    "UNAUTHORIZED_OPERATION": ("High", "RULE_UNAUTHORIZED_MODIFICATION"),
    "FILE_SIZE_DISCREPANCY": ("High", "RULE_FILE_SIZE_DISCREPANCY"),
    "FILE_ACCESS_FAILURE": ("High", "RULE_FILE_ACCESS_FAILURE"),
    "BLOCKCHAIN_PROOF_MISSING": ("Medium", "RULE_BLOCKCHAIN_PROOF_MISSING"),
    "BLOCKCHAIN_NETWORK_UNAVAILABLE": ("Medium", "RULE_NETWORK_UNAVAILABLE"),
    "VERIFICATION_PROCESS_FAILURE": ("Medium", "RULE_PROCESS_FAILURE"),
    "HASHING_SCOPE_INCOMPATIBLE": ("Medium", "RULE_INCOMPATIBLE_SCOPE"),
    "MONITORING_POLICY_VIOLATION": ("Low", "RULE_POLICY_WARNING"),
    "FILE_IDENTITY_CHANGE": ("Low", "RULE_PRELIMINARY_METADATA_CHANGE"),
}

_SCHEDULER_LOCK = threading.Lock()
_SCHEDULER_STARTED = False


class MonitoringIncidentError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _user_can_access_case(user, case_row) -> bool:
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    if role == "admin":
        return True
    uid = user["id"]
    return uid in (case_row["investigator_id"], case_row["examiner_id"], case_row["reviewer_id"])


def _audit_mon(user, action: str, ref: str, reason: str, result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        user["id"],
        user["full_name"],
        resolve_role_id(user["assigned_role"] or user["requested_role"]),
        "Integrity Monitoring",
        action,
        "MonitoringIncident",
        ref,
        new_value=reason,
        result=result,
        session_token=session_token,
    )


def register_or_deduplicate_incident(
    ev_row,
    case_row,
    actor_user,
    category: str,
    detection_source: str,
    summary: str,
    verification_ref: str = "",
    orig_sha256: str = "",
    recalc_sha256: str = "",
    orig_sha512: str = "",
    recalc_sha512: str = "",
    orig_comm: str = "",
    recalc_comm: str = "",
    on_chain_comm: str = "",
    network: str = "ganache",
    tx_hash: str = "",
) -> Dict[str, Any]:
    """Register a new integrity incident or deduplicate repeated occurrences via deterministic fingerprint."""
    db = get_db()
    now = utc_now_iso()
    severity, sev_rule = SEVERITY_RULES.get(category, ("Medium", "RULE_DEFAULT_DISCREPANCY"))
    fp_raw = f"{ev_row['id']}|{category}|{network}|{orig_comm or ev_row['sha256_hash'] or ''}"
    fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:32]

    existing = db.execute(
        "SELECT * FROM integrity_incidents WHERE fingerprint = ? AND status NOT IN ('Resolved', 'Closed') ORDER BY id DESC LIMIT 1",
        (fingerprint,),
    ).fetchone()

    if existing:
        new_cnt = (existing["occurrence_count"] or 1) + 1
        db.execute(
            "UPDATE integrity_incidents SET occurrence_count = ?, last_seen_at = ?, verification_ref = COALESCE(NULLIF(?,''), verification_ref) WHERE id = ?",
            (new_cnt, now, verification_ref, existing["id"]),
        )
        db.execute(
            "INSERT INTO incident_occurrences (incident_id, detection_source, signal_detail, verification_ref, detected_at) VALUES (?,?,?,?,?)",
            (existing["id"], detection_source, summary, verification_ref, now),
        )
        db.commit()
        return {"incident_id": existing["id"], "incident_ref": existing["incident_ref"], "deduplicated": True, "occurrence_count": new_cnt}

    cnt = db.execute("SELECT COUNT(*) AS c FROM integrity_incidents").fetchone()["c"] or 0
    inc_ref = f"INC-{now[:4]}-{cnt + 1:05d}"
    inc_id = db.execute(
        """
        INSERT INTO integrity_incidents (
            incident_ref, case_db_id, evidence_db_id, severity, finding_summary, status,
            responsible_user_id, detected_at, category, fingerprint, occurrence_count,
            detection_source, severity_rule, verification_ref,
            original_sha256, recalculated_sha256, original_sha512, recalculated_sha512,
            original_commitment, recalculated_commitment, on_chain_commitment,
            network, tx_hash, assigned_investigator_id, assigned_examiner_id, assigned_reviewer_id,
            priority, last_seen_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            inc_ref, case_row["id"], ev_row["id"], severity, summary, "Open",
            actor_user["id"], now, category, fingerprint, 1,
            detection_source, sev_rule, verification_ref,
            orig_sha256, recalc_sha256, orig_sha512, recalc_sha512,
            orig_comm, recalc_comm, on_chain_comm,
            network, tx_hash, case_row["investigator_id"], case_row["examiner_id"], case_row["reviewer_id"],
            severity, now,
        ),
    ).lastrowid

    db.execute(
        "INSERT INTO incident_occurrences (incident_id, detection_source, signal_detail, verification_ref, detected_at) VALUES (?,?,?,?,?)",
        (inc_id, detection_source, summary, verification_ref, now),
    )
    db.execute(
        "INSERT INTO incident_status_history (incident_id, previous_status, new_status, actor_id, actor_name, reason, verification_ref, created_at) VALUES (?,?,?,?,?,?,?,?)",
        (inc_id, "Detected", "Open", actor_user["id"], actor_user["full_name"], f"Automated registration ({sev_rule})", verification_ref, now),
    )

    # Custody integration: Discrepancy detected (do NOT change current custodian)
    _append_custody_event(case_row["id"], ev_row["id"], None, "Integrity Discrepancy Detected", actor_user, None, None, f"[{inc_ref}] {category}: {summary}")

    # Apply Evidence Protection Hold for Critical/High incidents
    hold_ref = None
    if severity in ("Critical", "High"):
        hold_ref = f"HLD-{uuid.uuid4().hex[:8].upper()}"
        db.execute(
            """
            INSERT INTO evidence_protection_holds (
                hold_ref, evidence_db_id, case_db_id, incident_id, status, reason, applied_by, applied_at
            ) VALUES (?, ?, ?, ?, 'Active', ?, ?, ?)
            """,
            (hold_ref, ev_row["id"], case_row["id"], inc_id, f"Protection hold for {inc_ref} ({category})", actor_user["id"], now),
        )
        _append_custody_event(case_row["id"], ev_row["id"], None, "Evidence Protection Hold Applied", actor_user, None, None, f"[{hold_ref}] Hold applied due to {inc_ref}")

    # Live Notifications
    for uid in {case_row["investigator_id"], case_row["examiner_id"], case_row["reviewer_id"]}:
        if uid:
            create_notification(
                uid,
                f"{severity} Integrity Alert: {inc_ref}",
                f"{category} on {ev_row['evidence_id']} ({case_row['case_id']}): {summary[:120]}",
                "Integrity Monitoring",
                inc_ref,
                f"/examiner/integrity-alerts?incident={inc_ref}",
            )
    notify_active_admins(
        f"{severity} Integrity Incident {inc_ref}",
        f"{category} on {ev_row['evidence_id']} ({case_row['case_id']}).",
        "Integrity Monitoring",
        inc_ref,
        f"/admin/alerts?incident={inc_ref}",
    )
    db.commit()
    return {"incident_id": inc_id, "incident_ref": inc_ref, "hold_ref": hold_ref, "deduplicated": False, "occurrence_count": 1}


def run_lightweight_metadata_check(user, evidence_db_id: int, trigger_source: str = "ON_DEMAND", network: str = "ganache") -> Dict[str, Any]:
    """Layer 1 & Layer 2 lightweight file availability & metadata check; triggers Layer 3+4 if anomaly seen."""
    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise MonitoringIncidentError("Evidence record not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    if not case_row or not _user_can_access_case(user, case_row):
        raise MonitoringIncidentError("Unauthorized case access.", 403)

    now = utc_now_iso()
    job_ref = f"MJOB-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        "INSERT INTO monitoring_jobs (job_ref, evidence_db_id, job_type, status, trigger_source, started_at, created_at) VALUES (?,?,?,?,?,?,?)",
        (job_ref, ev["id"], "METADATA_CHECK", "Running", trigger_source, now, now),
    )

    try:
        entries, total_bytes = _resolve_evidence_files(db, ev)
        missing = [e for e in entries if not Path(e["path"]).exists()]
        if missing:
            cat = "E01_SEGMENT_MISSING" if (ev["evidence_format"] or "").upper() == "E01" and len(entries) > 1 else "FILE_MISSING"
            inc = register_or_deduplicate_incident(
                ev, case_row, user, cat, f"Layer 1 Monitoring ({trigger_source})",
                f"Evidence file/segment unavailable: {missing[0]['filename']}", network=network,
            )
            db.execute(
                """INSERT INTO monitoring_results (evidence_db_id, file_available, health_status, health_score, last_checked_at)
                   VALUES (?, 0, 'File Unavailable', 10, ?)
                   ON CONFLICT(evidence_db_id) DO UPDATE SET file_available=0, health_status='File Unavailable', health_score=10, last_checked_at=?""",
                (ev["id"], now, now),
            )
            db.execute("UPDATE monitoring_jobs SET status='Completed', signal_detected=?, completed_at=? WHERE job_ref=?", (cat, now, job_ref))
            db.commit()
            return {"job_ref": job_ref, "signal": cat, "incident": inc, "health_status": "File Unavailable"}

        first_stat = Path(entries[0]["path"]).stat()
        prev = db.execute("SELECT * FROM monitoring_results WHERE evidence_db_id = ?", (ev["id"],)).fetchone()
        expected_sz = int(ev["file_size_bytes"] or total_bytes)
        size_changed = (total_bytes != expected_sz) or (prev and prev["last_file_size"] is not None and total_bytes != prev["last_file_size"])
        mtime_changed = bool(prev and prev["last_mtime_ns"] is not None and first_stat.st_mtime_ns != prev["last_mtime_ns"])

        if size_changed or mtime_changed:
            # Metadata change is preliminary -> trigger actual Layer 3+4 Three-Way Verification
            ver = execute_three_way_verification(
                user, ev["id"], mode="MODE_04_THREE_WAY", network=network,
                purpose=f"Triggered by Layer 2 metadata change ({trigger_source})",
            )
            db.execute(
                """INSERT INTO monitoring_results (evidence_db_id, last_file_size, last_mtime_ns, file_available, health_status, health_score, last_checked_at, last_verified_at)
                   VALUES (?, ?, ?, 1, ?, ?, ?, ?)
                   ON CONFLICT(evidence_db_id) DO UPDATE SET last_file_size=?, last_mtime_ns=?, file_available=1, health_status=?, health_score=?, last_checked_at=?, last_verified_at=?""",
                (
                    ev["id"], total_bytes, first_stat.st_mtime_ns,
                    "Integrity Mismatch" if ver["overall_result"] == "FILE_INTEGRITY_MISMATCH" else "Verified",
                    0 if ver["overall_result"] == "FILE_INTEGRITY_MISMATCH" else 100, now, now,
                    total_bytes, first_stat.st_mtime_ns,
                    "Integrity Mismatch" if ver["overall_result"] == "FILE_INTEGRITY_MISMATCH" else "Verified",
                    0 if ver["overall_result"] == "FILE_INTEGRITY_MISMATCH" else 100, now, now,
                ),
            )
            inc = None
            if ver["overall_result"] == "FILE_INTEGRITY_MISMATCH":
                inc = register_or_deduplicate_incident(
                    ev, case_row, user, "FILE_INTEGRITY_MISMATCH", f"Layer 3 Crypto Verification ({trigger_source})",
                    ver["result_summary"], ver["verification_ref"],
                    ver["original_sha256"], ver["recalculated_sha256"],
                    ver["original_sha512"], ver["recalculated_sha512"],
                    ver["original_commitment"], ver["recalculated_commitment"], ver["on_chain_commitment"],
                    network, ver.get("tx_hash", ""),
                )
            elif mtime_changed and not size_changed and ver["overall_result"] == "INTEGRITY_VERIFIED":
                # Metadata-only change classified as Low preliminary signal, hashes still match
                inc = register_or_deduplicate_incident(
                    ev, case_row, user, "FILE_IDENTITY_CHANGE", f"Layer 2 Metadata Check ({trigger_source})",
                    "Filesystem timestamp changed while cryptographic hashes remain verified.", ver["verification_ref"],
                )
            db.execute("UPDATE monitoring_jobs SET status='Completed', signal_detected=?, verification_ref=?, completed_at=? WHERE job_ref=?", (ver["overall_result"], ver["verification_ref"], now, job_ref))
            db.commit()
            return {"job_ref": job_ref, "signal": ver["overall_result"], "verification": ver, "incident": inc}

        # Clean metadata baseline update
        db.execute(
            """INSERT INTO monitoring_results (evidence_db_id, last_file_size, last_mtime_ns, file_available, health_status, health_score, last_checked_at)
               VALUES (?, ?, ?, 1, 'Verified', 95, ?)
               ON CONFLICT(evidence_db_id) DO UPDATE SET last_file_size=?, last_mtime_ns=?, file_available=1, last_checked_at=?""",
            (ev["id"], total_bytes, first_stat.st_mtime_ns, now, total_bytes, first_stat.st_mtime_ns, now),
        )
        db.execute("UPDATE monitoring_jobs SET status='Completed', signal_detected='CLEAN_METADATA', completed_at=? WHERE job_ref=?", (now, job_ref))
        db.commit()
        return {"job_ref": job_ref, "signal": "CLEAN_METADATA", "health_status": "Verified"}
    except (FileNotFoundError, HashEngineError) as exc:
        inc = register_or_deduplicate_incident(ev, case_row, user, "FILE_MISSING", f"Layer 1 Monitoring ({trigger_source})", str(exc), network=network)
        db.execute(
            """INSERT INTO monitoring_results (evidence_db_id, file_available, health_status, health_score, last_checked_at)
               VALUES (?, 0, 'File Unavailable', 10, ?)
               ON CONFLICT(evidence_db_id) DO UPDATE SET file_available=0, health_status='File Unavailable', health_score=10, last_checked_at=?""",
            (ev["id"], now, now),
        )
        db.execute("UPDATE monitoring_jobs SET status='Completed', signal_detected='FILE_MISSING', completed_at=? WHERE job_ref=?", (now, job_ref))
        db.commit()
        return {"job_ref": job_ref, "signal": "FILE_MISSING", "incident": inc, "health_status": "File Unavailable"}


def run_full_monitoring_verification(user, evidence_db_id: int, network: str = "ganache", trigger_source: str = "ON_DEMAND") -> Dict[str, Any]:
    """Run full Layer 3+4 cryptographic & blockchain monitoring verification with duplicate-job prevention."""
    db = get_db()
    active = db.execute(
        "SELECT job_ref FROM monitoring_jobs WHERE evidence_db_id = ? AND job_type = 'CRYPTO_VERIFICATION' AND status IN ('Queued', 'Running')",
        (evidence_db_id,),
    ).fetchone()
    if active:
        raise MonitoringIncidentError(f"Monitoring verification job {active['job_ref']} is already running for this evidence.", 409)

    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise MonitoringIncidentError("Evidence record not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    if not case_row or not _user_can_access_case(user, case_row):
        raise MonitoringIncidentError("Unauthorized case access.", 403)

    now = utc_now_iso()
    job_ref = f"MJOB-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        "INSERT INTO monitoring_jobs (job_ref, evidence_db_id, job_type, status, trigger_source, started_at, created_at) VALUES (?,?,?,?,?,?,?)",
        (job_ref, ev["id"], "CRYPTO_VERIFICATION", "Running", trigger_source, now, now),
    )
    db.commit()

    ver = execute_three_way_verification(user, ev["id"], mode="MODE_04_THREE_WAY", network=network, purpose=f"Continuous Monitoring ({trigger_source})")
    res_code = ver["overall_result"]
    inc = None
    health = "Verified"
    score = 100

    if res_code == "FILE_INTEGRITY_MISMATCH":
        health, score = "Integrity Mismatch", 0
        inc = register_or_deduplicate_incident(
            ev, case_row, user, "FILE_INTEGRITY_MISMATCH", f"Monitoring Verification ({trigger_source})",
            ver["result_summary"], ver["verification_ref"],
            ver["original_sha256"], ver["recalculated_sha256"],
            ver["original_sha512"], ver["recalculated_sha512"],
            ver["original_commitment"], ver["recalculated_commitment"], ver["on_chain_commitment"],
            network, ver.get("tx_hash", ""),
        )
    elif res_code == "BASELINE_COMMITMENT_MISMATCH":
        health, score = "Integrity Mismatch", 10
        inc = register_or_deduplicate_incident(
            ev, case_row, user, "BASELINE_COMMITMENT_MISMATCH", f"Monitoring Verification ({trigger_source})",
            ver["result_summary"], ver["verification_ref"],
            ver["original_sha256"], ver["recalculated_sha256"],
            ver["original_sha512"], ver["recalculated_sha512"],
            ver["original_commitment"], ver["recalculated_commitment"], ver["on_chain_commitment"],
            network, ver.get("tx_hash", ""),
        )
    elif res_code in ("BLOCKCHAIN_PROOF_INVALID", "BLOCKCHAIN_PROOF_NOT_FOUND"):
        health, score = "Blockchain Proof Unavailable", 40
        cat = "BLOCKCHAIN_PROOF_INVALID" if res_code == "BLOCKCHAIN_PROOF_INVALID" else "BLOCKCHAIN_PROOF_MISSING"
        inc = register_or_deduplicate_incident(ev, case_row, user, cat, f"Monitoring Verification ({trigger_source})", ver["result_summary"], ver["verification_ref"], network=network)
    elif res_code in ("VERIFICATION_INCOMPLETE", "NETWORK_UNAVAILABLE"):
        health, score = "Blockchain Proof Unavailable", 65
        inc = register_or_deduplicate_incident(ev, case_row, user, "BLOCKCHAIN_NETWORK_UNAVAILABLE", f"Monitoring Verification ({trigger_source})", ver["result_summary"], ver["verification_ref"], network=network)
    elif res_code == "FILE_UNAVAILABLE":
        health, score = "File Unavailable", 10
        inc = register_or_deduplicate_incident(ev, case_row, user, "FILE_MISSING", f"Monitoring Verification ({trigger_source})", ver["result_summary"], ver["verification_ref"], network=network)

    db.execute(
        """INSERT INTO monitoring_results (evidence_db_id, file_available, health_status, health_score, last_checked_at, last_verified_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(evidence_db_id) DO UPDATE SET file_available=?, health_status=?, health_score=?, last_checked_at=?, last_verified_at=?""",
        (ev["id"], 0 if res_code == "FILE_UNAVAILABLE" else 1, health, score, now, now, 0 if res_code == "FILE_UNAVAILABLE" else 1, health, score, now, now),
    )
    db.execute("UPDATE monitoring_jobs SET status='Completed', signal_detected=?, verification_ref=?, completed_at=? WHERE job_ref=?", (res_code, ver["verification_ref"], now, job_ref))
    db.commit()
    return {"job_ref": job_ref, "verification": ver, "incident": inc, "health_status": health, "health_score": score}


def create_or_update_policy(
    admin_user,
    scope_type: str = "GLOBAL",
    scope_value: str = "ALL",
    metadata_interval_mins: int = 15,
    crypto_interval_mins: int = 360,
    network: str = "ganache",
    enabled: bool = True,
    paused: bool = False,
    reason: str = "",
    session_token: str = None,
) -> str:
    role = resolve_role_id(admin_user["assigned_role"] or admin_user["requested_role"])
    if role not in ("admin", "examiner"):
        raise MonitoringIncidentError("Unauthorized to manage monitoring policies.", 403)
    if (not enabled or paused) and not (reason or "").strip():
        raise MonitoringIncidentError("A mandatory justification reason is required to disable or pause monitoring.", 400)

    db = get_db()
    now = utc_now_iso()
    pref = f"POL-{uuid.uuid4().hex[:8].upper()}"
    next_dt = (datetime.now(timezone.utc) + timedelta(minutes=max(1, int(metadata_interval_mins)))).isoformat()
    db.execute(
        """INSERT INTO monitoring_policies (
               policy_ref, scope_type, scope_value, metadata_interval_mins, crypto_interval_mins,
               network, enabled, paused, pause_reason, next_scheduled_check, created_by, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (pref, scope_type, scope_value, int(metadata_interval_mins), int(crypto_interval_mins), network, 1 if enabled else 0, 1 if paused else 0, reason.strip(), next_dt, admin_user["id"], now, now),
    )
    db.commit()
    _audit_mon(admin_user, "MONITORING_POLICY_SAVED", pref, f"{scope_type}:{scope_value} meta={metadata_interval_mins}m crypto={crypto_interval_mins}m enabled={enabled}", "Success", session_token)
    return pref


def transition_incident_status(
    user,
    incident_id: int,
    new_status: str,
    reason: str,
    verification_ref: str = "",
    resolution_classification: str = "",
    session_token: str = None,
) -> None:
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    reason_c = (reason or "").strip()
    if not reason_c:
        raise MonitoringIncidentError("A reason is required for incident status transitions.", 400)

    db = get_db()
    inc = db.execute("SELECT * FROM integrity_incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc:
        raise MonitoringIncidentError("Incident not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (inc["case_db_id"],)).fetchone()
    if not case_row or not _user_can_access_case(user, case_row):
        raise MonitoringIncidentError("Unauthorized case access.", 403)

    if new_status in ("Closed", "Resolved") and inc["severity"] == "Critical" and role not in ("admin", "reviewer"):
        raise MonitoringIncidentError("Only an Administrator or Independent Reviewer may resolve/close a Critical incident.", 403)

    now = utc_now_iso()
    prev = inc["status"]
    if new_status == "Acknowledged":
        db.execute("UPDATE integrity_incidents SET status = ?, acknowledged_by = ?, acknowledged_at = ? WHERE id = ?", (new_status, user["id"], now, incident_id))
    elif new_status in ("Resolved", "Closed"):
        db.execute(
            "UPDATE integrity_incidents SET status = ?, resolved_by = ?, resolved_at = ?, resolution_classification = ?, resolution_explanation = ? WHERE id = ?",
            (new_status, user["id"], now, resolution_classification or "Integrity Discrepancy Confirmed", reason_c, incident_id),
        )
        # Release active protection holds if any
        holds = db.execute("SELECT * FROM evidence_protection_holds WHERE incident_id = ? AND status = 'Active'", (incident_id,)).fetchall()
        for h in holds:
            db.execute("UPDATE evidence_protection_holds SET status = 'Released', released_by = ?, released_at = ?, release_reason = ? WHERE id = ?", (user["id"], now, reason_c, h["id"]))
            _append_custody_event(case_row["id"], inc["evidence_db_id"], None, "Protection Hold Released", user, None, None, f"[{h['hold_ref']}] Released upon {inc['incident_ref']} {new_status}")
    else:
        db.execute("UPDATE integrity_incidents SET status = ? WHERE id = ?", (new_status, incident_id))

    db.execute(
        "INSERT INTO incident_status_history (incident_id, previous_status, new_status, actor_id, actor_name, reason, verification_ref, created_at) VALUES (?,?,?,?,?,?,?,?)",
        (incident_id, prev, new_status, user["id"], user["full_name"], reason_c, verification_ref, now),
    )
    if new_status == "Re-examination Requested":
        _append_custody_event(case_row["id"], inc["evidence_db_id"], None, "Re-examination Requested", user, None, None, f"[{inc['incident_ref']}] {reason_c}")

    db.commit()
    _audit_mon(user, "INCIDENT_STATUS_CHANGED", inc["incident_ref"], f"{prev} -> {new_status}: {reason_c}", "Success", session_token)


def assign_incident(
    admin_user,
    incident_id: int,
    investigator_id: Optional[int],
    examiner_id: Optional[int],
    reviewer_id: Optional[int],
    priority: str = "High",
    deadline: str = "",
    instructions: str = "",
    session_token: str = None,
) -> None:
    role = resolve_role_id(admin_user["assigned_role"] or admin_user["requested_role"])
    if role != "admin":
        raise MonitoringIncidentError("Only Administrators can assign incident personnel.", 403)
    db = get_db()
    inc = db.execute("SELECT * FROM integrity_incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc:
        raise MonitoringIncidentError("Incident not found.", 404)
    now = utc_now_iso()
    db.execute(
        """UPDATE integrity_incidents SET
               assigned_investigator_id = COALESCE(?, assigned_investigator_id),
               assigned_examiner_id = COALESCE(?, assigned_examiner_id),
               assigned_reviewer_id = COALESCE(?, assigned_reviewer_id),
               priority = ?, review_deadline = ?, status = 'Assigned'
           WHERE id = ?""",
        (investigator_id, examiner_id, reviewer_id, priority, deadline, incident_id),
    )
    db.execute(
        "INSERT INTO incident_status_history (incident_id, previous_status, new_status, actor_id, actor_name, reason, created_at) VALUES (?,?,?,?,?,?,?)",
        (incident_id, inc["status"], "Assigned", admin_user["id"], admin_user["full_name"], instructions or f"Assigned priority {priority}", now),
    )
    for uid in {investigator_id, examiner_id, reviewer_id}:
        if uid:
            create_notification(uid, f"Incident Assigned: {inc['incident_ref']}", instructions or f"Assigned {priority} priority incident {inc['incident_ref']}.", "Integrity Monitoring", inc["incident_ref"], "/examiner/integrity-alerts")
    db.commit()
    _audit_mon(admin_user, "INCIDENT_ASSIGNED", inc["incident_ref"], f"Priority {priority}", "Success", session_token)


def add_incident_finding(user, incident_id: int, finding_type: str, summary: str, details: str = "") -> str:
    if not summary.strip():
        raise MonitoringIncidentError("Finding summary is required.", 400)
    db = get_db()
    inc = db.execute("SELECT * FROM integrity_incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc:
        raise MonitoringIncidentError("Incident not found.", 404)
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    fref = f"IFND-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        "INSERT INTO incident_findings (finding_ref, incident_id, author_id, author_role, finding_type, summary, details, created_at) VALUES (?,?,?,?,?,?,?,?)",
        (fref, incident_id, user["id"], role, finding_type, summary.strip(), details.strip(), utc_now_iso()),
    )
    db.commit()
    return fref


def compute_hash_diff_segments(orig_hex: str, curr_hex: str) -> List[Dict[str, Any]]:
    """Return character-by-character match/diff segments for hex digest visualization."""
    if not orig_hex or not curr_hex:
        return []
    o = orig_hex.lower()
    c = curr_hex.lower()
    n = min(len(o), len(c))
    return [{"idx": i, "orig": o[i], "curr": c[i], "diff": o[i] != c[i]} for i in range(n)]


def start_background_scheduler_once(app) -> bool:
    """Start single background monitoring scheduler, preventing duplicates across Flask reloaders."""
    global _SCHEDULER_STARTED
    if app.config.get("TESTING"):
        return False
    if os.environ.get("FLASK_DEBUG") == "1" and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        return False
    with _SCHEDULER_LOCK:
        if _SCHEDULER_STARTED:
            return False
        _SCHEDULER_STARTED = True

    def _loop():
        while True:
            time.sleep(60)
            try:
                with app.app_context():
                    db = get_db()
                    admin = db.execute("SELECT * FROM users WHERE LOWER(assigned_role) = 'administrator' LIMIT 1").fetchone()
                    if not admin:
                        continue
                    pol = db.execute("SELECT * FROM monitoring_policies WHERE enabled = 1 AND paused = 0 ORDER BY id DESC LIMIT 1").fetchone()
                    if not pol:
                        continue
                    evs = db.execute("SELECT id FROM evidence_items ORDER BY id DESC LIMIT 10").fetchall()
                    for r in evs:
                        try:
                            run_lightweight_metadata_check(dict(admin), r["id"], trigger_source="SCHEDULED", network=pol["network"])
                        except Exception:
                            pass
            except Exception:
                pass

    t = threading.Thread(target=_loop, daemon=True, name="ForensicIntegrityMonitor")
    t.start()
    return True


def get_command_center_context(
    user,
    search: str = "",
    severity_filter: str = "All",
    status_filter: str = "All",
    category_filter: str = "All",
    incident_ref_param: str = "",
) -> Dict[str, Any]:
    """Build real-data Command Center context for Examiner, Admin, Investigator, and Reviewer."""
    db = get_db()
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    uid = user["id"]

    if role == "admin":
        ev_rows = db.execute(
            """SELECT e.*, c.case_id, c.title AS case_title, mr.health_status, mr.health_score, mr.file_available, mr.last_checked_at, mr.last_verified_at
               FROM evidence_items e
               JOIN cases c ON e.case_db_id = c.id
               LEFT JOIN monitoring_results mr ON mr.evidence_db_id = e.id
               ORDER BY e.id DESC"""
        ).fetchall()
    else:
        ev_rows = db.execute(
            """SELECT e.*, c.case_id, c.title AS case_title, mr.health_status, mr.health_score, mr.file_available, mr.last_checked_at, mr.last_verified_at
               FROM evidence_items e
               JOIN cases c ON e.case_db_id = c.id
               LEFT JOIN monitoring_results mr ON mr.evidence_db_id = e.id
               WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)
               ORDER BY e.id DESC""",
            (uid, uid, uid),
        ).fetchall()
    evidence_health = [dict(r) for r in ev_rows]

    inc_sql = """
        SELECT ii.*, e.evidence_id AS ev_code, e.filename, c.case_id, c.title AS case_title
        FROM integrity_incidents ii
        JOIN evidence_items e ON ii.evidence_db_id = e.id
        JOIN cases c ON ii.case_db_id = c.id
        WHERE 1=1
    """
    params: List[Any] = []
    if role != "admin":
        inc_sql += " AND (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)"
        params.extend([uid, uid, uid])
    if severity_filter and severity_filter != "All":
        inc_sql += " AND ii.severity = ?"
        params.append(severity_filter)
    if status_filter and status_filter != "All":
        inc_sql += " AND ii.status = ?"
        params.append(status_filter)
    if category_filter and category_filter != "All":
        inc_sql += " AND ii.category = ?"
        params.append(category_filter)
    if search:
        like = f"%{search.strip()}%"
        inc_sql += " AND (ii.incident_ref LIKE ? OR e.evidence_id LIKE ? OR c.case_id LIKE ? OR ii.finding_summary LIKE ?)"
        params.extend([like, like, like, like])
    inc_sql += " ORDER BY ii.id DESC LIMIT 60"
    incidents = [dict(r) for r in db.execute(inc_sql, params).fetchall()]

    selected_inc = None
    if incident_ref_param:
        selected_inc = next((i for i in incidents if i["incident_ref"] == incident_ref_param), None)
    if not selected_inc and incidents:
        selected_inc = incidents[0]

    inc_timeline = []
    inc_occurrences = []
    inc_findings = []
    inc_hold = None
    hash_diff = []
    if selected_inc:
        inc_timeline = [dict(r) for r in db.execute("SELECT * FROM incident_status_history WHERE incident_id = ? ORDER BY id ASC", (selected_inc["id"],)).fetchall()]
        inc_occurrences = [dict(r) for r in db.execute("SELECT * FROM incident_occurrences WHERE incident_id = ? ORDER BY id DESC LIMIT 20", (selected_inc["id"],)).fetchall()]
        inc_findings = [dict(r) for r in db.execute("SELECT f.*, u.full_name AS author_name FROM incident_findings f JOIN users u ON f.author_id = u.id WHERE f.incident_id = ? ORDER BY f.id DESC", (selected_inc["id"],)).fetchall()]
        h_row = db.execute("SELECT * FROM evidence_protection_holds WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (selected_inc["id"],)).fetchone()
        inc_hold = dict(h_row) if h_row else None
        if selected_inc.get("original_sha256") and selected_inc.get("recalculated_sha256"):
            hash_diff = compute_hash_diff_segments(selected_inc["original_sha256"], selected_inc["recalculated_sha256"])

    policies = [dict(r) for r in db.execute("SELECT * FROM monitoring_policies ORDER BY id DESC LIMIT 20").fetchall()]
    jobs = [dict(r) for r in db.execute("SELECT mj.*, e.evidence_id AS ev_code FROM monitoring_jobs mj JOIN evidence_items e ON mj.evidence_db_id = e.id ORDER BY mj.id DESC LIMIT 30").fetchall()]
    holds = [dict(r) for r in db.execute("SELECT h.*, e.evidence_id AS ev_code, c.case_id FROM evidence_protection_holds h JOIN evidence_items e ON h.evidence_db_id = e.id JOIN cases c ON h.case_db_id = c.id ORDER BY h.id DESC LIMIT 30").fetchall()]
    alerts = [dict(r) for r in db.execute("SELECT * FROM notifications WHERE recipient_user_id = ? AND related_module IN ('Integrity Monitoring', 'Integrity Verification') ORDER BY id DESC LIMIT 30", (uid,)).fetchall()]

    stats = {
        "monitored": len(evidence_health),
        "verified": sum(1 for e in evidence_health if (e.get("health_status") == "Verified" or e.get("integrity_status") == "Verified")),
        "awaiting": sum(1 for e in evidence_health if (e.get("integrity_status") or "Pending") in ("Pending", "Unverified")),
        "critical": sum(1 for i in incidents if i["severity"] == "Critical" and i["status"] not in ("Resolved", "Closed")),
        "high": sum(1 for i in incidents if i["severity"] == "High" and i["status"] not in ("Resolved", "Closed")),
        "active_jobs": sum(1 for j in jobs if j["status"] in ("Queued", "Running")),
        "bc_failures": sum(1 for i in incidents if (i.get("category") or "").startswith("BLOCKCHAIN_") and i["status"] not in ("Resolved", "Closed")),
        "resolved": sum(1 for i in incidents if i["status"] in ("Resolved", "Closed")),
    }

    return {
        "role": role,
        "stats": stats,
        "evidence_health": evidence_health,
        "incidents": incidents,
        "selected_inc": selected_inc,
        "inc_timeline": inc_timeline,
        "inc_occurrences": inc_occurrences,
        "inc_findings": inc_findings,
        "inc_hold": inc_hold,
        "hash_diff": hash_diff,
        "policies": policies,
        "jobs": jobs,
        "holds": holds,
        "alerts": alerts,
        "categories": INCIDENT_CATEGORIES,
        "resolutions": RESOLUTION_CLASSIFICATIONS,
    }
