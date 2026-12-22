"""Automated Case Responsibility, Evidence Custody & Forensic Activity Timeline Service."""

from __future__ import annotations

import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.case_workflow_service import format_karachi_time


VALID_CATEGORIES = ("CASE_RESPONSIBILITY", "EVIDENCE_CUSTODY", "FORENSIC_ACTIVITY")
VALID_BLOCKCHAIN_STATUSES = (
    "Database Recorded",
    "Awaiting Signature",
    "Blockchain Pending",
    "Blockchain Confirmed",
    "Blockchain Failed",
    "Blockchain Not Required",
)


def _avatar_url_for_user(user_row) -> str:
    if not user_row:
        return ""
    keys = user_row.keys() if hasattr(user_row, "keys") else user_row
    pic = user_row["profile_picture_path"] if "profile_picture_path" in keys else None
    if pic:
        return f"/static/{pic}" if not str(pic).startswith(("/", "http")) else str(pic)
    return ""


def _user_summary(db, user_id: Optional[int]) -> Dict[str, Any]:
    if not user_id:
        return {
            "id": None,
            "full_name": "System / Unassigned",
            "role": "system",
            "department": "",
            "avatar_url": "",
        }
    row = db.execute(
        "SELECT id, full_name, assigned_role, requested_role, department, profile_picture_path FROM users WHERE id = ?",
        (int(user_id),),
    ).fetchone()
    if not row:
        return {
            "id": int(user_id),
            "full_name": f"Officer #{user_id}",
            "role": "unknown",
            "department": "",
            "avatar_url": "",
        }
    role = resolve_role_id(row["assigned_role"] or row["requested_role"])
    return {
        "id": row["id"],
        "full_name": row["full_name"] or f"Officer #{row['id']}",
        "role": row["assigned_role"] or row["requested_role"] or role,
        "role_id": role,
        "department": row["department"] or "",
        "avatar_url": _avatar_url_for_user(row),
    }


def _human_duration(start_iso: str, end_iso: Optional[str] = None) -> str:
    if not start_iso:
        return "—"
    try:
        s = datetime.fromisoformat(start_iso)
        if s.tzinfo is None:
            s = s.replace(tzinfo=timezone.utc)
        e = datetime.fromisoformat(end_iso) if end_iso else datetime.now(timezone.utc)
        if e.tzinfo is None:
            e = e.replace(tzinfo=timezone.utc)
        secs = max(0, int((e - s).total_seconds()))
        days, rem = divmod(secs, 86400)
        hours, rem = divmod(rem, 3600)
        mins, _ = divmod(rem, 60)
        if days > 0:
            return f"{days}d {hours}h"
        if hours > 0:
            return f"{hours}h {mins}m"
        return f"{mins}m"
    except Exception:
        return "—"


def record_lifecycle_event(
    *,
    case_db_id: int,
    case_id_str: Optional[str] = None,
    category: str = "FORENSIC_ACTIVITY",
    event_type: str,
    title: str,
    description: str = "",
    stage_name: str = "",
    actor_user=None,
    actor_id: Optional[int] = None,
    actor_name: Optional[str] = None,
    actor_role: Optional[str] = None,
    actor_department: Optional[str] = None,
    previous_actor_id: Optional[int] = None,
    previous_actor_name: str = "",
    target_actor_id: Optional[int] = None,
    target_actor_name: str = "",
    evidence_db_id: Optional[int] = None,
    evidence_id_str: str = "",
    reference_id: str = "",
    sha256_hash: str = "",
    sha512_hash: str = "",
    blockchain_status: str = "Database Recorded",
    network_name: str = "",
    tx_hash: str = "",
    block_number: Optional[int] = None,
    signature_status: str = "Not Required",
    verification_status: str = "",
    custody_status: str = "",
    is_historical: int = 0,
    source_table: str = "",
    source_record_id: str = "",
    metadata: Optional[Dict[str, Any]] = None,
    occurred_at: Optional[str] = None,
    commit: bool = True,
) -> Optional[str]:
    """Record a single immutable lifecycle event idempotently."""
    db = get_db()
    cat = category if category in VALID_CATEGORIES else "FORENSIC_ACTIVITY"
    bc_status = blockchain_status if blockchain_status in VALID_BLOCKCHAIN_STATUSES else "Database Recorded"
    ts = occurred_at or utc_now_iso()

    if not case_id_str:
        crow = db.execute("SELECT case_id FROM cases WHERE id = ?", (int(case_db_id),)).fetchone()
        if not crow:
            return None
        case_id_str = crow["case_id"]

    if evidence_db_id and not evidence_id_str:
        erow = db.execute("SELECT evidence_id FROM evidence_items WHERE id = ?", (int(evidence_db_id),)).fetchone()
        if erow:
            evidence_id_str = erow["evidence_id"]

    if actor_user is not None:
        ukeys = actor_user.keys() if hasattr(actor_user, "keys") else actor_user
        actor_id = actor_user["id"] if "id" in ukeys else actor_id
        actor_name = actor_user["full_name"] if "full_name" in ukeys else actor_name
        raw_role = (actor_user["assigned_role"] if "assigned_role" in ukeys else None) or (
            actor_user["requested_role"] if "requested_role" in ukeys else None
        )
        actor_role = actor_role or raw_role or "System"
        actor_department = actor_department or (actor_user["department"] if "department" in ukeys else "") or ""
    elif actor_id:
        usum = _user_summary(db, actor_id)
        actor_name = actor_name or usum["full_name"]
        actor_role = actor_role or usum["role"]
        actor_department = actor_department or usum["department"]

    actor_name = actor_name or "System"
    actor_role = actor_role or "System"
    actor_department = actor_department or ""

    if previous_actor_id and not previous_actor_name:
        previous_actor_name = _user_summary(db, previous_actor_id)["full_name"]
    if target_actor_id and not target_actor_name:
        target_actor_name = _user_summary(db, target_actor_id)["full_name"]

    event_uid = f"EVT-{uuid.uuid4().hex[:10].upper()}"
    meta_json = json.dumps(metadata or {}, default=str)

    if source_table and source_record_id:
        existing = db.execute(
            "SELECT event_uid FROM forensic_activity_events WHERE source_table = ? AND source_record_id = ? AND event_type = ?",
            (source_table, str(source_record_id), event_type),
        ).fetchone()
        if existing:
            return existing["event_uid"]

    db.execute(
        """
        INSERT OR IGNORE INTO forensic_activity_events (
            event_uid, case_db_id, case_id, evidence_db_id, evidence_id, category,
            event_type, title, description, stage_name, actor_id, actor_name, actor_role,
            actor_department, previous_actor_id, previous_actor_name, target_actor_id, target_actor_name,
            reference_id, sha256_hash, sha512_hash, blockchain_status, network_name, tx_hash,
            block_number, signature_status, verification_status, custody_status,
            is_historical, source_table, source_record_id, metadata_json, occurred_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_uid,
            int(case_db_id),
            case_id_str,
            int(evidence_db_id) if evidence_db_id else None,
            evidence_id_str or "",
            cat,
            event_type,
            title,
            description or "",
            stage_name or "",
            int(actor_id) if actor_id else None,
            actor_name,
            actor_role,
            actor_department,
            int(previous_actor_id) if previous_actor_id else None,
            previous_actor_name or "",
            int(target_actor_id) if target_actor_id else None,
            target_actor_name or "",
            reference_id or "",
            sha256_hash or "",
            sha512_hash or "",
            bc_status,
            network_name or "",
            tx_hash or "",
            int(block_number) if block_number is not None else None,
            signature_status or "Not Required",
            verification_status or "",
            custody_status or "",
            int(is_historical),
            source_table or "",
            str(source_record_id) if source_record_id else "",
            meta_json,
            ts,
        ),
    )

    if cat == "CASE_RESPONSIBILITY":
        resp_uid = f"RSP-{uuid.uuid4().hex[:10].upper()}"
        db.execute(
            """
            INSERT OR IGNORE INTO case_responsibility_history (
                resp_uid, case_db_id, case_id, previous_officer_id, previous_officer_name,
                new_officer_id, new_officer_name, forwarded_by_id, forwarded_by_name,
                stage_name, action_type, remarks, source_table, source_record_id, occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                resp_uid,
                int(case_db_id),
                case_id_str,
                int(previous_actor_id) if previous_actor_id else None,
                previous_actor_name or "",
                int(target_actor_id) if target_actor_id else None,
                target_actor_name or "",
                int(actor_id) if actor_id else None,
                actor_name,
                stage_name or "",
                event_type,
                description or "",
                source_table or "",
                str(source_record_id) if source_record_id else "",
                ts,
            ),
        )

    if commit:
        db.commit()
    return event_uid


def reconstruct_case_timeline(case_db_id: int, commit: bool = True) -> int:
    """Idempotently reconstruct historical timeline for one case from authoritative DB tables."""
    db = get_db()
    crow = db.execute("SELECT * FROM cases WHERE id = ?", (int(case_db_id),)).fetchone()
    if not crow:
        return 0
    cid_str = crow["case_id"]
    added = 0

    def _emit(**kwargs) -> None:
        nonlocal added
        before = db.execute(
            "SELECT 1 FROM forensic_activity_events WHERE source_table = ? AND source_record_id = ? AND event_type = ?",
            (kwargs["source_table"], str(kwargs["source_record_id"]), kwargs["event_type"]),
        ).fetchone()
        record_lifecycle_event(case_db_id=case_db_id, case_id_str=cid_str, is_historical=1, commit=False, **kwargs)
        if not before:
            added += 1

    # 1. Case Created / Accepted / Closed
    _emit(
        category="CASE_RESPONSIBILITY",
        event_type="Case Created",
        title=f"Case {cid_str} Created",
        description=f"Case '{crow['title']}' created in department {crow['department'] or 'General Forensics'}.",
        stage_name="Case Created",
        actor_id=crow["created_by"],
        target_actor_id=crow["investigator_id"],
        reference_id=cid_str,
        blockchain_status="Blockchain Not Required",
        source_table="cases",
        source_record_id=f"case-{crow['id']}-created",
        occurred_at=crow["created_at"],
    )
    if crow["accepted_at"] and crow["investigator_id"]:
        _emit(
            category="CASE_RESPONSIBILITY",
            event_type="Case Accepted",
            title=f"Investigation Accepted by Investigator",
            description=f"Case {cid_str} accepted for active investigation.",
            stage_name="Investigation Started",
            actor_id=crow["investigator_id"],
            target_actor_id=crow["investigator_id"],
            reference_id=cid_str,
            blockchain_status="Blockchain Not Required",
            source_table="cases",
            source_record_id=f"case-{crow['id']}-accepted",
            occurred_at=crow["accepted_at"],
        )
    if crow["closed_at"]:
        _emit(
            category="CASE_RESPONSIBILITY",
            event_type="Case Closed",
            title=f"Case {cid_str} Closed",
            description=crow["closure_reason"] or "Case formally closed.",
            stage_name="Final Approval",
            actor_id=crow["closed_by"] or crow["created_by"],
            reference_id=cid_str,
            blockchain_status="Blockchain Not Required",
            source_table="cases",
            source_record_id=f"case-{crow['id']}-closed",
            occurred_at=crow["closed_at"],
        )

    # 2. case_history (skip events already emitted with richer metadata from authoritative domain tables)
    covered_ch_types = {
        "case created",
        "case accepted",
        "case closed",
        "examination requested",
        "examination_accepted",
        "examination accepted",
        "evidence registered",
        "blockchain proof anchored",
    }
    for ch in db.execute("SELECT * FROM case_history WHERE case_db_id = ? ORDER BY timestamp ASC, id ASC", (case_db_id,)).fetchall():
        etype = ch["event_type"] or "Case Updated"
        if etype.strip().lower() in covered_ch_types:
            continue
        cat = (
            "CASE_RESPONSIBILITY"
            if any(k in etype.lower() for k in ("assign", "accept", "reject", "forward", "submit", "approv", "reopen", "close", "created"))
            else "FORENSIC_ACTIVITY"
        )
        _emit(
            category=cat,
            event_type=etype,
            title=f"{etype}",
            description=ch["reason"] or f"{ch['previous_value'] or '—'} -> {ch['new_value'] or '—'}",
            stage_name=ch["new_value"] or "",
            actor_id=ch["actor_id"],
            actor_name=ch["actor_name"],
            actor_role=ch["actor_role"],
            reference_id=ch["related_ref"] or ch["event_id"],
            blockchain_status="Blockchain Not Required",
            source_table="case_history",
            source_record_id=str(ch["id"]),
            occurred_at=ch["timestamp"],
        )

    # 3. examination_requests
    for ex in db.execute("SELECT * FROM examination_requests WHERE case_db_id = ? ORDER BY created_at ASC, id ASC", (case_db_id,)).fetchall():
        _emit(
            category="CASE_RESPONSIBILITY",
            event_type="Examination Request Forwarded",
            title=f"Examination Request Forwarded ({ex['request_ref']})",
            description=ex["examination_scope"] or ex["examination_title"] or "Forensic examination requested.",
            stage_name="Forensic Examination",
            actor_id=ex["requested_by"],
            previous_actor_id=ex["requested_by"],
            target_actor_id=ex["examiner_id"],
            reference_id=ex["request_ref"],
            blockchain_status="Blockchain Not Required",
            source_table="examination_requests",
            source_record_id=f"exreq-{ex['id']}-created",
            occurred_at=ex["created_at"],
        )
        if ex["accepted_at"]:
            _emit(
                category="CASE_RESPONSIBILITY",
                event_type="Examination Accepted",
                title=f"Examination Request Accepted ({ex['request_ref']})",
                description="Forensic Examiner accepted responsibility for evidence acquisition and examination.",
                stage_name="Forensic Examination",
                actor_id=ex["examiner_id"],
                previous_actor_id=ex["requested_by"],
                target_actor_id=ex["examiner_id"],
                reference_id=ex["request_ref"],
                blockchain_status="Blockchain Not Required",
                source_table="examination_requests",
                source_record_id=f"exreq-{ex['id']}-accepted",
                occurred_at=ex["accepted_at"],
            )
        if ex["completed_at"]:
            _emit(
                category="FORENSIC_ACTIVITY",
                event_type="Examination Submitted",
                title=f"Examination Completed ({ex['request_ref']})",
                description=f"Examination request status: {ex['status']}.",
                stage_name="Evidence Verification",
                actor_id=ex["examiner_id"],
                reference_id=ex["request_ref"],
                blockchain_status="Blockchain Not Required",
                source_table="examination_requests",
                source_record_id=f"exreq-{ex['id']}-completed",
                occurred_at=ex["completed_at"],
            )

    # 4. evidence_items
    for ev in db.execute("SELECT * FROM evidence_items WHERE case_db_id = ? ORDER BY registered_at ASC, id ASC", (case_db_id,)).fetchall():
        _emit(
            category="EVIDENCE_CUSTODY",
            event_type="Evidence Registered",
            title=f"Evidence Registered ({ev['evidence_id']})",
            description=f"{ev['filename']} ({ev['evidence_format']}, {ev['file_size_bytes'] or 0} bytes)",
            stage_name="Forensic Examination",
            actor_id=ev["registered_by"],
            target_actor_id=ev["current_custodian_id"] or ev["registered_by"],
            evidence_db_id=ev["id"],
            evidence_id_str=ev["evidence_id"],
            reference_id=ev["evidence_id"],
            sha256_hash=ev["sha256_hash"] or "",
            sha512_hash=ev["sha512_hash"] or "",
            blockchain_status="Blockchain Confirmed" if (ev["tx_hash"] and ev["blockchain_status"] == "Anchored") else "Database Recorded",
            tx_hash=ev["tx_hash"] or "",
            custody_status="In Custody",
            source_table="evidence_items",
            source_record_id=f"ev-{ev['id']}-reg",
            occurred_at=ev["registered_at"],
        )
        if ev["sha256_hash"] or ev["sha512_hash"]:
            _emit(
                category="FORENSIC_ACTIVITY",
                event_type="Hash Calculation Completed",
                title=f"Cryptographic Hash Computed ({ev['evidence_id']})",
                description=f"Scope: {ev['hashing_scope'] or 'RAW_FILE_BYTES'}",
                stage_name="Forensic Examination",
                actor_id=ev["registered_by"],
                evidence_db_id=ev["id"],
                evidence_id_str=ev["evidence_id"],
                reference_id=ev["evidence_id"],
                sha256_hash=ev["sha256_hash"] or "",
                sha512_hash=ev["sha512_hash"] or "",
                blockchain_status="Database Recorded",
                source_table="evidence_items",
                source_record_id=f"ev-{ev['id']}-hash",
                occurred_at=ev["registered_at"],
            )

    # 5. blockchain_transactions
    for btx in db.execute("SELECT * FROM blockchain_transactions WHERE case_db_id = ? ORDER BY submitted_at ASC, id ASC", (case_db_id,)).fetchall():
        st = (btx["status"] or "").lower()
        if st == "confirmed":
            ev_t, bc_st = "Blockchain Anchoring Confirmed", "Blockchain Confirmed"
        elif st == "failed":
            ev_t, bc_st = "Blockchain Anchoring Failed", "Blockchain Failed"
        else:
            ev_t, bc_st = "Blockchain Anchoring Initiated", "Blockchain Pending"
        _emit(
            category="FORENSIC_ACTIVITY",
            event_type=ev_t,
            title=f"{ev_t} ({btx['tx_ref']})",
            description=f"Network: {btx['network_name']} (Chain ID {btx['chain_id']})",
            stage_name="Evidence Verification",
            actor_id=btx["submitted_by"],
            evidence_db_id=btx["evidence_db_id"],
            reference_id=btx["tx_ref"],
            blockchain_status=bc_st,
            network_name=btx["network_name"] or "",
            tx_hash=btx["tx_hash"] or "",
            block_number=btx["block_number"],
            signature_status="Verified" if btx["signing_mode"] else "Recorded",
            source_table="blockchain_transactions",
            source_record_id=str(btx["id"]),
            occurred_at=btx["confirmed_at"] or btx["submitted_at"],
        )

    # 6. three_way_verifications
    for ver in db.execute("SELECT * FROM three_way_verifications WHERE case_db_id = ? ORDER BY created_at ASC, id ASC", (case_db_id,)).fetchall():
        mismatch = "MISMATCH" in (ver["overall_result"] or "").upper()
        ev_t = "Integrity Mismatch Detected" if mismatch else "Integrity Verification Completed"
        _emit(
            category="FORENSIC_ACTIVITY",
            event_type=ev_t,
            title=f"{ev_t} ({ver['verification_ref']})",
            description=ver["result_summary"] or f"Mode: {ver['mode']} | Result: {ver['overall_result']}",
            stage_name="Evidence Verification",
            actor_id=ver["verified_by"],
            actor_role=ver["verified_by_role"] or "",
            evidence_db_id=ver["evidence_db_id"],
            reference_id=ver["verification_ref"],
            sha256_hash=ver["recalculated_sha256"] or ver["original_sha256"] or "",
            sha512_hash=ver["recalculated_sha512"] or ver["original_sha512"] or "",
            blockchain_status="Blockchain Confirmed" if ver["tx_hash"] else "Database Recorded",
            network_name=ver["network"] or "",
            tx_hash=ver["tx_hash"] or "",
            block_number=ver["block_number"],
            verification_status=ver["overall_result"] or "",
            source_table="three_way_verifications",
            source_record_id=str(ver["id"]),
            occurred_at=ver["created_at"],
        )

    # 7. custody_transfers
    for trf in db.execute("SELECT * FROM custody_transfers WHERE case_db_id = ? ORDER BY requested_at ASC, id ASC", (case_db_id,)).fetchall():
        _emit(
            category="EVIDENCE_CUSTODY",
            event_type="Transfer Requested",
            title=f"Custody Transfer Requested ({trf['transfer_ref']})",
            description=f"Purpose: {trf['purpose']} | Location: {trf['destination_location'] or trf['location']}",
            stage_name="Forensic Examination",
            actor_id=trf["from_user_id"],
            previous_actor_id=trf["from_user_id"],
            target_actor_id=trf["to_user_id"],
            evidence_db_id=trf["evidence_db_id"],
            reference_id=trf["transfer_ref"],
            custody_status=trf["status"],
            blockchain_status="Database Recorded",
            source_table="custody_transfers",
            source_record_id=f"trf-{trf['id']}-req",
            occurred_at=trf["requested_at"],
        )
        if trf["responded_at"] and trf["status"] in ("Accepted", "Rejected", "Cancelled"):
            ev_t = (
                "Custody Accepted"
                if trf["status"] == "Accepted"
                else ("Custody Rejected" if trf["status"] == "Rejected" else "Transfer Cancelled")
            )
            _emit(
                category="EVIDENCE_CUSTODY",
                event_type=ev_t,
                title=f"{ev_t} ({trf['transfer_ref']})",
                description=trf["acceptance_remarks"] or trf["rejection_reason"] or trf["cancel_reason"] or f"Transfer {trf['status']}.",
                stage_name="Forensic Examination",
                actor_id=trf["to_user_id"] if trf["status"] in ("Accepted", "Rejected") else trf["from_user_id"],
                previous_actor_id=trf["from_user_id"],
                target_actor_id=trf["to_user_id"] if trf["status"] == "Accepted" else trf["from_user_id"],
                evidence_db_id=trf["evidence_db_id"],
                reference_id=trf["transfer_ref"],
                custody_status=trf["status"],
                blockchain_status="Database Recorded",
                source_table="custody_transfers",
                source_record_id=f"trf-{trf['id']}-resp",
                occurred_at=trf["responded_at"],
            )

    # 8. custody_events (skip Evidence Registered duplicate if already emitted, keep distinct event_ids)
    for ce in db.execute("SELECT * FROM custody_events WHERE case_db_id = ? ORDER BY timestamp ASC, id ASC", (case_db_id,)).fetchall():
        if ce["event_type"] == "Evidence Registered":
            continue
        _emit(
            category="EVIDENCE_CUSTODY",
            event_type=ce["event_type"],
            title=f"{ce['event_type']} ({ce['event_id']})",
            description=ce["remarks"] or "Custody event recorded.",
            actor_id=ce["actor_id"],
            actor_name=ce["actor_name"],
            actor_role=ce["actor_role"] or "",
            previous_actor_id=ce["from_user_id"],
            target_actor_id=ce["to_user_id"],
            evidence_db_id=ce["evidence_db_id"],
            reference_id=ce["event_id"],
            blockchain_status="Blockchain Confirmed" if ce["tx_hash"] else "Database Recorded",
            network_name=ce["network"] or "",
            tx_hash=ce["tx_hash"] or "",
            block_number=ce["block_number"],
            source_table="custody_events",
            source_record_id=str(ce["id"]),
            occurred_at=ce["timestamp"],
        )

    # 9. review_submissions & review_decisions_log
    for rs in db.execute("SELECT * FROM review_submissions WHERE case_db_id = ? ORDER BY submitted_at ASC, id ASC", (case_db_id,)).fetchall():
        _emit(
            category="CASE_RESPONSIBILITY",
            event_type="Investigation Submitted",
            title=f"Investigation Submitted for Independent Review",
            description=f"Submission {rs['submission_ref'] or rs['review_ref'] or rs['id']} submitted.",
            stage_name="Investigation Submitted",
            actor_id=rs["submitted_by"],
            previous_actor_id=rs["submitted_by"],
            target_actor_id=rs["reviewer_id"],
            reference_id=rs["submission_ref"] or rs["review_ref"] or str(rs["id"]),
            blockchain_status="Blockchain Not Required",
            source_table="review_submissions",
            source_record_id=f"rsub-{rs['id']}-sub",
            occurred_at=rs["submitted_at"],
        )
        if rs["accepted_at"]:
            _emit(
                category="CASE_RESPONSIBILITY",
                event_type="Review Accepted",
                title="Independent Review Accepted",
                description="Independent Reviewer accepted review assignment.",
                stage_name="Independent Review",
                actor_id=rs["reviewer_id"],
                target_actor_id=rs["reviewer_id"],
                reference_id=rs["review_ref"] or str(rs["id"]),
                blockchain_status="Blockchain Not Required",
                source_table="review_submissions",
                source_record_id=f"rsub-{rs['id']}-acc",
                occurred_at=rs["accepted_at"],
            )

    for rd in db.execute("SELECT * FROM review_decisions_log WHERE case_db_id = ? ORDER BY created_at ASC, id ASC", (case_db_id,)).fetchall():
        dec = rd["decision"] or "Reviewed"
        ev_t = "Review Approved" if "approv" in dec.lower() else ("Correction Requested" if "correct" in dec.lower() else "Review Rejected")
        _emit(
            category="CASE_RESPONSIBILITY",
            event_type=ev_t,
            title=f"{ev_t} ({rd['decision_ref']})",
            description=rd["remarks"] or f"Reviewer decision: {dec}",
            stage_name="Final Approval" if ev_t == "Review Approved" else "Independent Review",
            actor_id=rd["reviewer_id"],
            reference_id=rd["decision_ref"],
            blockchain_status="Blockchain Confirmed" if rd["tx_hash"] else "Database Recorded",
            network_name=rd["network"] or "",
            tx_hash=rd["tx_hash"] or "",
            block_number=rd["block_number"],
            signature_status="Verified" if rd["signature"] else "Not Required",
            source_table="review_decisions_log",
            source_record_id=str(rd["id"]),
            occurred_at=rd["signed_at"] or rd["created_at"],
        )

    # 10. investigation_reports
    for rep in db.execute("SELECT * FROM investigation_reports WHERE case_db_id = ? ORDER BY created_at ASC, id ASC", (case_db_id,)).fetchall():
        _emit(
            category="FORENSIC_ACTIVITY",
            event_type="Report Generated",
            title=f"{rep['report_type'] or 'Forensic'} Report Generated ({rep['report_id']})",
            description=rep["title"] or "Report generated.",
            stage_name="Investigation Submitted",
            actor_id=rep["author_id"],
            reference_id=rep["report_id"],
            blockchain_status="Database Recorded",
            source_table="investigation_reports",
            source_record_id=str(rep["id"]),
            occurred_at=rep["created_at"],
        )

    if commit:
        db.commit()
    return added


def reconstruct_all_historical_timelines() -> Dict[str, Any]:
    """Idempotently reconstruct timelines for all existing cases."""
    db = get_db()
    rows = db.execute("SELECT id, case_id FROM cases ORDER BY id ASC").fetchall()
    total_added = 0
    for r in rows:
        total_added += reconstruct_case_timeline(r["id"], commit=False)
    db.commit()
    return {"cases_processed": len(rows), "events_added": total_added}


def get_current_responsibility_panel(case_db_id: int) -> Dict[str, Any]:
    """Build Current Responsibility Panel + per-evidence custody summary for a case."""
    db = get_db()
    crow = db.execute("SELECT * FROM cases WHERE id = ?", (int(case_db_id),)).fetchone()
    if not crow:
        return {}

    status = crow["status"] or "Created"
    st_low = status.lower()
    active_exam = db.execute(
        "SELECT * FROM examination_requests WHERE case_db_id = ? ORDER BY id DESC LIMIT 1",
        (case_db_id,),
    ).fetchone()
    latest_resp = db.execute(
        "SELECT * FROM case_responsibility_history WHERE case_db_id = ? ORDER BY occurred_at DESC, id DESC LIMIT 1",
        (case_db_id,),
    ).fetchone()

    if "review" in st_low or "submitted" in st_low:
        resp_uid = crow["reviewer_id"] or crow["investigator_id"] or crow["created_by"]
        stage = "Independent Review"
        pending_action = "Independent evidence review & decision"
        next_stage = "Final Approval"
    elif "exam" in st_low or (active_exam and active_exam["status"] in ("Pending", "Accepted", "In Progress")):
        resp_uid = (active_exam["examiner_id"] if active_exam else None) or crow["examiner_id"] or crow["investigator_id"]
        stage = "Forensic Examination"
        pending_action = (
            "Accept examination request"
            if active_exam and active_exam["status"] == "Pending"
            else "Complete forensic hashing, blockchain anchoring & verification"
        )
        next_stage = "Evidence Verification"
    elif "closed" in st_low or "approved" in st_low:
        resp_uid = crow["closed_by"] or crow["created_by"]
        stage = "Final Approval"
        pending_action = "Case closed (read-only archive)"
        next_stage = "Completed"
    elif crow["investigator_id"]:
        resp_uid = crow["investigator_id"]
        stage = "Investigation Started" if crow["accepted_at"] else "Team Assigned"
        pending_action = "Continue investigation & examination" if crow["accepted_at"] else "Accept assigned case"
        next_stage = "Forensic Examination"
    else:
        resp_uid = crow["created_by"]
        stage = "Case Created"
        pending_action = "Assign Investigator, Examiner, and Reviewer"
        next_stage = "Team Assigned"

    current_officer = _user_summary(db, resp_uid)
    previous_officer = (
        _user_summary(db, latest_resp["previous_officer_id"])
        if latest_resp and latest_resp["previous_officer_id"]
        else None
    )
    forwarded_by = (
        _user_summary(db, latest_resp["forwarded_by_id"])
        if latest_resp and latest_resp["forwarded_by_id"]
        else None
    )
    stage_since = (latest_resp["occurred_at"] if latest_resp else None) or crow["accepted_at"] or crow["updated_at"] or crow["created_at"]

    # Per-evidence custody summary
    ev_rows = db.execute(
        "SELECT * FROM evidence_items WHERE case_db_id = ? ORDER BY id ASC",
        (case_db_id,),
    ).fetchall()
    evidence_summary: List[Dict[str, Any]] = []
    for ev in ev_rows:
        cust_id = ev["current_custodian_id"] or ev["registered_by"]
        custodian = _user_summary(db, cust_id) if cust_id else None
        pending_trf = db.execute(
            "SELECT transfer_ref, to_user_id FROM custody_transfers WHERE evidence_db_id = ? AND status = 'Pending' ORDER BY id DESC LIMIT 1",
            (ev["id"],),
        ).fetchone()
        custody_status = (
            f"Transfer Pending ({pending_trf['transfer_ref']})"
            if pending_trf
            else ("In Custody" if custodian else "Custodian Not Recorded")
        )
        evidence_summary.append(
            {
                "id": ev["id"],
                "evidence_id": ev["evidence_id"],
                "filename": ev["filename"],
                "evidence_format": ev["evidence_format"],
                "custodian": custodian,
                "custodian_label": custodian["full_name"] if custodian else "Custodian Not Recorded",
                "storage_location": ev["protected_storage_reference"] or ev["storage_mode"] or "Protected Forensic Vault",
                "custody_status": custody_status,
                "integrity_status": ev["integrity_status"] or "Pending",
                "blockchain_status": ev["blockchain_status"] or "Not Anchored",
                "tx_hash": ev["tx_hash"] or "",
            }
        )

    transfer_count = db.execute(
        "SELECT COUNT(*) AS c FROM custody_transfers WHERE case_db_id = ?",
        (case_db_id,),
    ).fetchone()["c"]

    return {
        "case_db_id": crow["id"],
        "case_id": crow["case_id"],
        "title": crow["title"],
        "status": status,
        "current_officer": current_officer,
        "previous_officer": previous_officer,
        "forwarded_by": forwarded_by,
        "assigned_at": format_karachi_time(crow["created_at"]),
        "accepted_at": format_karachi_time(crow["accepted_at"]) if crow["accepted_at"] else "Pending",
        "current_stage": stage,
        "pending_action": pending_action,
        "time_in_stage": _human_duration(stage_since),
        "deadline": crow["deadline"] or "Not Set",
        "next_expected_stage": next_stage,
        "evidence_summary": evidence_summary,
        "has_formal_custody_transfers": transfer_count > 0,
    }


def query_unified_timeline(user, filters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Query unified timeline across Case Responsibility, Evidence Custody, and Forensic Activities."""
    db = get_db()
    f = filters or {}
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    uid = int(user["id"])

    where = ["1=1"]
    params: List[Any] = []

    if role != "admin":
        where.append("(c.investigator_id = ? OR c.examiner_id = ? OR c.reviewer_id = ? OR c.created_by = ?)")
        params.extend([uid, uid, uid, uid])

    cat = (f.get("category") or "ALL").strip().upper()
    if cat in VALID_CATEGORIES:
        where.append("fae.category = ?")
        params.append(cat)

    if f.get("case_id"):
        where.append("(fae.case_id = ? OR CAST(fae.case_db_id AS TEXT) = ?)")
        params.extend([f["case_id"].strip(), f["case_id"].strip()])

    if f.get("evidence_id"):
        where.append("(fae.evidence_id = ? OR CAST(fae.evidence_db_id AS TEXT) = ?)")
        params.extend([f["evidence_id"].strip(), f["evidence_id"].strip()])

    if f.get("officer"):
        where.append("(fae.actor_name LIKE ? OR CAST(fae.actor_id AS TEXT) = ?)")
        params.extend([f"%{f['officer'].strip()}%", f["officer"].strip()])

    if f.get("role"):
        where.append("LOWER(fae.actor_role) LIKE ?")
        params.append(f"%{f['role'].strip().lower()}%")

    if f.get("status"):
        where.append("(fae.blockchain_status = ? OR fae.verification_status = ? OR fae.custody_status = ?)")
        params.extend([f["status"].strip(), f["status"].strip(), f["status"].strip()])

    if f.get("network"):
        where.append("LOWER(fae.network_name) LIKE ?")
        params.append(f"%{f['network'].strip().lower()}%")

    if f.get("date_from"):
        where.append("fae.occurred_at >= ?")
        params.append(f["date_from"].strip())

    if f.get("date_to"):
        where.append("fae.occurred_at <= ?")
        params.append(f["date_to"].strip() + "T23:59:59")

    if f.get("search"):
        q = f"%{f['search'].strip()}%"
        where.append("(fae.title LIKE ? OR fae.description LIKE ? OR fae.case_id LIKE ? OR fae.evidence_id LIKE ? OR fae.reference_id LIKE ? OR fae.actor_name LIKE ?)")
        params.extend([q, q, q, q, q, q])

    sort_dir = "ASC" if (f.get("sort") or "desc").lower() == "asc" else "DESC"
    sql = f"""
        SELECT fae.*, u.profile_picture_path AS actor_pic
        FROM forensic_activity_events fae
        JOIN cases c ON fae.case_db_id = c.id
        LEFT JOIN users u ON fae.actor_id = u.id
        WHERE {' AND '.join(where)}
        ORDER BY fae.occurred_at {sort_dir}, fae.id {sort_dir}
        LIMIT 400
    """
    rows = db.execute(sql, tuple(params)).fetchall()

    events: List[Dict[str, Any]] = []
    total_count = len(rows)
    for idx, r in enumerate(rows):
        d = dict(r)
        d["seq_number"] = (idx + 1) if sort_dir == "ASC" else (total_count - idx)
        d["pkt_time"] = format_karachi_time(d["occurred_at"])
        pic = d.get("actor_pic")
        d["actor_avatar_url"] = (
            (f"/static/{pic}" if not str(pic).startswith(("/", "http")) else str(pic)) if pic else ""
        )
        events.append(d)

    return {"events": events, "total": total_count, "sort": sort_dir.lower()}


def _pdf_page_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748B"))
    canvas.drawString(16 * mm, 10 * mm, "Blockchain-Verified Forensic Disk Image Registry • Confidential Audit Record")
    canvas.drawRightString(A4[0] - 16 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_case_activity_pdf(case_db_id: int, user) -> bytes:
    """Generate A4 Complete Case Activity Report PDF."""
    reconstruct_case_timeline(case_db_id, commit=True)
    panel = get_current_responsibility_panel(case_db_id)
    timeline = query_unified_timeline(user, {"case_id": str(case_db_id), "sort": "asc"})["events"]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=16 * mm, bottomMargin=18 * mm)
    styles = getSampleStyleSheet()
    title_st = ParagraphStyle("T", parent=styles["Heading1"], fontSize=15, textColor=colors.HexColor("#0F172A"))
    h2_st = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=11, textColor=colors.HexColor("#1E3A8A"), spaceBefore=8, spaceAfter=4)
    cell_st = ParagraphStyle("C", parent=styles["Normal"], fontSize=7.8, leading=10, wordWrap="CJK")

    story = [
        Paragraph(f"Complete Case Activity & Chain of Custody Report", title_st),
        Paragraph(f"<b>Case ID:</b> {panel.get('case_id', '')} &nbsp;|&nbsp; <b>Title:</b> {panel.get('title', '')} &nbsp;|&nbsp; <b>Status:</b> {panel.get('status', '')}", styles["Normal"]),
        Paragraph(f"<b>Current Responsible Officer:</b> {panel.get('current_officer', {}).get('full_name', '—')} ({panel.get('current_officer', {}).get('role', '')}) &nbsp;|&nbsp; <b>Stage:</b> {panel.get('current_stage', '')}", styles["Normal"]),
        Paragraph(f"<b>Generated:</b> {format_karachi_time(utc_now_iso())}", styles["Normal"]),
        Spacer(1, 6 * mm),
        Paragraph("Chronological Forensic & Responsibility Timeline", h2_st),
    ]

    data = [[Paragraph("<b>#</b>", cell_st), Paragraph("<b>Timestamp (PKT)</b>", cell_st), Paragraph("<b>Category & Event</b>", cell_st), Paragraph("<b>Actor & Role</b>", cell_st), Paragraph("<b>Details / Hashes / Tx</b>", cell_st)]]
    for ev in timeline:
        det = ev["description"] or ""
        if ev.get("sha256_hash"):
            det += f"<br/>SHA-256: {ev['sha256_hash']}"
        if ev.get("tx_hash"):
            det += f"<br/>Tx ({ev.get('network_name') or 'Chain'}): {ev['tx_hash']}"
        det += f"<br/>Status: {ev['blockchain_status']}"
        data.append([
            Paragraph(str(ev["seq_number"]), cell_st),
            Paragraph(ev["pkt_time"], cell_st),
            Paragraph(f"<b>{ev['event_type']}</b><br/>{ev['category']}", cell_st),
            Paragraph(f"{ev['actor_name']}<br/>({ev['actor_role']})", cell_st),
            Paragraph(det, cell_st),
        ])

    tbl = Table(data, colWidths=[10 * mm, 28 * mm, 36 * mm, 34 * mm, 72 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.append(tbl)
    doc.build(story, onFirstPage=_pdf_page_footer, onLaterPages=_pdf_page_footer)
    return buf.getvalue()


def generate_evidence_custody_pdf(evidence_db_id: int, user) -> bytes:
    """Generate A4 Individual Evidence Chain of Custody Report PDF."""
    db = get_db()
    ev = db.execute(
        "SELECT e.*, c.case_id AS case_code, c.title AS case_title FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE e.id = ?",
        (int(evidence_db_id),),
    ).fetchone()
    if not ev:
        raise ValueError("Evidence not found")

    reconstruct_case_timeline(ev["case_db_id"], commit=True)
    events = query_unified_timeline(user, {"evidence_id": str(ev["id"]), "sort": "asc"})["events"]
    cust = _user_summary(db, ev["current_custodian_id"] or ev["registered_by"])

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=16 * mm, bottomMargin=18 * mm)
    styles = getSampleStyleSheet()
    title_st = ParagraphStyle("T2", parent=styles["Heading1"], fontSize=15, textColor=colors.HexColor("#0F172A"))
    cell_st = ParagraphStyle("C2", parent=styles["Normal"], fontSize=7.8, leading=10, wordWrap="CJK")

    story = [
        Paragraph("Individual Evidence Chain of Custody Report", title_st),
        Paragraph(f"<b>Evidence ID:</b> {ev['evidence_id']} &nbsp;|&nbsp; <b>Case:</b> {ev['case_code']} ({ev['case_title']})", styles["Normal"]),
        Paragraph(f"<b>Filename:</b> {ev['filename']} ({ev['evidence_format']}, {ev['file_size_bytes'] or 0} bytes)", styles["Normal"]),
        Paragraph(f"<b>Current Custodian:</b> {cust['full_name']} ({cust['role']})", styles["Normal"]),
        Paragraph(f"<b>SHA-256:</b> <font size='7.5'>{ev['sha256_hash'] or 'Not Recorded'}</font>", cell_st),
        Paragraph(f"<b>SHA-512:</b> <font size='7.5'>{ev['sha512_hash'] or 'Not Recorded'}</font>", cell_st),
        Spacer(1, 5 * mm),
    ]

    data = [[Paragraph("<b>#</b>", cell_st), Paragraph("<b>Timestamp (PKT)</b>", cell_st), Paragraph("<b>Custody / Forensic Event</b>", cell_st), Paragraph("<b>Officer</b>", cell_st), Paragraph("<b>Proof & Remarks</b>", cell_st)]]
    for e in events:
        proof = f"{e['description']}<br/>Status: {e['blockchain_status']}"
        if e.get("tx_hash"):
            proof += f"<br/>Tx: {e['tx_hash']}"
        data.append([
            Paragraph(str(e["seq_number"]), cell_st),
            Paragraph(e["pkt_time"], cell_st),
            Paragraph(f"<b>{e['event_type']}</b>", cell_st),
            Paragraph(f"{e['actor_name']}<br/>({e['actor_role']})", cell_st),
            Paragraph(proof, cell_st),
        ])

    tbl = Table(data, colWidths=[10 * mm, 28 * mm, 36 * mm, 34 * mm, 72 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(tbl)
    doc.build(story, onFirstPage=_pdf_page_footer, onLaterPages=_pdf_page_footer)
    return buf.getvalue()
