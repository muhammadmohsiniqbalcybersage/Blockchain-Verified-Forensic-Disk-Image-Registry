"""Evidence & Case Metadata Correction Request and Non-Destructive Versioning Service."""

import json
import uuid
from typing import Dict, Any, Tuple

from flask import has_request_context, url_for

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import complete_pending_tasks_for_record, create_pending_task


EDITABLE_FIELDS: Dict[str, Tuple[str, ...]] = {
    "case": ("title", "description", "department"),
    "evidence": ("description", "manufacturer", "model", "serial_number"),
}

PROTECTED_FIELDS = (
    "sha256_hash",
    "sha512_hash",
    "evidence_id",
    "tx_hash",
    "blockchain_status",
    "registered_at",
    "filename",
)


class CorrectionError(Exception):
    """Domain error for correction workflow."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def submit_correction_request(
    requester_user,
    record_type: str,
    record_id: int,
    field_name: str,
    proposed_value: str,
    request_reason: str,
    session_token: str = None,
) -> Dict[str, Any]:
    """Submit a non-destructive metadata correction request."""
    if record_type not in EDITABLE_FIELDS:
        raise CorrectionError("Unsupported record type for correction.")
    if field_name in PROTECTED_FIELDS or field_name not in EDITABLE_FIELDS[record_type]:
        raise CorrectionError(f"Field '{field_name}' is forensically protected and cannot be edited.")

    proposed_clean = (proposed_value or "").strip()
    reason_clean = (request_reason or "").strip()
    if not proposed_clean:
        raise CorrectionError("Proposed value cannot be empty.")
    if not reason_clean:
        raise CorrectionError("A mandatory correction reason is required.")

    db = get_db()
    if record_type == "case":
        rec = db.execute("SELECT * FROM cases WHERE id = ?", (record_id,)).fetchone()
        if not rec:
            raise CorrectionError("Case record not found.", 404)
        record_ref = rec["case_id"]
    else:
        rec = db.execute("SELECT * FROM evidence_items WHERE id = ?", (record_id,)).fetchone()
        if not rec:
            raise CorrectionError("Evidence record not found.", 404)
        record_ref = rec["evidence_id"]

    original_value = "" if rec[field_name] is None else str(rec[field_name])
    if original_value == proposed_clean:
        raise CorrectionError("Proposed value matches the existing value.")

    public_id = f"COR-{uuid.uuid4().hex[:8].upper()}"
    now_iso = utc_now_iso()

    db.execute(
        """
        INSERT INTO correction_requests (
            public_id, record_type, record_id, record_ref, source_version,
            field_name, original_value, proposed_value, request_reason,
            requested_by, requested_at, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending')
        """,
        (
            public_id,
            record_type,
            record_id,
            record_ref,
            rec["version_number"],
            field_name,
            original_value,
            proposed_clean,
            reason_clean,
            requester_user["id"],
            now_iso,
        ),
    )

    review_url = url_for("dashboard.admin_corrections") if has_request_context() else "/admin/corrections"
    notify_active_admins(
        title="New Metadata Correction Request",
        description=f"{requester_user['full_name']} requested a correction to {record_ref} ({field_name}).",
        related_module="Correction Requests",
        related_record_ref=public_id,
        destination_url=review_url,
    )
    create_pending_task(
        task_type="PENDING_EVIDENCE_CORRECTION",
        assigned_role="admin",
        current_stage="Pending Review",
        required_action=f"Compare correction {public_id} on {record_ref} ({field_name})",
        action_url=review_url,
        related_record_ref=public_id,
        priority="High",
        case_id=record_ref,
        case_title=f"Correction: {field_name}",
    )
    record_audit_event(
        actor_user_id=requester_user["id"],
        actor_name=requester_user["full_name"],
        actor_role=requester_user["assigned_role"] or requester_user["requested_role"],
        event_category="Corrections",
        action="Correction requested",
        module="Correction Requests",
        record_ref=public_id,
        previous_value=original_value,
        new_value=proposed_clean,
        reason=reason_clean,
        result="Success",
        session_token=session_token,
    )
    db.commit()
    return {"public_id": public_id, "record_ref": record_ref}


def review_correction_request(
    admin_user,
    correction_db_id: int,
    decision: str,
    decision_reason: str,
    session_token: str = None,
) -> Dict[str, Any]:
    """Approve, reject, or return a correction request with version conflict protection."""
    if decision not in ("Approved", "Rejected", "Clarification"):
        raise CorrectionError("Invalid correction decision.")
    reason_clean = (decision_reason or "").strip()
    if decision in ("Rejected", "Clarification") and not reason_clean:
        raise CorrectionError("A reason is required when rejecting or returning a correction.")

    db = get_db()
    now_iso = utc_now_iso()

    try:
        db.execute("BEGIN IMMEDIATE")
        cor = db.execute("SELECT * FROM correction_requests WHERE id = ?", (correction_db_id,)).fetchone()
        if not cor:
            raise CorrectionError("Correction request not found.", 404)
        if cor["status"] != "Pending":
            raise CorrectionError("This correction request has already been decided.", 409)
        if decision == "Approved" and int(cor["requested_by"]) == int(admin_user["id"]):
            raise CorrectionError("Administrators cannot approve their own correction requests.", 403)

        table = "cases" if cor["record_type"] == "case" else "evidence_items"
        rec = db.execute(f"SELECT * FROM {table} WHERE id = ?", (cor["record_id"],)).fetchone()
        if not rec:
            raise CorrectionError("Target record no longer exists.", 404)
        if int(rec["version_number"]) != int(cor["source_version"]):
            raise CorrectionError(
                f"Version conflict: record is at v{rec['version_number']}, but request was created against v{cor['source_version']}.",
                409,
            )

        if decision == "Approved":
            prev_ver = db.execute(
                "SELECT id FROM record_versions WHERE record_type = ? AND record_id = ? ORDER BY version_number DESC LIMIT 1",
                (cor["record_type"], cor["record_id"]),
            ).fetchone()
            new_version = int(rec["version_number"]) + 1
            snapshot = {k: rec[k] for k in rec.keys()}
            snapshot[cor["field_name"]] = cor["proposed_value"]
            snapshot["version_number"] = new_version

            requires_reanchor = 1 if (cor["record_type"] == "evidence" and rec["blockchain_status"] == "Anchored") else 0

            db.execute(
                f"UPDATE {table} SET {cor['field_name']} = ?, version_number = ? WHERE id = ?",
                (cor["proposed_value"], new_version, cor["record_id"]),
            )
            db.execute(
                """
                INSERT INTO record_versions (
                    record_type, record_id, version_number, previous_version_id,
                    metadata_snapshot, correction_request_id, requires_reanchor,
                    created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cor["record_type"],
                    cor["record_id"],
                    new_version,
                    prev_ver["id"] if prev_ver else None,
                    json.dumps(snapshot),
                    cor["id"],
                    requires_reanchor,
                    admin_user["id"],
                    now_iso,
                ),
            )

        db.execute(
            """
            UPDATE correction_requests
            SET status = ?, reviewed_by = ?, reviewed_at = ?, decision_reason = ?
            WHERE id = ? AND status = 'Pending'
            """,
            (decision, admin_user["id"], now_iso, reason_clean or "Approved by Administrator", cor["id"]),
        )
        complete_pending_tasks_for_record("PENDING_EVIDENCE_CORRECTION", cor["public_id"])

        create_notification(
            recipient_user_id=cor["requested_by"],
            title=f"Correction {decision}: {cor['public_id']}",
            description=f"Your correction request for {cor['record_ref']} ({cor['field_name']}) was marked {decision}.",
            related_module="Correction Requests",
            related_record_ref=cor["public_id"],
        )
        record_audit_event(
            actor_user_id=admin_user["id"],
            actor_name=admin_user["full_name"],
            actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
            event_category="Corrections",
            action=f"Correction {decision.lower()}",
            module="Correction Requests",
            record_ref=cor["public_id"],
            previous_value=cor["original_value"],
            new_value=cor["proposed_value"],
            reason=reason_clean or "Approved",
            result="Success",
            session_token=session_token,
        )
        db.commit()
    except CorrectionError:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        raise CorrectionError(f"Failed to process correction: {exc}", 500)

    return {"public_id": cor["public_id"], "status": decision}
