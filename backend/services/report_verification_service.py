"""PDF Report Integrity, Blockchain Commitment, Revocation & QR Verification Service."""

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional

from backend.models.database import get_db, utc_now_iso
from backend.services.report_blockchain_service import query_document_proof_on_chain


def verify_document_by_token(
    lookup_token: str,
    supplied_pdf_bytes: Optional[bytes] = None,
    supplied_sha256: Optional[str] = None,
    verifier_user_id: Optional[int] = None,
    verifier_ip: str = "",
    channel: str = "web_portal",
) -> Dict[str, Any]:
    """Verify a report/certificate by public_token, verification_ref, or report_id without exposing confidential PII."""
    token_c = (lookup_token or "").strip()
    db = get_db()
    now_iso = utc_now_iso()

    row = db.execute(
        """
        SELECT rv.*, ir.report_id, ir.title, ir.report_type, c.case_id,
               u.full_name AS author_name, cr.reason AS cert_revoke_reason, cr.revoked_at AS cert_revoked_at
        FROM report_versions rv
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        JOIN cases c ON ir.case_db_id = c.id
        JOIN users u ON rv.created_by = u.id
        LEFT JOIN certificate_revocations cr ON cr.report_version_id = rv.id
        WHERE rv.public_token = ? OR rv.verification_ref = ?
        LIMIT 1
        """,
        (token_c, token_c),
    ).fetchone()

    if not row and token_c.upper().startswith("RPT-"):
        row = db.execute(
            """
            SELECT rv.*, ir.report_id, ir.title, ir.report_type, c.case_id,
                   u.full_name AS author_name, cr.reason AS cert_revoke_reason, cr.revoked_at AS cert_revoked_at
            FROM report_versions rv
            JOIN investigation_reports ir ON rv.report_db_id = ir.id
            JOIN cases c ON ir.case_db_id = c.id
            JOIN users u ON rv.created_by = u.id
            LEFT JOIN certificate_revocations cr ON cr.report_version_id = rv.id
            WHERE ir.report_id = ?
            ORDER BY rv.id DESC LIMIT 1
            """,
            (token_c.upper(),),
        ).fetchone()

    if not row:
        db.execute(
            """
            INSERT INTO document_verification_history (
                report_version_id, lookup_ref, verification_channel, supplied_sha256,
                match_status, blockchain_verified, is_revoked, verifier_user_id, verifier_ip, details_json, verified_at
            ) VALUES (NULL, ?, ?, ?, 'NOT_FOUND', 0, 0, ?, ?, '{}', ?)
            """,
            (token_c, channel, supplied_sha256, verifier_user_id, verifier_ip, now_iso),
        )
        db.commit()
        return {"found": False, "verification_ref": token_c, "lookup_token": token_c, "overall_status": "NOT_FOUND"}

    artifact_path = Path(row["file_path"])
    stored_verified = False
    if artifact_path.exists():
        stored_hash = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        stored_verified = stored_hash == row["sha256_digest"]

    supplied_hash = (supplied_sha256 or "").strip().lower() or None
    if supplied_pdf_bytes is not None:
        supplied_hash = hashlib.sha256(supplied_pdf_bytes).hexdigest()

    supplied_verified = None
    if supplied_hash is not None:
        supplied_verified = supplied_hash == row["sha256_digest"].lower()

    # Check live smart contract if anchored
    chain_live = {"reachable": False, "exists": False}
    blockchain_verified = False
    if row["document_commitment"] and row["blockchain_status"] == "Confirmed":
        chain_live = query_document_proof_on_chain(row["document_commitment"], row["network"] or "ganache")
        if chain_live.get("reachable") and chain_live.get("exists"):
            raw_on_chain = (chain_live.get("pdf_sha256_on_chain") or "").lower()
            on_chain_pdf = raw_on_chain[2:] if raw_on_chain.startswith("0x") else raw_on_chain
            blockchain_verified = on_chain_pdf == row["sha256_digest"].lower()

    is_revoked = row["status"] == "Revoked" or bool(chain_live.get("revoked"))
    is_superseded = row["status"] == "Superseded" or bool(row["superseded_by_version_id"])

    if supplied_verified is False or not stored_verified:
        overall_status = "TAMPERED_OR_MODIFIED"
    elif is_revoked:
        overall_status = "REVOKED"
    elif is_superseded:
        overall_status = "SUPERSEDED"
    elif row["blockchain_status"] == "Confirmed" and not blockchain_verified and chain_live.get("reachable"):
        overall_status = "BLOCKCHAIN_MISMATCH"
    elif row["blockchain_status"] != "Confirmed":
        overall_status = "LOCAL_VERIFIED_PENDING_CHAIN"
    else:
        overall_status = "AUTHENTIC"

    # Fetch signature summary (public wallet address & timestamp only)
    sigs = db.execute(
        "SELECT signer_role, wallet_address, verified, signed_at FROM report_signatures WHERE report_version_id = ? ORDER BY id ASC",
        (row["id"],),
    ).fetchall()

    db.execute(
        """
        INSERT INTO document_verification_history (
            report_version_id, lookup_ref, verification_channel, supplied_sha256,
            match_status, blockchain_verified, is_revoked, verifier_user_id, verifier_ip, details_json, verified_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            row["id"],
            token_c,
            channel,
            supplied_hash,
            overall_status,
            1 if blockchain_verified else 0,
            1 if is_revoked else 0,
            verifier_user_id,
            verifier_ip,
            json.dumps({"stored_verified": stored_verified, "supplied_verified": supplied_verified, "is_superseded": is_superseded}),
            now_iso,
        ),
    )
    db.commit()

    return {
        "found": True,
        "version_db_id": row["id"],
        "report_id": row["report_id"],
        "version_label": row["version_label"],
        "title": row["title"],
        "report_type": row["report_type"],
        "case_id": row["case_id"],
        "author_name": row["author_name"],
        "status": row["status"],
        "is_certificate": bool(row["is_certificate"]),
        "is_revoked": is_revoked,
        "revocation_reason": row["revocation_reason"] or row["cert_revoke_reason"],
        "revoked_at": row["revoked_at"] or row["cert_revoked_at"],
        "is_superseded": is_superseded,
        "superseded_by_version_id": row["superseded_by_version_id"],
        "created_at": row["created_at"],
        "verification_ref": row["verification_ref"],
        "public_token": row["public_token"],
        "recorded_sha256": row["sha256_digest"],
        "document_commitment": row["document_commitment"],
        "blockchain_status": row["blockchain_status"],
        "blockchain_verified": blockchain_verified,
        "network": row["network"],
        "tx_hash": row["tx_hash"],
        "block_number": row["block_number"],
        "contract_address": row["contract_address"],
        "chain_live": chain_live,
        "stored_artifact_verified": stored_verified,
        "supplied_pdf_verified": supplied_verified,
        "supplied_sha256": supplied_hash,
        "signatures": [dict(s) for s in sigs],
        "overall_status": overall_status,
        "verified_at": now_iso,
    }


def verify_report_by_ref(verification_ref: str, supplied_pdf_bytes: Optional[bytes] = None) -> Dict[str, Any]:
    """Backward-compatible wrapper for legacy /verify/report/<ref>."""
    return verify_document_by_token(
        lookup_token=verification_ref,
        supplied_pdf_bytes=supplied_pdf_bytes,
        channel="legacy_ref_route",
    )


def track_case_public(case_id_str: str) -> Dict[str, Any]:
    """Return privacy-safe public case progress and issued report verification refs (no PII or filenames)."""
    cid_str = (case_id_str or "").strip().upper()
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE UPPER(case_id) = ?", (cid_str,)).fetchone()
    if not case_row:
        return {"found": False, "mode": "case_tracking", "lookup_token": cid_str}

    from backend.services.case_workflow_service import compute_progress_tracker
    hist = db.execute("SELECT * FROM case_history WHERE case_db_id = ? ORDER BY id DESC", (case_row["id"],)).fetchall()
    tracker = compute_progress_tracker(case_row, hist)

    ev_cnt = db.execute("SELECT COUNT(*) AS c FROM evidence_items WHERE case_db_id = ?", (case_row["id"],)).fetchone()["c"] or 0
    ver_cnt = db.execute("SELECT COUNT(*) AS c FROM evidence_items WHERE case_db_id = ? AND integrity_status = 'Verified'", (case_row["id"],)).fetchone()["c"] or 0
    bc_cnt = db.execute("SELECT COUNT(DISTINCT evidence_db_id) AS c FROM blockchain_proofs WHERE case_db_id = ? AND verification_status = 'Confirmed'", (case_row["id"],)).fetchone()["c"] or 0

    reps = db.execute(
        """
        SELECT ir.report_id, ir.report_type, ir.status, rv.version_label, rv.verification_ref,
               rv.blockchain_status, rv.created_at
        FROM investigation_reports ir
        LEFT JOIN report_versions rv ON rv.report_db_id = ir.id
            AND rv.id = (SELECT MAX(rv2.id) FROM report_versions rv2 WHERE rv2.report_db_id = ir.id)
        WHERE ir.case_db_id = ?
        ORDER BY ir.id DESC
        """,
        (case_row["id"],),
    ).fetchall()

    return {
        "found": True,
        "mode": "case_tracking",
        "case_id": case_row["case_id"],
        "status": case_row["status"],
        "priority": case_row["priority"],
        "category": case_row["category"],
        "created_at": case_row["created_at"],
        "evidence_count": ev_cnt,
        "verified_count": ver_cnt,
        "blockchain_confirmed_count": bc_cnt,
        "progress": [{"step": s["step"], "label": s["label"], "state": s["state"]} for s in tracker],
        "issued_reports": [
            {
                "report_id": r["report_id"],
                "report_type": r["report_type"],
                "version_label": r["version_label"] or "1.0",
                "verification_ref": r["verification_ref"] or "",
                "status": r["status"],
                "blockchain_status": r["blockchain_status"] or "Local",
                "created_at": r["created_at"],
            }
            for r in reps
        ],
    }
