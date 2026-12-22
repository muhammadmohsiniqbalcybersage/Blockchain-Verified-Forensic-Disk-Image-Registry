"""Controlled Wallet Replacement Request & Approval Workflow."""

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Any

from eth_account import Account
from eth_account.messages import encode_defunct
from flask import current_app, has_request_context, url_for

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import complete_pending_tasks_for_record, create_pending_task
from backend.services.wallet_service import (
    WalletVerificationError,
    build_eip4361_message,
    ensure_wallet_not_registered,
    log_wallet_audit,
    normalize_wallet,
)


def create_wallet_replacement_challenge(user, new_wallet_address: str, tab_binding_id: str, chain_id: int = 1) -> Dict[str, Any]:
    normalized, checksummed = normalize_wallet(new_wallet_address)
    ensure_wallet_not_registered(normalized)

    db = get_db()
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=int(current_app.config.get("CHALLENGE_EXPIRY_MINUTES", 5)))
    issued_at = now_dt.isoformat()
    expires_at = exp_dt.isoformat()
    nonce = secrets.token_hex(16)
    challenge_ref = f"WCHG-{uuid.uuid4().hex[:10].upper()}"

    msg = build_eip4361_message(
        checksum_address=checksummed,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        request_id=f"{user['user_reference']}-REPLACE",
        chain_id=int(chain_id),
        purpose="registration",
    )

    db.execute("UPDATE wallet_challenges SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL", (issued_at, user["id"]))
    db.execute(
        """
        INSERT INTO wallet_challenges (
            user_id, tab_binding_id, wallet_address, challenge_reference,
            nonce, expected_message, chain_id, issued_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user["id"], tab_binding_id, normalized, challenge_ref, nonce, msg, int(chain_id), issued_at, expires_at),
    )
    db.commit()
    return {"challenge_reference": challenge_ref, "message": msg, "wallet_address": checksummed, "expires_at": expires_at}


def submit_wallet_change_request(
    user,
    challenge_reference: str,
    new_wallet_address: str,
    signature: str,
    reason: str,
    recovery_notes: str = "",
    tab_binding_id: str = "",
    session_token: str = None,
) -> Dict[str, Any]:
    reason_c = (reason or "").strip()
    if not reason_c:
        raise WalletVerificationError("MISSING_REASON", "A reason for wallet replacement is required.")

    normalized, checksummed = normalize_wallet(new_wallet_address)
    ensure_wallet_not_registered(normalized)

    db = get_db()
    challenge = db.execute(
        "SELECT * FROM wallet_challenges WHERE challenge_reference = ? AND user_id = ?",
        (challenge_reference, user["id"]),
    ).fetchone()
    if not challenge or challenge["consumed_at"] is not None:
        raise WalletVerificationError("INVALID_CHALLENGE", "Wallet replacement challenge is invalid or already used.")
    if datetime.fromisoformat(challenge["expires_at"]) < datetime.now(timezone.utc):
        raise WalletVerificationError("CHALLENGE_EXPIRED", "Wallet replacement challenge has expired.", 410)
    if challenge["wallet_address"] != normalized:
        raise WalletVerificationError("WALLET_CHANGED", "Connected wallet changed during verification.")

    try:
        recovered = Account.recover_message(encode_defunct(text=challenge["expected_message"]), signature=signature)
    except Exception:
        raise WalletVerificationError("SIGNATURE_VERIFICATION_FAILED", "Signature verification failed.")
    if recovered.lower() != normalized:
        raise WalletVerificationError("SIGNER_MISMATCH", "Signature does not match the proposed wallet address.")

    now_iso = utc_now_iso()
    db.execute("UPDATE wallet_challenges SET consumed_at = ? WHERE id = ?", (now_iso, challenge["id"]))

    current_wallet = db.execute(
        "SELECT display_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (user["id"],),
    ).fetchone()
    existing_addr = current_wallet["display_wallet_address"] if current_wallet else None
    req_ref = f"WCR-{uuid.uuid4().hex[:8].upper()}"

    db.execute(
        """
        INSERT INTO wallet_change_requests (
            request_ref, user_id, existing_wallet_address, proposed_wallet_address,
            normalized_proposed_wallet, signature_verified_at, reason, recovery_notes,
            status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?)
        """,
        (req_ref, user["id"], existing_addr, checksummed, normalized, now_iso, reason_c, (recovery_notes or "").strip(), now_iso),
    )

    dest = url_for("dashboard.admin_users_tab", tab_name="wallets") if has_request_context() else "/admin/users?tab_name=wallets"
    notify_active_admins(
        title="Wallet Change Request",
        description=f"{user['full_name']} requested wallet replacement to {checksummed}.",
        related_module="Wallet Management",
        related_record_ref=req_ref,
        destination_url=dest,
    )
    create_pending_task(
        task_type="WALLET_CHANGE_REQUEST",
        assigned_role="admin",
        current_stage="Pending Review",
        required_action=f"Review wallet change {req_ref} for {user['full_name']}",
        action_url=dest,
        related_record_ref=req_ref,
        priority="Medium",
    )
    record_audit_event(
        actor_user_id=user["id"],
        actor_name=user["full_name"],
        actor_role=user["assigned_role"] or user["requested_role"],
        event_category="Wallet",
        action="Wallet change requested",
        module="Wallet Management",
        record_ref=req_ref,
        previous_value=existing_addr,
        new_value=checksummed,
        reason=reason_c,
        result="Success",
        session_token=session_token,
    )
    db.commit()
    return {"request_ref": req_ref, "proposed_wallet": checksummed}


def review_wallet_change_request(
    admin_user,
    request_db_id: int,
    decision: str,
    decision_reason: str,
    session_token: str = None,
) -> Dict[str, Any]:
    if decision not in ("Approved", "Rejected"):
        raise WalletVerificationError("INVALID_DECISION", "Decision must be Approved or Rejected.")
    reason_c = (decision_reason or "").strip()
    if decision == "Rejected" and not reason_c:
        raise WalletVerificationError("MISSING_REASON", "A reason is required when rejecting a wallet change.")

    db = get_db()
    now_iso = utc_now_iso()
    try:
        db.execute("BEGIN IMMEDIATE")
        req = db.execute("SELECT * FROM wallet_change_requests WHERE id = ?", (request_db_id,)).fetchone()
        if not req or req["status"] != "Pending":
            raise WalletVerificationError("INVALID_REQUEST", "Wallet change request not found or already decided.", 409)

        target_user = db.execute("SELECT * FROM users WHERE id = ?", (req["user_id"],)).fetchone()
        if decision == "Approved":
            ensure_wallet_not_registered(req["normalized_proposed_wallet"])
            db.execute("UPDATE user_wallets SET wallet_status = 'Revoked' WHERE user_id = ? AND wallet_status = 'Active'", (req["user_id"],))
            db.execute(
                """
                INSERT INTO user_wallets (
                    user_id, normalized_wallet_address, display_wallet_address,
                    wallet_provider, verification_method, verified_at, created_at, wallet_status
                ) VALUES (?, ?, ?, 'MetaMask', 'EIP-4361', ?, ?, 'Active')
                """,
                (req["user_id"], req["normalized_proposed_wallet"], req["proposed_wallet_address"], req["signature_verified_at"], now_iso),
            )
            db.execute("UPDATE tab_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (now_iso, req["user_id"]))
            log_wallet_audit(target_user["user_reference"], "WALLET_REPLACED", req["proposed_wallet_address"], "APPROVED", reason_c or "Approved")

        db.execute(
            "UPDATE wallet_change_requests SET status = ?, reviewed_by = ?, reviewed_at = ?, decision_reason = ? WHERE id = ?",
            (decision, admin_user["id"], now_iso, reason_c or "Approved", req["id"]),
        )
        complete_pending_tasks_for_record("WALLET_CHANGE_REQUEST", req["request_ref"])

        create_notification(
            recipient_user_id=req["user_id"],
            title=f"Wallet Change {decision}",
            description=f"Your wallet change request {req['request_ref']} was {decision.lower()}.",
            related_module="Wallet Management",
            related_record_ref=req["request_ref"],
        )
        record_audit_event(
            actor_user_id=admin_user["id"],
            actor_name=admin_user["full_name"],
            actor_role=admin_user["assigned_role"] or admin_user["requested_role"],
            event_category="Wallet",
            action=f"Wallet change {decision.lower()}",
            module="Wallet Management",
            record_ref=req["request_ref"],
            previous_value=req["existing_wallet_address"],
            new_value=req["proposed_wallet_address"],
            reason=reason_c or "Approved",
            result="Success",
            session_token=session_token,
        )
        db.commit()
    except WalletVerificationError:
        db.rollback()
        raise
    return {"request_ref": req["request_ref"], "status": decision}
