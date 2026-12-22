"""Phase 17: MetaMask EIP-712 Digital Signatures & Secure Dual-Signed Evidence Handover."""

import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.custody_service import (
    _append_custody_event,
    _get_custody_web3_and_contract,
    run_pre_transfer_integrity_check,
    sync_custody_outbox,
)
from backend.services.notification_service import create_notification
from backend.services.wallet_service import normalize_wallet

ROOT_DIR = Path(__file__).resolve().parents[2]
CUSTODY_GANACHE_DEPLOY = ROOT_DIR / "blockchain" / "deployments" / "custody_ganache.json"
EIP712_DOMAIN_NAME = "Forensic Evidence Registry"
EIP712_DOMAIN_VERSION = "1"
CHALLENGE_TTL_MINUTES = 5
HANDOVER_TTL_HOURS = 24


class HandoverSignatureError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "HANDOVER_ERROR"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _audit_ho(user, action: str, ref: str, reason: str, result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        user["id"],
        user["full_name"],
        resolve_role_id(user["assigned_role"] or user["requested_role"]),
        "Digital Handovers",
        action,
        "HandoverSignatures",
        ref,
        new_value=reason,
        result=result,
        session_token=session_token,
    )


def _get_active_user_wallet(db, user_id: int) -> Optional[str]:
    row = db.execute(
        "SELECT display_wallet_address, normalized_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (user_id,),
    ).fetchone()
    return Web3.to_checksum_address(row["display_wallet_address"]) if row else None


def _resolve_custody_domain(network: str = "ganache") -> Dict[str, Any]:
    net = (network or "ganache").strip().lower()
    if net == "mainnet":
        raise HandoverSignatureError("Ethereum Mainnet is disabled.", 403, "MAINNET_BLOCKED")
    if net == "sepolia":
        addr = os.environ.get("SEPOLIA_CUSTODY_CONTRACT_ADDRESS", "").strip()
        cid = int(os.environ.get("SEPOLIA_CHAIN_ID") or 11155111)
        if not addr:
            raise HandoverSignatureError("Sepolia custody contract is not configured.", 503, "CONTRACT_UNAVAILABLE")
    else:
        dep = json.loads(CUSTODY_GANACHE_DEPLOY.read_text(encoding="utf-8")) if CUSTODY_GANACHE_DEPLOY.exists() else {}
        addr = os.environ.get("BLOCKCHAIN_CUSTODY_CONTRACT_ADDRESS") or dep.get("contractAddress") or ""
        cid = int(os.environ.get("BLOCKCHAIN_CHAIN_ID") or dep.get("chainId") or 1337)
        if not addr:
            raise HandoverSignatureError("Ganache CustodyRegistry contract is not deployed.", 503, "CONTRACT_UNAVAILABLE")
    return {
        "name": EIP712_DOMAIN_NAME,
        "version": EIP712_DOMAIN_VERSION,
        "chainId": cid,
        "verifyingContract": Web3.to_checksum_address(addr),
    }


def _compute_terms_commitment(
    handover_ref: str,
    case_id: str,
    evidence_id: str,
    sha256_hash: str,
    sender_wallet: str,
    receiver_wallet: str,
    purpose: str,
    transfer_type: str,
    condition_at_send: str,
    destination_location: str,
    custody_version: int,
    terms_version: int,
) -> str:
    payload = (
        f"FR_HANDOVER_TERMS_V1|{handover_ref}|{case_id}|{evidence_id}|{(sha256_hash or '').lower()}|"
        f"{sender_wallet.lower()}|{receiver_wallet.lower()}|{purpose}|{transfer_type}|"
        f"{condition_at_send}|{destination_location}|{custody_version}|{terms_version}"
    )
    return "0x" + Web3.keccak(text=payload).hex()


def _eip712_digest(typed_data: Dict[str, Any]) -> str:
    signable = encode_typed_data(full_message=typed_data)
    return "0x" + Web3.keccak(b"\x19\x01" + signable.header + signable.body).hex()


def create_handover_request(
    sender_user,
    evidence_db_id: int,
    receiver_user_id: int,
    purpose: str,
    transfer_type: str = "Digital Evidence Handover",
    condition_at_send: str = "Intact",
    source_location: str = "",
    destination_location: str = "",
    expected_return_date: str = "",
    remarks: str = "",
    network: str = "ganache",
    require_integrity_check: bool = True,
    session_token: str = None,
) -> Dict[str, Any]:
    role = resolve_role_id(sender_user["assigned_role"] or sender_user["requested_role"])
    if role == "reviewer":
        raise HandoverSignatureError("Independent Reviewers cannot initiate custody handovers.", 403, "UNAUTHORIZED_ROLE")

    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise HandoverSignatureError("Evidence record not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    if not case_row:
        raise HandoverSignatureError("Associated case not found.", 404)

    holder = ev["current_custodian_id"] or ev["registered_by"]
    if int(holder) != int(sender_user["id"]):
        raise HandoverSignatureError("Only the current custodian can initiate a digital handover.", 403, "NOT_CUSTODIAN")
    if int(receiver_user_id) == int(sender_user["id"]):
        raise HandoverSignatureError("Sender and receiver cannot be the same user.", 400)

    receiver = db.execute("SELECT * FROM users WHERE id = ? AND account_status = 'Active'", (receiver_user_id,)).fetchone()
    if not receiver:
        raise HandoverSignatureError("Target receiver is not an active user.", 400)
    if resolve_role_id(receiver["assigned_role"] or receiver["requested_role"]) == "reviewer":
        raise HandoverSignatureError("Independent Reviewers cannot receive custody ownership.", 403)
    if int(receiver_user_id) not in (case_row["investigator_id"], case_row["examiner_id"]):
        raise HandoverSignatureError("Receiver must be assigned to this case.", 403)

    sender_wallet = _get_active_user_wallet(db, sender_user["id"])
    receiver_wallet = _get_active_user_wallet(db, receiver_user_id)
    if not sender_wallet:
        raise HandoverSignatureError("Your account does not have an active verified MetaMask wallet.", 400, "NO_SENDER_WALLET")
    if not receiver_wallet:
        raise HandoverSignatureError("Receiver does not have an active verified MetaMask wallet.", 400, "NO_RECEIVER_WALLET")
    if sender_wallet.lower() == receiver_wallet.lower():
        raise HandoverSignatureError("Sender and receiver cannot share the same signing wallet.", 400, "SAME_WALLET")

    active_ho = db.execute(
        "SELECT id FROM handover_requests WHERE evidence_db_id = ? AND status IN ('Awaiting Sender Signature', 'Awaiting Receiver', 'Receiver Reviewing')",
        (evidence_db_id,),
    ).fetchone()
    if active_ho:
        raise HandoverSignatureError("An active dual-signed handover is already in progress for this evidence.", 409)

    vref = ""
    vstatus = "Verified" if ev["integrity_status"] == "Verified" else "Pending"
    if require_integrity_check:
        pre = run_pre_transfer_integrity_check(sender_user, evidence_db_id, network=network)
        vref = pre.get("verification_ref", "")
        vstatus = pre["status"]
        if vstatus in ("Hash Mismatch", "Blockchain Proof Mismatch"):
            raise HandoverSignatureError(f"Handover blocked due to integrity check: {vstatus} ({vref}).", 409, "INTEGRITY_MISMATCH")

    domain = _resolve_custody_domain(network)
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()
    exp_iso = (now_dt + timedelta(hours=HANDOVER_TTL_HOURS)).isoformat()
    ho_ref = f"HOV-{uuid.uuid4().hex[:8].upper()}"
    custody_ver = (db.execute("SELECT COUNT(*) AS c FROM custody_events WHERE evidence_db_id = ?", (evidence_db_id,)).fetchone()["c"] or 0) + 1
    terms_comm = _compute_terms_commitment(
        ho_ref, case_row["case_id"], ev["evidence_id"], ev["sha256_hash"] or "",
        sender_wallet, receiver_wallet, purpose.strip(), transfer_type,
        condition_at_send.strip(), destination_location.strip(), custody_ver, 1,
    )

    ho_id = db.execute(
        """
        INSERT INTO handover_requests (
            handover_ref, case_db_id, evidence_db_id, sender_user_id, receiver_user_id,
            sender_wallet, receiver_wallet, purpose, transfer_type, condition_at_send,
            source_location, destination_location, expected_return_date, remarks,
            terms_commitment, terms_version, integrity_verification_ref, integrity_status,
            custody_version, status, network_key, chain_id, contract_address,
            expires_at, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            ho_ref, case_row["id"], evidence_db_id, sender_user["id"], receiver_user_id,
            sender_wallet, receiver_wallet, purpose.strip(), transfer_type, condition_at_send.strip(),
            source_location.strip(), destination_location.strip(), expected_return_date.strip(), remarks.strip(),
            terms_comm, 1, vref, vstatus, custody_ver, "Awaiting Sender Signature",
            network, domain["chainId"], domain["verifyingContract"], exp_iso, now_iso, now_iso,
        ),
    ).lastrowid
    db.commit()
    _audit_ho(sender_user, "HANDOVER_CREATED", ho_ref, f"{ev['evidence_id']} -> {receiver['full_name']}", "Success", session_token)
    return {"id": ho_id, "handover_ref": ho_ref, "terms_commitment": terms_comm, "integrity_status": vstatus}


def update_handover_terms(sender_user, handover_id: int, destination_location: str = "", condition_at_send: str = "", remarks: str = "") -> Dict[str, Any]:
    """Modify material handover terms; automatically invalidates all pending signing challenges & sender auth."""
    db = get_db()
    ho = db.execute("SELECT * FROM handover_requests WHERE id = ?", (handover_id,)).fetchone()
    if not ho:
        raise HandoverSignatureError("Handover not found.", 404)
    if int(ho["sender_user_id"]) != int(sender_user["id"]):
        raise HandoverSignatureError("Only sender can modify handover terms.", 403)
    if ho["status"] in ("Completed", "Rejected", "Cancelled", "Expired"):
        raise HandoverSignatureError("Cannot modify a finalized handover.", 409)

    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (ho["evidence_db_id"],)).fetchone()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ho["case_db_id"],)).fetchone()
    new_ver = ho["terms_version"] + 1
    dest = destination_location or ho["destination_location"]
    cond = condition_at_send or ho["condition_at_send"]
    rem = remarks if remarks != "" else ho["remarks"]
    new_comm = _compute_terms_commitment(
        ho["handover_ref"], case_row["case_id"], ev["evidence_id"], ev["sha256_hash"] or "",
        ho["sender_wallet"], ho["receiver_wallet"], ho["purpose"], ho["transfer_type"],
        cond, dest, ho["custody_version"], new_ver,
    )
    now = utc_now_iso()
    db.execute(
        """UPDATE handover_requests SET
               destination_location = ?, condition_at_send = ?, remarks = ?,
               terms_version = ?, terms_commitment = ?, status = 'Awaiting Sender Signature',
               sender_sig_status = 'Pending', receiver_sig_status = 'Pending', updated_at = ?
           WHERE id = ?""",
        (dest, cond, rem, new_ver, new_comm, now, handover_id),
    )
    db.execute("UPDATE signing_challenges SET invalidated_at = ? WHERE handover_id = ? AND consumed_at IS NULL", (now, handover_id))
    db.commit()
    return {"handover_ref": ho["handover_ref"], "terms_version": new_ver, "terms_commitment": new_comm}


def create_signing_challenge(user, handover_id: int, action_type: str, connected_wallet: str = "") -> Dict[str, Any]:
    """Generate a single-use 5-minute EIP-712 signing challenge for Sender (HandoverRelease) or Receiver (HandoverReceipt)."""
    db = get_db()
    ho = db.execute("SELECT * FROM handover_requests WHERE id = ?", (handover_id,)).fetchone()
    if not ho:
        raise HandoverSignatureError("Handover not found.", 404)
    if ho["status"] in ("Completed", "Rejected", "Cancelled", "Expired"):
        raise HandoverSignatureError(f"Handover is already {ho['status']}.", 409)
    if datetime.fromisoformat(ho["expires_at"]) < datetime.now(timezone.utc):
        db.execute("UPDATE handover_requests SET status = 'Expired', updated_at = ? WHERE id = ?", (utc_now_iso(), handover_id))
        db.commit()
        raise HandoverSignatureError("Handover request has expired.", 410, "HANDOVER_EXPIRED")

    if action_type == "SENDER_RELEASE":
        if int(ho["sender_user_id"]) != int(user["id"]):
            raise HandoverSignatureError("Only the authorized sender can request a release challenge.", 403)
        expected_wallet = _get_active_user_wallet(db, user["id"])
        if not expected_wallet or expected_wallet.lower() != ho["sender_wallet"].lower():
            raise HandoverSignatureError("Your registered wallet has changed or been revoked; create a fresh handover.", 403, "WALLET_REVOKED")
        primary_type = "HandoverRelease"
    elif action_type == "RECEIVER_RECEIPT":
        if int(ho["receiver_user_id"]) != int(user["id"]):
            raise HandoverSignatureError("Only the designated receiver can request a receipt challenge.", 403)
        if ho["sender_sig_status"] != "Verified":
            raise HandoverSignatureError("Sender signature must be verified before receiver can sign.", 409)
        expected_wallet = _get_active_user_wallet(db, user["id"])
        if not expected_wallet or expected_wallet.lower() != ho["receiver_wallet"].lower():
            raise HandoverSignatureError("Your registered wallet has changed or been revoked.", 403, "WALLET_REVOKED")
        primary_type = "HandoverReceipt"
    else:
        raise HandoverSignatureError("Invalid signing action type.", 400)

    if connected_wallet:
        _, chk_conn = normalize_wallet(connected_wallet)
        if chk_conn.lower() != expected_wallet.lower():
            raise HandoverSignatureError(
                "Connected wallet does not match your registered wallet. Please select the correct MetaMask account to continue.",
                403,
                "WALLET_MISMATCH",
            )

    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (ho["evidence_db_id"],)).fetchone()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ho["case_db_id"],)).fetchone()
    domain = {
        "name": EIP712_DOMAIN_NAME,
        "version": EIP712_DOMAIN_VERSION,
        "chainId": int(ho["chain_id"]),
        "verifyingContract": Web3.to_checksum_address(ho["contract_address"]),
    }

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=CHALLENGE_TTL_MINUTES)
    nonce = secrets.token_hex(16)
    ch_ref = f"SIGCH-{uuid.uuid4().hex[:10].upper()}"

    if primary_type == "HandoverRelease":
        types = {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "HandoverRelease": [
                {"name": "handoverId", "type": "string"},
                {"name": "caseRef", "type": "string"},
                {"name": "evidenceRef", "type": "string"},
                {"name": "evidenceSha256", "type": "string"},
                {"name": "senderWallet", "type": "address"},
                {"name": "receiverWallet", "type": "address"},
                {"name": "termsCommitment", "type": "bytes32"},
                {"name": "verificationRef", "type": "string"},
                {"name": "custodyVersion", "type": "uint256"},
                {"name": "action", "type": "string"},
                {"name": "nonce", "type": "string"},
                {"name": "issuedAt", "type": "string"},
                {"name": "deadline", "type": "string"},
            ],
        }
        message = {
            "handoverId": ho["handover_ref"],
            "caseRef": case_row["case_id"],
            "evidenceRef": ev["evidence_id"],
            "evidenceSha256": ev["sha256_hash"] or "",
            "senderWallet": Web3.to_checksum_address(ho["sender_wallet"]),
            "receiverWallet": Web3.to_checksum_address(ho["receiver_wallet"]),
            "termsCommitment": ho["terms_commitment"],
            "verificationRef": ho["integrity_verification_ref"] or "PENDING",
            "custodyVersion": int(ho["custody_version"]),
            "action": "Authorize Evidence Release",
            "nonce": nonce,
            "issuedAt": now_dt.isoformat(),
            "deadline": exp_dt.isoformat(),
        }
    else:
        sender_sig = db.execute(
            "SELECT message_digest FROM handover_signatures WHERE handover_id = ? AND signature_type = 'HandoverRelease' AND verification_status = 'Valid' ORDER BY id DESC LIMIT 1",
            (handover_id,),
        ).fetchone()
        if not sender_sig:
            raise HandoverSignatureError("Valid sender release signature not found.", 409)
        cond_comm = "0x" + Web3.keccak(text=f"RECEIPT|{ho['condition_at_send']}|{ho['destination_location']}").hex()
        types = {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "HandoverReceipt": [
                {"name": "handoverId", "type": "string"},
                {"name": "caseRef", "type": "string"},
                {"name": "evidenceRef", "type": "string"},
                {"name": "evidenceSha256", "type": "string"},
                {"name": "senderWallet", "type": "address"},
                {"name": "receiverWallet", "type": "address"},
                {"name": "termsCommitment", "type": "bytes32"},
                {"name": "senderMessageDigest", "type": "bytes32"},
                {"name": "receiptConditionCommitment", "type": "bytes32"},
                {"name": "action", "type": "string"},
                {"name": "nonce", "type": "string"},
                {"name": "issuedAt", "type": "string"},
                {"name": "deadline", "type": "string"},
            ],
        }
        message = {
            "handoverId": ho["handover_ref"],
            "caseRef": case_row["case_id"],
            "evidenceRef": ev["evidence_id"],
            "evidenceSha256": ev["sha256_hash"] or "",
            "senderWallet": Web3.to_checksum_address(ho["sender_wallet"]),
            "receiverWallet": Web3.to_checksum_address(ho["receiver_wallet"]),
            "termsCommitment": ho["terms_commitment"],
            "senderMessageDigest": sender_sig["message_digest"],
            "receiptConditionCommitment": cond_comm,
            "action": "Confirm Evidence Receipt",
            "nonce": nonce,
            "issuedAt": now_dt.isoformat(),
            "deadline": exp_dt.isoformat(),
        }

    typed_data = {"types": types, "domain": domain, "primaryType": primary_type, "message": message}
    digest = _eip712_digest(typed_data)

    # Invalidate prior unconsumed challenges for same handover & user
    db.execute(
        "UPDATE signing_challenges SET invalidated_at = ? WHERE handover_id = ? AND signer_user_id = ? AND consumed_at IS NULL",
        (now_dt.isoformat(), handover_id, user["id"]),
    )
    db.execute(
        """INSERT INTO signing_challenges (
               challenge_ref, handover_id, signer_user_id, expected_wallet, action_type,
               primary_type, nonce, typed_data_json, message_digest, chain_id, contract_address,
               issued_at, expires_at
           ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ch_ref, handover_id, user["id"], expected_wallet, action_type, primary_type, nonce, json.dumps(typed_data), digest, domain["chainId"], domain["verifyingContract"], now_dt.isoformat(), exp_dt.isoformat()),
    )
    db.commit()
    return {"challenge_reference": ch_ref, "typed_data": typed_data, "message_digest": digest, "expires_at": exp_dt.isoformat()}


def submit_eip712_signature(user, handover_id: int, challenge_reference: str, signature_hex: str, session_token: str = None) -> Dict[str, Any]:
    """Server-side EIP-712 verification + atomic challenge consumption + dual-signature completion."""
    if not signature_hex or not signature_hex.startswith("0x"):
        raise HandoverSignatureError("A valid hex EIP-712 signature is required.", 400)

    db = get_db()
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    try:
        db.execute("BEGIN IMMEDIATE")
        ho = db.execute("SELECT * FROM handover_requests WHERE id = ?", (handover_id,)).fetchone()
        if not ho:
            raise HandoverSignatureError("Handover not found.", 404)
        if ho["status"] in ("Completed", "Rejected", "Cancelled", "Expired"):
            raise HandoverSignatureError(f"Handover is already {ho['status']}.", 409)
        if datetime.fromisoformat(ho["expires_at"]) < now_dt:
            raise HandoverSignatureError("Handover request has expired.", 410, "HANDOVER_EXPIRED")

        ch = db.execute("SELECT * FROM signing_challenges WHERE challenge_ref = ? AND handover_id = ?", (challenge_reference, handover_id)).fetchone()
        if not ch:
            raise HandoverSignatureError("Signing challenge not found.", 404)
        if int(ch["signer_user_id"]) != int(user["id"]):
            raise HandoverSignatureError("Authenticated user does not match challenge signer.", 403)
        if ch["consumed_at"] is not None:
            raise HandoverSignatureError("Signing challenge has already been consumed.", 409, "CHALLENGE_CONSUMED")
        if ch["invalidated_at"] is not None:
            raise HandoverSignatureError("Signing challenge was invalidated because handover terms changed.", 409, "TERMS_CHANGED")
        if datetime.fromisoformat(ch["expires_at"]) < now_dt:
            raise HandoverSignatureError("Signing challenge has expired (5-minute limit). Request a new challenge.", 410, "CHALLENGE_EXPIRED")

        active_wallet = _get_active_user_wallet(db, user["id"])
        if not active_wallet or active_wallet.lower() != ch["expected_wallet"].lower():
            raise HandoverSignatureError("Registered wallet was revoked or replaced during pending handover.", 403, "WALLET_REVOKED")

        typed_data = json.loads(ch["typed_data_json"])
        if typed_data["message"].get("termsCommitment", "").lower() != ho["terms_commitment"].lower():
            raise HandoverSignatureError("Handover terms commitment mismatch.", 409, "TERMS_MISMATCH")

        try:
            signable = encode_typed_data(full_message=typed_data)
            recovered = Account.recover_message(signable, signature=signature_hex)
        except Exception:
            raise HandoverSignatureError("Cryptographic EIP-712 signature recovery failed.", 400, "INVALID_SIGNATURE")

        if recovered.lower() != ch["expected_wallet"].lower():
            raise HandoverSignatureError(
                f"Recovered signer {recovered} does not match expected wallet {ch['expected_wallet']}.",
                403,
                "SIGNER_MISMATCH",
            )

        cur = db.execute("UPDATE signing_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL", (now_iso, ch["id"]))
        if cur.rowcount != 1:
            raise HandoverSignatureError("Concurrent signature submission conflict.", 409)

        sig_ref = f"SIG-{uuid.uuid4().hex[:8].upper()}"
        role = resolve_role_id(user["assigned_role"] or user["requested_role"])
        db.execute(
            """INSERT INTO handover_signatures (
                   signature_ref, handover_id, challenge_id, signer_user_id, signer_role,
                   expected_signer_address, recovered_signer_address, signature_type, signature_hex,
                   typed_message_json, message_digest, domain_json, chain_id, contract_address,
                   nonce, terms_commitment, issued_at, expires_at, verified_at, verification_status
               ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'Valid')""",
            (
                sig_ref, handover_id, ch["id"], user["id"], role,
                ch["expected_wallet"], Web3.to_checksum_address(recovered), ch["primary_type"], signature_hex,
                ch["typed_data_json"], ch["message_digest"], json.dumps(typed_data["domain"]),
                ch["chain_id"], ch["contract_address"], ch["nonce"], ho["terms_commitment"],
                ch["issued_at"], ch["expires_at"], now_iso,
            ),
        )

        ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (ho["evidence_db_id"],)).fetchone()
        if ch["primary_type"] == "HandoverRelease":
            db.execute("UPDATE handover_requests SET status = 'Awaiting Receiver', sender_sig_status = 'Verified', updated_at = ? WHERE id = ?", (now_iso, handover_id))
            create_notification(ho["receiver_user_id"], f"Dual-Signed Handover Ready: {ho['handover_ref']}", f"{user['full_name']} signed release for {ev['evidence_id']}. Your receipt signature is required.", "Digital Handovers", ho["handover_ref"], "/examiner/handovers")
            db.commit()
            _audit_ho(user, "SENDER_SIGNATURE_VERIFIED", ho["handover_ref"], f"{sig_ref} verified for {ev['evidence_id']}", "Success", session_token)
            return {"handover_ref": ho["handover_ref"], "signature_ref": sig_ref, "status": "Awaiting Receiver", "message_digest": ch["message_digest"]}

        # Receiver signature -> revalidate sender signature + custody ownership + finalize atomically
        sender_sig = db.execute(
            "SELECT * FROM handover_signatures WHERE handover_id = ? AND signature_type = 'HandoverRelease' AND terms_commitment = ? AND verification_status = 'Valid' ORDER BY id DESC LIMIT 1",
            (handover_id, ho["terms_commitment"]),
        ).fetchone()
        if not sender_sig:
            raise HandoverSignatureError("Valid matching sender release signature missing.", 409)
        holder = ev["current_custodian_id"] or ev["registered_by"]
        if int(holder) != int(ho["sender_user_id"]):
            raise HandoverSignatureError("Sender is no longer the current custodian of this evidence.", 409)

        # Close old possession period & open new one
        prev_p = db.execute("SELECT * FROM custody_possession_periods WHERE evidence_db_id = ? AND is_active = 1", (ev["id"],)).fetchone()
        if prev_p:
            try:
                dur = max(0, int((datetime.fromisoformat(now_iso) - datetime.fromisoformat(prev_p["started_at"])).total_seconds()))
            except Exception:
                dur = 0
            db.execute("UPDATE custody_possession_periods SET ended_at = ?, duration_seconds = ?, is_active = 0 WHERE id = ?", (now_iso, dur, prev_p["id"]))
        db.execute(
            "INSERT INTO custody_possession_periods (evidence_db_id, case_db_id, custodian_id, started_at, is_active) VALUES (?, ?, ?, ?, 1)",
            (ev["id"], ho["case_db_id"], ho["receiver_user_id"], now_iso),
        )
        db.execute("UPDATE evidence_items SET current_custodian_id = ? WHERE id = ?", (ho["receiver_user_id"], ev["id"]))

        ho_comm = "0x" + Web3.keccak(
            text=f"FR_DUAL_HANDOVER_V1|{ho['handover_ref']}|{ho['terms_commitment']}|{sender_sig['message_digest']}|{ch['message_digest']}|{now_iso}"
        ).hex()
        _append_custody_event(ho["case_db_id"], ev["id"], None, "Custody Accepted", user, ho["sender_user_id"], ho["receiver_user_id"], f"Dual-signed EIP-712 handover {ho['handover_ref']}", network=ho["network_key"])
        db.execute(
            """UPDATE handover_requests SET
                   status = 'Completed', receiver_sig_status = 'Verified', blockchain_status = 'Blockchain Queued',
                   handover_commitment = ?, completed_at = ?, updated_at = ?
               WHERE id = ?""",
            (ho_comm, now_iso, now_iso, handover_id),
        )
        create_notification(ho["sender_user_id"], f"Handover Completed: {ho['handover_ref']}", f"{user['full_name']} signed receipt for {ev['evidence_id']}. Custody transferred.", "Digital Handovers", ho["handover_ref"], "/examiner/handovers")
        db.commit()
    except HandoverSignatureError:
        db.rollback()
        raise

    sync_res = sync_custody_outbox(ev["id"], network=ho["network_key"])
    if sync_res.get("synced", 0) >= 1:
        db = get_db()
        latest_proof = db.execute("SELECT tx_hash, block_number FROM custody_blockchain_proofs WHERE evidence_db_id = ? AND status = 'Confirmed' ORDER BY id DESC LIMIT 1", (ev["id"],)).fetchone()
        if latest_proof:
            db.execute("UPDATE handover_requests SET blockchain_status = 'Blockchain Confirmed', tx_hash = ?, block_number = ?, updated_at = ? WHERE id = ?", (latest_proof["tx_hash"], latest_proof["block_number"], utc_now_iso(), handover_id))
            db.commit()
    elif not sync_res.get("network_available", True):
        db = get_db()
        db.execute("UPDATE handover_requests SET blockchain_status = 'Network Unavailable', updated_at = ? WHERE id = ?", (utc_now_iso(), handover_id))
        db.commit()

    _audit_ho(user, "DUAL_HANDOVER_COMPLETED", ho["handover_ref"], f"{sig_ref} verified & custody transferred", "Success", session_token)
    return {"handover_ref": ho["handover_ref"], "signature_ref": sig_ref, "status": "Completed", "handover_commitment": ho_comm, "blockchain_sync": sync_res}


def reject_handover_request(receiver_user, handover_id: int, reason: str, session_token: str = None) -> None:
    if not (reason or "").strip():
        raise HandoverSignatureError("A rejection reason is required.", 400)
    db = get_db()
    ho = db.execute("SELECT * FROM handover_requests WHERE id = ?", (handover_id,)).fetchone()
    if not ho:
        raise HandoverSignatureError("Handover not found.", 404)
    if int(ho["receiver_user_id"]) != int(receiver_user["id"]):
        raise HandoverSignatureError("Only the designated receiver can reject this handover.", 403)
    if ho["status"] in ("Completed", "Rejected", "Cancelled", "Expired"):
        raise HandoverSignatureError("Handover is already finalized.", 409)

    now = utc_now_iso()
    db.execute("UPDATE handover_requests SET status = 'Rejected', rejection_reason = ?, updated_at = ? WHERE id = ?", (reason.strip(), now, handover_id))
    db.execute("UPDATE signing_challenges SET invalidated_at = ? WHERE handover_id = ? AND consumed_at IS NULL", (now, handover_id))
    create_notification(ho["sender_user_id"], f"Handover Rejected: {ho['handover_ref']}", f"{receiver_user['full_name']} rejected handover: {reason.strip()}", "Digital Handovers", ho["handover_ref"])
    db.commit()
    _audit_ho(receiver_user, "HANDOVER_REJECTED", ho["handover_ref"], reason.strip(), "Success", session_token)


def reverify_signature_from_artifacts(verifier_user, signature_id: int) -> Dict[str, Any]:
    """Independently recompute EIP-712 signer recovery from stored signed artifacts (works even after challenge expiry)."""
    db = get_db()
    sig = db.execute("SELECT * FROM handover_signatures WHERE id = ?", (signature_id,)).fetchone()
    if not sig:
        raise HandoverSignatureError("Signature record not found.", 404)
    ho = db.execute("SELECT * FROM handover_requests WHERE id = ?", (sig["handover_id"],)).fetchone()

    typed_data = json.loads(sig["typed_message_json"])
    try:
        signable = encode_typed_data(full_message=typed_data)
        recovered = Account.recover_message(signable, signature=sig["signature_hex"])
        recomputed_digest = _eip712_digest(typed_data)
        crypto_ok = (recovered.lower() == sig["expected_signer_address"].lower()) and (recomputed_digest.lower() == sig["message_digest"].lower())
        result = "Valid Signature" if crypto_ok else "Wallet Mismatch"
    except Exception:
        recovered = ""
        result = "Invalid Signature"

    vref = f"SVER-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        "INSERT INTO signature_verification_history (verification_ref, handover_id, signature_id, verifier_user_id, result, details, verified_at) VALUES (?,?,?,?,?,?,?)",
        (vref, sig["handover_id"], sig["id"], verifier_user["id"], result, f"Recovered: {recovered}", utc_now_iso()),
    )
    db.commit()
    return {
        "verification_ref": vref,
        "signature_ref": sig["signature_ref"],
        "signature_type": sig["signature_type"],
        "expected_wallet": sig["expected_signer_address"],
        "recovered_wallet": recovered,
        "message_digest": sig["message_digest"],
        "result": result,
        "handover_status": ho["status"] if ho else "",
    }


def get_handover_workspace_context(user, htab: str = "overview", search: str = "") -> Dict[str, Any]:
    db = get_db()
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    uid = user["id"]
    my_wallet = _get_active_user_wallet(db, uid)

    if role == "admin":
        ho_rows = db.execute(
            """SELECT hr.*, e.evidence_id AS ev_code, e.filename, c.case_id, us.full_name AS sender_name, us.assigned_role AS sender_role, ur.full_name AS receiver_name, ur.assigned_role AS receiver_role
               FROM handover_requests hr
               JOIN evidence_items e ON hr.evidence_db_id = e.id
               JOIN cases c ON hr.case_db_id = c.id
               JOIN users us ON hr.sender_user_id = us.id
               JOIN users ur ON hr.receiver_user_id = ur.id
               ORDER BY hr.id DESC LIMIT 80"""
        ).fetchall()
    else:
        ho_rows = db.execute(
            """SELECT hr.*, e.evidence_id AS ev_code, e.filename, c.case_id, us.full_name AS sender_name, us.assigned_role AS sender_role, ur.full_name AS receiver_name, ur.assigned_role AS receiver_role
               FROM handover_requests hr
               JOIN evidence_items e ON hr.evidence_db_id = e.id
               JOIN cases c ON hr.case_db_id = c.id
               JOIN users us ON hr.sender_user_id = us.id
               JOIN users ur ON hr.receiver_user_id = ur.id
               WHERE (hr.sender_user_id = ? OR hr.receiver_user_id = ? OR c.reviewer_id = ?)
               ORDER BY hr.id DESC LIMIT 80""",
            (uid, uid, uid),
        ).fetchall()

    handovers = []
    for r in ho_rows:
        d = dict(r)
        sigs = [dict(s) for s in db.execute("SELECT * FROM handover_signatures WHERE handover_id = ? ORDER BY id ASC", (d["id"],)).fetchall()]
        d["sender_sig"] = next((s for s in sigs if s["signature_type"] == "HandoverRelease"), None)
        d["receiver_sig"] = next((s for s in sigs if s["signature_type"] == "HandoverReceipt"), None)
        handovers.append(d)

    if search:
        q = search.strip().lower()
        handovers = [h for h in handovers if q in h["handover_ref"].lower() or q in h["ev_code"].lower() or q in (h.get("tx_hash") or "").lower()]

    my_custody = [dict(r) for r in db.execute("SELECT e.*, c.case_id FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE COALESCE(e.current_custodian_id, e.registered_by) = ? ORDER BY e.id DESC", (uid,)).fetchall()]
    eligible_receivers = [
        dict(r)
        for r in db.execute(
            """SELECT u.id, u.full_name, u.assigned_role, uw.display_wallet_address
               FROM users u
               JOIN user_wallets uw ON uw.user_id = u.id AND uw.wallet_status = 'Active'
               WHERE u.account_status = 'Active' AND u.id != ? AND LOWER(COALESCE(u.assigned_role,'')) != 'reviewer'""",
            (uid,),
        ).fetchall()
    ]

    counts = {
        "awaiting_my_sig": sum(1 for h in handovers if (int(h["sender_user_id"]) == uid and h["status"] == "Awaiting Sender Signature") or (int(h["receiver_user_id"]) == uid and h["status"] == "Awaiting Receiver")),
        "awaiting_receiver": sum(1 for h in handovers if h["status"] == "Awaiting Receiver"),
        "completed": sum(1 for h in handovers if h["status"] == "Completed"),
        "rejected": sum(1 for h in handovers if h["status"] == "Rejected"),
        "bc_confirmed": sum(1 for h in handovers if h["blockchain_status"] == "Blockchain Confirmed"),
        "exceptions": sum(1 for h in handovers if h["status"] in ("Expired", "Disputed", "Cancelled")),
    }

    return {
        "role": role,
        "my_wallet": my_wallet,
        "counts": counts,
        "handovers": handovers,
        "selected_ho": handovers[0] if handovers else None,
        "my_custody": my_custody,
        "eligible_receivers": eligible_receivers,
    }
