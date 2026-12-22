"""EIP-4361 Digital Signature & Wallet Verification Service."""

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Tuple, Optional, Dict, Any

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import to_checksum_address, is_hex_address
from flask import current_app

from backend.models.database import get_db, utc_now_iso


class WalletVerificationError(Exception):
    """Domain exception for wallet verification errors with user-safe messages."""

    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def normalize_wallet(address: str) -> Tuple[str, str]:
    """Validate an Ethereum address and return (normalized_lower, checksummed)."""
    if not address or not isinstance(address, str):
        raise WalletVerificationError("INVALID_WALLET", "A valid Ethereum wallet address is required.")
    cleaned = address.strip()
    if not is_hex_address(cleaned):
        raise WalletVerificationError("INVALID_WALLET", "Invalid Ethereum wallet address format.")
    checksummed = to_checksum_address(cleaned)
    return checksummed.lower(), checksummed


def mask_email(email: str) -> str:
    """Return a masked email for confirmation summaries."""
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "***"
    else:
        masked_local = local[:2] + "***" + local[-1]
    return f"{masked_local}@{domain}"


def shorten_wallet(address: str) -> str:
    """Return shortened 0x1234...ABCD display format."""
    if not address or len(address) < 12:
        return address or ""
    return f"{address[:6]}...{address[-4:]}"


def build_eip4361_message(
    checksum_address: str,
    nonce: str,
    issued_at: str,
    expires_at: str,
    request_id: str,
    chain_id: int,
    purpose: str = "registration",
    previous_wallet: str = "",
    session_ref: str = "",
) -> str:
    """Build a standards-compliant EIP-4361 Sign-In with Ethereum message."""
    domain = current_app.config["APP_DOMAIN"]
    uri = current_app.config["APP_ORIGIN"]
    if purpose == "admin_wallet_replacement":
        statement = (
            "Authorize off-chain Administrator wallet replacement in Forensic Registry. "
            "This signature verifies ownership of the proposed new wallet and does not initiate a blockchain transaction or gas fee."
        )
    elif purpose == "admin_link":
        statement = (
            "Verify control of this wallet to link it to your Administrator account "
            "with Forensic Registry. This signature does not authorize a transaction or asset transfer."
        )
    else:
        statement = (
            "Verify control of this wallet to request an account with Forensic Registry. "
            "This signature does not authorize a transaction or asset transfer."
        )

    extra_lines = []
    if previous_wallet:
        extra_lines.append(f"Previous Registered Wallet: {previous_wallet}")
    if purpose == "admin_wallet_replacement":
        extra_lines.append(f"Proposed New Wallet: {checksum_address}")
    if session_ref:
        extra_lines.append(f"Session Binding: {session_ref[:16]}")
    extra_block = ("\n" + "\n".join(extra_lines)) if extra_lines else ""

    return (
        f"{domain} wants you to sign in with your Ethereum account:\n"
        f"{checksum_address}\n\n"
        f"{statement}\n\n"
        f"URI: {uri}\n"
        f"Version: 1\n"
        f"Chain ID: {chain_id}\n"
        f"Nonce: {nonce}\n"
        f"Issued At: {issued_at}\n"
        f"Expiration Time: {expires_at}\n"
        f"Request ID: {request_id}"
        f"{extra_block}"
    )


def log_wallet_audit(
    user_reference: str,
    event_type: str,
    wallet_reference: Optional[str],
    verification_result: str,
    details: Optional[str] = None,
) -> None:
    """Record a wallet security audit event."""
    db = get_db()
    db.execute(
        """
        INSERT INTO wallet_audit_events (
            user_reference, event_type, wallet_reference, verification_result, details, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_reference, event_type, wallet_reference, verification_result, details, utc_now_iso()),
    )


def ensure_wallet_not_registered(normalized_address: str) -> None:
    """Raise WalletVerificationError if wallet is already linked to an active or pending account."""
    db = get_db()
    existing = db.execute(
        """
        SELECT uw.id, u.account_status
        FROM user_wallets uw
        JOIN users u ON uw.user_id = u.id
        WHERE uw.normalized_wallet_address = ?
          AND uw.wallet_status = 'Active'
          AND u.account_status IN ('Active', 'Pending')
        """,
        (normalized_address,),
    ).fetchone()
    if existing:
        raise WalletVerificationError(
            "WALLET_ALREADY_REGISTERED",
            "This wallet address is already registered with an existing account.",
            409,
        )


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def create_registration_challenge(
    draft_id: int,
    tab_binding_id: str,
    wallet_address: str,
    chain_id: int = 1,
) -> Dict[str, Any]:
    """Generate a single-use, 5-minute EIP-4361 challenge bound to a registration draft and tab."""
    normalized, checksummed = normalize_wallet(wallet_address)
    ensure_wallet_not_registered(normalized)

    db = get_db()
    draft = db.execute(
        "SELECT * FROM registration_drafts WHERE id = ? AND tab_binding_id = ?",
        (draft_id, tab_binding_id),
    ).fetchone()
    if not draft:
        raise WalletVerificationError("DRAFT_NOT_FOUND", "Registration draft not found for this tab.", 404)
    if draft["consumed_at"] is not None:
        raise WalletVerificationError("DRAFT_CONSUMED", "This registration draft has already been submitted.", 400)
    if _parse_iso(draft["expires_at"]) < datetime.now(timezone.utc):
        raise WalletVerificationError("DRAFT_EXPIRED", "Your registration draft has expired. Please restart Step 01.", 410)

    # Invalidate any prior unconsumed challenges for this draft
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    expiry_minutes = int(current_app.config.get("CHALLENGE_EXPIRY_MINUTES", 5))
    exp_dt = now_dt + timedelta(minutes=expiry_minutes)
    issued_at = now_dt.isoformat()
    expires_at = exp_dt.isoformat()
    nonce = secrets.token_hex(16)
    challenge_ref = f"CHL-{uuid.uuid4().hex[:12].upper()}"

    expected_message = build_eip4361_message(
        checksum_address=checksummed,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        request_id=draft["registration_reference"],
        chain_id=int(chain_id),
        purpose="registration",
    )

    db.execute(
        """
        UPDATE wallet_challenges
        SET consumed_at = ?
        WHERE registration_draft_id = ? AND consumed_at IS NULL
        """,
        (issued_at, draft_id),
    )
    db.execute(
        """
        INSERT INTO wallet_challenges (
            registration_draft_id, tab_binding_id, wallet_address,
            challenge_reference, nonce, expected_message, chain_id,
            issued_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            draft_id,
            tab_binding_id,
            normalized,
            challenge_ref,
            nonce,
            expected_message,
            int(chain_id),
            issued_at,
            expires_at,
        ),
    )
    # Reset prior wallet verification if account changed
    db.execute(
        """
        UPDATE registration_drafts
        SET wallet_address = NULL, normalized_wallet_address = NULL, wallet_verified_at = NULL
        WHERE id = ?
        """,
        (draft_id,),
    )
    db.commit()

    return {
        "challenge_reference": challenge_ref,
        "message": expected_message,
        "wallet_address": checksummed,
        "expires_at": expires_at,
        "nonce": nonce,
    }


def verify_registration_signature(
    draft_id: int,
    tab_binding_id: str,
    challenge_reference: str,
    wallet_address: str,
    signature: str,
) -> Dict[str, Any]:
    """Verify EIP-4361 signature, bind verified wallet to draft, and atomically consume challenge."""
    normalized, checksummed = normalize_wallet(wallet_address)
    if not signature or not isinstance(signature, str) or not signature.startswith("0x"):
        raise WalletVerificationError("INVALID_SIGNATURE", "A valid cryptographic signature is required.")

    db = get_db()
    draft = db.execute(
        "SELECT * FROM registration_drafts WHERE id = ? AND tab_binding_id = ?",
        (draft_id, tab_binding_id),
    ).fetchone()
    if not draft:
        raise WalletVerificationError("DRAFT_NOT_FOUND", "Registration draft not found for this tab.", 404)
    if draft["consumed_at"] is not None:
        raise WalletVerificationError("DRAFT_CONSUMED", "Registration draft has already been submitted.", 400)
    if _parse_iso(draft["expires_at"]) < datetime.now(timezone.utc):
        raise WalletVerificationError("DRAFT_EXPIRED", "Registration draft expired. Please restart Step 01.", 410)

    challenge = db.execute(
        "SELECT * FROM wallet_challenges WHERE challenge_reference = ? AND registration_draft_id = ?",
        (challenge_reference, draft_id),
    ).fetchone()
    if not challenge:
        raise WalletVerificationError("CHALLENGE_NOT_FOUND", "Verification challenge not found.", 404)
    if challenge["tab_binding_id"] != tab_binding_id:
        raise WalletVerificationError("TAB_MISMATCH", "Challenge does not belong to the initiating browser tab.", 403)
    if challenge["consumed_at"] is not None:
        raise WalletVerificationError("CHALLENGE_CONSUMED", "This verification challenge has already been used.", 400)
    if _parse_iso(challenge["expires_at"]) < datetime.now(timezone.utc):
        raise WalletVerificationError("CHALLENGE_EXPIRED", "Verification challenge expired. Please request a new signature.", 410)
    if challenge["wallet_address"] != normalized:
        raise WalletVerificationError("WALLET_CHANGED", "Connected wallet changed during verification. Please sign again.", 400)

    ensure_wallet_not_registered(normalized)

    try:
        signable = encode_defunct(text=challenge["expected_message"])
        recovered = Account.recover_message(signable, signature=signature)
    except Exception:
        log_wallet_audit(
            draft["registration_reference"],
            "REGISTRATION_SIGNATURE_VERIFICATION",
            checksummed,
            "FAILED_MALFORMED",
            "Signature recovery raised an error.",
        )
        db.commit()
        raise WalletVerificationError("SIGNATURE_VERIFICATION_FAILED", "Cryptographic signature verification failed.", 400)

    if recovered.lower() != normalized:
        log_wallet_audit(
            draft["registration_reference"],
            "REGISTRATION_SIGNATURE_VERIFICATION",
            checksummed,
            "FAILED_SIGNER_MISMATCH",
            f"Recovered signer {recovered} did not match {checksummed}.",
        )
        db.commit()
        raise WalletVerificationError(
            "SIGNER_MISMATCH",
            "The signature does not match the connected wallet address.",
            400,
        )

    now_iso = utc_now_iso()
    cur = db.execute(
        """
        UPDATE wallet_challenges
        SET consumed_at = ?
        WHERE id = ? AND consumed_at IS NULL
        """,
        (now_iso, challenge["id"]),
    )
    if cur.rowcount != 1:
        db.rollback()
        raise WalletVerificationError("CHALLENGE_CONSUMED", "This challenge was already consumed concurrently.", 409)

    db.execute(
        """
        UPDATE registration_drafts
        SET wallet_address = ?, normalized_wallet_address = ?, wallet_verified_at = ?
        WHERE id = ?
        """,
        (checksummed, normalized, now_iso, draft_id),
    )
    log_wallet_audit(
        draft["registration_reference"],
        "REGISTRATION_SIGNATURE_VERIFICATION",
        checksummed,
        "VERIFIED",
        f"EIP-4361 signature verified for challenge {challenge_reference}.",
    )
    db.commit()

    return {
        "verified": True,
        "wallet_address": checksummed,
        "verified_at": now_iso,
        "challenge_reference": challenge_reference,
    }


def create_admin_wallet_challenge(
    user_id: int,
    user_reference: str,
    tab_binding_id: str,
    wallet_address: str,
    chain_id: int = 1,
) -> Dict[str, Any]:
    """Generate a single-use EIP-4361 challenge for an authenticated Administrator linking a wallet."""
    normalized, checksummed = normalize_wallet(wallet_address)
    ensure_wallet_not_registered(normalized)

    db = get_db()
    prev_row = db.execute(
        "SELECT display_wallet_address, normalized_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (user_id,),
    ).fetchone()
    previous_wallet = prev_row["display_wallet_address"] if prev_row else ""
    if prev_row and prev_row["normalized_wallet_address"] == normalized:
        raise WalletVerificationError("SAME_WALLET", "This wallet is already your active registered Administrator wallet.", 409)

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=int(current_app.config.get("CHALLENGE_EXPIRY_MINUTES", 5)))
    issued_at = now_dt.isoformat()
    expires_at = exp_dt.isoformat()
    nonce = secrets.token_hex(16)
    challenge_ref = f"ACHL-{uuid.uuid4().hex[:12].upper()}"

    expected_message = build_eip4361_message(
        checksum_address=checksummed,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        request_id=user_reference,
        chain_id=int(chain_id),
        purpose="admin_wallet_replacement" if previous_wallet else "admin_link",
        previous_wallet=previous_wallet,
        session_ref=tab_binding_id,
    )

    db.execute(
        "UPDATE wallet_challenges SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
        (issued_at, user_id),
    )
    db.execute(
        """
        INSERT INTO wallet_challenges (
            user_id, tab_binding_id, wallet_address,
            challenge_reference, nonce, expected_message, chain_id,
            issued_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, tab_binding_id, normalized, challenge_ref, nonce, expected_message, int(chain_id), issued_at, expires_at),
    )
    db.commit()

    return {
        "challenge_reference": challenge_ref,
        "message": expected_message,
        "wallet_address": checksummed,
        "expires_at": expires_at,
    }


def verify_admin_wallet_signature(
    user_id: int,
    user_reference: str,
    tab_binding_id: str,
    challenge_reference: str,
    wallet_address: str,
    signature: str,
) -> Dict[str, Any]:
    """Verify EIP-4361 signature and link a dedicated wallet to an Administrator account."""
    normalized, checksummed = normalize_wallet(wallet_address)
    ensure_wallet_not_registered(normalized)

    db = get_db()
    challenge = db.execute(
        "SELECT * FROM wallet_challenges WHERE challenge_reference = ? AND user_id = ?",
        (challenge_reference, user_id),
    ).fetchone()
    if not challenge:
        raise WalletVerificationError("CHALLENGE_NOT_FOUND", "Admin wallet challenge not found.", 404)
    if challenge["tab_binding_id"] != tab_binding_id:
        raise WalletVerificationError("TAB_MISMATCH", "Challenge does not match the initiating tab.", 403)
    if challenge["consumed_at"] is not None:
        raise WalletVerificationError("CHALLENGE_CONSUMED", "Challenge has already been consumed.", 400)
    if _parse_iso(challenge["expires_at"]) < datetime.now(timezone.utc):
        raise WalletVerificationError("CHALLENGE_EXPIRED", "Challenge has expired.", 410)
    if challenge["wallet_address"] != normalized:
        raise WalletVerificationError("WALLET_CHANGED", "Connected wallet changed during verification.", 400)

    try:
        recovered = Account.recover_message(encode_defunct(text=challenge["expected_message"]), signature=signature)
    except Exception:
        raise WalletVerificationError("SIGNATURE_VERIFICATION_FAILED", "Signature verification failed.", 400)

    if recovered.lower() != normalized:
        raise WalletVerificationError("SIGNER_MISMATCH", "Signature does not match the connected wallet.", 400)

    now_iso = utc_now_iso()
    try:
        prev_row = db.execute(
            "SELECT display_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
            (user_id,),
        ).fetchone()
        previous_wallet = prev_row["display_wallet_address"] if prev_row else None

        db.execute("UPDATE wallet_challenges SET consumed_at = ? WHERE id = ?", (now_iso, challenge["id"]))
        # Mark prior active wallet(s) as Inactive while preserving historical verification, evidence, and transaction records
        db.execute(
            "UPDATE user_wallets SET wallet_status = 'Inactive' WHERE user_id = ? AND wallet_status = 'Active'",
            (user_id,),
        )
        db.execute(
            """
            INSERT INTO user_wallets (
                user_id, normalized_wallet_address, display_wallet_address,
                wallet_provider, verification_method, verified_at, created_at, wallet_status
            ) VALUES (?, ?, ?, 'MetaMask', 'EIP-4361', ?, ?, 'Active')
            """,
            (user_id, normalized, checksummed, now_iso, now_iso),
        )
        log_wallet_audit(
            user_reference,
            "ADMIN_WALLET_REPLACED" if previous_wallet else "ADMIN_WALLET_LINKED",
            checksummed,
            "VERIFIED",
            f"Previous: {previous_wallet or 'None'} -> New: {checksummed} (Challenge {challenge_reference}).",
        )
        db.commit()
    except Exception:
        db.rollback()
        raise

    try:
        from backend.services.blockchain_monitor_service import invalidate_monitor_cache
        invalidate_monitor_cache()
    except Exception:
        pass

    return {
        "verified": True,
        "wallet_address": checksummed,
        "previous_wallet": previous_wallet,
        "verified_at": now_iso,
    }
