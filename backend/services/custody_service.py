"""Phase 16: Advanced Blockchain-Verified Chain of Custody Engine."""

import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from eth_account import Account
from eth_account.messages import encode_defunct
from flask import current_app, has_request_context, url_for
from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.blockchain_service import build_etherscan_url
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import complete_pending_tasks_for_record, create_pending_task
from backend.services.wallet_service import WalletVerificationError, normalize_wallet

ROOT_DIR = Path(__file__).resolve().parents[2]
CUSTODY_ARTIFACT_PATH = ROOT_DIR / "blockchain" / "artifacts" / "CustodyRegistry.json"
CUSTODY_GANACHE_DEPLOY = ROOT_DIR / "blockchain" / "deployments" / "custody_ganache.json"

EVENT_TYPE_CODES = {
    "Evidence Registered": 1,
    "Hash Generated": 2,
    "Blockchain Anchored": 3,
    "Examination Started": 4,
    "Examination Completed": 5,
    "Integrity Verified": 6,
    "Transfer Requested": 7,
    "Custody Accepted": 8,
    "Transfer Accepted": 8,
    "Custody Rejected": 9,
    "Transfer Rejected": 9,
    "Transfer Cancelled": 10,
    "Transfer Expired": 11,
    "Evidence Returned": 12,
    "Dispute Raised": 13,
    "Dispute Resolved": 14,
    "Evidence Archived": 15,
    "Integrity Discrepancy Detected": 16,
    "Evidence Protection Hold Applied": 17,
    "Re-examination Requested": 18,
    "Protection Hold Released": 19,
}

TRANSFER_PURPOSES = (
    "Forensic Examination",
    "Further Investigation",
    "Evidence Return",
    "Secure Storage",
    "Authorized External Examination",
    "Court Submission",
    "Other Authorized Purpose",
)

TRANSFER_TYPES = (
    "Physical Evidence Handover",
    "Digital Evidence Handover",
    "Temporary Custody",
    "Permanent Custody",
)


class CustodyError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _get_custody_web3_and_contract(network: str = "ganache") -> Tuple[Optional[Web3], Optional[Any], Dict[str, Any]]:
    net = (network or "ganache").strip().lower()
    if net == "mainnet":
        raise CustodyError("Ethereum Mainnet is disabled for custody anchoring.", 403)
    if not CUSTODY_ARTIFACT_PATH.exists():
        return None, None, {"network_key": net, "configured": False}
    art = json.loads(CUSTODY_ARTIFACT_PATH.read_text(encoding="utf-8"))

    from backend.services.blockchain_control_service import get_authoritative_network_config
    auth_cfg = get_authoritative_network_config(net)
    db = get_db()
    c_row = db.execute("SELECT contract_address FROM contract_registry_configs WHERE network_key = ? AND contract_name = 'CustodyRegistry'", (net,)).fetchone()
    if net == "sepolia":
        rpc_url = os.environ.get("SEPOLIA_RPC_URL", "").strip() or auth_cfg.get("rpc_url", "")
        addr = os.environ.get("SEPOLIA_CUSTODY_CONTRACT_ADDRESS", "").strip() or (c_row["contract_address"] if c_row else "")
        if not rpc_url or not addr:
            return None, None, {"network_key": "sepolia", "network_name": "Ethereum Sepolia", "expected_chain_id": 11155111, "configured": bool(rpc_url)}
        expected_cid = 11155111
        net_name = "Ethereum Sepolia"
        dep = {}
    else:
        dep = json.loads(CUSTODY_GANACHE_DEPLOY.read_text(encoding="utf-8")) if CUSTODY_GANACHE_DEPLOY.exists() else {}
        rpc_url = os.environ.get("BLOCKCHAIN_RPC_URL") or auth_cfg.get("rpc_url") or dep.get("rpcUrl") or "http://127.0.0.1:7545"
        addr = os.environ.get("BLOCKCHAIN_CUSTODY_CONTRACT_ADDRESS") or (c_row["contract_address"] if c_row else "") or dep.get("contractAddress") or ""
        expected_cid = int(os.environ.get("BLOCKCHAIN_CHAIN_ID") or auth_cfg.get("expected_chain_id") or dep.get("chainId") or 1337)
        net_name = auth_cfg.get("network_name") or "Ganache Local"

    if not addr:
        return None, None, {"network_key": net, "network_name": net_name, "expected_chain_id": expected_cid, "configured": False}

    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 4}))
    try:
        if not w3.is_connected() or w3.eth.chain_id != expected_cid:
            return None, None, {"network_key": net, "network_name": net_name, "expected_chain_id": expected_cid, "configured": True}
        contract = w3.eth.contract(address=Web3.to_checksum_address(addr), abi=art["abi"])
        return w3, contract, {"network_key": net, "network_name": net_name, "expected_chain_id": expected_cid, "contract_address": addr, "deployment": dep, "configured": True}
    except Exception:
        return None, None, {"network_key": net, "network_name": net_name, "expected_chain_id": expected_cid, "configured": True}


def _build_custody_commitment(ev_row, event_id: str, event_type: str, seq_no: int, prev_comm: str, ts: str, actor_ref: str, salt: str) -> Tuple[str, str, str]:
    ev_uid = (ev_row["evidence_uid"] if "evidence_uid" in ev_row.keys() and ev_row["evidence_uid"] else ev_row["evidence_id"])
    ev_ref_b32 = "0x" + Web3.keccak(text=f"FR_REF_V1|{ev_uid}").hex()
    ev_event_b32 = "0x" + Web3.keccak(text=f"FR_CEV_V1|{event_id}").hex()
    payload = f"FR_CUSTODY_V1|{ev_uid}|{event_id}|{event_type}|{seq_no}|{prev_comm}|{ts}|{actor_ref}|{salt}"
    comm_b32 = "0x" + Web3.keccak(text=payload).hex()
    return ev_ref_b32, ev_event_b32, comm_b32


def _append_custody_event(
    case_db_id: int,
    evidence_db_id: int,
    transfer_id: Optional[int],
    event_type: str,
    actor_user,
    from_user_id: Optional[int],
    to_user_id: Optional[int],
    remarks: str,
    network: str = "ganache",
) -> str:
    """Append immutable custody event, compute deterministic Keccak-256 chain commitment, and enqueue blockchain outbox."""
    db = get_db()
    now = utc_now_iso()
    ev_id = f"CEV-{uuid.uuid4().hex[:8].upper()}"
    ev_row = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    last = db.execute("SELECT seq_no, event_commitment FROM custody_events WHERE evidence_db_id = ? ORDER BY id DESC LIMIT 1", (evidence_db_id,)).fetchone()
    seq_no = ((last["seq_no"] or 0) + 1) if last else 1
    prev_comm = (last["event_commitment"] if last and last["event_commitment"] else ("0x" + "00" * 32))
    salt = secrets.token_hex(16)
    actor_role = resolve_role_id(actor_user["assigned_role"] or actor_user["requested_role"]) if actor_user else "system"
    actor_ref = actor_user["user_reference"] if actor_user and "user_reference" in actor_user.keys() else f"USR-{actor_user['id']}"

    if ev_row:
        ev_ref_b32, ev_event_b32, event_comm = _build_custody_commitment(ev_row, ev_id, event_type, seq_no, prev_comm, now, actor_ref, salt)
    else:
        ev_ref_b32 = "0x" + "00" * 32
        ev_event_b32 = "0x" + Web3.keccak(text=ev_id).hex()
        event_comm = "0x" + Web3.keccak(text=f"{ev_id}|{seq_no}|{prev_comm}|{salt}").hex()

    cur = db.execute(
        """
        INSERT INTO custody_events (
            event_id, case_db_id, evidence_db_id, transfer_id, event_type,
            actor_id, actor_name, actor_role, from_user_id, to_user_id, remarks, timestamp,
            seq_no, previous_commitment, event_commitment, commitment_salt, blockchain_status, network
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Queued', ?)
        """,
        (ev_id, case_db_id, evidence_db_id, transfer_id, event_type, actor_user["id"], actor_user["full_name"], actor_role, from_user_id, to_user_id, remarks, now, seq_no, prev_comm, event_comm, salt, network),
    )
    ce_pk = cur.lastrowid

    # Open initial possession period if Evidence Registered
    if event_type == "Evidence Registered":
        active_p = db.execute("SELECT id FROM custody_possession_periods WHERE evidence_db_id = ? AND is_active = 1", (evidence_db_id,)).fetchone()
        if not active_p:
            db.execute(
                "INSERT INTO custody_possession_periods (evidence_db_id, case_db_id, custodian_id, started_at, is_active) VALUES (?, ?, ?, ?, 1)",
                (evidence_db_id, case_db_id, actor_user["id"], now),
            )

    # Enqueue blockchain outbox & proof stub
    code = EVENT_TYPE_CODES.get(event_type, 1)
    payload = {
        "evidence_ref_b32": ev_ref_b32,
        "event_ref_b32": ev_event_b32,
        "prev_commitment": prev_comm,
        "commitment": event_comm,
        "event_type_code": code,
        "seq_no": seq_no,
    }
    db.execute(
        """INSERT INTO custody_blockchain_proofs (
               proof_ref, evidence_db_id, custody_event_id, event_id_str, seq_no,
               previous_commitment, event_commitment, network_key, status, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Queued', ?)""",
        (f"CBP-{uuid.uuid4().hex[:8].upper()}", evidence_db_id, ce_pk, ev_id, seq_no, prev_comm, event_comm, network, now),
    )
    db.execute(
        """INSERT INTO blockchain_outbox (
               outbox_ref, evidence_db_id, custody_event_id, network_key, payload_json, status, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'Queued', ?, ?)""",
        (f"OBX-{uuid.uuid4().hex[:8].upper()}", evidence_db_id, ce_pk, network, json.dumps(payload), now, now),
    )

    from backend.services.activity_timeline_service import record_lifecycle_event
    record_lifecycle_event(
        case_db_id=case_db_id,
        category="EVIDENCE_CUSTODY",
        event_type=event_type,
        title=f"{event_type} ({ev_id})",
        description=remarks or f"Custody event {event_type} recorded.",
        actor_user=actor_user,
        previous_actor_id=from_user_id,
        target_actor_id=to_user_id,
        evidence_db_id=evidence_db_id,
        reference_id=ev_id,
        blockchain_status="Database Recorded",
        network_name=network,
        source_table="custody_events",
        source_record_id=str(ce_pk),
        occurred_at=now,
        commit=False,
    )
    return ev_id


def sync_custody_outbox(evidence_db_id: Optional[int] = None, network: str = "ganache") -> Dict[str, Any]:
    """Idempotently anchor queued or offline custody events onto CustodyRegistry.sol."""
    db = get_db()
    w3, contract, meta = _get_custody_web3_and_contract(network)
    sql = "SELECT * FROM blockchain_outbox WHERE status IN ('Queued', 'Network Unavailable') AND network_key = ?"
    params: List[Any] = [network]
    if evidence_db_id:
        sql += " AND evidence_db_id = ?"
        params.append(evidence_db_id)
    rows = db.execute(sql + " ORDER BY id ASC LIMIT 30", params).fetchall()

    if not w3 or not contract:
        now = utc_now_iso()
        for r in rows:
            db.execute("UPDATE blockchain_outbox SET status = 'Network Unavailable', attempts = attempts + 1, last_error = 'RPC unavailable', updated_at = ? WHERE id = ?", (now, r["id"]))
            db.execute("UPDATE custody_blockchain_proofs SET status = 'Network Unavailable' WHERE custody_event_id = ?", (r["custody_event_id"],))
        db.commit()
        return {"synced": 0, "pending": len(rows), "network_available": False}

    dep_sender = meta["deployment"].get("deployerAddress")
    accts = [a.lower() for a in (w3.eth.accounts or [])]
    sender = dep_sender if (dep_sender and dep_sender.lower() in accts) else (w3.eth.accounts[0] if w3.eth.accounts else None)
    if not sender:
        return {"synced": 0, "pending": len(rows), "network_available": False}

    synced = 0
    failed = 0
    for r in rows:
        now = utc_now_iso()
        p = json.loads(r["payload_json"])
        try:
            ev_b = bytes.fromhex(p["evidence_ref_b32"][2:])
            cev_b = bytes.fromhex(p["event_ref_b32"][2:])
            prev_b = bytes.fromhex(p["prev_commitment"][2:])
            com_b = bytes.fromhex(p["commitment"][2:])
            # Sync expected seq_no & prev_commitment directly from contract if needed
            on_chain_cnt = contract.functions.getEvidenceEventCount(ev_b).call()
            expected_seq = on_chain_cnt + 1
            on_chain_prev = contract.functions.getLatestCustodyCommitment(ev_b).call()
            tx_hash = contract.functions.recordCustodyEvent(ev_b, cev_b, on_chain_prev, com_b, int(p["event_type_code"]), expected_seq).transact({"from": sender})
            rcpt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
            tx_hex = "0x" + tx_hash.hex().lstrip("0x")
            blk = w3.eth.get_block(rcpt.blockNumber)
            bhash = "0x" + blk.hash.hex().lstrip("0x")
            exp_url = build_etherscan_url("tx", tx_hex, network)
            db.execute("UPDATE blockchain_outbox SET status = 'Confirmed', attempts = attempts + 1, tx_hash = ?, updated_at = ? WHERE id = ?", (tx_hex, now, r["id"]))
            db.execute(
                """UPDATE custody_blockchain_proofs SET
                       chain_id = ?, contract_address = ?, tx_hash = ?, block_number = ?,
                       block_hash = ?, gas_used = ?, confirmation_count = 1, explorer_url = ?,
                       status = 'Confirmed', submitted_at = ?, confirmed_at = ?
                   WHERE custody_event_id = ?""",
                (w3.eth.chain_id, contract.address, tx_hex, rcpt.blockNumber, bhash, rcpt.gasUsed, exp_url, now, now, r["custody_event_id"]),
            )
            synced += 1
        except Exception as exc:
            failed += 1
            db.execute("UPDATE blockchain_outbox SET status = 'Failed', attempts = attempts + 1, last_error = ?, updated_at = ? WHERE id = ?", (str(exc)[:240], now, r["id"]))
            db.execute("UPDATE custody_blockchain_proofs SET status = 'Failed' WHERE custody_event_id = ?", (r["custody_event_id"],))
    db.commit()
    return {"synced": synced, "failed": failed, "network_available": True}


def verify_custody_event_on_chain(event_id: str, network: str = "ganache") -> Dict[str, Any]:
    w3, contract, meta = _get_custody_web3_and_contract(network)
    if not w3 or not contract:
        return {"verified": False, "status": "Network Unavailable"}
    ev_event_b32 = Web3.keccak(text=f"FR_CEV_V1|{event_id}")
    try:
        res = contract.functions.getCustodyEvent(ev_event_b32).call()
        return {
            "verified": bool(res[7]),
            "commitment": "0x" + res[2].hex().lstrip("0x"),
            "previous_commitment": "0x" + res[1].hex().lstrip("0x"),
            "seq_no": int(res[4]),
            "timestamp": int(res[6]),
            "contract_address": contract.address,
            "chain_id": w3.eth.chain_id,
        }
    except Exception:
        return {"verified": False, "status": "Not Anchored"}


def run_pre_transfer_integrity_check(user, evidence_db_id: int, network: str = "ganache") -> Dict[str, Any]:
    """Run real hash & blockchain check before custody handover; blocks transfer on hash mismatch."""
    from backend.services.integrity_verification_service import execute_three_way_verification

    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise CustodyError("Evidence record not found.", 404)
    if not ev["sha256_hash"] or len(ev["sha256_hash"]) != 64:
        return {"status": "Verification Pending", "verification_ref": ""}

    ver = execute_three_way_verification(user, evidence_db_id, mode="MODE_04_THREE_WAY", network=network, purpose="Pre-Transfer Integrity Verification")
    ov = ver["overall_result"]
    if ov == "FILE_INTEGRITY_MISMATCH":
        return {"status": "Hash Mismatch", "verification_ref": ver["verification_ref"], "detail": ver["result_summary"]}
    if ov == "BASELINE_COMMITMENT_MISMATCH":
        return {"status": "Blockchain Proof Mismatch", "verification_ref": ver["verification_ref"], "detail": ver["result_summary"]}
    if ov == "FILE_UNAVAILABLE":
        return {"status": "File Unavailable", "verification_ref": ver["verification_ref"], "detail": ver["result_summary"]}
    if ov in ("VERIFICATION_INCOMPLETE", "NETWORK_UNAVAILABLE"):
        local_ok = ver["checks"].get("check_a_sha256", {}).get("status") == "PASSED"
        return {"status": "Verified" if local_ok else "Blockchain Unavailable", "verification_ref": ver["verification_ref"], "detail": ver["result_summary"]}
    if ov == "INTEGRITY_VERIFIED":
        return {"status": "Verified", "verification_ref": ver["verification_ref"], "detail": ver["result_summary"]}
    return {"status": "Verification Failed", "verification_ref": ver["verification_ref"], "detail": ver["result_summary"]}


def initiate_custody_transfer(
    sender_user,
    evidence_db_id: int,
    to_user_id: int,
    purpose: str,
    location: str,
    method: str,
    condition_at_send: str,
    seal_ref: str = "",
    remarks: str = "",
    session_token: str = None,
    transfer_type: str = "Digital Evidence Handover",
    source_location: str = "",
    destination_location: str = "",
    expected_return_date: str = "",
    require_integrity_check: bool = False,
) -> Dict[str, Any]:
    db = get_db()
    role = resolve_role_id(sender_user["assigned_role"] or sender_user["requested_role"])
    if role == "reviewer":
        raise CustodyError("Independent Reviewers have read-only custody access and cannot initiate transfers.", 403)

    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise CustodyError("Evidence record not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    if not case_row:
        raise CustodyError("Associated case not found.", 404)

    current_holder = ev["current_custodian_id"] or ev["registered_by"]
    if int(current_holder) != int(sender_user["id"]):
        raise CustodyError("Only the current custodian can initiate a custody transfer.", 403)
    if int(to_user_id) == int(sender_user["id"]):
        raise CustodyError("Cannot transfer evidence custody to yourself.")

    recipient = db.execute("SELECT * FROM users WHERE id = ? AND account_status = 'Active'", (to_user_id,)).fetchone()
    if not recipient:
        raise CustodyError("Target recipient is not an active user.")
    if int(to_user_id) not in (case_row["investigator_id"], case_row["examiner_id"], case_row["reviewer_id"]):
        raise CustodyError("Recipient is not assigned to this investigation case.", 403)

    pending = db.execute("SELECT id FROM custody_transfers WHERE evidence_db_id = ? AND status = 'Pending'", (evidence_db_id,)).fetchone()
    if pending:
        raise CustodyError("A pending custody transfer already exists for this evidence item.", 409)

    # Pre-transfer integrity check if enabled or if hashes already exist
    pre_status = "Verified" if (ev["integrity_status"] == "Verified") else "Pending"
    pre_vref = ""
    if require_integrity_check:
        pre = run_pre_transfer_integrity_check(sender_user, evidence_db_id)
        pre_status = pre["status"]
        pre_vref = pre.get("verification_ref", "")
        if pre_status in ("Hash Mismatch", "Blockchain Proof Mismatch"):
            db.execute(
                "INSERT INTO custody_alerts (alert_ref, evidence_db_id, case_db_id, severity, alert_type, description, recommended_action, status, detected_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (f"CAL-{uuid.uuid4().hex[:8].upper()}", ev["id"], case_row["id"], "Critical", pre_status, pre.get("detail", "Pre-transfer mismatch"), "Review integrity incident before transfer", "Open", utc_now_iso()),
            )
            db.commit()
            raise CustodyError(f"Transfer blocked: {pre_status} ({pre_vref}).", 409)

    transfer_ref = f"TRF-{uuid.uuid4().hex[:8].upper()}"
    now_iso = utc_now_iso()
    exp_iso = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    cur = db.execute(
        """
        INSERT INTO custody_transfers (
            transfer_ref, case_db_id, evidence_db_id, from_user_id, to_user_id,
            purpose, location, method, condition_at_send, seal_ref, remarks, status,
            transfer_type, source_location, destination_location, expected_return_date,
            expires_at, pre_verification_ref, pre_verification_status, requested_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            transfer_ref, case_row["id"], evidence_db_id, sender_user["id"], to_user_id,
            purpose.strip(), location.strip(), method.strip(), condition_at_send.strip(),
            (seal_ref or "").strip(), (remarks or "").strip(),
            transfer_type, source_location or location.strip(), destination_location or location.strip(),
            expected_return_date, exp_iso, pre_vref, pre_status, now_iso,
        ),
    )
    transfer_id = cur.lastrowid

    _append_custody_event(case_row["id"], evidence_db_id, transfer_id, "Transfer Requested", sender_user, sender_user["id"], to_user_id, f"{purpose} ({method})")
    dest = url_for("dashboard.investigator_custody") if has_request_context() else "/investigator/custody"
    create_notification(to_user_id, f"Incoming Custody Transfer: {ev['evidence_id']}", f"{sender_user['full_name']} initiated transfer {transfer_ref} for {ev['evidence_id']}.", "Chain of Custody", transfer_ref, dest)
    create_pending_task("REVIEW_CUSTODY_TRANSFER", recipient["assigned_role"] or recipient["requested_role"], "Awaiting Acceptance", f"Review custody transfer {transfer_ref} ({ev['evidence_id']})", dest, transfer_ref, "High", assigned_user_id=to_user_id, case_id=case_row["case_id"], case_title=case_row["title"])
    record_audit_event(sender_user["id"], sender_user["full_name"], sender_user["assigned_role"] or sender_user["requested_role"], "Custody", "Custody handover requested", "Chain of Custody", transfer_ref, result="Success", session_token=session_token)
    db.commit()
    return {"id": transfer_id, "transfer_ref": transfer_ref, "pre_verification_status": pre_status}


def accept_custody_transfer(
    recipient_user,
    transfer_id: int,
    acceptance_condition: str,
    acceptance_remarks: str = "",
    session_token: str = None,
    receipt_location: str = "",
) -> Dict[str, Any]:
    db = get_db()
    role = resolve_role_id(recipient_user["assigned_role"] or recipient_user["requested_role"])
    if role == "reviewer":
        raise CustodyError("Independent Reviewers cannot accept physical/digital evidence custody.", 403)

    now_iso = utc_now_iso()
    try:
        db.execute("BEGIN IMMEDIATE")
        trf = db.execute("SELECT * FROM custody_transfers WHERE id = ?", (transfer_id,)).fetchone()
        if not trf:
            raise CustodyError("Custody transfer not found.", 404)
        if int(trf["to_user_id"]) != int(recipient_user["id"]):
            raise CustodyError("You are not the designated recipient of this transfer.", 403)
        if trf["status"] != "Pending":
            raise CustodyError("This custody transfer has already been processed.", 409)

        ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (trf["evidence_db_id"],)).fetchone()
        holder = ev["current_custodian_id"] or ev["registered_by"]
        if int(holder) != int(trf["from_user_id"]):
            raise CustodyError("Sender no longer holds custody of this evidence.", 409)

        cur = db.execute(
            "UPDATE custody_transfers SET status = 'Accepted', acceptance_condition = ?, acceptance_remarks = ?, receipt_location = ?, responded_at = ? WHERE id = ? AND status = 'Pending'",
            ((acceptance_condition or "Intact").strip(), (acceptance_remarks or "").strip(), receipt_location.strip(), now_iso, transfer_id),
        )
        if cur.rowcount != 1:
            raise CustodyError("Concurrent custody acceptance conflict.", 409)

        # Close previous active possession period & compute duration
        prev_p = db.execute("SELECT * FROM custody_possession_periods WHERE evidence_db_id = ? AND is_active = 1", (ev["id"],)).fetchone()
        if prev_p:
            try:
                dur = max(0, int((datetime.fromisoformat(now_iso) - datetime.fromisoformat(prev_p["started_at"])).total_seconds()))
            except Exception:
                dur = 0
            db.execute("UPDATE custody_possession_periods SET ended_at = ?, duration_seconds = ?, is_active = 0 WHERE id = ?", (now_iso, dur, prev_p["id"]))
        db.execute(
            "INSERT INTO custody_possession_periods (evidence_db_id, case_db_id, custodian_id, transfer_id, started_at, is_active) VALUES (?, ?, ?, ?, ?, 1)",
            (ev["id"], trf["case_db_id"], recipient_user["id"], transfer_id, now_iso),
        )

        db.execute("UPDATE evidence_items SET current_custodian_id = ? WHERE id = ?", (recipient_user["id"], ev["id"]))
        _append_custody_event(trf["case_db_id"], ev["id"], transfer_id, "Custody Accepted", recipient_user, trf["from_user_id"], recipient_user["id"], acceptance_remarks or "Accepted")
        complete_pending_tasks_for_record("REVIEW_CUSTODY_TRANSFER", trf["transfer_ref"])
        create_notification(trf["from_user_id"], f"Custody Accepted: {trf['transfer_ref']}", f"{recipient_user['full_name']} accepted custody of {ev['evidence_id']}.", "Chain of Custody", trf["transfer_ref"])
        record_audit_event(recipient_user["id"], recipient_user["full_name"], recipient_user["assigned_role"] or recipient_user["requested_role"], "Custody", "Custody accepted", "Chain of Custody", trf["transfer_ref"], result="Success", session_token=session_token)
        db.commit()
    except CustodyError:
        db.rollback()
        raise

    # Best-effort non-blocking outbox sync (never rolls back real-world handover if RPC is offline)
    sync_res = sync_custody_outbox(ev["id"], network="ganache")
    return {"transfer_ref": trf["transfer_ref"], "status": "Accepted", "blockchain_sync": sync_res}


def reject_custody_transfer(
    recipient_user,
    transfer_id: int,
    rejection_reason: str,
    session_token: str = None,
) -> Dict[str, Any]:
    reason_c = (rejection_reason or "").strip()
    if not reason_c:
        raise CustodyError("A documented rejection reason is required.")
    db = get_db()
    now_iso = utc_now_iso()
    trf = db.execute("SELECT * FROM custody_transfers WHERE id = ?", (transfer_id,)).fetchone()
    if not trf:
        raise CustodyError("Transfer not found.", 404)
    if int(trf["to_user_id"]) != int(recipient_user["id"]):
        raise CustodyError("Unauthorized rejection attempt.", 403)
    if trf["status"] != "Pending":
        raise CustodyError("Transfer is no longer pending.", 409)

    db.execute("UPDATE custody_transfers SET status = 'Rejected', rejection_reason = ?, responded_at = ? WHERE id = ?", (reason_c, now_iso, transfer_id))
    _append_custody_event(trf["case_db_id"], trf["evidence_db_id"], transfer_id, "Custody Rejected", recipient_user, trf["from_user_id"], recipient_user["id"], reason_c)
    complete_pending_tasks_for_record("REVIEW_CUSTODY_TRANSFER", trf["transfer_ref"])
    create_notification(trf["from_user_id"], f"Custody Rejected: {trf['transfer_ref']}", f"{recipient_user['full_name']} rejected custody transfer. Reason: {reason_c}", "Chain of Custody", trf["transfer_ref"])
    record_audit_event(recipient_user["id"], recipient_user["full_name"], recipient_user["assigned_role"] or recipient_user["requested_role"], "Custody", "Custody rejected", "Chain of Custody", trf["transfer_ref"], reason=reason_c, result="Success", session_token=session_token)
    db.commit()
    return {"transfer_ref": trf["transfer_ref"], "status": "Rejected"}


def cancel_custody_transfer(sender_user, transfer_id: int, reason: str, session_token: str = None) -> Dict[str, Any]:
    reason_c = (reason or "").strip() or "Cancelled by sender"
    db = get_db()
    now_iso = utc_now_iso()
    trf = db.execute("SELECT * FROM custody_transfers WHERE id = ?", (transfer_id,)).fetchone()
    if not trf:
        raise CustodyError("Transfer not found.", 404)
    if int(trf["from_user_id"]) != int(sender_user["id"]):
        raise CustodyError("Only the sending custodian can cancel this pending transfer.", 403)
    if trf["status"] != "Pending":
        raise CustodyError("Only pending transfers can be cancelled.", 409)

    db.execute("UPDATE custody_transfers SET status = 'Cancelled', cancelled_at = ?, cancel_reason = ?, responded_at = ? WHERE id = ?", (now_iso, reason_c, now_iso, transfer_id))
    _append_custody_event(trf["case_db_id"], trf["evidence_db_id"], transfer_id, "Transfer Cancelled", sender_user, trf["from_user_id"], trf["to_user_id"], reason_c)
    complete_pending_tasks_for_record("REVIEW_CUSTODY_TRANSFER", trf["transfer_ref"])
    create_notification(trf["to_user_id"], f"Transfer Cancelled: {trf['transfer_ref']}", f"{sender_user['full_name']} cancelled transfer {trf['transfer_ref']}.", "Chain of Custody", trf["transfer_ref"])
    db.commit()
    return {"transfer_ref": trf["transfer_ref"], "status": "Cancelled"}


def raise_custody_dispute(user, evidence_db_id: int, category: str, description: str, related_event_id: str = "", session_token: str = None) -> str:
    if not (description or "").strip():
        raise CustodyError("Dispute description is required.")
    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise CustodyError("Evidence not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    now = utc_now_iso()
    dref = f"DSP-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        "INSERT INTO custody_disputes (dispute_ref, evidence_db_id, case_db_id, related_event_id, category, description, status, submitted_by, assigned_reviewer_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (dref, ev["id"], case_row["id"], related_event_id, category.strip(), description.strip(), "Open", user["id"], case_row["reviewer_id"], now),
    )
    _append_custody_event(case_row["id"], ev["id"], None, "Dispute Raised", user, None, None, f"[{dref}] {category}: {description.strip()}")
    notify_active_admins(f"Custody Dispute {dref}", f"{category} raised on {ev['evidence_id']} ({case_row['case_id']}).", "Chain of Custody", dref, "/admin/custody")
    db.commit()
    return dref


def resolve_custody_dispute(admin_user, dispute_id: int, resolution_remarks: str, session_token: str = None) -> None:
    role = resolve_role_id(admin_user["assigned_role"] or admin_user["requested_role"])
    if role != "admin":
        raise CustodyError("Only Administrators can resolve custody disputes.", 403)
    if not (resolution_remarks or "").strip():
        raise CustodyError("Resolution remarks are required.")
    db = get_db()
    d = db.execute("SELECT * FROM custody_disputes WHERE id = ?", (dispute_id,)).fetchone()
    if not d:
        raise CustodyError("Dispute not found.", 404)
    now = utc_now_iso()
    db.execute("UPDATE custody_disputes SET status = 'Resolved', resolution_remarks = ?, resolved_by = ?, resolved_at = ? WHERE id = ?", (resolution_remarks.strip(), admin_user["id"], now, dispute_id))
    _append_custody_event(d["case_db_id"], d["evidence_db_id"], None, "Dispute Resolved", admin_user, None, None, f"[{d['dispute_ref']}] {resolution_remarks.strip()}")
    db.commit()


def detect_custody_anomalies(evidence_db_id: int) -> List[Dict[str, Any]]:
    """Inspect sequence continuity, previous commitment links, and outbox failures."""
    db = get_db()
    events = db.execute("SELECT * FROM custody_events WHERE evidence_db_id = ? ORDER BY id ASC", (evidence_db_id,)).fetchall()
    anomalies: List[Dict[str, Any]] = []
    expected_seq = 1
    prev_c = "0x" + "00" * 32
    for e in events:
        if e["seq_no"] and int(e["seq_no"]) != expected_seq:
            anomalies.append({"type": "Sequence Gap", "severity": "High", "detail": f"Expected seq {expected_seq}, got {e['seq_no']} at {e['event_id']}"})
        if e["previous_commitment"] and e["previous_commitment"] != prev_c:
            anomalies.append({"type": "Previous Commitment Mismatch", "severity": "Critical", "detail": f"Chain link mismatch at {e['event_id']}"})
        prev_c = e["event_commitment"] or prev_c
        expected_seq += 1
    return anomalies


def get_custody_workspace_context(
    user,
    filter_type: str = "all",
    search: str = "",
    event_type_filter: str = "All",
) -> Dict[str, Any]:
    """Assemble real-data Chain of Custody workspace context for all 4 roles."""
    db = get_db()
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    uid = user["id"]

    if role == "admin":
        ev_rows = db.execute(
            """SELECT e.*, c.case_id, c.title AS case_title, u.full_name AS custodian_name
               FROM evidence_items e
               JOIN cases c ON e.case_db_id = c.id
               LEFT JOIN users u ON COALESCE(e.current_custodian_id, e.registered_by) = u.id
               ORDER BY e.id DESC"""
        ).fetchall()
        trf_rows = db.execute(
            """SELECT ct.*, e.evidence_id AS ev_code, e.filename, c.case_id, uf.full_name AS from_name, uf.assigned_role AS from_role, ut.full_name AS to_name, ut.assigned_role AS to_role
               FROM custody_transfers ct
               JOIN evidence_items e ON ct.evidence_db_id = e.id
               JOIN cases c ON ct.case_db_id = c.id
               JOIN users uf ON ct.from_user_id = uf.id
               JOIN users ut ON ct.to_user_id = ut.id
               ORDER BY ct.id DESC LIMIT 80"""
        ).fetchall()
        evt_rows = db.execute(
            """SELECT ce.*, e.evidence_id AS ev_code, c.case_id, cbp.tx_hash AS proof_tx, cbp.block_number AS proof_block, cbp.status AS proof_status
               FROM custody_events ce
               JOIN evidence_items e ON ce.evidence_db_id = e.id
               JOIN cases c ON ce.case_db_id = c.id
               LEFT JOIN custody_blockchain_proofs cbp ON cbp.custody_event_id = ce.id
               ORDER BY ce.id DESC LIMIT 120"""
        ).fetchall()
        dsp_rows = db.execute("SELECT d.*, e.evidence_id AS ev_code, c.case_id, u.full_name AS submitter_name FROM custody_disputes d JOIN evidence_items e ON d.evidence_db_id = e.id JOIN cases c ON d.case_db_id = c.id JOIN users u ON d.submitted_by = u.id ORDER BY d.id DESC").fetchall()
        alt_rows = db.execute("SELECT a.*, e.evidence_id AS ev_code, c.case_id FROM custody_alerts a JOIN evidence_items e ON a.evidence_db_id = e.id JOIN cases c ON a.case_db_id = c.id ORDER BY a.id DESC").fetchall()
    else:
        ev_rows = db.execute(
            """SELECT e.*, c.case_id, c.title AS case_title, u.full_name AS custodian_name
               FROM evidence_items e
               JOIN cases c ON e.case_db_id = c.id
               LEFT JOIN users u ON COALESCE(e.current_custodian_id, e.registered_by) = u.id
               WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)
               ORDER BY e.id DESC""",
            (uid, uid, uid),
        ).fetchall()
        trf_rows = db.execute(
            """SELECT ct.*, e.evidence_id AS ev_code, e.filename, c.case_id, uf.full_name AS from_name, uf.assigned_role AS from_role, ut.full_name AS to_name, ut.assigned_role AS to_role
               FROM custody_transfers ct
               JOIN evidence_items e ON ct.evidence_db_id = e.id
               JOIN cases c ON ct.case_db_id = c.id
               JOIN users uf ON ct.from_user_id = uf.id
               JOIN users ut ON ct.to_user_id = ut.id
               WHERE (ct.from_user_id = ? OR ct.to_user_id = ? OR c.reviewer_id = ?)
               ORDER BY ct.id DESC LIMIT 80""",
            (uid, uid, uid),
        ).fetchall()
        evt_rows = db.execute(
            """SELECT ce.*, e.evidence_id AS ev_code, c.case_id, cbp.tx_hash AS proof_tx, cbp.block_number AS proof_block, cbp.status AS proof_status
               FROM custody_events ce
               JOIN evidence_items e ON ce.evidence_db_id = e.id
               JOIN cases c ON ce.case_db_id = c.id
               LEFT JOIN custody_blockchain_proofs cbp ON cbp.custody_event_id = ce.id
               WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)
               ORDER BY ce.id DESC LIMIT 120""",
            (uid, uid, uid),
        ).fetchall()
        dsp_rows = db.execute("SELECT d.*, e.evidence_id AS ev_code, c.case_id, u.full_name AS submitter_name FROM custody_disputes d JOIN evidence_items e ON d.evidence_db_id = e.id JOIN cases c ON d.case_db_id = c.id JOIN users u ON d.submitted_by = u.id WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?) ORDER BY d.id DESC", (uid, uid, uid)).fetchall()
        alt_rows = db.execute("SELECT a.*, e.evidence_id AS ev_code, c.case_id FROM custody_alerts a JOIN evidence_items e ON a.evidence_db_id = e.id JOIN cases c ON a.case_db_id = c.id WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?) ORDER BY a.id DESC", (uid, uid, uid)).fetchall()

    evidence_list = [dict(r) for r in ev_rows]
    my_custody = [e for e in evidence_list if int(e.get("current_custodian_id") or e.get("registered_by") or 0) == int(uid)]
    transfers = [dict(r) for r in trf_rows]
    incoming = [t for t in transfers if int(t["to_user_id"]) == int(uid) and t["status"] == "Pending"]
    outgoing = [t for t in transfers if int(t["from_user_id"]) == int(uid) and t["status"] == "Pending"]
    completed = [t for t in transfers if t["status"] == "Accepted"]
    timeline = [dict(r) for r in evt_rows]
    if event_type_filter and event_type_filter != "All":
        timeline = [t for t in timeline if t["event_type"] == event_type_filter]
    if search:
        q = search.strip().lower()
        timeline = [t for t in timeline if q in t["event_id"].lower() or q in t["ev_code"].lower() or q in t["case_id"].lower()]

    disputes = [dict(r) for r in dsp_rows]
    alerts = [dict(r) for r in alt_rows]
    recipients = [dict(r) for r in db.execute("SELECT id, full_name, assigned_role FROM users WHERE account_status = 'Active' AND id != ? AND LOWER(COALESCE(assigned_role,'')) != 'reviewer'", (uid,)).fetchall()]
    confirmed_proofs = [t for t in timeline if t.get("proof_status") == "Confirmed"]

    counts = {
        "in_my_custody": len(my_custody),
        "incoming": len(incoming),
        "outgoing": len(outgoing),
        "completed": len(completed),
        "alerts": len([a for a in alerts if a["status"] == "Open"]),
        "blockchain_confirmed": len(confirmed_proofs),
    }

    from backend.services.activity_timeline_service import (
        get_current_responsibility_panel,
        query_unified_timeline,
        reconstruct_all_historical_timelines,
    )
    if db.execute("SELECT COUNT(*) AS c FROM forensic_activity_events").fetchone()["c"] == 0:
        reconstruct_all_historical_timelines()

    if role == "admin":
        case_rows = db.execute("SELECT id, case_id, title, status FROM cases WHERE status != 'Archived' ORDER BY id DESC").fetchall()
    else:
        case_rows = db.execute(
            "SELECT id, case_id, title, status FROM cases WHERE (investigator_id = ? OR examiner_id = ? OR reviewer_id = ? OR created_by = ?) AND status != 'Archived' ORDER BY id DESC",
            (uid, uid, uid, uid),
        ).fetchall()
    cases_list = [dict(r) for r in case_rows]
    selected_case_db_id = None
    if search:
        for cr in cases_list:
            if search.strip().lower() in cr["case_id"].lower():
                selected_case_db_id = cr["id"]
                break
    if not selected_case_db_id and cases_list:
        selected_case_db_id = cases_list[0]["id"]

    responsibility_panel = get_current_responsibility_panel(selected_case_db_id) if selected_case_db_id else {}
    unified = query_unified_timeline(user, {"case_id": str(selected_case_db_id) if selected_case_db_id else "", "search": search})
    officers_list = [dict(r) for r in db.execute("SELECT id, full_name, assigned_role FROM users WHERE account_status = 'Active' ORDER BY full_name ASC").fetchall()]

    return {
        "role": role,
        "counts": counts,
        "evidence_list": evidence_list,
        "my_custody": my_custody,
        "transfers": transfers,
        "incoming": incoming,
        "outgoing": outgoing,
        "timeline": timeline,
        "confirmed_proofs": confirmed_proofs,
        "disputes": disputes,
        "alerts": alerts,
        "recipients": recipients,
        "purposes": TRANSFER_PURPOSES,
        "transfer_types": TRANSFER_TYPES,
        "cases_list": cases_list,
        "selected_case_db_id": selected_case_db_id,
        "responsibility_panel": responsibility_panel,
        "unified_timeline": unified["events"],
        "officers_list": officers_list,
    }


def create_custody_wallet_challenge(user, transfer_id: int, wallet_address: str, tab_binding_id: str, chain_id: int = 1) -> Dict[str, Any]:
    normalized, checksummed = normalize_wallet(wallet_address)
    db = get_db()
    linked = db.execute("SELECT normalized_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
    if not linked or linked["normalized_wallet_address"] != normalized:
        raise WalletVerificationError("WALLET_MISMATCH", "Signing wallet does not match your authorized linked wallet.", 403)

    trf = db.execute("SELECT ct.*, c.case_id, e.evidence_id FROM custody_transfers ct JOIN cases c ON ct.case_db_id = c.id JOIN evidence_items e ON ct.evidence_db_id = e.id WHERE ct.id = ?", (transfer_id,)).fetchone()
    if not trf or trf["status"] != "Pending":
        raise WalletVerificationError("INVALID_TRANSFER", "Pending custody transfer not found.", 404)

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=5)
    nonce = secrets.token_hex(16)
    ch_ref = f"CACK-{uuid.uuid4().hex[:10].upper()}"
    domain = current_app.config["APP_DOMAIN"]
    msg = (
        f"{domain} custody acknowledgement:\n"
        f"Wallet: {checksummed}\n"
        f"Action: Acknowledge Evidence Custody Transfer\n"
        f"Case: {trf['case_id']}\n"
        f"Evidence: {trf['evidence_id']}\n"
        f"Transfer: {trf['transfer_ref']}\n"
        f"Nonce: {nonce}\n"
        f"Issued At: {now_dt.isoformat()}\n"
        f"Expiration Time: {exp_dt.isoformat()}"
    )
    db.execute(
        "INSERT INTO wallet_challenges (user_id, tab_binding_id, wallet_address, challenge_reference, nonce, expected_message, chain_id, issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (user["id"], tab_binding_id, normalized, ch_ref, nonce, msg, int(chain_id), now_dt.isoformat(), exp_dt.isoformat()),
    )
    db.commit()
    return {"challenge_reference": ch_ref, "message": msg, "wallet_address": checksummed}


def verify_custody_wallet_acknowledgement(user, transfer_id: int, challenge_reference: str, wallet_address: str, signature: str) -> Dict[str, Any]:
    normalized, checksummed = normalize_wallet(wallet_address)
    db = get_db()
    ch = db.execute("SELECT * FROM wallet_challenges WHERE challenge_reference = ? AND user_id = ?", (challenge_reference, user["id"])).fetchone()
    if not ch or ch["consumed_at"] is not None:
        raise WalletVerificationError("INVALID_CHALLENGE", "Custody challenge invalid or already consumed.")
    if datetime.fromisoformat(ch["expires_at"]) < datetime.now(timezone.utc):
        raise WalletVerificationError("CHALLENGE_EXPIRED", "Custody acknowledgement challenge expired.", 410)
    if ch["wallet_address"] != normalized:
        raise WalletVerificationError("WALLET_CHANGED", "Wallet address mismatch.")

    try:
        rec = Account.recover_message(encode_defunct(text=ch["expected_message"]), signature=signature)
    except Exception:
        raise WalletVerificationError("SIGNATURE_FAILED", "Signature verification failed.")
    if rec.lower() != normalized:
        raise WalletVerificationError("SIGNER_MISMATCH", "Signature does not match linked wallet.")

    now_iso = utc_now_iso()
    db.execute("UPDATE wallet_challenges SET consumed_at = ? WHERE id = ?", (now_iso, ch["id"]))
    db.execute(
        "INSERT INTO custody_acknowledgements (transfer_id, user_id, wallet_address, challenge_nonce, signed_message, signature, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (transfer_id, user["id"], checksummed, ch["nonce"], ch["expected_message"], signature, now_iso),
    )
    db.commit()
    return {"verified": True, "wallet_address": checksummed, "verified_at": now_iso}
