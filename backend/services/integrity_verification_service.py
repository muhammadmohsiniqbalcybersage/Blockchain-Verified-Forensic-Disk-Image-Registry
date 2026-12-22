"""Phase 14: Advanced Three-Way Forensic Integrity Verification Engine."""

import hashlib
import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.blockchain_service import (
    _get_web3_and_contract,
    build_etherscan_url,
    build_evidence_commitment,
)
from backend.services.hash_engine_service import (
    DEFAULT_CHUNK_SIZE,
    _resolve_evidence_files,
)
from backend.services.notification_service import create_notification, notify_active_admins

ENGINE_VERSION = "14.0.0"

VERIFICATION_MODES = (
    ("MODE_01_REGISTERED", "Registered Original Evidence Verification"),
    ("MODE_02_COPY", "Independent Evidence Copy Verification"),
    ("MODE_03_BLOCKCHAIN_ONLY", "Blockchain Commitment Verification"),
    ("MODE_04_THREE_WAY", "Complete Three-Way Verification"),
    ("MODE_05_DUAL_NETWORK", "Dual-Network Verification"),
)

VALID_MODE_KEYS = {m[0] for m in VERIFICATION_MODES}


class IntegrityVerificationError(Exception):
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


def _audit_iv(user, action: str, record_ref: str, reason: str, result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        user["id"],
        user["full_name"],
        resolve_role_id(user["assigned_role"] or user["requested_role"]),
        "Integrity Verification",
        action,
        "IntegrityVerification",
        record_ref,
        new_value=reason,
        result=result,
        session_token=session_token,
    )


def _compute_stream_hashes(
    file_entries: List[Dict[str, Any]],
    job_conn=None,
    job_ref: str = "",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Tuple[str, str, int, int, bool]:
    """Stream one or more ordered files in binary read-only mode, computing SHA-256 and SHA-512 in a single pass."""
    t0 = time.monotonic()
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    total_processed = 0

    # Capture before-processing file metadata
    before_meta: List[Tuple[Path, int, int]] = []
    for entry in file_entries:
        p = Path(entry["path"])
        if not p.exists() or not p.is_file():
            raise FileNotFoundError(f"Evidence file missing: {p.name}")
        st = p.stat()
        before_meta.append((p, st.st_size, st.st_mtime_ns))

    for p, _, _ in before_meta:
        with open(p, "rb") as fh:
            while True:
                if job_conn and job_ref:
                    row = job_conn.execute(
                        "SELECT cancel_requested FROM verification_jobs WHERE job_ref = ?",
                        (job_ref,),
                    ).fetchone()
                    if row and row["cancel_requested"]:
                        return "", "", total_processed, int((time.monotonic() - t0) * 1000), True
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                h256.update(chunk)
                h512.update(chunk)
                total_processed += len(chunk)
                if job_conn and job_ref:
                    elapsed = max(0.001, time.monotonic() - t0)
                    speed = round((total_processed / (1024 * 1024)) / elapsed, 2)
                    job_conn.execute(
                        "UPDATE verification_jobs SET processed_bytes = ?, speed_mb_s = ?, updated_at = ? WHERE job_ref = ?",
                        (total_processed, speed, utc_now_iso(), job_ref),
                    )
                    job_conn.commit()

    # Validate file did not change during processing
    for p, old_sz, old_mt in before_meta:
        if not p.exists():
            raise RuntimeError(f"File disappeared during processing: {p.name}")
        st2 = p.stat()
        if st2.st_size != old_sz or st2.st_mtime_ns != old_mt:
            raise RuntimeError(f"Evidence file modified during verification processing: {p.name}")

    dur_ms = max(1, int((time.monotonic() - t0) * 1000))
    return h256.hexdigest(), h512.hexdigest(), total_processed, dur_ms, False


def _retrieve_on_chain_proof(
    network: str,
    evidence_ref_hex: str,
    expected_tx_hash: str = "",
) -> Dict[str, Any]:
    """Directly query deployed Solidity EvidenceRegistry contract & receipt (never substitutes DB cache)."""
    try:
        w3, contract, meta = _get_web3_and_contract(network)
    except Exception as exc:
        return {"reachable": False, "error": str(exc), "network_key": network}

    if not w3 or not contract:
        return {
            "reachable": False,
            "error": f"{meta.get('network_name', network)} RPC or deployed contract is unavailable.",
            "network_key": meta.get("network_key", network),
            "network_name": meta.get("network_name", network),
            "expected_chain_id": meta.get("expected_chain_id"),
        }

    try:
        actual_chain_id = w3.eth.chain_id
        expected_chain_id = meta.get("expected_chain_id")
        chain_valid = (expected_chain_id is None) or (actual_chain_id == expected_chain_id)
        if not chain_valid:
            return {
                "reachable": True,
                "chain_valid": False,
                "actual_chain_id": actual_chain_id,
                "expected_chain_id": expected_chain_id,
                "contract_address": contract.address,
                "error": f"Chain ID mismatch: expected {expected_chain_id}, got {actual_chain_id}",
                "network_key": meta["network_key"],
                "network_name": meta["network_name"],
            }

        ref_b = bytes.fromhex(evidence_ref_hex[2:])
        on_chain = contract.functions.getEvidenceProof(ref_b).call()
        # (exists, evidenceRef, commitmentHash, schemaVersion, timestamp, registrar)
        exists = bool(on_chain[0])
        if not exists:
            return {
                "reachable": True,
                "chain_valid": True,
                "contract_valid": True,
                "found": False,
                "actual_chain_id": actual_chain_id,
                "contract_address": contract.address,
                "network_key": meta["network_key"],
                "network_name": meta["network_name"],
            }

        on_chain_comm = "0x" + on_chain[1].hex().lstrip("0x")
        receipt_valid = False
        event_valid = False
        block_valid = False
        block_num = None
        block_hash = ""
        confs = 0
        tx_hash = expected_tx_hash

        if tx_hash:
            try:
                rcpt = w3.eth.get_transaction_receipt(tx_hash)
                receipt_valid = (rcpt is not None and int(rcpt.status) == 1)
                if rcpt:
                    block_num = int(rcpt.blockNumber)
                    blk = w3.eth.get_block(block_num)
                    if blk and blk.hash:
                        block_hash = blk.hash.hex()
                        if not block_hash.startswith("0x"):
                            block_hash = "0x" + block_hash
                        rcpt_bhash = rcpt.blockHash.hex() if rcpt.blockHash else ""
                        if rcpt_bhash and not rcpt_bhash.startswith("0x"):
                            rcpt_bhash = "0x" + rcpt_bhash
                        block_valid = (rcpt_bhash.lower() == block_hash.lower())
                    latest = w3.eth.block_number
                    confs = max(1, (latest - block_num) + 1)
                    try:
                        decoded = contract.events.EvidenceRegistered().process_receipt(rcpt)
                        event_valid = len(decoded) > 0
                    except Exception:
                        event_valid = False
            except Exception:
                receipt_valid = False
                block_valid = False

        return {
            "reachable": True,
            "chain_valid": True,
            "contract_valid": True,
            "found": True,
            "actual_chain_id": actual_chain_id,
            "contract_address": contract.address,
            "on_chain_commitment": on_chain_comm,
            "schema_version": int(on_chain[4]),
            "on_chain_timestamp": int(on_chain[2]),
            "registrar": on_chain[3],
            "tx_hash": tx_hash,
            "receipt_valid": receipt_valid,
            "event_valid": event_valid,
            "block_valid": block_valid,
            "block_number": block_num,
            "block_hash": block_hash,
            "confirmation_count": confs,
            "confirmation_threshold": meta.get("confirmation_threshold", 1),
            "explorer_url": build_etherscan_url("tx", tx_hash, meta["network_key"]) if tx_hash else None,
            "network_key": meta["network_key"],
            "network_name": meta["network_name"],
        }
    except Exception as exc:
        return {"reachable": False, "error": str(exc), "network_key": network}


def _record_integrity_incident_and_notify(
    conn,
    ev_row,
    case_row,
    actor_user,
    verification_ref: str,
    summary: str,
) -> str:
    now = utc_now_iso()
    cnt = conn.execute("SELECT COUNT(*) AS c FROM integrity_incidents").fetchone()["c"] or 0
    inc_ref = f"INC-{now[:4]}-{cnt + 1:05d}"
    conn.execute(
        """
        INSERT INTO integrity_incidents (
            incident_ref, case_db_id, evidence_db_id, severity, finding_summary,
            status, responsible_user_id, detected_at
        ) VALUES (?, ?, ?, 'Critical', ?, 'Open', ?, ?)
        """,
        (inc_ref, case_row["id"], ev_row["id"], f"[{verification_ref}] {summary}", actor_user["id"], now),
    )
    conn.execute("UPDATE evidence_items SET integrity_status = 'Mismatch' WHERE id = ?", (ev_row["id"],))
    conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_row["id"]))

    # Notify Investigator, Reviewer, and Admins
    for uid in {case_row["investigator_id"], case_row["reviewer_id"]}:
        if uid:
            create_notification(
                uid,
                f"Integrity Mismatch Detected ({ev_row['evidence_id']})",
                f"Verification {verification_ref} detected byte-level mismatch on {ev_row['evidence_id']} ({case_row['case_id']}).",
                "Integrity Verification",
                inc_ref,
                "/investigator/integrity" if uid == case_row["investigator_id"] else "/reviewer/evidence-verification",
            )
    notify_active_admins(
        f"Critical Integrity Incident {inc_ref}",
        f"Three-Way Verification {verification_ref} flagged {ev_row['evidence_id']} ({case_row['case_id']}).",
        "Integrity Verification",
        inc_ref,
        "/admin/integrity-alerts",
    )

    if case_row["examiner_id"]:
        conn.execute(
            """
            INSERT INTO pending_tasks (
                task_id, case_id, case_title, task_type, priority,
                assigned_user_id, assigned_role, current_stage, required_action,
                action_url, related_record_ref, status, created_at
            ) VALUES (?, ?, ?, 'Re-examination', 'Critical', ?, 'examiner', 'Integrity Alert', 'Inspect Incident', '/examiner/integrity-alerts', ?, 'Pending', ?)
            """,
            (
                f"TSK-{uuid.uuid4().hex[:8].upper()}",
                case_row["case_id"],
                case_row["title"],
                case_row["examiner_id"],
                inc_ref,
                now,
            ),
        )
    return inc_ref


def execute_three_way_verification(
    user,
    evidence_db_id: int,
    mode: str = "MODE_04_THREE_WAY",
    network: str = "ganache",
    purpose: str = "Routine Three-Way Integrity Verification",
    override_scope: Optional[str] = None,
    copy_file_path: Optional[str] = None,
    copy_filename: Optional[str] = None,
    override_tx_hash: Optional[str] = None,
    session_token: str = None,
    job_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Run genuine three-way forensic integrity verification and persist immutable record."""
    if mode not in VALID_MODE_KEYS:
        raise IntegrityVerificationError("Unsupported verification mode.", 400)
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    if role not in ("admin", "examiner", "reviewer"):
        raise IntegrityVerificationError("Only Forensic Examiners, Reviewers, or Administrators may execute verification.", 403)

    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise IntegrityVerificationError("Evidence record not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    if not case_row or not _user_can_access_case(user, case_row):
        raise IntegrityVerificationError("Unauthorized case access.", 403)

    now = utc_now_iso()
    cnt = db.execute("SELECT COUNT(*) AS c FROM three_way_verifications").fetchone()["c"] or 0
    vref = f"VER-{now[:4]}-{cnt + 1:05d}"

    timeline: List[Dict[str, str]] = [
        {"stage": "Verification Requested", "timestamp": now, "detail": f"{mode} on {network}"},
        {"stage": "Evidence Selected", "timestamp": now, "detail": f"{ev['evidence_id']} ({case_row['case_id']})"},
    ]

    # Source 1: Protected Original Baseline
    baseline = db.execute(
        "SELECT * FROM evidence_baselines WHERE evidence_db_id = ? ORDER BY id DESC LIMIT 1",
        (evidence_db_id,),
    ).fetchone()

    orig_sha256 = (baseline["sha256_hash"] if baseline else ev["sha256_hash"]) or ""
    orig_sha512 = (baseline["sha512_hash"] if baseline else ev["sha512_hash"]) or ""
    has_orig_sha256 = bool(orig_sha256.strip())
    has_orig_sha512 = bool(orig_sha512.strip())
    orig_size = int(baseline["file_size_bytes"] if baseline else (ev["file_size_bytes"] or 0))
    orig_scope = (baseline["hashing_scope"] if baseline else (ev["hashing_scope"] or "Raw DD bytes"))
    baseline_id = baseline["id"] if baseline else None

    if not has_orig_sha256 and not has_orig_sha512:
        checks = {
            "check_a_sha256": {"id": "A", "label": "SHA-256 Match", "status": "INCOMPLETE", "detail": "Original baseline missing"},
            "check_b_sha512": {"id": "B", "label": "SHA-512 Match", "status": "INCOMPLETE", "detail": "Original baseline missing"},
            "check_c_baseline_commitment": {"id": "C", "label": "Baseline Commitment Match", "status": "INCOMPLETE", "detail": "Baseline missing"},
            "check_d_recalc_commitment": {"id": "D", "label": "Recalculated Commitment Match", "status": "INCOMPLETE", "detail": "Baseline missing"},
            "check_e_file_size": {"id": "E", "label": "File Size Match", "status": "INCOMPLETE", "detail": "Baseline missing"},
            "check_f_hashing_scope": {"id": "F", "label": "Hashing Scope Match", "status": "INCOMPLETE", "detail": "Baseline missing"},
            "check_g_tx_receipt": {"id": "G", "label": "Blockchain Receipt Valid", "status": "SKIPPED", "detail": "Aborted due to missing baseline"},
            "check_h_network_contract": {"id": "H", "label": "Network & Contract Valid", "status": "SKIPPED", "detail": "Aborted due to missing baseline"},
            "check_i_confirmations": {"id": "I", "label": "Confirmations Valid", "status": "SKIPPED", "detail": "Aborted due to missing baseline"},
            "check_j_block_inclusion": {"id": "J", "label": "Block Inclusion Valid", "status": "SKIPPED", "detail": "Aborted due to missing baseline"},
        }
        return _save_verification_record(
            db, user, role, vref, job_ref, ev, case_row, baseline_id, mode, purpose, network,
            None, "", "", None, "", 0, None,
            orig_sha256, orig_sha512, orig_size, orig_scope,
            "", "", 0, orig_scope,
            "", "", "",
            checks, timeline, "VERIFICATION_INCOMPLETE", "Protected original baseline is missing or incomplete.",
            bool(copy_file_path), copy_filename or "", 0, session_token,
        )

    timeline.append({"stage": "Baseline Retrieved", "timestamp": utc_now_iso(), "detail": f"Scope: {orig_scope}"})
    orig_comm_obj = build_evidence_commitment(ev, baseline)
    orig_commitment = orig_comm_obj["commitment_hex"]
    ev_ref_hex = orig_comm_obj["evidence_ref_hex"]

    # Check scope compatibility BEFORE comparing digests
    current_scope = override_scope or orig_scope
    if current_scope != orig_scope:
        checks = {
            "check_a_sha256": {"id": "A", "label": "SHA-256 Match", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_b_sha512": {"id": "B", "label": "SHA-512 Match", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_c_baseline_commitment": {"id": "C", "label": "Baseline Commitment Match", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_d_recalc_commitment": {"id": "D", "label": "Recalculated Commitment Match", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_e_file_size": {"id": "E", "label": "File Size Match", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_f_hashing_scope": {"id": "F", "label": "Hashing Scope Match", "status": "FAILED", "detail": f"{orig_scope} != {current_scope}"},
            "check_g_tx_receipt": {"id": "G", "label": "Blockchain Receipt Valid", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_h_network_contract": {"id": "H", "label": "Network & Contract Valid", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_i_confirmations": {"id": "I", "label": "Confirmations Valid", "status": "SKIPPED", "detail": "Incompatible scope"},
            "check_j_block_inclusion": {"id": "J", "label": "Block Inclusion Valid", "status": "SKIPPED", "detail": "Incompatible scope"},
        }
        return _save_verification_record(
            db, user, role, vref, job_ref, ev, case_row, baseline_id, mode, purpose, network,
            None, "", "", None, "", 0, None,
            orig_sha256, orig_sha512, orig_size, orig_scope,
            "", "", 0, current_scope,
            orig_commitment, "", "",
            checks, timeline, "INCOMPATIBLE_SCOPE",
            f"Incompatible hashing scope: original is '{orig_scope}', requested '{current_scope}'.",
            bool(copy_file_path), copy_filename or "", 0, session_token,
        )

    # Source 2: Real File Hash Recalculation (unless MODE_03_BLOCKCHAIN_ONLY)
    recalc_sha256 = ""
    recalc_sha512 = ""
    recalc_size = 0
    recalc_commitment = ""
    duration_ms = 0
    file_ok = False
    file_error_code = ""
    file_error_msg = ""

    if mode != "MODE_03_BLOCKCHAIN_ONLY":
        try:
            if copy_file_path:
                cp = Path(copy_file_path)
                if not cp.exists() or not cp.is_file():
                    raise FileNotFoundError(f"Copy file missing: {cp.name}")
                entries = [{"path": str(cp), "size": cp.stat().st_size}]
            else:
                entries, _ = _resolve_evidence_files(db, ev)
            timeline.append({"stage": "File Validated", "timestamp": utc_now_iso(), "detail": f"{len(entries)} file(s) ready"})
            recalc_sha256, recalc_sha512, recalc_size, duration_ms, cancelled = _compute_stream_hashes(entries, db if job_ref else None, job_ref or "")
            if cancelled:
                checks = {"check_f_hashing_scope": {"id": "F", "label": "Hashing Scope Match", "status": "INCOMPLETE", "detail": "Cancelled by user"}}
                return _save_verification_record(
                    db, user, role, vref, job_ref, ev, case_row, baseline_id, mode, purpose, network,
                    None, "", "", None, "", 0, None,
                    orig_sha256, orig_sha512, orig_size, orig_scope,
                    "", "", recalc_size, current_scope,
                    orig_commitment, "", "",
                    checks, timeline, "VERIFICATION_CANCELLED", "Verification cancelled by user.",
                    bool(copy_file_path), copy_filename or "", duration_ms, session_token,
                )
            file_ok = True
            timeline.append({"stage": "SHA-256 Calculated", "timestamp": utc_now_iso(), "detail": recalc_sha256[:16] + "..."})
            timeline.append({"stage": "SHA-512 Calculated", "timestamp": utc_now_iso(), "detail": recalc_sha512[:16] + "..."})
            # Reconstruct recalculated commitment using the SAME original algorithm selection
            recalc_ev_proxy = {
                "evidence_uid": ev["evidence_uid"] if "evidence_uid" in ev.keys() and ev["evidence_uid"] else ev["evidence_id"],
                "evidence_id": ev["evidence_id"],
                "sha256_hash": recalc_sha256 if has_orig_sha256 else "",
                "sha512_hash": recalc_sha512 if has_orig_sha512 else "",
                "file_size_bytes": recalc_size,
                "hashing_scope": current_scope,
            }
            recalc_commitment = build_evidence_commitment(recalc_ev_proxy, None)["commitment_hex"]
        except FileNotFoundError as exc:
            file_error_code = "FILE_UNAVAILABLE"
            file_error_msg = str(exc)
        except Exception as exc:
            file_error_code = "PROCESSING_FAILED"
            file_error_msg = str(exc)

    # Source 3: Direct Blockchain Proof Retrieval (unless MODE_01_REGISTERED / MODE_02_COPY local-only)
    need_blockchain = mode in ("MODE_03_BLOCKCHAIN_ONLY", "MODE_04_THREE_WAY", "MODE_05_DUAL_NETWORK")
    bc_proof_row = db.execute(
        "SELECT * FROM multi_network_proofs WHERE evidence_db_id = ? AND network_key = ? ORDER BY id DESC LIMIT 1",
        (evidence_db_id, network),
    ).fetchone()
    if not bc_proof_row and network == "ganache":
        bc_proof_row = db.execute(
            "SELECT * FROM blockchain_proofs WHERE evidence_db_id = ? ORDER BY id DESC LIMIT 1",
            (evidence_db_id,),
        ).fetchone()
    tx_hash_lookup = override_tx_hash if override_tx_hash is not None else (bc_proof_row["tx_hash"] if bc_proof_row else "")

    bc_live: Dict[str, Any] = {"reachable": False}
    if need_blockchain:
        bc_live = _retrieve_on_chain_proof(network, ev_ref_hex, tx_hash_lookup)
        if bc_live.get("reachable"):
            timeline.append({"stage": "Blockchain Proof Retrieved", "timestamp": utc_now_iso(), "detail": f"{network} Chain {bc_live.get('actual_chain_id')}"})
            if bc_live.get("receipt_valid"):
                timeline.append({"stage": "Transaction Receipt Validated", "timestamp": utc_now_iso(), "detail": f"Block #{bc_live.get('block_number')}"})

    # Dual-network secondary check when MODE_05_DUAL_NETWORK
    dual_extra = None
    if mode == "MODE_05_DUAL_NETWORK":
        other_net = "sepolia" if network == "ganache" else "ganache"
        other_row = db.execute(
            "SELECT * FROM multi_network_proofs WHERE evidence_db_id = ? AND network_key = ? ORDER BY id DESC LIMIT 1",
            (evidence_db_id, other_net),
        ).fetchone()
        other_tx = other_row["tx_hash"] if other_row else ""
        dual_extra = _retrieve_on_chain_proof(other_net, ev_ref_hex, other_tx)

    # Evaluate Checks A-J
    checks: Dict[str, Dict[str, Any]] = {}
    if mode == "MODE_03_BLOCKCHAIN_ONLY":
        checks["check_a_sha256"] = {"id": "A", "label": "SHA-256 Match", "status": "SKIPPED", "detail": "Blockchain-proof-only mode"}
        checks["check_b_sha512"] = {"id": "B", "label": "SHA-512 Match", "status": "SKIPPED", "detail": "Blockchain-proof-only mode"}
        checks["check_e_file_size"] = {"id": "E", "label": "File Size Match", "status": "SKIPPED", "detail": "Blockchain-proof-only mode"}
        checks["check_f_hashing_scope"] = {"id": "F", "label": "Hashing Scope Match", "status": "PASSED", "detail": orig_scope}
    elif not file_ok:
        for cid, lbl in [("check_a_sha256", "SHA-256 Match"), ("check_b_sha512", "SHA-512 Match"), ("check_e_file_size", "File Size Match")]:
            checks[cid] = {"id": cid.split("_")[1].upper(), "label": lbl, "status": "INCOMPLETE", "detail": file_error_msg}
        checks["check_f_hashing_scope"] = {"id": "F", "label": "Hashing Scope Match", "status": "PASSED", "detail": orig_scope}
    else:
        sha256_ok = (recalc_sha256.lower() == orig_sha256.strip().lower()) if has_orig_sha256 else None
        sha512_ok = (recalc_sha512.lower() == orig_sha512.strip().lower()) if has_orig_sha512 else None
        size_ok = (recalc_size == orig_size)
        checks["check_a_sha256"] = (
            {"id": "A", "label": "SHA-256 Match", "status": "PASSED" if sha256_ok else "FAILED", "detail": "Match" if sha256_ok else "Digest mismatch"}
            if has_orig_sha256
            else {"id": "A", "label": "SHA-256 Match", "status": "ALGORITHM_NOT_SELECTED", "detail": "Not selected during original registration"}
        )
        checks["check_b_sha512"] = (
            {"id": "B", "label": "SHA-512 Match", "status": "PASSED" if sha512_ok else "FAILED", "detail": "Match" if sha512_ok else "Digest mismatch"}
            if has_orig_sha512
            else {"id": "B", "label": "SHA-512 Match", "status": "ALGORITHM_NOT_SELECTED", "detail": "Not selected during original registration"}
        )
        checks["check_e_file_size"] = {"id": "E", "label": "File Size Match", "status": "PASSED" if size_ok else "FAILED", "detail": f"{recalc_size} vs {orig_size} bytes"}
        checks["check_f_hashing_scope"] = {"id": "F", "label": "Hashing Scope Match", "status": "PASSED", "detail": orig_scope}

    on_chain_comm = bc_live.get("on_chain_commitment", "")
    if not need_blockchain:
        for cid, lbl in [
            ("check_c_baseline_commitment", "Baseline Commitment Match"),
            ("check_d_recalc_commitment", "Recalculated Commitment Match"),
            ("check_g_tx_receipt", "Blockchain Receipt Valid"),
            ("check_h_network_contract", "Network & Contract Valid"),
            ("check_i_confirmations", "Confirmations Valid"),
            ("check_j_block_inclusion", "Block Inclusion Valid"),
        ]:
            checks[cid] = {"id": cid.split("_")[1].upper(), "label": lbl, "status": "SKIPPED", "detail": "Local verification mode"}
    elif not bc_live.get("reachable"):
        err_d = bc_live.get("error", "Network unreachable")
        for cid, lbl in [
            ("check_c_baseline_commitment", "Baseline Commitment Match"),
            ("check_d_recalc_commitment", "Recalculated Commitment Match"),
            ("check_g_tx_receipt", "Blockchain Receipt Valid"),
            ("check_h_network_contract", "Network & Contract Valid"),
            ("check_i_confirmations", "Confirmations Valid"),
            ("check_j_block_inclusion", "Block Inclusion Valid"),
        ]:
            checks[cid] = {"id": cid.split("_")[1].upper(), "label": lbl, "status": "INCOMPLETE", "detail": err_d}
    elif not bc_live.get("chain_valid"):
        checks["check_h_network_contract"] = {"id": "H", "label": "Network & Contract Valid", "status": "FAILED", "detail": bc_live.get("error", "Chain ID mismatch")}
        for cid, lbl in [("check_c_baseline_commitment", "Baseline Commitment Match"), ("check_d_recalc_commitment", "Recalculated Commitment Match"), ("check_g_tx_receipt", "Blockchain Receipt Valid"), ("check_i_confirmations", "Confirmations Valid"), ("check_j_block_inclusion", "Block Inclusion Valid")]:
            checks[cid] = {"id": cid.split("_")[1].upper(), "label": lbl, "status": "INCOMPLETE", "detail": "Invalid chain ID"}
    elif not bc_live.get("found"):
        checks["check_h_network_contract"] = {"id": "H", "label": "Network & Contract Valid", "status": "PASSED", "detail": f"Chain {bc_live.get('actual_chain_id')}"}
        for cid, lbl in [("check_c_baseline_commitment", "Baseline Commitment Match"), ("check_d_recalc_commitment", "Recalculated Commitment Match"), ("check_g_tx_receipt", "Blockchain Receipt Valid"), ("check_i_confirmations", "Confirmations Valid"), ("check_j_block_inclusion", "Block Inclusion Valid")]:
            checks[cid] = {"id": cid.split("_")[1].upper(), "label": lbl, "status": "FAILED", "detail": "No proof found on contract"}
    else:
        base_comm_ok = (orig_commitment.lower() == on_chain_comm.lower())
        recalc_comm_ok = (recalc_commitment.lower() == on_chain_comm.lower()) if file_ok else None
        rcpt_ok = bool(bc_live.get("receipt_valid")) and bool(bc_live.get("event_valid"))
        blk_ok = bool(bc_live.get("block_valid"))
        conf_ok = (bc_live.get("confirmation_count", 0) >= bc_live.get("confirmation_threshold", 1))
        checks["check_c_baseline_commitment"] = {"id": "C", "label": "Baseline Commitment Match", "status": "PASSED" if base_comm_ok else "FAILED", "detail": "Match" if base_comm_ok else "Baseline vs On-Chain mismatch"}
        checks["check_d_recalc_commitment"] = (
            {"id": "D", "label": "Recalculated Commitment Match", "status": "PASSED" if recalc_comm_ok else "FAILED", "detail": "Match" if recalc_comm_ok else "Recalculated vs On-Chain mismatch"}
            if recalc_comm_ok is not None
            else {"id": "D", "label": "Recalculated Commitment Match", "status": "SKIPPED" if mode == "MODE_03_BLOCKCHAIN_ONLY" else "INCOMPLETE", "detail": "File not hashed"}
        )
        checks["check_g_tx_receipt"] = {"id": "G", "label": "Blockchain Receipt Valid", "status": "PASSED" if rcpt_ok else "FAILED", "detail": "Receipt & event valid" if rcpt_ok else "Missing or invalid receipt/event"}
        checks["check_h_network_contract"] = {"id": "H", "label": "Network & Contract Valid", "status": "PASSED", "detail": f"{bc_live.get('network_name')} ({bc_live.get('actual_chain_id')})"}
        checks["check_i_confirmations"] = {"id": "I", "label": "Confirmations Valid", "status": "PASSED" if conf_ok else "INCOMPLETE", "detail": f"{bc_live.get('confirmation_count', 0)} confirmations"}
        checks["check_j_block_inclusion"] = {"id": "J", "label": "Block Inclusion Valid", "status": "PASSED" if blk_ok else "FAILED", "detail": f"Block #{bc_live.get('block_number')}" if blk_ok else "Block inclusion unverified"}

    timeline.append({"stage": "Commitments Compared", "timestamp": utc_now_iso(), "detail": "All applicable checks evaluated"})

    # Determine Final Classification (never hide confirmed file mismatch!)
    overall_result = "VERIFICATION_INCOMPLETE"
    result_summary = ""
    if file_ok and (checks["check_a_sha256"]["status"] == "FAILED" or checks["check_b_sha512"]["status"] == "FAILED" or checks["check_e_file_size"]["status"] == "FAILED"):
        overall_result = "FILE_INTEGRITY_MISMATCH"
        result_summary = "Freshly recalculated file hashes differ from the protected original baseline within the compared scope."
    elif file_error_code:
        overall_result = file_error_code
        result_summary = file_error_msg
    elif need_blockchain and not bc_live.get("reachable"):
        overall_result = "NETWORK_UNAVAILABLE" if mode == "MODE_03_BLOCKCHAIN_ONLY" else "VERIFICATION_INCOMPLETE"
        result_summary = f"Blockchain network ({network}) is unreachable; local file checks preserved."
    elif need_blockchain and not bc_live.get("chain_valid"):
        overall_result = "BLOCKCHAIN_PROOF_INVALID"
        result_summary = bc_live.get("error", "Chain ID validation failed.")
    elif need_blockchain and not bc_live.get("found"):
        overall_result = "BLOCKCHAIN_PROOF_NOT_FOUND"
        result_summary = "No matching registered commitment exists on the deployed smart contract."
    elif need_blockchain and checks["check_c_baseline_commitment"]["status"] == "FAILED":
        overall_result = "BASELINE_COMMITMENT_MISMATCH" if mode == "MODE_03_BLOCKCHAIN_ONLY" else "COMMITMENT_MISMATCH"
        result_summary = "Reconstructed original baseline commitment differs from the on-chain commitment."
    elif need_blockchain and checks["check_d_recalc_commitment"]["status"] == "FAILED":
        overall_result = "BLOCKCHAIN_PROOF_MISMATCH"
        result_summary = "Recalculated evidence commitment does not match the on-chain commitment."
    elif need_blockchain and (checks["check_g_tx_receipt"]["status"] == "FAILED" or checks["check_j_block_inclusion"]["status"] == "FAILED"):
        overall_result = "BLOCKCHAIN_PROOF_INVALID"
        result_summary = "Transaction receipt, event, or canonical block inclusion validation failed."
    elif mode == "MODE_05_DUAL_NETWORK" and dual_extra and (not dual_extra.get("reachable") or not dual_extra.get("found") or dual_extra.get("on_chain_commitment", "").lower() != on_chain_comm.lower()):
        overall_result = "VERIFICATION_INCOMPLETE"
        result_summary = "Primary network verified, but secondary network commitment could not be confirmed."
    elif mode in ("MODE_01_REGISTERED", "MODE_02_COPY") and file_ok:
        overall_result = "LOCAL_INTEGRITY_VERIFIED"
        result_summary = "Local file hashes match original baseline (blockchain proof check not requested)."
    elif mode == "MODE_03_BLOCKCHAIN_ONLY" and bc_live.get("found") and checks["check_c_baseline_commitment"]["status"] == "PASSED" and checks["check_g_tx_receipt"]["status"] == "PASSED":
        overall_result = "LOCAL_INTEGRITY_VERIFIED"
        result_summary = "Blockchain-proof-only verification passed (original file bytes were not recalculated)."
    elif (
        file_ok
        and need_blockchain
        and checks["check_e_file_size"]["status"] == "PASSED"
        and (not has_orig_sha256 or checks["check_a_sha256"]["status"] == "PASSED")
        and (not has_orig_sha512 or checks["check_b_sha512"]["status"] == "PASSED")
        and checks["check_c_baseline_commitment"]["status"] == "PASSED"
        and checks["check_d_recalc_commitment"]["status"] == "PASSED"
        and checks["check_g_tx_receipt"]["status"] == "PASSED"
        and checks["check_j_block_inclusion"]["status"] == "PASSED"
    ):
        overall_result = "INTEGRITY_VERIFIED"
        result_summary = "All three sources (Original Baseline, Recalculated File Bytes, and On-Chain Commitment) match."
    else:
        overall_result = "VERIFICATION_INCOMPLETE"
        result_summary = "One or more mandatory checks remained incomplete."

    timeline.append({"stage": "Final Result Generated", "timestamp": utc_now_iso(), "detail": overall_result})

    return _save_verification_record(
        db, user, role, vref, job_ref, ev, case_row, baseline_id, mode, purpose, network,
        bc_live.get("actual_chain_id"), bc_live.get("contract_address", ""), bc_live.get("tx_hash", ""),
        bc_live.get("block_number"), bc_live.get("block_hash", ""), bc_live.get("confirmation_count", 0),
        bc_live.get("explorer_url"),
        orig_sha256, orig_sha512, orig_size, orig_scope,
        recalc_sha256, recalc_sha512, recalc_size, current_scope,
        orig_commitment, recalc_commitment, on_chain_comm,
        checks, timeline, overall_result, result_summary,
        bool(copy_file_path), copy_filename or "", duration_ms, session_token,
    )


def _save_verification_record(
    db, user, role, vref, job_ref, ev, case_row, baseline_id, mode, purpose, network,
    chain_id, contract_address, tx_hash, block_number, block_hash, confs, explorer_url,
    orig_sha256, orig_sha512, orig_size, orig_scope,
    recalc_sha256, recalc_sha512, recalc_size, recalc_scope,
    orig_commitment, recalc_commitment, on_chain_comm,
    checks, timeline, overall_result, result_summary,
    is_copy, copy_filename, duration_ms, session_token,
) -> Dict[str, Any]:
    now = utc_now_iso()
    timeline.append({"stage": "Verification Record Saved", "timestamp": now, "detail": vref})

    incident_ref = None
    if overall_result == "FILE_INTEGRITY_MISMATCH":
        incident_ref = _record_integrity_incident_and_notify(db, ev, case_row, user, vref, result_summary)
    elif overall_result == "INTEGRITY_VERIFIED":
        db.execute("UPDATE evidence_items SET integrity_status = 'Verified' WHERE id = ?", (ev["id"],))

    # Also mirror reviewer verifications into independent_verifications for Phase 09 compatibility
    if role == "reviewer":
        db.execute(
            """
            INSERT INTO independent_verifications (
                verification_ref, case_db_id, evidence_db_id, reviewer_id,
                recalculated_sha256, recalculated_sha512, hashing_scope, verification_result, remarks, verified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                vref, case_row["id"], ev["id"], user["id"],
                recalc_sha256, recalc_sha512, recalc_scope,
                "Match" if overall_result == "INTEGRITY_VERIFIED" else overall_result,
                result_summary, now,
            ),
        )

    db.execute(
        """
        INSERT INTO three_way_verifications (
            verification_ref, job_ref, evidence_db_id, case_db_id, baseline_id,
            mode, purpose, network, chain_id, contract_address, tx_hash,
            block_number, block_hash, confirmation_count, explorer_url,
            original_sha256, original_sha512, original_size, original_scope,
            recalculated_sha256, recalculated_sha512, recalculated_size, recalculated_scope,
            original_commitment, recalculated_commitment, on_chain_commitment,
            checks_json, timeline_json, overall_result, result_summary,
            is_copy_verification, copy_filename, duration_ms,
            verified_by, verified_by_role, engine_version, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            vref, job_ref, ev["id"], case_row["id"], baseline_id,
            mode, purpose, network, chain_id, contract_address, tx_hash,
            block_number, block_hash, confs, explorer_url,
            orig_sha256, orig_sha512, orig_size, orig_scope,
            recalc_sha256, recalc_sha512, recalc_size, recalc_scope,
            orig_commitment, recalc_commitment, on_chain_comm,
            json.dumps(checks), json.dumps(timeline), overall_result, result_summary,
            1 if is_copy else 0, copy_filename, duration_ms,
            user["id"], role, ENGINE_VERSION, now,
        ),
    )
    if job_ref:
        db.execute(
            "UPDATE verification_jobs SET status = 'Completed', stage = 'Completed', verification_ref = ?, updated_at = ?, completed_at = ? WHERE job_ref = ?",
            (vref, now, now, job_ref),
        )
    from backend.services.activity_timeline_service import record_lifecycle_event
    mismatch = "MISMATCH" in (overall_result or "").upper()
    record_lifecycle_event(
        case_db_id=case_row["id"],
        case_id_str=case_row["case_id"],
        category="FORENSIC_ACTIVITY",
        event_type="Integrity Mismatch Detected" if mismatch else "Integrity Verification Completed",
        title=f"{'Integrity Mismatch Detected' if mismatch else 'Integrity Verification Completed'} ({vref})",
        description=result_summary,
        stage_name="Evidence Verification",
        actor_user=user,
        evidence_db_id=ev["id"],
        evidence_id_str=ev["evidence_id"],
        reference_id=vref,
        sha256_hash=recalc_sha256 or orig_sha256 or "",
        sha512_hash=recalc_sha512 or orig_sha512 or "",
        blockchain_status="Blockchain Confirmed" if tx_hash else "Database Recorded",
        network_name=network or "",
        tx_hash=tx_hash or "",
        block_number=block_number,
        verification_status=overall_result,
        occurred_at=now,
        commit=False,
    )
    db.commit()
    _audit_iv(user, "THREE_WAY_VERIFICATION", vref, f"{ev['evidence_id']} -> {overall_result}", "Success" if overall_result == "INTEGRITY_VERIFIED" else "Warning", session_token)
    return {
        "verification_ref": vref,
        "evidence_id": ev["evidence_id"],
        "case_id": case_row["case_id"],
        "mode": mode,
        "network": network,
        "overall_result": overall_result,
        "result_summary": result_summary,
        "incident_ref": incident_ref,
        "checks": checks,
        "timeline": timeline,
        "original_sha256": orig_sha256,
        "original_sha512": orig_sha512,
        "recalculated_sha256": recalc_sha256,
        "recalculated_sha512": recalc_sha512,
        "original_commitment": orig_commitment,
        "recalculated_commitment": recalc_commitment,
        "on_chain_commitment": on_chain_comm,
        "tx_hash": tx_hash,
        "block_number": block_number,
        "contract_address": contract_address,
        "explorer_url": explorer_url,
        "duration_ms": duration_ms,
        "created_at": now,
    }


def start_verification_job(
    app,
    user,
    evidence_db_id: int,
    mode: str = "MODE_04_THREE_WAY",
    network: str = "ganache",
    purpose: str = "Routine Three-Way Integrity Verification",
    synchronous: bool = False,
    session_token: str = None,
) -> Dict[str, Any]:
    """Start either a synchronous or background verification job with real byte progress tracking."""
    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise IntegrityVerificationError("Evidence record not found.", 404)
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (ev["case_db_id"],)).fetchone()
    if not case_row or not _user_can_access_case(user, case_row):
        raise IntegrityVerificationError("Unauthorized case access.", 403)

    now = utc_now_iso()
    job_ref = f"VJOB-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        """
        INSERT INTO verification_jobs (
            job_ref, evidence_db_id, case_db_id, mode, network, total_bytes,
            processed_bytes, stage, status, requested_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 'Queued', 'Queued', ?, ?, ?)
        """,
        (job_ref, ev["id"], case_row["id"], mode, network, int(ev["file_size_bytes"] or 0), user["id"], now, now),
    )
    db.commit()

    if synchronous:
        res = execute_three_way_verification(
            user, evidence_db_id, mode=mode, network=network, purpose=purpose, session_token=session_token, job_ref=job_ref
        )
        res["job_ref"] = job_ref
        return res

    user_dict = dict(user)

    def _bg():
        with app.app_context():
            try:
                execute_three_way_verification(
                    user_dict, evidence_db_id, mode=mode, network=network, purpose=purpose, session_token=session_token, job_ref=job_ref
                )
            except Exception as exc:
                c = get_db()
                c.execute(
                    "UPDATE verification_jobs SET status = 'Failed', error_message = ?, updated_at = ? WHERE job_ref = ?",
                    (str(exc), utc_now_iso(), job_ref),
                )
                c.commit()

    t = threading.Thread(target=_bg, daemon=True)
    t.start()
    return {"job_ref": job_ref, "status": "Queued"}


def cancel_verification_job(user, job_ref: str) -> bool:
    db = get_db()
    row = db.execute("SELECT * FROM verification_jobs WHERE job_ref = ?", (job_ref,)).fetchone()
    if not row:
        raise IntegrityVerificationError("Verification job not found.", 404)
    db.execute("UPDATE verification_jobs SET cancel_requested = 1, status = 'Cancelled', updated_at = ? WHERE job_ref = ?", (utc_now_iso(), job_ref))
    db.commit()
    return True


def record_verification_finding(user, verification_ref: str, severity: str, summary: str, details: str = "") -> str:
    if not summary.strip():
        raise IntegrityVerificationError("Finding summary is required.", 400)
    db = get_db()
    v = db.execute("SELECT * FROM three_way_verifications WHERE verification_ref = ?", (verification_ref,)).fetchone()
    if not v:
        raise IntegrityVerificationError("Verification record not found.", 404)
    now = utc_now_iso()
    fref = f"VFND-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        """
        INSERT INTO verification_findings (
            finding_ref, verification_ref, case_db_id, evidence_db_id,
            severity, summary, details, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (fref, verification_ref, v["case_db_id"], v["evidence_db_id"], severity, summary.strip(), details.strip(), user["id"], now),
    )
    db.commit()
    return fref


def get_integrity_verification_context(
    user,
    case_id_param: str = "",
    evidence_id_param: str = "",
    network: str = "ganache",
    search: str = "",
    result_filter: str = "All",
    mode_filter: str = "All",
) -> Dict[str, Any]:
    """Assemble authorized Three-Way Integrity Verification dashboard data."""
    db = get_db()
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    uid = user["id"]

    if role == "admin":
        ev_rows = db.execute(
            """
            SELECT e.*, c.case_id, c.title AS case_title, u.full_name AS examiner_name
            FROM evidence_items e
            JOIN cases c ON e.case_db_id = c.id
            LEFT JOIN users u ON e.registered_by = u.id
            ORDER BY e.id DESC
            """
        ).fetchall()
    else:
        ev_rows = db.execute(
            """
            SELECT e.*, c.case_id, c.title AS case_title, u.full_name AS examiner_name
            FROM evidence_items e
            JOIN cases c ON e.case_db_id = c.id
            LEFT JOIN users u ON e.registered_by = u.id
            WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)
            ORDER BY e.id DESC
            """,
            (uid, uid, uid),
        ).fetchall()
    evidence_list = [dict(r) for r in ev_rows]

    selected_ev = None
    if evidence_id_param:
        selected_ev = next((e for e in evidence_list if e["evidence_id"] == evidence_id_param or str(e["id"]) == evidence_id_param), None)
    if not selected_ev and case_id_param:
        selected_ev = next((e for e in evidence_list if e["case_id"] == case_id_param), None)
    if not selected_ev and evidence_list:
        selected_ev = evidence_list[0]

    # Verification history
    h_sql = """
        SELECT v.*, e.evidence_id AS ev_code, e.filename, c.case_id, u.full_name AS verifier_name
        FROM three_way_verifications v
        JOIN evidence_items e ON v.evidence_db_id = e.id
        JOIN cases c ON v.case_db_id = c.id
        JOIN users u ON v.verified_by = u.id
        WHERE 1=1
    """
    h_params: List[Any] = []
    if role != "admin":
        h_sql += " AND (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)"
        h_params.extend([uid, uid, uid])
    if result_filter and result_filter != "All":
        h_sql += " AND v.overall_result = ?"
        h_params.append(result_filter)
    if mode_filter and mode_filter != "All":
        h_sql += " AND v.mode = ?"
        h_params.append(mode_filter)
    if search:
        like = f"%{search.strip()}%"
        h_sql += " AND (v.verification_ref LIKE ? OR e.evidence_id LIKE ? OR c.case_id LIKE ?)"
        h_params.extend([like, like, like])
    h_sql += " ORDER BY v.id DESC LIMIT 50"
    history = []
    for row in db.execute(h_sql, h_params).fetchall():
        d = dict(row)
        d["checks"] = json.loads(d.get("checks_json") or "{}")
        d["timeline"] = json.loads(d.get("timeline_json") or "[]")
        history.append(d)

    latest_ver = None
    if selected_ev:
        latest_ver = next((h for h in history if h["evidence_db_id"] == selected_ev["id"]), None)
    if not latest_ver and history:
        latest_ver = history[0]

    # Incidents
    inc_sql = """
        SELECT ii.*, e.evidence_id AS ev_code, c.case_id
        FROM integrity_incidents ii
        JOIN evidence_items e ON ii.evidence_db_id = e.id
        JOIN cases c ON ii.case_db_id = c.id
    """
    if role != "admin":
        inc_sql += " WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)"
        incidents = [dict(r) for r in db.execute(inc_sql + " ORDER BY ii.id DESC LIMIT 30", (uid, uid, uid)).fetchall()]
    else:
        incidents = [dict(r) for r in db.execute(inc_sql + " ORDER BY ii.id DESC LIMIT 30").fetchall()]

    stats = {
        "total_evidence": len(evidence_list),
        "verified": sum(1 for h in history if h["overall_result"] == "INTEGRITY_VERIFIED"),
        "pending": sum(1 for e in evidence_list if (e.get("integrity_status") or "Pending") in ("Pending", "Unverified")),
        "mismatches": sum(1 for h in history if h["overall_result"] in ("FILE_INTEGRITY_MISMATCH", "BASELINE_COMMITMENT_MISMATCH")),
        "bc_failures": sum(1 for h in history if h["overall_result"] in ("BLOCKCHAIN_PROOF_INVALID", "BLOCKCHAIN_PROOF_NOT_FOUND")),
        "incomplete": sum(1 for h in history if h["overall_result"] in ("VERIFICATION_INCOMPLETE", "NETWORK_UNAVAILABLE", "FILE_UNAVAILABLE")),
    }

    from backend.services.verification_timeline_service import query_verification_timeline
    vt_filters = {}
    if evidence_id_param:
        vt_filters["evidence_id"] = evidence_id_param
    elif case_id_param:
        vt_filters["case_id"] = case_id_param
    vt = query_verification_timeline(user, vt_filters)

    return {
        "role": role,
        "network": network,
        "modes": VERIFICATION_MODES,
        "evidence_list": evidence_list,
        "selected_ev": selected_ev,
        "latest_ver": latest_ver,
        "history": history,
        "incidents": incidents,
        "stats": stats,
        "vt": vt,
    }
