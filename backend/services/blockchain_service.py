"""Phase 12 — Centralized Web3.py Blockchain, Smart Contract, Explorer & Verification Service."""

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.case_service import _record_case_history
from backend.services.notification_service import create_notification, notify_active_admins


ROOT_DIR = Path(__file__).resolve().parents[2]
ARTIFACT_PATH = ROOT_DIR / "blockchain" / "artifacts" / "EvidenceRegistry.json"
DEPLOYMENT_PATH = ROOT_DIR / "blockchain" / "deployments" / "ganache.json"
SEPOLIA_DEPLOYMENT_PATH = ROOT_DIR / "blockchain" / "deployments" / "sepolia.json"
CONTRACT_SRC_PATH = ROOT_DIR / "blockchain" / "contracts" / "EvidenceRegistry.sol"
SUPPORTED_NETWORKS = ("ganache", "sepolia")


class BlockchainServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _load_artifact() -> Optional[Dict[str, Any]]:
    if not ARTIFACT_PATH.exists():
        return None
    return json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))


def _load_deployment(network: str = "ganache") -> Optional[Dict[str, Any]]:
    path = SEPOLIA_DEPLOYMENT_PATH if network == "sepolia" else DEPLOYMENT_PATH
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def build_etherscan_url(kind: str, value: Any, network: str) -> Optional[str]:
    if network != "sepolia" or value is None:
        return None
    val = str(value).strip()
    if kind in ("tx", "address") and not val.startswith("0x"):
        return None
    if kind == "block" and not val.isdigit():
        return None
    return f"https://sepolia.etherscan.io/{kind}/{val}"


def _get_web3_and_contract(network: str = "ganache") -> Tuple[Optional[Web3], Optional[Any], Dict[str, Any]]:
    net = (network or "ganache").strip().lower()
    if net == "mainnet":
        raise BlockchainServiceError("Ethereum Mainnet is disabled for this registry.", 403)
    if net not in SUPPORTED_NETWORKS:
        net = "ganache"

    dep = _load_deployment(net) or {}
    art = _load_artifact()
    from backend.services.blockchain_control_service import get_authoritative_network_config
    auth_cfg = get_authoritative_network_config(net)
    if net == "sepolia":
        rpc_url = os.environ.get("SEPOLIA_RPC_URL", "").strip() or auth_cfg.get("rpc_url", "")
        contract_addr = os.environ.get("SEPOLIA_CONTRACT_ADDRESS", "").strip() or auth_cfg.get("contract_address", "") or dep.get("contractAddress", "")
        expected_cid = int(os.environ.get("SEPOLIA_CHAIN_ID") or auth_cfg.get("expected_chain_id") or 11155111)
        net_name = auth_cfg.get("network_name") or "Ethereum Sepolia"
        configured = bool(rpc_url)
    else:
        rpc_url = os.environ.get("BLOCKCHAIN_RPC_URL") or auth_cfg.get("rpc_url") or dep.get("rpcUrl") or "http://127.0.0.1:7545"
        contract_addr = os.environ.get("BLOCKCHAIN_CONTRACT_ADDRESS") or auth_cfg.get("contract_address") or dep.get("contractAddress") or ""
        expected_cid = int(os.environ.get("BLOCKCHAIN_CHAIN_ID") or auth_cfg.get("expected_chain_id") or dep.get("chainId") or 1337)
        net_name = auth_cfg.get("network_name") or dep.get("networkName", "Ganache Local")
        configured = True

    meta = {
        "network_key": net,
        "network_name": net_name,
        "rpc_url": rpc_url if net == "ganache" else ("Configured (hidden)" if configured else ""),
        "configured": configured,
        "expected_chain_id": expected_cid,
        "contract_address": contract_addr,
        "deployment": dep,
        "artifact": art,
        "confirmation_threshold": int(os.environ.get("SEPOLIA_CONFIRMATION_THRESHOLD") or 2) if net == "sepolia" else 1,
    }

    if not configured or not rpc_url:
        return None, None, meta

    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 5}))
    try:
        if not w3.is_connected():
            return None, None, meta
        if w3.eth.chain_id == 1:
            raise BlockchainServiceError("Ethereum Mainnet (Chain ID 1) is strictly prohibited.", 403)
    except BlockchainServiceError:
        raise
    except Exception:
        return None, None, meta

    contract = None
    if art and contract_addr and Web3.is_address(contract_addr):
        try:
            checksum_addr = Web3.to_checksum_address(contract_addr)
            code = w3.eth.get_code(checksum_addr)
            if code and len(code) > 2:
                contract = w3.eth.contract(address=checksum_addr, abi=art["abi"])
        except Exception:
            contract = None
    return w3, contract, meta


def build_evidence_commitment(ev_row, baseline_row=None) -> Dict[str, str]:
    """Deterministic Ethereum Keccak-256 commitment (zero personal or confidential data)."""
    ev_uid = (ev_row["evidence_uid"] if "evidence_uid" in ev_row.keys() and ev_row["evidence_uid"] else ev_row["evidence_id"])
    sha256_hex = ((baseline_row["sha256_hash"] if baseline_row else ev_row["sha256_hash"]) or "").strip().lower()
    sha512_hex = ((baseline_row["sha512_hash"] if baseline_row else ev_row["sha512_hash"]) or "").strip().lower()
    scope = (baseline_row["hashing_scope"] if baseline_row else ev_row["hashing_scope"]) or "RAW_FILE_BYTES"
    size_bytes = int((baseline_row["file_size_bytes"] if baseline_row else ev_row["file_size_bytes"]) or 0)

    canonical_ref = f"FR_REF_V1|{ev_uid}"
    canonical_payload = f"FR_EVIDENCE_V1|{ev_uid}|{scope}|{size_bytes}|{sha256_hex}|{sha512_hex}"

    ref_bytes32 = Web3.keccak(text=canonical_ref)
    commit_bytes32 = Web3.keccak(text=canonical_payload)
    return {
        "evidence_uid": ev_uid,
        "evidence_ref_hex": "0x" + ref_bytes32.hex(),
        "commitment_hex": "0x" + commit_bytes32.hex(),
        "canonical_payload": canonical_payload,
        "schema_version": 1,
        "scope": scope,
        "size_bytes": size_bytes,
    }


def _audit_bc(user, action: str, record_ref: str, reason: str, result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        actor_user_id=user["id"] if user else None,
        actor_name=user["full_name"] if user else "System",
        actor_role=(user["assigned_role"] or user["requested_role"]) if user else "System",
        event_category="blockchain",
        action=action,
        module="blockchain",
        record_ref=record_ref,
        reason=reason,
        result=result,
        session_token=session_token,
    )


def get_blockchain_runtime_status(network: str = "ganache") -> Dict[str, Any]:
    w3, contract, meta = _get_web3_and_contract(network)
    connected = w3 is not None
    actual_chain_id = None
    latest_block = None
    latest_block_hash = None
    latest_block_ts = None
    if meta["network_key"] == "sepolia":
        registrar_addr = os.environ.get("SEPOLIA_REGISTRAR_ADDRESS", "").strip() or meta["deployment"].get("deployerAddress", "")
    else:
        registrar_addr = os.environ.get("BLOCKCHAIN_REGISTRAR_ADDRESS") or meta["deployment"].get("deployerAddress") or ""
    registrar_balance_eth = None
    total_on_chain = None
    contract_admin = None
    is_registrar_auth = False

    if connected:
        try:
            actual_chain_id = w3.eth.chain_id
            blk = w3.eth.get_block("latest")
            latest_block = blk.number
            latest_block_hash = blk.hash.hex()
            latest_block_ts = datetime.fromtimestamp(blk.timestamp, tz=timezone.utc).isoformat()
            if not registrar_addr and meta["network_key"] == "ganache" and w3.eth.accounts:
                registrar_addr = w3.eth.accounts[0]
            if registrar_addr and Web3.is_address(registrar_addr):
                registrar_balance_eth = round(float(w3.from_wei(w3.eth.get_balance(Web3.to_checksum_address(registrar_addr)), "ether")), 6)
        except Exception:
            connected = False

    if contract is not None:
        try:
            contract_admin = contract.functions.admin().call()
            total_on_chain = contract.functions.getTotalRegisteredProofs().call()
            if registrar_addr and Web3.is_address(registrar_addr):
                is_registrar_auth = contract.functions.authorizedRegistrars(Web3.to_checksum_address(registrar_addr)).call()
        except Exception:
            contract = None

    return {
        "network_key": meta["network_key"],
        "configured": meta["configured"],
        "connected": connected,
        "network_name": meta["network_name"],
        "rpc_url": meta["rpc_url"] or "Not Configured",
        "expected_chain_id": meta["expected_chain_id"],
        "actual_chain_id": actual_chain_id,
        "chain_match": (actual_chain_id == meta["expected_chain_id"]) if connected else False,
        "latest_block": latest_block,
        "latest_block_hash": latest_block_hash,
        "latest_block_ts": latest_block_ts,
        "contract_deployed": contract is not None,
        "contract_address": meta["contract_address"],
        "contract_etherscan_url": build_etherscan_url("address", meta["contract_address"], meta["network_key"]),
        "contract_admin": contract_admin,
        "total_on_chain_proofs": total_on_chain,
        "registrar_address": registrar_addr,
        "registrar_balance_eth": registrar_balance_eth,
        "registrar_authorized": is_registrar_auth,
        "compiler_version": (meta["artifact"] or {}).get("compilerVersion", "0.8.20"),
        "contract_version": meta["deployment"].get("contractVersion", "1.0.0"),
        "deployment_tx": meta["deployment"].get("deploymentTxHash", ""),
        "deployment_block": meta["deployment"].get("deploymentBlockNumber"),
        "deployed_at": meta["deployment"].get("deployedAt", ""),
        "confirmation_threshold": meta["confirmation_threshold"],
        "etherscan_api_configured": bool(os.environ.get("ETHERSCAN_API_KEY", "").strip()),
        "sepolia_status": "Configured" if (meta["network_key"] == "sepolia" and meta["configured"]) else ("Not Configured" if meta["network_key"] == "sepolia" else "Available in Switcher"),
        "synced_at": utc_now_iso(),
    }


def get_blockchain_dashboard_data(user, network: str = "ganache") -> Dict[str, Any]:
    db = get_db()
    status = get_blockchain_runtime_status(network)
    net_key = status["network_key"]
    uid = user["id"]
    role_str = (user["assigned_role"] or user["requested_role"] or "").lower()

    if "admin" in role_str:
        ev_rows = db.execute(
            """
            SELECT e.*, c.case_id, c.title AS case_title, eb.baseline_ref
            FROM evidence_items e
            JOIN cases c ON e.case_db_id = c.id
            LEFT JOIN evidence_baselines eb ON eb.evidence_db_id = e.id
            ORDER BY e.id DESC
            """
        ).fetchall()
    else:
        ev_rows = db.execute(
            """
            SELECT e.*, c.case_id, c.title AS case_title, eb.baseline_ref
            FROM evidence_items e
            JOIN cases c ON e.case_db_id = c.id
            LEFT JOIN evidence_baselines eb ON eb.evidence_db_id = e.id
            WHERE (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)
            ORDER BY e.id DESC
            """,
            (uid, uid, uid),
        ).fetchall()

    evidence_list = [dict(r) for r in ev_rows]
    proofs = [
        dict(p)
        for p in db.execute(
            """
            SELECT bp.*, e.evidence_id AS ev_code, e.filename, e.evidence_format, e.sha256_hash, e.sha512_hash, e.hashing_scope, c.case_id
            FROM blockchain_proofs bp
            JOIN evidence_items e ON bp.evidence_db_id = e.id
            JOIN cases c ON bp.case_db_id = c.id
            WHERE bp.chain_id = ?
            ORDER BY bp.id DESC
            """,
            (status["expected_chain_id"],),
        ).fetchall()
    ]
    mnp_rows = [
        dict(m)
        for m in db.execute(
            """
            SELECT mnp.*, e.evidence_id AS ev_code, e.filename, c.case_id
            FROM multi_network_proofs mnp
            JOIN evidence_items e ON mnp.evidence_db_id = e.id
            JOIN cases c ON mnp.case_db_id = c.id
            WHERE mnp.network_key = ?
            ORDER BY mnp.id DESC
            """,
            (net_key,),
        ).fetchall()
    ]
    if mnp_rows:
        seen_tx = {p["tx_hash"].lower() for p in proofs}
        for mr in mnp_rows:
            if mr["tx_hash"].lower() not in seen_tx:
                proofs.append(mr)

    txs = [
        dict(t)
        for t in db.execute(
            """
            SELECT bt.*, e.evidence_id AS ev_code, c.case_id, u.full_name AS submitted_by_name
            FROM blockchain_transactions bt
            LEFT JOIN evidence_items e ON bt.evidence_db_id = e.id
            LEFT JOIN cases c ON bt.case_db_id = c.id
            LEFT JOIN users u ON bt.submitted_by = u.id
            WHERE bt.chain_id = ?
            ORDER BY bt.id DESC LIMIT 50
            """,
            (status["expected_chain_id"],),
        ).fetchall()
    ]

    anchored_ev_ids = {p["evidence_db_id"] for p in proofs}
    eligible_to_anchor = [
        e for e in evidence_list
        if e.get("sha256_hash") and len(e["sha256_hash"]) == 64 and e["id"] not in anchored_ev_ids
    ]

    art = _load_artifact() or {}
    sol_source = CONTRACT_SRC_PATH.read_text(encoding="utf-8") if CONTRACT_SRC_PATH.exists() else ""

    return {
        "network_key": net_key,
        "status": status,
        "ganache_status": get_blockchain_runtime_status("ganache") if net_key != "ganache" else status,
        "sepolia_status_obj": get_blockchain_runtime_status("sepolia") if net_key != "sepolia" else status,
        "evidence_list": evidence_list,
        "eligible_to_anchor": eligible_to_anchor,
        "proofs": proofs,
        "transactions": txs,
        "stats": {
            "total_blocks": (status["latest_block"] + 1) if status["latest_block"] is not None else 0,
            "latest_block": status["latest_block"] if status["latest_block"] is not None else "—",
            "anchored_evidence": len(proofs),
            "pending_tx": sum(1 for t in txs if t["status"] in ("Submitted", "Pending", "Confirming")),
            "confirmed_tx": sum(1 for t in txs if t["status"] == "Confirmed"),
            "failed_tx": sum(1 for t in txs if t["status"] == "Failed"),
            "total_gas": sum((t["gas_used"] or 0) for t in txs if t["status"] == "Confirmed"),
        },
        "contract_abi_json": json.dumps(art.get("abi", []), indent=2),
        "contract_source": sol_source,
    }


def anchor_evidence_on_ganache(examiner_user, evidence_db_id: int, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    ev = db.execute(
        "SELECT e.*, c.case_id, c.title AS case_title, c.examiner_id, c.investigator_id FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE e.id = ?",
        (evidence_db_id,),
    ).fetchone()
    if not ev:
        raise BlockchainServiceError("Evidence record not found.", 404)
    if ev["examiner_id"] != examiner_user["id"]:
        raise BlockchainServiceError("Unauthorized: only the assigned Forensic Examiner can anchor evidence.", 403)
    if not ev["sha256_hash"] or len(ev["sha256_hash"]) != 64:
        raise BlockchainServiceError("Original SHA-256 baseline hash must be calculated before blockchain anchoring.", 409)

    existing_proof = db.execute("SELECT proof_ref FROM blockchain_proofs WHERE evidence_db_id = ?", (evidence_db_id,)).fetchone()
    if existing_proof:
        raise BlockchainServiceError(f"Duplicate proof prevented: {ev['evidence_id']} is already anchored ({existing_proof['proof_ref']}).", 409)

    w3, contract, meta = _get_web3_and_contract()
    if not w3:
        raise BlockchainServiceError("Ganache RPC is offline or unreachable. Start Ganache on http://127.0.0.1:8545.", 503)
    if w3.eth.chain_id != meta["expected_chain_id"]:
        raise BlockchainServiceError(f"Incorrect Chain ID: expected {meta['expected_chain_id']}, got {w3.eth.chain_id}.", 409)
    if not contract:
        raise BlockchainServiceError("EvidenceRegistry smart contract is not deployed or bytecode missing.", 503)

    baseline = db.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (evidence_db_id,)).fetchone()
    commit_data = build_evidence_commitment(ev, baseline)
    ref_bytes = bytes.fromhex(commit_data["evidence_ref_hex"][2:])
    com_bytes = bytes.fromhex(commit_data["commitment_hex"][2:])

    if contract.functions.evidenceExists(ref_bytes).call():
        raise BlockchainServiceError("On-chain duplicate proof rejected by EvidenceRegistry contract.", 409)

    registrar_addr = os.environ.get("BLOCKCHAIN_REGISTRAR_ADDRESS") or meta["deployment"].get("deployerAddress") or (w3.eth.accounts[0] if w3.eth.accounts else "")
    if not registrar_addr or not Web3.is_address(registrar_addr):
        raise BlockchainServiceError("No valid registrar address configured.", 400)
    registrar_addr = Web3.to_checksum_address(registrar_addr)
    if not contract.functions.authorizedRegistrars(registrar_addr).call():
        raise BlockchainServiceError(f"Registrar {registrar_addr} is not authorized on EvidenceRegistry contract.", 403)

    tx_ref = f"TX-{uuid.uuid4().hex[:10].upper()}"
    now = utc_now_iso()
    priv_key = os.environ.get("BLOCKCHAIN_REGISTRAR_PRIVATE_KEY", "").strip()

    try:
        nonce = w3.eth.get_transaction_count(registrar_addr)
        gas_est = contract.functions.registerEvidence(ref_bytes, com_bytes, 1).estimate_gas({"from": registrar_addr})
        gas_limit = int(gas_est * 1.25)

        if priv_key:
            tx_dict = contract.functions.registerEvidence(ref_bytes, com_bytes, 1).build_transaction({
                "from": registrar_addr,
                "nonce": nonce,
                "gas": gas_limit,
                "gasPrice": w3.eth.gas_price,
                "chainId": w3.eth.chain_id,
            })
            signed = w3.eth.account.sign_transaction(tx_dict, private_key=priv_key)
            tx_hash_bytes = w3.eth.send_raw_transaction(signed.raw_transaction)
        else:
            tx_hash_bytes = contract.functions.registerEvidence(ref_bytes, com_bytes, 1).transact({
                "from": registrar_addr,
                "nonce": nonce,
                "gas": gas_limit,
            })

        tx_hash_hex = "0x" + tx_hash_bytes.hex().lstrip("0x")
        db.execute(
            """
            INSERT INTO blockchain_transactions (
                tx_ref, evidence_db_id, case_db_id, evidence_ref_hex, commitment_hex,
                network_name, chain_id, contract_address, tx_hash, sender_address,
                nonce, gas_limit, status, submitted_by, submitted_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                tx_ref, ev["id"], ev["case_db_id"], commit_data["evidence_ref_hex"], commit_data["commitment_hex"],
                meta["network_name"], w3.eth.chain_id, contract.address, tx_hash_hex, registrar_addr,
                nonce, gas_limit, "Submitted", examiner_user["id"], now,
            ),
        )
        db.commit()

        receipt = w3.eth.wait_for_transaction_receipt(tx_hash_bytes, timeout=30)
        if receipt.status != 1:
            db.execute("UPDATE blockchain_transactions SET status = 'Failed', error_message = 'Transaction reverted on-chain' WHERE tx_ref = ?", (tx_ref,))
            db.commit()
            raise BlockchainServiceError("Blockchain transaction reverted during execution.", 500)

        events = contract.events.EvidenceRegistered().process_receipt(receipt)
        if not events:
            raise BlockchainServiceError("EvidenceRegistered event missing from transaction receipt.", 500)

        on_chain_proof = contract.functions.getEvidenceProof(ref_bytes).call()
        block_obj = w3.eth.get_block(receipt.blockNumber)
        block_hash_hex = "0x" + block_obj.hash.hex().lstrip("0x")
        conf_at = utc_now_iso()
        eff_gas_price = getattr(receipt, "effectiveGasPrice", w3.eth.gas_price)

        db.execute(
            """
            UPDATE blockchain_transactions
            SET status = 'Confirmed', block_number = ?, block_hash = ?, tx_index = ?,
                gas_used = ?, effective_gas_price = ?, confirmed_at = ?
            WHERE tx_ref = ?
            """,
            (receipt.blockNumber, block_hash_hex, receipt.transactionIndex, receipt.gasUsed, eff_gas_price, conf_at, tx_ref),
        )

        proof_ref = f"PRF-2026-{ev['id']:05d}"
        db.execute(
            """
            INSERT INTO blockchain_proofs (
                proof_ref, evidence_db_id, baseline_id, case_db_id,
                evidence_ref_hex, commitment_hex, schema_version,
                network_name, chain_id, contract_address, tx_hash,
                block_number, block_hash, registrar_address, on_chain_timestamp,
                verification_status, last_verified_at, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                proof_ref, ev["id"], baseline["id"] if baseline else None, ev["case_db_id"],
                commit_data["evidence_ref_hex"], commit_data["commitment_hex"], 1,
                meta["network_name"], w3.eth.chain_id, contract.address, tx_hash_hex,
                receipt.blockNumber, block_hash_hex, registrar_addr, int(on_chain_proof[4]),
                "Confirmed", conf_at, conf_at,
            ),
        )
        db.execute(
            "UPDATE evidence_items SET blockchain_status = 'Anchored', tx_hash = ?, updated_at = ? WHERE id = ?",
            (tx_hash_hex, conf_at, ev["id"]),
        )
        from backend.services.activity_timeline_service import record_lifecycle_event
        record_lifecycle_event(
            case_db_id=ev["case_db_id"],
            category="FORENSIC_ACTIVITY",
            event_type="Blockchain Anchoring Confirmed",
            title=f"Blockchain Anchoring Confirmed ({tx_ref})",
            description=f"Network: {meta['network_name']} (Chain ID {w3.eth.chain_id})",
            stage_name="Evidence Verification",
            actor_user=examiner_user,
            evidence_db_id=ev["id"],
            evidence_id_str=ev["evidence_id"],
            reference_id=tx_ref,
            blockchain_status="Blockchain Confirmed",
            network_name=meta["network_name"],
            tx_hash=tx_hash_hex,
            block_number=receipt.blockNumber,
            signature_status="Verified",
            occurred_at=conf_at,
            commit=False,
        )
        _record_case_history(ev["case_db_id"], ev["case_id"], "Blockchain Proof Anchored", examiner_user, new_value=f"{proof_ref} (Block #{receipt.blockNumber})")
        db.commit()

        if ev["investigator_id"]:
            create_notification(ev["investigator_id"], f"Evidence Anchored: {ev['evidence_id']}", f"{ev['evidence_id']} anchored in Ganache Block #{receipt.blockNumber} ({tx_hash_hex[:14]}...).", "Blockchain", proof_ref)
        notify_active_admins("Evidence Anchored on Ganache", f"{ev['evidence_id']} ({ev['case_id']}) anchored at Block #{receipt.blockNumber}.", "Blockchain", proof_ref)
        _audit_bc(examiner_user, "EVIDENCE_ANCHORED_ON_CHAIN", proof_ref, f"Block #{receipt.blockNumber} • {tx_hash_hex}", "Success", session_token)

        return {
            "proof_ref": proof_ref,
            "tx_ref": tx_ref,
            "tx_hash": tx_hash_hex,
            "block_number": receipt.blockNumber,
            "block_hash": block_hash_hex,
            "gas_used": receipt.gasUsed,
            "commitment_hex": commit_data["commitment_hex"],
            "evidence_ref_hex": commit_data["evidence_ref_hex"],
        }
    except BlockchainServiceError:
        raise
    except Exception as exc:
        db.execute(
            "INSERT OR IGNORE INTO blockchain_transactions (tx_ref, evidence_db_id, case_db_id, network_name, chain_id, contract_address, sender_address, status, error_message, submitted_by, submitted_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (tx_ref, ev["id"], ev["case_db_id"], meta["network_name"], meta["expected_chain_id"], meta["contract_address"], registrar_addr, "Failed", str(exc), examiner_user["id"], now),
        )
        db.commit()
        raise BlockchainServiceError(f"Blockchain transaction failed: {exc}", 500)


def verify_evidence_on_blockchain(user, evidence_db_id: int, session_token: str = None) -> Dict[str, Any]:
    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise BlockchainServiceError("Evidence record not found.", 404)
    proof = db.execute("SELECT * FROM blockchain_proofs WHERE evidence_db_id = ?", (evidence_db_id,)).fetchone()
    if not proof:
        return {"result": "Proof Not Found", "detail": "This evidence has not been anchored on-chain yet."}

    w3, contract, meta = _get_web3_and_contract()
    if not w3:
        return {"result": "Network Unavailable", "detail": "Ganache RPC is offline."}
    if w3.eth.chain_id != proof["chain_id"]:
        return {"result": "Incorrect Network", "detail": f"Connected to Chain {w3.eth.chain_id}, proof belongs to Chain {proof['chain_id']}."}
    if not contract:
        return {"result": "Contract Unavailable", "detail": "Deployed EvidenceRegistry bytecode not found (Ganache may have been reset)."}

    baseline = db.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (evidence_db_id,)).fetchone()
    local_commit = build_evidence_commitment(ev, baseline)
    ref_bytes = bytes.fromhex(proof["evidence_ref_hex"][2:])

    try:
        if not contract.functions.evidenceExists(ref_bytes).call():
            db.execute("UPDATE blockchain_proofs SET verification_status = 'Reconciliation Required' WHERE id = ?", (proof["id"],))
            db.commit()
            return {"result": "Proof Not Found", "detail": "On-chain proof missing (possible Ganache reset; reconciliation required)."}
        on_chain = contract.functions.getEvidenceProof(ref_bytes).call()
        on_chain_commit_hex = "0x" + on_chain[1].hex().lstrip("0x")
        matched = (on_chain_commit_hex.lower() == local_commit["commitment_hex"].lower())
        res_label = "Commitment Match" if matched else "Commitment Mismatch"
        vref = f"BVER-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        db.execute(
            "INSERT INTO blockchain_verifications (verification_ref, proof_id, evidence_db_id, verified_by, local_commitment, on_chain_commitment, result, details, verified_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (vref, proof["id"], ev["id"], user["id"], local_commit["commitment_hex"], on_chain_commit_hex, res_label, f"Block #{proof['block_number']}", now),
        )
        db.execute("UPDATE blockchain_proofs SET last_verified_at = ? WHERE id = ?", (now, proof["id"]))
        db.commit()
        _audit_bc(user, "BLOCKCHAIN_PROOF_VERIFIED", vref, f"{ev['evidence_id']} -> {res_label}", "Success" if matched else "Mismatch", session_token)
        return {
            "result": res_label,
            "verification_ref": vref,
            "local_commitment": local_commit["commitment_hex"],
            "on_chain_commitment": on_chain_commit_hex,
            "block_number": proof["block_number"],
            "tx_hash": proof["tx_hash"],
        }
    except Exception as exc:
        return {"result": "Verification Incomplete", "detail": str(exc)}


def get_blocks_window(limit: int = 10, start_block: Optional[int] = None, network: str = "ganache") -> Dict[str, Any]:
    w3, contract, meta = _get_web3_and_contract(network)
    if not w3:
        return {"connected": False, "configured": meta["configured"], "network_key": meta["network_key"], "blocks": [], "latest_block": None}

    db = get_db()
    proofs_by_tx = {
        r["tx_hash"].lower(): dict(r)
        for r in db.execute(
            "SELECT bp.proof_ref, bp.tx_hash, bp.commitment_hex, e.evidence_id, c.case_id FROM blockchain_proofs bp JOIN evidence_items e ON bp.evidence_db_id = e.id JOIN cases c ON bp.case_db_id = c.id"
        ).fetchall()
    }

    latest = w3.eth.block_number
    top = latest if start_block is None else min(latest, max(0, start_block))
    low = max(0, top - limit + 1)

    blocks = []
    prev_hash = None
    for n in range(low, top + 1):
        b = w3.eth.get_block(n, full_transactions=True)
        b_hash = "0x" + b.hash.hex().lstrip("0x")
        p_hash = "0x" + b.parentHash.hex().lstrip("0x")
        ev_proofs = []
        tx_hashes = []
        for tx in b.transactions:
            th = "0x" + tx.hash.hex().lstrip("0x")
            tx_hashes.append(th)
            if th.lower() in proofs_by_tx:
                ev_proofs.append(proofs_by_tx[th.lower()])

        link_status = "Genesis" if n == 0 else ("Matched" if (prev_hash is None or p_hash.lower() == prev_hash.lower()) else "Mismatch")
        prev_hash = b_hash
        blocks.append({
            "number": b.number,
            "hash": b_hash,
            "parent_hash": p_hash,
            "timestamp": datetime.fromtimestamp(b.timestamp, tz=timezone.utc).isoformat(),
            "tx_count": len(b.transactions),
            "tx_hashes": tx_hashes,
            "gas_used": b.gasUsed,
            "gas_limit": b.gasLimit,
            "miner": b.miner,
            "evidence_proofs": ev_proofs,
            "link_status": link_status,
        })

    return {"connected": True, "latest_block": latest, "blocks": blocks}


def get_block_detail(block_ref: str, network: str = "ganache") -> Optional[Dict[str, Any]]:
    w3, _, _ = _get_web3_and_contract(network)
    if not w3:
        return None
    try:
        ref: Any = int(block_ref) if str(block_ref).isdigit() else block_ref
        b = w3.eth.get_block(ref, full_transactions=True)
    except Exception:
        return None

    db = get_db()
    proofs_by_tx = {
        r["tx_hash"].lower(): dict(r)
        for r in db.execute(
            "SELECT bp.proof_ref, bp.tx_hash, bp.commitment_hex, e.evidence_id, c.case_id FROM blockchain_proofs bp JOIN evidence_items e ON bp.evidence_db_id = e.id JOIN cases c ON bp.case_db_id = c.id"
        ).fetchall()
    }
    tx_list = []
    for tx in b.transactions:
        th = "0x" + tx.hash.hex().lstrip("0x")
        tx_list.append({
            "hash": th,
            "from": tx["from"],
            "to": tx["to"],
            "gas": tx["gas"],
            "proof": proofs_by_tx.get(th.lower()),
        })
    return {
        "number": b.number,
        "hash": "0x" + b.hash.hex().lstrip("0x"),
        "parent_hash": "0x" + b.parentHash.hex().lstrip("0x"),
        "timestamp": datetime.fromtimestamp(b.timestamp, tz=timezone.utc).isoformat(),
        "gas_used": b.gasUsed,
        "gas_limit": b.gasLimit,
        "miner": b.miner,
        "state_root": "0x" + b.stateRoot.hex().lstrip("0x") if hasattr(b, "stateRoot") else None,
        "transactions_root": "0x" + b.transactionsRoot.hex().lstrip("0x") if hasattr(b, "transactionsRoot") else None,
        "receipts_root": "0x" + b.receiptsRoot.hex().lstrip("0x") if hasattr(b, "receiptsRoot") else None,
        "transactions": tx_list,
    }


def get_transaction_detail(tx_hash: str) -> Optional[Dict[str, Any]]:
    w3, contract, _ = _get_web3_and_contract()
    if not w3:
        return None
    try:
        tx = w3.eth.get_transaction(tx_hash)
        receipt = w3.eth.get_transaction_receipt(tx_hash)
    except Exception:
        return None

    decoded_events = []
    if contract:
        try:
            for ev in contract.events.EvidenceRegistered().process_receipt(receipt):
                decoded_events.append({
                    "event": "EvidenceRegistered",
                    "evidenceRef": "0x" + ev["args"]["evidenceRef"].hex(),
                    "commitment": "0x" + ev["args"]["commitment"].hex(),
                    "registrar": ev["args"]["registrar"],
                    "timestamp": ev["args"]["timestamp"],
                })
        except Exception:
            pass

    return {
        "hash": "0x" + tx.hash.hex().lstrip("0x"),
        "block_number": receipt.blockNumber,
        "block_hash": "0x" + receipt.blockHash.hex().lstrip("0x"),
        "from": tx["from"],
        "to": tx["to"],
        "status": "Confirmed" if receipt.status == 1 else "Reverted",
        "nonce": tx["nonce"],
        "gas_limit": tx["gas"],
        "gas_used": receipt.gasUsed,
        "effective_gas_price": getattr(receipt, "effectiveGasPrice", tx.get("gasPrice", 0)),
        "decoded_events": decoded_events,
    }


def manage_registrar_role(admin_user, registrar_address: str, action: str, session_token: str = None) -> str:
    if not Web3.is_address(registrar_address):
        raise BlockchainServiceError("Invalid Ethereum wallet address.", 400)
    w3, contract, meta = _get_web3_and_contract()
    if not w3 or not contract:
        raise BlockchainServiceError("Ganache RPC or EvidenceRegistry contract is unavailable.", 503)
    admin_addr = contract.functions.admin().call()
    target = Web3.to_checksum_address(registrar_address)
    fn = contract.functions.grantRegistrarRole(target) if action == "grant" else contract.functions.revokeRegistrarRole(target)
    tx_hash = fn.transact({"from": admin_addr})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=20)
    if receipt.status != 1:
        raise BlockchainServiceError("Registrar role transaction reverted.", 500)
    th_hex = "0x" + tx_hash.hex().lstrip("0x")
    _audit_bc(admin_user, f"REGISTRAR_{action.upper()}", target, f"Tx {th_hex}", "Success", session_token)
    return th_hex


def estimate_eip1559_fees(network: str, evidence_db_id: int, registrar_address: str = "") -> Dict[str, Any]:
    w3, contract, meta = _get_web3_and_contract(network)
    if not w3 or not contract:
        raise BlockchainServiceError(f"{meta['network_name']} RPC or contract is unavailable.", 503)
    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise BlockchainServiceError("Evidence record not found.", 404)

    baseline = db.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (evidence_db_id,)).fetchone()
    com = build_evidence_commitment(ev, baseline)
    ref_b = bytes.fromhex(com["evidence_ref_hex"][2:])
    com_b = bytes.fromhex(com["commitment_hex"][2:])

    sender = registrar_address or meta["deployment"].get("deployerAddress") or (w3.eth.accounts[0] if w3.eth.accounts else "")
    if not sender or not Web3.is_address(sender):
        raise BlockchainServiceError("Valid registrar wallet address is required for fee estimation.", 400)
    sender = Web3.to_checksum_address(sender)

    gas_est = contract.functions.registerEvidence(ref_b, com_b, 1).estimate_gas({"from": sender})
    gas_limit = int(gas_est * 1.25)
    latest_blk = w3.eth.get_block("latest")
    base_fee = getattr(latest_blk, "baseFeePerGas", None) or w3.eth.gas_price
    try:
        max_prio = w3.eth.max_priority_fee
    except Exception:
        max_prio = w3.to_wei(1.5, "gwei")
    max_fee = (base_fee * 2) + max_prio
    est_max_eth = float(w3.from_wei(gas_limit * max_fee, "ether"))
    bal_eth = float(w3.from_wei(w3.eth.get_balance(sender), "ether"))
    return {
        "network_key": meta["network_key"],
        "chain_id": w3.eth.chain_id,
        "gas_limit": gas_limit,
        "base_fee_wei": int(base_fee),
        "max_priority_fee_wei": int(max_prio),
        "max_fee_per_gas_wei": int(max_fee),
        "base_fee_gwei": round(float(w3.from_wei(base_fee, "gwei")), 4),
        "max_priority_fee_gwei": round(float(w3.from_wei(max_prio, "gwei")), 4),
        "max_fee_gwei": round(float(w3.from_wei(max_fee, "gwei")), 4),
        "estimated_max_fee_eth": round(est_max_eth, 8),
        "estimated_cost_eth": round(est_max_eth, 8),
        "balance_eth": round(bal_eth, 8),
        "sufficient_balance": bal_eth >= est_max_eth,
        "commitment": com,
    }


def prepare_metamask_tx(examiner_user, evidence_db_id: int, network: str, wallet_address: str) -> Dict[str, Any]:
    if not Web3.is_address(wallet_address):
        raise BlockchainServiceError("Invalid MetaMask wallet address.", 400)
    db = get_db()
    net_norm = (network or "sepolia").strip().lower()
    if net_norm != "ganache":
        demo_row = db.execute(
            "SELECT id FROM demo_wallets WHERE normalized_wallet_address = ? AND is_active = 1",
            (wallet_address.strip().lower(),),
        ).fetchone()
        if demo_row:
            raise BlockchainServiceError(
                "Ganache demo wallets are restricted to local Ganache (Chain ID 1337) and cannot be used on Ethereum Sepolia. Connect a personally verified MetaMask wallet.",
                403,
            )
    ev = db.execute("SELECT e.*, c.examiner_id FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE e.id = ?", (evidence_db_id,)).fetchone()
    if not ev or ev["examiner_id"] != examiner_user["id"]:
        raise BlockchainServiceError("Unauthorized evidence item.", 403)
    if not ev["sha256_hash"] or len(ev["sha256_hash"]) != 64:
        raise BlockchainServiceError("Baseline hashes must be calculated first.", 409)

    fees = estimate_eip1559_fees(network, evidence_db_id, wallet_address)
    if not fees["sufficient_balance"]:
        raise BlockchainServiceError("Insufficient test ETH balance for estimated transaction fee.", 402)

    w3, contract, meta = _get_web3_and_contract(network)
    sender = Web3.to_checksum_address(wallet_address)
    if not contract.functions.authorizedRegistrars(sender).call():
        raise BlockchainServiceError(f"Wallet {sender} is not an authorized registrar on {meta['network_name']}.", 403)

    ref_b = bytes.fromhex(fees["commitment"]["evidence_ref_hex"][2:])
    com_b = bytes.fromhex(fees["commitment"]["commitment_hex"][2:])
    if contract.functions.evidenceExists(ref_b).call():
        raise BlockchainServiceError("Evidence commitment already registered on this network.", 409)

    tx_data = contract.functions.registerEvidence(ref_b, com_b, 1).build_transaction({
        "from": sender,
        "gas": fees["gas_limit"],
        "maxFeePerGas": fees["max_fee_per_gas_wei"],
        "maxPriorityFeePerGas": fees["max_priority_fee_wei"],
        "chainId": fees["chain_id"],
    })
    return {
        "tx": {
            "to": contract.address,
            "from": sender,
            "data": tx_data["data"],
            "gas": hex(fees["gas_limit"]),
            "chainId": hex(fees["chain_id"]),
        },
        "fees": fees,
    }


def verify_and_record_submitted_tx(examiner_user, evidence_db_id: int, network: str, tx_hash: str, wallet_address: str = "", signing_mode: str = "METAMASK_USER", session_token: str = None) -> Dict[str, Any]:
    if not tx_hash or not tx_hash.startswith("0x"):
        raise BlockchainServiceError("Invalid transaction hash.", 400)
    db = get_db()
    ev = db.execute("SELECT e.*, c.case_id, c.examiner_id FROM evidence_items e JOIN cases c ON e.case_db_id = c.id WHERE e.id = ?", (evidence_db_id,)).fetchone()
    if not ev or ev["examiner_id"] != examiner_user["id"]:
        raise BlockchainServiceError("Unauthorized evidence item.", 403)

    w3, contract, meta = _get_web3_and_contract(network)
    if not w3 or not contract:
        raise BlockchainServiceError(f"{meta['network_name']} RPC or contract unavailable.", 503)

    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
    if receipt.status != 1:
        raise BlockchainServiceError("Transaction reverted on-chain.", 500)
    if (receipt.to or "").lower() != contract.address.lower():
        raise BlockchainServiceError("Transaction destination does not match deployed EvidenceRegistry contract.", 400)

    baseline = db.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (evidence_db_id,)).fetchone()
    com = build_evidence_commitment(ev, baseline)
    ref_b = bytes.fromhex(com["evidence_ref_hex"][2:])
    events = contract.events.EvidenceRegistered().process_receipt(receipt)
    if not events or ("0x" + events[0]["args"]["evidenceRef"].hex()).lower() != com["evidence_ref_hex"].lower():
        raise BlockchainServiceError("Matching EvidenceRegistered event not found in receipt.", 400)

    on_chain = contract.functions.getEvidenceProof(ref_b).call()
    blk = w3.eth.get_block(receipt.blockNumber)
    b_hash = "0x" + blk.hash.hex().lstrip("0x")
    confs = max(1, (w3.eth.block_number - receipt.blockNumber) + 1)
    now = utc_now_iso()
    tx_ref = f"TX-{uuid.uuid4().hex[:10].upper()}"
    proof_ref = f"PRF-{meta['network_key'][:3].upper()}-{ev['id']:05d}"
    vref = f"PUB-2026-{uuid.uuid4().hex[:8].upper()}"
    exp_url = build_etherscan_url("tx", tx_hash, meta["network_key"])
    sender = wallet_address or receipt["from"]

    db.execute(
        """
        INSERT OR IGNORE INTO blockchain_transactions (
            tx_ref, evidence_db_id, case_db_id, evidence_ref_hex, commitment_hex,
            network_name, chain_id, contract_address, tx_hash, block_number, block_hash,
            tx_index, tx_type, sender_address, gas_used, effective_gas_price, confirmation_count,
            signing_mode, status, submitted_by, submitted_at, confirmed_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            tx_ref, ev["id"], ev["case_db_id"], com["evidence_ref_hex"], com["commitment_hex"],
            meta["network_name"], w3.eth.chain_id, contract.address, tx_hash, receipt.blockNumber, b_hash,
            receipt.transactionIndex, "Evidence Registration", sender, receipt.gasUsed,
            getattr(receipt, "effectiveGasPrice", 0), confs, signing_mode, "Confirmed",
            examiner_user["id"], now, now,
        ),
    )
    db.execute(
        """
        INSERT INTO multi_network_proofs (
            proof_ref, verification_ref, evidence_db_id, baseline_id, case_db_id,
            evidence_ref_hex, commitment_hex, schema_version, network_key, network_name,
            chain_id, contract_address, tx_hash, block_number, block_hash, registrar_address,
            on_chain_timestamp, confirmation_count, explorer_url, verification_status, last_verified_at, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            proof_ref, vref, ev["id"], baseline["id"] if baseline else None, ev["case_db_id"],
            com["evidence_ref_hex"], com["commitment_hex"], 1, meta["network_key"], meta["network_name"],
            w3.eth.chain_id, contract.address, tx_hash, receipt.blockNumber, b_hash, sender,
            int(on_chain[4]), confs, exp_url, "Confirmed", now, now,
        ),
    )
    db.commit()
    _audit_bc(examiner_user, "PUBLIC_TX_VERIFIED", vref, f"{meta['network_name']} Block #{receipt.blockNumber}", "Success", session_token)
    return {
        "proof_ref": proof_ref,
        "verification_ref": vref,
        "tx_hash": tx_hash,
        "block_number": receipt.blockNumber,
        "confirmation_count": confs,
        "explorer_url": exp_url,
    }


def compare_dual_network_proofs(evidence_db_id: int) -> Dict[str, Any]:
    db = get_db()
    ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_db_id,)).fetchone()
    if not ev:
        raise BlockchainServiceError("Evidence record not found.", 404)

    ganache_p = db.execute("SELECT * FROM multi_network_proofs WHERE evidence_db_id = ? AND chain_id = 1337", (evidence_db_id,)).fetchone()
    if not ganache_p:
        ganache_p = db.execute("SELECT * FROM blockchain_proofs WHERE evidence_db_id = ? AND chain_id = 1337", (evidence_db_id,)).fetchone()
    sepolia_p = db.execute("SELECT * FROM multi_network_proofs WHERE evidence_db_id = ? AND chain_id = 11155111", (evidence_db_id,)).fetchone()

    g = dict(ganache_p) if ganache_p else None
    s = dict(sepolia_p) if sepolia_p else None
    if g and s:
        status = "Both Proofs Match" if g["commitment_hex"].lower() == s["commitment_hex"].lower() else "Commitment Mismatch"
    elif g:
        status = "Ganache Proof Only"
    elif s:
        status = "Sepolia Proof Only"
    else:
        status = "Not Anchored"
    return {"evidence_id": ev["evidence_id"], "status": status, "ganache": g, "sepolia": s}


def get_public_proof_by_ref(verification_ref: str) -> Optional[Dict[str, Any]]:
    """Privacy-safe public proof lookup (zero filenames, zero case titles, zero PII)."""
    db = get_db()
    row = db.execute(
        """
        SELECT verification_ref, proof_ref, network_name, chain_id, contract_address,
               tx_hash, block_number, commitment_hex, explorer_url, verification_status,
               last_verified_at, created_at
        FROM multi_network_proofs WHERE verification_ref = ?
        """,
        (verification_ref,),
    ).fetchone()
    if row:
        return dict(row)
    row2 = db.execute(
        """
        SELECT COALESCE(verification_ref, proof_ref) AS verification_ref, proof_ref, network_name, chain_id,
               contract_address, tx_hash, block_number, commitment_hex, explorer_url, verification_status,
               last_verified_at, created_at
        FROM blockchain_proofs WHERE verification_ref = ? OR proof_ref = ?
        """,
        (verification_ref, verification_ref),
    ).fetchone()
    return dict(row2) if row2 else None
