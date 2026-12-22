"""Blockchain Anchoring & EIP-712 Document Authorization Service for Forensic Reports."""

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

from backend.models.database import get_db, utc_now_iso

ROOT_DIR = Path(__file__).resolve().parents[2]
DOC_ARTIFACT_PATH = ROOT_DIR / "blockchain" / "artifacts" / "DocumentRegistry.json"
DOC_DEPLOY_GANACHE = ROOT_DIR / "blockchain" / "deployments" / "document_ganache.json"
DOC_DEPLOY_SEPOLIA = ROOT_DIR / "blockchain" / "deployments" / "document_sepolia.json"

EIP712_DOMAIN_NAME = "ForensicRegistryDocument"
EIP712_DOMAIN_VERSION = "1"


def _load_doc_artifact() -> Optional[Dict[str, Any]]:
    if not DOC_ARTIFACT_PATH.exists():
        return None
    return json.loads(DOC_ARTIFACT_PATH.read_text(encoding="utf-8"))


def _resolve_doc_network(network: str = "ganache") -> Dict[str, Any]:
    net = (network or "ganache").lower()
    db = get_db()
    row = db.execute("SELECT * FROM blockchain_network_config WHERE network_key = ?", (net,)).fetchone()
    rpc_url = (row["rpc_url"] if row and row["rpc_url"] else "") or os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
    chain_id = row["expected_chain_id"] if row else (1337 if net == "ganache" else 11155111)
    contract_address = ""

    deploy_file = DOC_DEPLOY_GANACHE if net == "ganache" else DOC_DEPLOY_SEPOLIA
    if deploy_file.exists():
        d = json.loads(deploy_file.read_text(encoding="utf-8"))
        contract_address = d.get("contractAddress", "")
        if d.get("rpcUrl") and net == "ganache" and not (row and row["rpc_url"]):
            rpc_url = d["rpcUrl"]
        if d.get("chainId") and not (row and row["expected_chain_id"]):
            chain_id = int(d["chainId"])
    if os.environ.get("BLOCKCHAIN_RPC_URL") and net == "ganache":
        rpc_url = os.environ["BLOCKCHAIN_RPC_URL"].strip()

    c_row = db.execute("SELECT contract_address FROM contract_registry_configs WHERE network_key = ? AND contract_name = 'DocumentRegistry'", (net,)).fetchone()
    if c_row and c_row["contract_address"]:
        contract_address = c_row["contract_address"]
    env_addr = os.environ.get("SEPOLIA_DOCUMENT_CONTRACT_ADDRESS" if net == "sepolia" else "BLOCKCHAIN_DOCUMENT_CONTRACT_ADDRESS", "").strip()
    if env_addr:
        contract_address = env_addr

    return {
        "network": net,
        "rpc_url": rpc_url,
        "chain_id": int(chain_id),
        "contract_address": contract_address,
    }


def _to_bytes32(hex_str: str) -> bytes:
    cleaned = hex_str[2:] if hex_str.startswith("0x") else hex_str
    return bytes.fromhex(cleaned.zfill(64)[:64])


def build_document_commitment(
    pdf_sha256: str,
    metadata_commitment: str,
    salt_hex: str,
    report_id: str,
    version_label: str,
) -> str:
    """Compute deterministic FR_DOC_V1 keccak256 commitment."""
    payload = f"FR_DOC_V1|{pdf_sha256.lower()}|{metadata_commitment.lower()}|{salt_hex.lower()}|{report_id}|{version_label}"
    h = Web3.keccak(text=payload).hex()
    return h if h.startswith("0x") else "0x" + h


def build_document_eip712_typed_data(
    report_id: str,
    version_label: str,
    case_id: str,
    pdf_sha256: str,
    document_commitment: str,
    signer_wallet: str,
    nonce: str,
    chain_id: int = 1337,
) -> Dict[str, Any]:
    """Build EIP-712 typed structured data for ForensicDocumentAuthorization."""
    return {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
            ],
            "ForensicDocumentAuthorization": [
                {"name": "reportId", "type": "string"},
                {"name": "versionLabel", "type": "string"},
                {"name": "caseId", "type": "string"},
                {"name": "pdfSha256", "type": "string"},
                {"name": "documentCommitment", "type": "string"},
                {"name": "signer", "type": "address"},
                {"name": "nonce", "type": "string"},
            ],
        },
        "primaryType": "ForensicDocumentAuthorization",
        "domain": {
            "name": EIP712_DOMAIN_NAME,
            "version": EIP712_DOMAIN_VERSION,
            "chainId": int(chain_id),
        },
        "message": {
            "reportId": report_id,
            "versionLabel": version_label,
            "caseId": case_id,
            "pdfSha256": pdf_sha256,
            "documentCommitment": document_commitment,
            "signer": Web3.to_checksum_address(signer_wallet),
            "nonce": nonce,
        },
    }


def verify_document_eip712_signature(typed_data: Dict[str, Any], signature_hex: str, expected_wallet: str) -> Dict[str, Any]:
    """Recover signer from EIP-712 ForensicDocumentAuthorization signature."""
    signable = encode_typed_data(full_message=typed_data)
    recovered = Account.recover_message(signable, signature=signature_hex)
    ok = Web3.to_checksum_address(recovered) == Web3.to_checksum_address(expected_wallet)
    return {
        "verified": ok,
        "recovered_wallet": Web3.to_checksum_address(recovered),
        "message_digest": "0x" + signable.body.hex(),
    }


def anchor_document_on_chain(
    version_db_id: int,
    report_id: str,
    version_label: str,
    pdf_sha256: str,
    metadata_commitment: str,
    document_commitment: str,
    actor_user_id: Optional[int] = None,
    network: str = "ganache",
) -> Dict[str, Any]:
    """Anchor a document commitment onto DocumentRegistry.sol (Ganache or configured network)."""
    db = get_db()
    now_iso = utc_now_iso()
    artifact = _load_doc_artifact()
    net_info = _resolve_doc_network(network)

    if not artifact or not net_info["contract_address"] or not net_info["rpc_url"]:
        db.execute(
            """
            INSERT INTO report_blockchain_proofs (
                report_version_id, network, contract_address, document_commitment,
                pdf_sha256_bytes32, metadata_commitment, status, error_message, anchored_by, anchored_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'Pending', ?, ?, ?)
            """,
            (version_db_id, net_info["network"], net_info["contract_address"], document_commitment, pdf_sha256, metadata_commitment, "Contract or RPC not configured", actor_user_id, now_iso),
        )
        db.execute(
            "UPDATE report_versions SET blockchain_status = 'Pending', network = ? WHERE id = ?",
            (net_info["network"], version_db_id),
        )
        db.commit()
        return {"status": "Pending", "error": "Contract or RPC not configured", "network": net_info["network"]}

    try:
        w3 = Web3(Web3.HTTPProvider(net_info["rpc_url"], request_kwargs={"timeout": 5}))
        if not w3.is_connected():
            raise RuntimeError(f"RPC unreachable at {net_info['rpc_url']}")

        contract = w3.eth.contract(
            address=Web3.to_checksum_address(net_info["contract_address"]),
            abi=artifact["abi"],
        )
        if net_info["network"] == "ganache":
            sender = w3.eth.accounts[0]
            tx_hash = contract.functions.registerDocument(
                _to_bytes32(document_commitment),
                _to_bytes32(pdf_sha256),
                _to_bytes32(metadata_commitment),
                report_id,
                version_label,
            ).transact({"from": sender})
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
            tx_hex = tx_hash.hex()
            if not tx_hex.startswith("0x"):
                tx_hex = "0x" + tx_hex

            # If this version supersedes an earlier anchored version, link on-chain
            rv_row = db.execute("SELECT previous_version_id FROM report_versions WHERE id = ?", (version_db_id,)).fetchone()
            if rv_row and rv_row["previous_version_id"]:
                prev_rv = db.execute("SELECT document_commitment, blockchain_status FROM report_versions WHERE id = ?", (rv_row["previous_version_id"],)).fetchone()
                if prev_rv and prev_rv["blockchain_status"] == "Confirmed" and prev_rv["document_commitment"]:
                    try:
                        sup_tx = contract.functions.supersedeDocument(
                            _to_bytes32(prev_rv["document_commitment"]),
                            _to_bytes32(document_commitment),
                        ).transact({"from": sender})
                        w3.eth.wait_for_transaction_receipt(sup_tx)
                    except Exception:
                        pass

            db.execute(
                """
                INSERT INTO report_blockchain_proofs (
                    report_version_id, network, contract_address, document_commitment,
                    pdf_sha256_bytes32, metadata_commitment, tx_hash, block_number,
                    gas_used, status, anchored_by, anchored_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Confirmed', ?, ?)
                """,
                (
                    version_db_id,
                    net_info["network"],
                    net_info["contract_address"],
                    document_commitment,
                    pdf_sha256,
                    metadata_commitment,
                    tx_hex,
                    int(receipt.blockNumber),
                    int(receipt.gasUsed),
                    actor_user_id,
                    now_iso,
                ),
            )
            db.execute(
                """
                UPDATE report_versions
                SET blockchain_status = 'Confirmed', tx_hash = ?, block_number = ?,
                    network = ?, contract_address = ?
                WHERE id = ?
                """,
                (tx_hex, int(receipt.blockNumber), net_info["network"], net_info["contract_address"], version_db_id),
            )
            db.commit()
            return {
                "status": "Confirmed",
                "network": net_info["network"],
                "contract_address": net_info["contract_address"],
                "tx_hash": tx_hex,
                "block_number": int(receipt.blockNumber),
                "gas_used": int(receipt.gasUsed),
            }
        raise RuntimeError("Server-side automatic anchoring is only enabled for Ganache; use MetaMask signing for Sepolia.")
    except Exception as exc:
        db.execute(
            """
            INSERT INTO report_blockchain_proofs (
                report_version_id, network, contract_address, document_commitment,
                pdf_sha256_bytes32, metadata_commitment, status, error_message, anchored_by, anchored_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'Failed', ?, ?, ?)
            """,
            (version_db_id, net_info["network"], net_info["contract_address"], document_commitment, pdf_sha256, metadata_commitment, str(exc), actor_user_id, now_iso),
        )
        db.execute(
            "UPDATE report_versions SET blockchain_status = 'Failed', network = ? WHERE id = ?",
            (net_info["network"], version_db_id),
        )
        db.commit()
        return {"status": "Failed", "error": str(exc), "network": net_info["network"]}


def revoke_document_on_chain(document_commitment: str, reason: str, network: str = "ganache") -> Dict[str, Any]:
    """Revoke an anchored document commitment on DocumentRegistry.sol."""
    artifact = _load_doc_artifact()
    net_info = _resolve_doc_network(network)
    if not artifact or not net_info["contract_address"] or net_info["network"] != "ganache":
        return {"revoked_on_chain": False, "reason": "On-chain revocation skipped or requires MetaMask"}
    try:
        w3 = Web3(Web3.HTTPProvider(net_info["rpc_url"], request_kwargs={"timeout": 5}))
        if not w3.is_connected():
            return {"revoked_on_chain": False, "reason": "RPC unreachable"}
        contract = w3.eth.contract(address=Web3.to_checksum_address(net_info["contract_address"]), abi=artifact["abi"])
        sender = w3.eth.accounts[0]
        tx_hash = contract.functions.revokeDocument(_to_bytes32(document_commitment), reason[:240]).transact({"from": sender})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        tx_hex = tx_hash.hex()
        if not tx_hex.startswith("0x"):
            tx_hex = "0x" + tx_hex
        return {"revoked_on_chain": True, "tx_hash": tx_hex, "block_number": int(receipt.blockNumber)}
    except Exception as exc:
        return {"revoked_on_chain": False, "reason": str(exc)}


def query_document_proof_on_chain(document_commitment: str, network: str = "ganache") -> Dict[str, Any]:
    """Query live DocumentRegistry.sol state for a document commitment."""
    if not document_commitment:
        return {"reachable": False, "exists": False}
    artifact = _load_doc_artifact()
    net_info = _resolve_doc_network(network)
    if not artifact or not net_info["contract_address"] or not net_info["rpc_url"]:
        return {"reachable": False, "exists": False}
    try:
        w3 = Web3(Web3.HTTPProvider(net_info["rpc_url"], request_kwargs={"timeout": 4}))
        if not w3.is_connected():
            return {"reachable": False, "exists": False}
        contract = w3.eth.contract(address=Web3.to_checksum_address(net_info["contract_address"]), abi=artifact["abi"])
        res = contract.functions.getDocumentProof(_to_bytes32(document_commitment)).call()
        return {
            "reachable": True,
            "exists": bool(res[0]),
            "pdf_sha256_on_chain": "0x" + res[1].hex(),
            "metadata_commitment_on_chain": "0x" + res[2].hex(),
            "superseded_by": "0x" + res[3].hex() if any(res[3]) else None,
            "report_id": res[4],
            "version_label": res[5],
            "issuer": res[6],
            "anchored_at": int(res[7]),
            "revoked": bool(res[8]),
            "revoked_at": int(res[9]),
            "revocation_reason": res[10],
            "contract_address": net_info["contract_address"],
            "network": net_info["network"],
        }
    except Exception as exc:
        return {"reachable": False, "exists": False, "error": str(exc)}
