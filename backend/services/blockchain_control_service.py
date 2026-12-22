"""Centralized Admin Blockchain Control Center, 3-Contract Management & Registrar Permission Service."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.notification_service import create_notification, notify_active_admins

ROOT_DIR = Path(__file__).resolve().parents[2]
ARTIFACTS_DIR = ROOT_DIR / "blockchain" / "artifacts"
DEPLOYMENTS_DIR = ROOT_DIR / "blockchain" / "deployments"

CONTRACT_SPECS: Dict[str, Dict[str, Any]] = {
    "EvidenceRegistry": {
        "purpose": "Anchors immutable forensic disk image commitments (SHA-256/SHA-512) and registrar proofs.",
        "owner_fn": "admin",
        "total_fn": "getTotalRegisteredProofs",
        "supports_revoke": True,
        "limitation_note": "",
        "deploy_files": {"ganache": "ganache.json", "sepolia": "sepolia.json"},
    },
    "CustodyRegistry": {
        "purpose": "Anchors sequential cryptographic chain-of-custody handover commitments (v2.0.0 with Registrar Revocation).",
        "owner_fn": "admin",
        "total_fn": "getTotalCustodyEvents",
        "supports_revoke": True,
        "limitation_note": "",
        "deploy_files": {"ganache": "custody_ganache.json", "sepolia": "custody_sepolia.json"},
    },
    "DocumentRegistry": {
        "purpose": "Anchors official forensic PDF report commitments, supersessions, and revocations.",
        "owner_fn": "owner",
        "total_fn": "totalDocuments",
        "supports_revoke": True,
        "limitation_note": "",
        "deploy_files": {"ganache": "document_ganache.json", "sepolia": "document_sepolia.json"},
    },
}

RECOMMENDED_POLICY = {
    "admin": {"EvidenceRegistry": "Admin / Registrar", "CustodyRegistry": "Admin / Registrar", "DocumentRegistry": "Owner"},
    "investigator": {"EvidenceRegistry": "Read Only", "CustodyRegistry": "Registrar", "DocumentRegistry": "Read Only"},
    "examiner": {"EvidenceRegistry": "Registrar", "CustodyRegistry": "Registrar", "DocumentRegistry": "Read Only"},
    "reviewer": {"EvidenceRegistry": "Read Only", "CustodyRegistry": "Read Only", "DocumentRegistry": "Read Only"},
}


class BlockchainControlError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _load_artifact(contract_name: str) -> Optional[Dict[str, Any]]:
    p = ARTIFACTS_DIR / f"{contract_name}.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_deployment_file(contract_name: str, network_key: str) -> Dict[str, Any]:
    spec = CONTRACT_SPECS.get(contract_name, {})
    fname = (spec.get("deploy_files") or {}).get(network_key)
    if not fname:
        return {}
    p = DEPLOYMENTS_DIR / fname
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _mask_rpc(rpc_url: str, network_key: str) -> str:
    if not rpc_url:
        return ""
    if network_key == "ganache":
        return rpc_url
    if any(k in rpc_url.lower() for k in ("infura.io/v3/", "alchemy.com/v2/", "apikey=", "token=")):
        return rpc_url.split("//")[0] + "//" + rpc_url.split("//")[-1].split("/")[0] + "/***"
    return rpc_url


def sync_contract_configs_from_files() -> None:
    """Seed contract_registry_configs non-destructively from existing deployment JSON files."""
    db = get_db()
    now = utc_now_iso()
    for cname in CONTRACT_SPECS:
        for net in ("ganache", "sepolia"):
            dep = _load_deployment_file(cname, net)
            if not dep or not dep.get("contractAddress"):
                continue
            existing = db.execute(
                "SELECT id, contract_address FROM contract_registry_configs WHERE network_key = ? AND contract_name = ?",
                (net, cname),
            ).fetchone()
            if existing and existing["contract_address"]:
                continue
            addr = dep.get("contractAddress") or ""
            txh = dep.get("deploymentTxHash") or dep.get("transactionHash") or ""
            blk = dep.get("deploymentBlockNumber") or dep.get("blockNumber")
            dep_addr = dep.get("deployerAddress") or ""
            fee = dep.get("actualGasFeeEth") or ""
            comp = dep.get("compilerVersion") or "0.8.20"
            dep_at = dep.get("deployedAt") or now
            db.execute(
                """
                INSERT OR IGNORE INTO contract_registry_configs (
                    network_key, contract_name, contract_address, deployment_tx_hash,
                    deployment_block, deployer_address, deployment_fee_eth,
                    compiler_version, verification_status, deployed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Deployed', ?, ?)
                """,
                (net, cname, addr, txh, blk, dep_addr, str(fee), comp, dep_at, now),
            )
    db.commit()


def get_authoritative_network_config(network_key: Optional[str] = None) -> Dict[str, Any]:
    """Single authoritative network configuration shared across all 4 dashboards."""
    db = get_db()
    sync_contract_configs_from_files()
    if network_key:
        net = network_key.strip().lower()
        row = db.execute("SELECT * FROM blockchain_network_config WHERE network_key = ? LIMIT 1", (net,)).fetchone()
    else:
        row = db.execute("SELECT * FROM blockchain_network_config WHERE is_active = 1 LIMIT 1").fetchone()
        if not row:
            row = db.execute("SELECT * FROM blockchain_network_config ORDER BY id ASC LIMIT 1").fetchone()

    if not row:
        net = (network_key or "ganache").strip().lower()
        is_sep = net == "sepolia"
        rpc = os.environ.get("SEPOLIA_RPC_URL", "https://ethereum-sepolia-rpc.publicnode.com") if is_sep else os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:7545")
        return {
            "network_key": net,
            "network_name": "Ethereum Sepolia Testnet" if is_sep else "Local Ganache",
            "rpc_url": rpc,
            "masked_rpc_url": _mask_rpc(rpc, net),
            "expected_chain_id": 11155111 if is_sep else 1337,
            "contract_address": "",
            "explorer_base_url": "https://sepolia.etherscan.io" if is_sep else "",
            "is_active": False,
        }

    net = row["network_key"]
    rpc = (row["rpc_url"] or "").strip()
    if not rpc:
        rpc = os.environ.get("SEPOLIA_RPC_URL", "https://ethereum-sepolia-rpc.publicnode.com") if net == "sepolia" else os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:7545")
    c_row = db.execute(
        "SELECT contract_address FROM contract_registry_configs WHERE network_key = ? AND contract_name = 'EvidenceRegistry'",
        (net,),
    ).fetchone()
    c_addr = (row["contract_address"] or "").strip() or (c_row["contract_address"] if c_row else "")
    return {
        "network_key": net,
        "network_name": row["network_name"],
        "rpc_url": rpc,
        "masked_rpc_url": _mask_rpc(rpc, net),
        "expected_chain_id": int(row["expected_chain_id"] or (11155111 if net == "sepolia" else 1337)),
        "contract_address": c_addr,
        "explorer_base_url": row["explorer_base_url"] or ("https://sepolia.etherscan.io" if net == "sepolia" else ""),
        "is_active": bool(row["is_active"]),
    }


def _connect_web3(cfg: Dict[str, Any]) -> Tuple[Optional[Web3], Optional[int], Optional[int], str]:
    rpc = cfg.get("rpc_url") or ""
    if not rpc:
        return None, None, None, "RPC URL not configured"
    try:
        w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 8}))
        if not w3.is_connected():
            return None, None, None, "RPC unreachable"
        cid = int(w3.eth.chain_id)
        if cid == 1:
            return None, cid, None, "Mainnet prohibited"
        blk = int(w3.eth.block_number)
        if cid != cfg["expected_chain_id"]:
            return None, cid, blk, f"Chain ID mismatch (expected {cfg['expected_chain_id']}, got {cid})"
        return w3, cid, blk, "Connected"
    except Exception as exc:
        return None, None, None, str(exc)[:140]


def inspect_three_contracts(network_key: Optional[str] = None) -> Dict[str, Any]:
    """Inspect EvidenceRegistry, CustodyRegistry, and DocumentRegistry on the selected network."""
    db = get_db()
    cfg = get_authoritative_network_config(network_key)
    net = cfg["network_key"]
    w3, actual_cid, latest_block, conn_msg = _connect_web3(cfg)
    rpc_ok = w3 is not None

    cards: List[Dict[str, Any]] = []
    for cname, spec in CONTRACT_SPECS.items():
        art = _load_artifact(cname)
        rec = db.execute(
            "SELECT * FROM contract_registry_configs WHERE network_key = ? AND contract_name = ?",
            (net, cname),
        ).fetchone()
        dep_file = _load_deployment_file(cname, net)

        addr = (rec["contract_address"] if rec else "") or dep_file.get("contractAddress") or ""
        if cname == "EvidenceRegistry" and not addr:
            addr = cfg.get("contract_address") or ""

        tx_hash = (rec["deployment_tx_hash"] if rec else "") or dep_file.get("deploymentTxHash") or dep_file.get("transactionHash") or ""
        block_num = (rec["deployment_block"] if rec else None) or dep_file.get("deploymentBlockNumber") or dep_file.get("blockNumber")
        deployer = (rec["deployer_address"] if rec else "") or dep_file.get("deployerAddress") or ""
        fee_eth = (rec["deployment_fee_eth"] if rec else "") or dep_file.get("actualGasFeeEth") or ""
        deployed_at = (rec["deployed_at"] if rec else "") or dep_file.get("deployedAt") or ""

        status = "Not Configured"
        owner_addr = deployer
        total_records: Optional[int] = None
        est_deploy_gas: Optional[int] = None
        est_deploy_eth: Optional[str] = None
        max_deploy_eth: Optional[str] = None
        contract_version = art.get("contractVersion", "1.0.0") if art else "1.0.0"
        supports_revoke = spec["supports_revoke"]
        limitation_note = spec["limitation_note"]

        if not rpc_ok:
            status = "Network Unavailable" if addr else "Network Unavailable"
        elif not addr or not Web3.is_address(addr):
            status = "Not Deployed"
            if art and art.get("bytecode"):
                try:
                    gp = int(w3.eth.gas_price)
                    admin_row = db.execute("SELECT uw.display_wallet_address FROM user_wallets uw JOIN users u ON uw.user_id = u.id WHERE LOWER(u.assigned_role) = 'administrator' AND uw.wallet_status = 'Active' ORDER BY uw.id DESC LIMIT 1").fetchone()
                    est_from = Web3.to_checksum_address(admin_row["display_wallet_address"]) if admin_row else None
                    try:
                        est_deploy_gas = int(w3.eth.estimate_gas({"from": est_from, "data": art["bytecode"]})) if est_from else 1850000
                    except Exception:
                        est_deploy_gas = 1850000
                    est_deploy_eth = f"{float(Web3.from_wei(est_deploy_gas * gp, 'ether')):.6f}"
                    max_deploy_eth = f"{float(Web3.from_wei(int(est_deploy_gas * 1.25) * gp, 'ether')):.6f}"
                except Exception:
                    pass
        else:
            try:
                cs = Web3.to_checksum_address(addr)
                addr = cs
                code = w3.eth.get_code(cs)
                if not code or len(code) <= 2:
                    status = "Not Deployed"
                elif not art:
                    status = "Deployed"
                else:
                    # Detect legacy CustodyRegistry v1.0.0 bytecode if present on-chain
                    if cname == "CustodyRegistry":
                        legacy_p = ARTIFACTS_DIR / "CustodyRegistry_v1_legacy.json"
                        if legacy_p.exists():
                            try:
                                leg = json.loads(legacy_p.read_text(encoding="utf-8"))
                                on_chain_hex = "0x" + code.hex().lstrip("0x")
                                if leg.get("deployedBytecode") and on_chain_hex.lower() == leg["deployedBytecode"].lower():
                                    contract_version = "1.0.0 (Legacy)"
                                    supports_revoke = False
                                    limitation_note = "Legacy CustodyRegistry v1.0.0 deployed on-chain does not support revokeRegistrarRole()."
                            except Exception:
                                pass
                    contract = w3.eth.contract(address=cs, abi=art["abi"])
                    try:
                        owner_addr = getattr(contract.functions, spec["owner_fn"])().call()
                        total_records = int(getattr(contract.functions, spec["total_fn"])().call())
                        status = "Verified"
                    except Exception:
                        status = "Contract Incompatible"
            except Exception:
                status = "Network Unavailable"

        # If deployment fee is blank and tx_hash exists on-chain, compute actual fee
        if rpc_ok and tx_hash and not fee_eth:
            try:
                th = tx_hash if tx_hash.startswith("0x") else "0x" + tx_hash
                rcpt = w3.eth.get_transaction_receipt(th)
                egp = getattr(rcpt, "effectiveGasPrice", None) or w3.eth.gas_price
                fee_eth = f"{float(Web3.from_wei(int(rcpt.gasUsed) * int(egp), 'ether')):.6f}"
                if not block_num:
                    block_num = int(rcpt.blockNumber)
            except Exception:
                pass

        explorer_addr_url = f"{cfg['explorer_base_url']}/address/{addr}" if (cfg.get("explorer_base_url") and addr) else ""
        explorer_tx_url = f"{cfg['explorer_base_url']}/tx/{tx_hash if tx_hash.startswith('0x') else '0x' + tx_hash}" if (cfg.get("explorer_base_url") and tx_hash) else ""
        abi_valid = bool(art and art.get("abi"))
        bytecode_ready = bool(art and art.get("bytecode"))
        if status == "Verified":
            readiness_label = "Existing Deployment Verified"
        elif status == "Not Deployed" and rpc_ok and abi_valid and bytecode_ready:
            readiness_label = "Ready to Deploy"
        else:
            readiness_label = status

        cards.append({
            "contract_name": cname,
            "purpose": spec["purpose"],
            "network_key": net,
            "network_name": cfg["network_name"],
            "status": status,
            "readiness_label": readiness_label,
            "contract_address": addr,
            "owner_address": owner_addr,
            "deployment_tx_hash": tx_hash,
            "deployment_block": block_num,
            "deployed_at": deployed_at,
            "deployment_fee_eth": fee_eth,
            "total_records": total_records,
            "contract_version": contract_version,
            "supports_revoke": supports_revoke,
            "limitation_note": limitation_note,
            "has_artifact": bool(art),
            "abi_valid": bool(art and art.get("abi")),
            "bytecode_ready": bool(art and art.get("bytecode")),
            "est_deploy_gas": est_deploy_gas,
            "est_deploy_eth": est_deploy_eth,
            "max_deploy_eth": max_deploy_eth,
            "explorer_address_url": explorer_addr_url,
            "explorer_tx_url": explorer_tx_url,
        })

    return {
        "config": cfg,
        "rpc_connected": rpc_ok,
        "actual_chain_id": actual_cid,
        "latest_block": latest_block,
        "connection_message": conn_msg,
        "contracts": cards,
    }


def _check_on_chain_registrar(w3: Optional[Web3], cname: str, contract_addr: str, wallet_addr: str) -> Optional[bool]:
    if not w3 or not contract_addr or not wallet_addr:
        return None
    art = _load_artifact(cname)
    if not art or not Web3.is_address(contract_addr) or not Web3.is_address(wallet_addr):
        return None
    try:
        c = w3.eth.contract(address=Web3.to_checksum_address(contract_addr), abi=art["abi"])
        return bool(c.functions.authorizedRegistrars(Web3.to_checksum_address(wallet_addr)).call())
    except Exception:
        return None


def get_user_effective_wallet(user_id: int, network_key: str) -> Dict[str, Any]:
    """Return user's independent wallet (MetaMask personal wallet, or Ganache demo wallet on ganache only)."""
    db = get_db()
    uw = db.execute(
        "SELECT * FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (user_id,),
    ).fetchone()
    if uw:
        return {
            "wallet_address": uw["display_wallet_address"],
            "wallet_type": "METAMASK",
            "verification_status": "Verified (EIP-4361)",
            "verified_at": uw["verified_at"],
        }
    if network_key == "ganache":
        dw = db.execute(
            "SELECT * FROM demo_wallets WHERE user_id = ? AND network_key = 'ganache' AND is_active = 1 ORDER BY id DESC LIMIT 1",
            (user_id,),
        ).fetchone()
        if dw:
            return {
                "wallet_address": dw["display_wallet_address"],
                "wallet_type": "GANACHE_DEMO",
                "verification_status": "Local Ganache Test Account",
                "verified_at": dw["assigned_at"],
            }
    return {
        "wallet_address": "",
        "wallet_type": "NONE",
        "verification_status": "Wallet Not Linked",
        "verified_at": "",
    }


def get_registrar_permission_matrix(network_key: Optional[str] = None) -> Dict[str, Any]:
    """Retrieve every active user with live on-chain registrar status across all 3 contracts."""
    db = get_db()
    insp = inspect_three_contracts(network_key)
    cfg = insp["config"]
    net = cfg["network_key"]
    w3, _, _, _ = _connect_web3(cfg) if insp["rpc_connected"] else (None, None, None, "Unavailable")

    c_addrs = {c["contract_name"]: c["contract_address"] for c in insp["contracts"] if c["status"] in ("Verified", "Deployed")}
    users = db.execute(
        "SELECT id, full_name, email, department, assigned_role, requested_role, profile_picture_path FROM users WHERE account_status = 'Active' ORDER BY id ASC"
    ).fetchall()

    rows: List[Dict[str, Any]] = []
    for u in users:
        role_label = u["assigned_role"] or u["requested_role"] or "User"
        role_id = resolve_role_id(role_label)
        w = get_user_effective_wallet(u["id"], net)
        waddr = w["wallet_address"]

        bal_eth: Optional[str] = None
        if w3 and waddr and Web3.is_address(waddr):
            try:
                bal_wei = w3.eth.get_balance(Web3.to_checksum_address(waddr))
                bal_eth = f"{float(Web3.from_wei(bal_wei, 'ether')):.4f}"
            except Exception:
                bal_eth = None

        last_aud = db.execute(
            "SELECT action_label, new_permission, tx_hash, created_at FROM registrar_authorization_audit WHERE target_user_id = ? AND network_key = ? ORDER BY id DESC LIMIT 1",
            (u["id"], net),
        ).fetchone()
        revoked_contracts = {
            r["contract_name"]
            for r in db.execute(
                "SELECT contract_name FROM registrar_authorization_audit WHERE target_user_id = ? AND network_key = ? AND new_permission = 0 AND action_label = 'Registrar Revoked'",
                (u["id"], net),
            ).fetchall()
        }

        pic = u["profile_picture_path"]
        avatar_url = (pic if str(pic).startswith(("/", "http")) else f"/static/{pic}") if pic else ""

        perms_dict = {
            "EvidenceRegistry": _check_on_chain_registrar(w3, "EvidenceRegistry", c_addrs.get("EvidenceRegistry", ""), waddr),
            "CustodyRegistry": _check_on_chain_registrar(w3, "CustodyRegistry", c_addrs.get("CustodyRegistry", ""), waddr),
            "DocumentRegistry": _check_on_chain_registrar(w3, "DocumentRegistry", c_addrs.get("DocumentRegistry", ""), waddr),
        }
        perm_labels = {}
        for cn, val in perms_dict.items():
            if val is True:
                perm_labels[cn] = "Authorized"
            elif val is False:
                perm_labels[cn] = "Revoked" if cn in revoked_contracts else "Not Authorized"
            else:
                perm_labels[cn] = "Unavailable"

        rows.append({
            "user_id": u["id"],
            "full_name": u["full_name"],
            "email": u["email"],
            "department": u["department"] or "General Forensics",
            "role_label": role_label,
            "role_id": role_id,
            "avatar_url": avatar_url,
            "wallet_address": waddr,
            "wallet_type": w["wallet_type"],
            "wallet_status": w["verification_status"],
            "network_key": net,
            "balance_eth": bal_eth,
            "permissions": perms_dict,
            "permission_labels": perm_labels,
            "recommended": RECOMMENDED_POLICY.get(role_id, {}),
            "last_auth_at": last_aud["created_at"] if last_aud else "",
            "last_auth_action": last_aud["action_label"] if last_aud else "",
            "last_auth_tx": last_aud["tx_hash"] if last_aud else "",
        })

    return {"network": cfg, "rpc_connected": insp["rpc_connected"], "users": rows}


def prepare_permission_tx(
    admin_user,
    target_user_id: int,
    contract_name: str,
    network_key: str,
    action: str,
    admin_wallet: str,
    reason: str = "",
    admin_password: str = "",
) -> Dict[str, Any]:
    """Validate admin ownership, reauthentication, & build unsigned MetaMask transaction for Grant/Revoke registrar role."""
    if contract_name not in CONTRACT_SPECS:
        raise BlockchainControlError("Unsupported contract name.", 400)
    act = action.strip().lower()
    if act not in ("grant", "revoke"):
        raise BlockchainControlError("Action must be 'grant' or 'revoke'.", 400)

    if act == "revoke":
        if not (reason or "").strip():
            raise BlockchainControlError("A mandatory revocation reason is required.", 400)
        from werkzeug.security import check_password_hash
        if not admin_password or not check_password_hash(admin_user["password_hash"], admin_password):
            raise BlockchainControlError("Administrator password reauthentication failed.", 403)

    insp = inspect_three_contracts(network_key)
    if not insp["rpc_connected"]:
        raise BlockchainControlError(f"Target network unreachable: {insp['connection_message']}", 503)
    card = next((c for c in insp["contracts"] if c["contract_name"] == contract_name), None)
    if not card or card["status"] not in ("Verified", "Deployed") or not card["contract_address"]:
        raise BlockchainControlError(f"{contract_name} is not deployed or verified on {network_key}.", 400)
    if act == "revoke" and not card.get("supports_revoke"):
        raise BlockchainControlError(card.get("limitation_note") or "On-chain revocation is unsupported by this contract version.", 400)

    if not admin_wallet or not Web3.is_address(admin_wallet):
        raise BlockchainControlError("Connect the Administrator MetaMask wallet first.", 400)
    if card["owner_address"] and admin_wallet.lower() != card["owner_address"].lower():
        raise BlockchainControlError(
            f"Connected wallet {admin_wallet} is not the contract administrator/owner ({card['owner_address']}).",
            403,
        )

    w_info = get_user_effective_wallet(target_user_id, network_key)
    target_wallet = w_info["wallet_address"]
    if not target_wallet or not Web3.is_address(target_wallet):
        raise BlockchainControlError("Target user does not have an active wallet on this network.", 400)

    cfg = insp["config"]
    w3, _, _, _ = _connect_web3(cfg)
    art = _load_artifact(contract_name)
    contract = w3.eth.contract(address=Web3.to_checksum_address(card["contract_address"]), abi=art["abi"])
    t_cs = Web3.to_checksum_address(target_wallet)
    a_cs = Web3.to_checksum_address(admin_wallet)

    current_auth = bool(contract.functions.authorizedRegistrars(t_cs).call())
    if act == "grant" and current_auth:
        raise BlockchainControlError("Target wallet is already authorized on this contract.", 409)
    if act == "revoke" and not current_auth:
        raise BlockchainControlError("Target wallet is already unauthorized on this contract.", 409)

    if contract_name == "DocumentRegistry":
        fn = contract.functions.setRegistrar(t_cs, act == "grant")
    elif act == "grant":
        fn = contract.functions.grantRegistrarRole(t_cs)
    else:
        fn = contract.functions.revokeRegistrarRole(t_cs)

    tx_obj = fn.build_transaction({
        "from": a_cs,
        "chainId": cfg["expected_chain_id"],
        "nonce": w3.eth.get_transaction_count(a_cs),
    })
    gas_est = int(tx_obj.get("gas") or 65000)
    gp = int(w3.eth.gas_price)
    return {
        "tx": {
            "from": a_cs,
            "to": card["contract_address"],
            "data": tx_obj["data"],
            "chainId": hex(cfg["expected_chain_id"]),
            "gas": hex(gas_est),
        },
        "target_wallet": t_cs,
        "current_authorized": current_auth,
        "estimated_gas": gas_est,
        "estimated_fee_eth": f"{float(Web3.from_wei(gas_est * gp, 'ether')):.6f}",
        "contract_owner": card["owner_address"],
    }


def confirm_permission_tx(
    admin_user,
    target_user_id: int,
    contract_name: str,
    network_key: str,
    action: str,
    tx_hash: str,
    reason: str = "",
    session_token: str = None,
) -> Dict[str, Any]:
    """Wait/verify on-chain receipt, confirm authorizedRegistrars(target_wallet), and record audit."""
    db = get_db()
    act = action.strip().lower()
    insp = inspect_three_contracts(network_key)
    cfg = insp["config"]
    w3, _, _, _ = _connect_web3(cfg)
    if not w3:
        raise BlockchainControlError("RPC unreachable while confirming permission transaction.", 503)
    card = next((c for c in insp["contracts"] if c["contract_name"] == contract_name), None)
    if not card or not card["contract_address"]:
        raise BlockchainControlError("Contract address unavailable.", 400)

    w_info = get_user_effective_wallet(target_user_id, network_key)
    t_cs = Web3.to_checksum_address(w_info["wallet_address"])
    th = tx_hash if tx_hash.startswith("0x") else "0x" + tx_hash
    rcpt = w3.eth.wait_for_transaction_receipt(th, timeout=45)
    if rcpt.status != 1:
        raise BlockchainControlError("Permission transaction reverted on-chain.", 500)

    art = _load_artifact(contract_name)
    c = w3.eth.contract(address=Web3.to_checksum_address(card["contract_address"]), abi=art["abi"])
    verified_perm = bool(c.functions.authorizedRegistrars(t_cs).call())
    egp = getattr(rcpt, "effectiveGasPrice", None) or w3.eth.gas_price
    gas_fee_eth = f"{float(Web3.from_wei(int(rcpt.gasUsed) * int(egp), 'ether')):.6f}"
    block_no = int(rcpt.blockNumber)

    prior_rev = db.execute(
        "SELECT 1 FROM registrar_authorization_audit WHERE target_user_id = ? AND contract_name = ? AND network_key = ? AND action_label = 'Registrar Revoked' LIMIT 1",
        (target_user_id, contract_name, network_key),
    ).fetchone()
    if act == "revoke":
        action_label = "Registrar Revoked"
    elif prior_rev:
        action_label = "Registrar Reauthorized"
    else:
        action_label = "Registrar Granted"

    target_user = db.execute("SELECT id, full_name FROM users WHERE id = ?", (target_user_id,)).fetchone()
    admin_w = get_user_effective_wallet(admin_user["id"], network_key)["wallet_address"]
    now = utc_now_iso()
    aref = f"RAUD-{uuid.uuid4().hex[:8].upper()}"
    db.execute(
        """
        INSERT INTO registrar_authorization_audit (
            audit_ref, admin_user_id, admin_name, admin_wallet, target_user_id, target_name,
            target_wallet, contract_name, network_key, action_label, previous_permission,
            new_permission, tx_hash, block_number, gas_fee_eth, confirmation_status, reason, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Confirmed', ?, ?)
        """,
        (
            aref,
            admin_user["id"],
            admin_user["full_name"],
            admin_w,
            target_user_id,
            target_user["full_name"] if target_user else f"User #{target_user_id}",
            t_cs,
            contract_name,
            network_key,
            action_label,
            0 if act == "grant" else 1,
            1 if verified_perm else 0,
            th,
            block_no,
            gas_fee_eth,
            reason or f"{action_label} on {contract_name}",
            now,
        ),
    )
    db.execute(
        "UPDATE registrar_permission_requests SET status = 'Approved', reviewed_by = ?, reviewed_at = ? WHERE requester_id = ? AND contract_name = ? AND network_key = ? AND status = 'Pending'",
        (admin_user["id"], now, target_user_id, contract_name, network_key),
    )
    record_audit_event(
        admin_user["id"],
        admin_user["full_name"],
        admin_user["assigned_role"] or "Administrator",
        "Blockchain",
        f"{act.title()} {contract_name} registrar",
        "Blockchain Control Center",
        aref,
        reason=f"{t_cs} on {network_key} (Tx: {th})",
        result="Success",
        session_token=session_token,
    )
    create_notification(
        target_user_id,
        f"Blockchain Registrar Permission {'Granted' if verified_perm else 'Revoked'}",
        f"Administrator updated your {contract_name} permission on {cfg['network_name']} (Tx: {th[:14]}...).",
        "Blockchain",
        aref,
    )
    db.commit()
    return {"audit_ref": aref, "authorized": verified_perm, "tx_hash": th}


def submit_permission_request(user, contract_name: str, network_key: str, reason: str = "") -> str:
    """Create a registrar permission request from Examiner/Investigator to Administrator."""
    db = get_db()
    w = get_user_effective_wallet(user["id"], network_key)
    if not w["wallet_address"]:
        raise BlockchainControlError("Please link and verify your MetaMask wallet before requesting registrar permission.", 400)
    existing = db.execute(
        "SELECT request_ref FROM registrar_permission_requests WHERE requester_id = ? AND contract_name = ? AND network_key = ? AND status = 'Pending'",
        (user["id"], contract_name, network_key),
    ).fetchone()
    if existing:
        return existing["request_ref"]
    rref = f"RPRQ-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now_iso()
    role = user["assigned_role"] or user["requested_role"] or "Officer"
    db.execute(
        """
        INSERT INTO registrar_permission_requests (
            request_ref, requester_id, requester_name, requester_role,
            wallet_address, contract_name, network_key, reason, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?)
        """,
        (rref, user["id"], user["full_name"], role, w["wallet_address"], contract_name, network_key, reason or "Required for forensic anchoring", now),
    )
    notify_active_admins(
        f"Registrar Permission Request: {contract_name}",
        f"{user['full_name']} ({role}) requested {contract_name} permission on {network_key} for wallet {w['wallet_address']}.",
        "Blockchain",
        rref,
    )
    db.commit()
    return rref


def get_blockchain_control_center_data(user, network_key: Optional[str] = None) -> Dict[str, Any]:
    """Assemble full Admin Blockchain Control Center payload: networks, 3 contracts, matrix, analytics, audits."""
    db = get_db()
    active_cfg = get_authoritative_network_config(None)
    insp = inspect_three_contracts(network_key or active_cfg["network_key"])
    matrix = get_registrar_permission_matrix(insp["config"]["network_key"])

    all_nets = [dict(r) for r in db.execute("SELECT * FROM blockchain_network_config ORDER BY id ASC").fetchall()]
    txs = [dict(r) for r in db.execute("SELECT * FROM blockchain_transactions ORDER BY id DESC LIMIT 100").fetchall()]
    audits = [dict(r) for r in db.execute("SELECT * FROM registrar_authorization_audit ORDER BY id DESC LIMIT 50").fetchall()]
    perm_reqs = [dict(r) for r in db.execute("SELECT * FROM registrar_permission_requests ORDER BY id DESC LIMIT 30").fetchall()]

    # Analytics from actual DB
    ev_proofs = db.execute("SELECT COUNT(*) AS c FROM blockchain_proofs").fetchone()["c"]
    cust_proofs = db.execute("SELECT COUNT(*) AS c FROM custody_blockchain_proofs WHERE status = 'Confirmed'").fetchone()["c"]
    doc_proofs = db.execute("SELECT COUNT(*) AS c FROM report_blockchain_proofs WHERE status = 'Confirmed'").fetchone()["c"]
    confirmed_txs = sum(1 for t in txs if (t.get("status") or "").lower() == "confirmed")
    total_txs = len(txs)
    success_rate = round((confirmed_txs / total_txs) * 100, 1) if total_txs else 0.0
    ganache_txs = sum(1 for t in txs if int(t.get("chain_id") or 0) == 1337)
    sepolia_txs = sum(1 for t in txs if int(t.get("chain_id") or 0) == 11155111)

    return {
        "active_network": active_cfg,
        "selected_network": insp["config"],
        "networks": all_nets,
        "rpc_connected": insp["rpc_connected"],
        "actual_chain_id": insp["actual_chain_id"],
        "latest_block": insp["latest_block"],
        "connection_message": insp["connection_message"],
        "contracts": insp["contracts"],
        "matrix": matrix["users"],
        "recommended_policy": RECOMMENDED_POLICY,
        "transactions": txs,
        "audits": audits,
        "permission_requests": perm_reqs,
        "analytics": {
            "evidence_proofs": ev_proofs,
            "custody_events": cust_proofs,
            "documents_registered": doc_proofs,
            "total_txs": total_txs,
            "confirmed_txs": confirmed_txs,
            "success_rate": success_rate,
            "ganache_txs": ganache_txs,
            "sepolia_txs": sepolia_txs,
        },
    }


def prepare_contract_deployment(admin_user, contract_name: str, network_key: str, admin_wallet: str) -> Dict[str, Any]:
    """Validate network, admin MetaMask wallet, ABI/bytecode, and return unsigned deployment tx + live gas estimate."""
    if contract_name not in CONTRACT_SPECS:
        raise BlockchainControlError("Unsupported smart contract.", 400)
    net = (network_key or "sepolia").strip().lower()
    insp = inspect_three_contracts(net)
    if not insp["rpc_connected"]:
        raise BlockchainControlError(f"Target network unreachable: {insp['connection_message']}", 503)
    card = next((c for c in insp["contracts"] if c["contract_name"] == contract_name), None)
    if card and card["status"] == "Verified":
        raise BlockchainControlError(f"{contract_name} already has an existing verified deployment at {card['contract_address']}.", 409)

    art = _load_artifact(contract_name)
    if not art or not art.get("bytecode") or not art.get("abi"):
        raise BlockchainControlError(f"Compiled artifact missing for {contract_name}.", 500)

    db = get_db()
    uw = db.execute("SELECT display_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1", (admin_user["id"],)).fetchone()
    if not uw:
        raise BlockchainControlError("Administrator MetaMask wallet is not registered.", 400)
    if not admin_wallet or not Web3.is_address(admin_wallet):
        raise BlockchainControlError("Connect the Administrator MetaMask wallet first.", 400)
    if admin_wallet.lower() != uw["display_wallet_address"].lower():
        raise BlockchainControlError(f"Connected wallet {admin_wallet} does not match registered Administrator wallet {uw['display_wallet_address']}.", 403)

    cfg = insp["config"]
    w3, _, _, _ = _connect_web3(cfg)
    a_cs = Web3.to_checksum_address(admin_wallet)
    bal_wei = int(w3.eth.get_balance(a_cs))
    gp = int(w3.eth.gas_price)
    try:
        est_gas = int(w3.eth.estimate_gas({"from": a_cs, "data": art["bytecode"]}))
    except Exception:
        est_gas = 1950000

    est_fee_wei = est_gas * gp
    max_cost_wei = int(est_gas * 1.2) * gp
    if bal_wei < est_fee_wei:
        raise BlockchainControlError(
            f"Insufficient test ETH balance ({Web3.from_wei(bal_wei, 'ether'):.6f} ETH) for estimated deployment fee ({Web3.from_wei(est_fee_wei, 'ether'):.6f} ETH).",
            400,
        )

    rem_wei = max(0, bal_wei - est_fee_wei)
    return {
        "contract_name": contract_name,
        "contract_version": art.get("contractVersion", "1.0.0"),
        "network_key": net,
        "network_name": cfg["network_name"],
        "deploying_wallet": a_cs,
        "available_balance_eth": f"{float(Web3.from_wei(bal_wei, 'ether')):.6f}",
        "estimated_gas": est_gas,
        "gas_price_gwei": f"{float(Web3.from_wei(gp, 'gwei')):.4f}",
        "estimated_fee_eth": f"{float(Web3.from_wei(est_fee_wei, 'ether')):.6f}",
        "max_cost_eth": f"{float(Web3.from_wei(max_cost_wei, 'ether')):.6f}",
        "estimated_remaining_eth": f"{float(Web3.from_wei(rem_wei, 'ether')):.6f}",
        "tx": {
            "from": a_cs,
            "data": art["bytecode"],
            "chainId": hex(cfg["expected_chain_id"]),
            "gas": hex(int(est_gas * 1.15)),
        },
    }


def confirm_contract_deployment(admin_user, contract_name: str, network_key: str, tx_hash: str, session_token: str = None) -> Dict[str, Any]:
    """Verify deployment receipt, contract bytecode/interface on-chain, and persist contract address."""
    if contract_name not in CONTRACT_SPECS:
        raise BlockchainControlError("Unsupported smart contract.", 400)
    net = (network_key or "sepolia").strip().lower()
    cfg = get_authoritative_network_config(net)
    w3, _, _, msg = _connect_web3(cfg)
    if not w3:
        raise BlockchainControlError(f"RPC unreachable: {msg}", 503)

    th = tx_hash if tx_hash.startswith("0x") else "0x" + tx_hash
    rcpt = w3.eth.wait_for_transaction_receipt(th, timeout=120)
    if rcpt.status != 1 or not rcpt.contractAddress:
        raise BlockchainControlError("Contract deployment transaction failed or produced no contract address.", 500)

    c_addr = Web3.to_checksum_address(rcpt.contractAddress)
    code = w3.eth.get_code(c_addr)
    if not code or len(code) <= 2:
        raise BlockchainControlError("Deployed address contains empty bytecode.", 500)

    art = _load_artifact(contract_name)
    spec = CONTRACT_SPECS[contract_name]
    contract = w3.eth.contract(address=c_addr, abi=art["abi"])
    owner_addr = getattr(contract.functions, spec["owner_fn"])().call()
    egp = getattr(rcpt, "effectiveGasPrice", None) or w3.eth.gas_price
    fee_eth = f"{float(Web3.from_wei(int(rcpt.gasUsed) * int(egp), 'ether')):.6f}"
    now = utc_now_iso()

    db = get_db()
    db.execute(
        """
        INSERT INTO contract_registry_configs (
            network_key, contract_name, contract_address, deployment_tx_hash,
            deployment_block, deployer_address, deployment_fee_eth,
            compiler_version, verification_status, deployed_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Verified', ?, ?)
        ON CONFLICT(network_key, contract_name) DO UPDATE SET
            contract_address = excluded.contract_address,
            deployment_tx_hash = excluded.deployment_tx_hash,
            deployment_block = excluded.deployment_block,
            deployer_address = excluded.deployer_address,
            deployment_fee_eth = excluded.deployment_fee_eth,
            verification_status = 'Verified',
            deployed_at = excluded.deployed_at,
            updated_at = excluded.updated_at
        """,
        (net, contract_name, c_addr, th, int(rcpt.blockNumber), owner_addr, fee_eth, art.get("compilerVersion", "0.8.20"), now, now),
    )
    if contract_name == "EvidenceRegistry":
        db.execute("UPDATE blockchain_network_config SET contract_address = ?, updated_at = ? WHERE network_key = ?", (c_addr, now, net))

    dep_file = DEPLOYMENTS_DIR / spec["deploy_files"][net]
    dep_file.write_text(json.dumps({
        "contractName": contract_name,
        "contractVersion": art.get("contractVersion", "1.0.0"),
        "networkName": cfg["network_name"],
        "chainId": cfg["expected_chain_id"],
        "contractAddress": c_addr,
        "deploymentTxHash": th,
        "deploymentBlockNumber": int(rcpt.blockNumber),
        "gasUsed": int(rcpt.gasUsed),
        "actualGasFeeEth": fee_eth,
        "deployerAddress": owner_addr,
        "compilerVersion": art.get("compilerVersion", "0.8.20"),
        "deployedAt": now,
    }, indent=2), encoding="utf-8")

    record_audit_event(
        admin_user["id"],
        admin_user["full_name"],
        admin_user["assigned_role"] or "Administrator",
        "Blockchain",
        f"Deployed {contract_name}",
        "Blockchain Control Center",
        c_addr,
        reason=f"Network: {net} | Tx: {th} | Block: {rcpt.blockNumber}",
        result="Success",
        session_token=session_token,
    )
    db.commit()
    return {
        "contract_name": contract_name,
        "contract_address": c_addr,
        "tx_hash": th,
        "block_number": int(rcpt.blockNumber),
        "actual_fee_eth": fee_eth,
        "explorer_url": f"{cfg['explorer_base_url']}/address/{c_addr}" if cfg.get("explorer_base_url") else "",
    }


def get_blockchain_overview_analytics(
    user,
    network_key: Optional[str] = None,
    days: int = 30,
    date_from: str = "",
    date_to: str = "",
) -> Dict[str, Any]:
    """Assemble live 8-card KPIs, 3 Chart.js datasets, 3-contract status, wallet info & recent proofs."""
    import time
    from datetime import datetime, timedelta, timezone

    db = get_db()
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    uid = int(user["id"])
    active_cfg = get_authoritative_network_config(None)
    net = (network_key or active_cfg["network_key"]).strip().lower()
    cfg = get_authoritative_network_config(net)
    expected_cid = int(cfg["expected_chain_id"])

    # Measure actual RPC latency
    t0 = time.perf_counter()
    insp = inspect_three_contracts(net)
    rpc_latency_ms = round((time.perf_counter() - t0) * 1000) if insp["rpc_connected"] else None

    w3, _, _, _ = _connect_web3(cfg) if insp["rpc_connected"] else (None, None, None, "Unavailable")

    # User's own wallet & balance (never Admin's balance)
    w_info = get_user_effective_wallet(uid, net)
    waddr = w_info["wallet_address"]
    bal_eth: Optional[str] = None
    if w3 and waddr and Web3.is_address(waddr):
        try:
            bal_eth = f"{float(Web3.from_wei(w3.eth.get_balance(Web3.to_checksum_address(waddr)), 'ether')):.6f}"
        except Exception:
            bal_eth = None

    c_addrs = {c["contract_name"]: c["contract_address"] for c in insp["contracts"] if c["status"] in ("Verified", "Deployed")}
    user_perms = {
        cname: _check_on_chain_registrar(w3, cname, c_addrs.get(cname, ""), waddr)
        for cname in ("EvidenceRegistry", "CustodyRegistry", "DocumentRegistry")
    }

    # Filter window
    now_dt = datetime.now(timezone.utc)
    if date_from:
        start_str = date_from.strip()
    else:
        start_str = (now_dt - timedelta(days=max(1, int(days) - 1))).strftime("%Y-%m-%d")
    end_str = date_to.strip() if date_to else now_dt.strftime("%Y-%m-%d")

    # Authorized transactions on selected network
    tx_sql = """
        SELECT bt.*, e.evidence_id AS ev_code, c.case_id
        FROM blockchain_transactions bt
        LEFT JOIN evidence_items e ON bt.evidence_db_id = e.id
        LEFT JOIN cases c ON bt.case_db_id = c.id
        WHERE bt.chain_id = ?
    """
    tx_params: List[Any] = [expected_cid]
    if role != "admin":
        tx_sql += " AND (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ? OR bt.submitted_by = ?)"
        tx_params.extend([uid, uid, uid, uid])
    all_txs = [dict(r) for r in db.execute(tx_sql + " ORDER BY bt.id DESC", tuple(tx_params)).fetchall()]

    window_txs = [t for t in all_txs if start_str <= (t.get("submitted_at") or "")[:10] <= end_str]

    # Daily Transaction Activity Chart
    day_cursor = datetime.strptime(start_str, "%Y-%m-%d").date()
    end_date = datetime.strptime(end_str, "%Y-%m-%d").date()
    buckets: Dict[str, Dict[str, int]] = {}
    while day_cursor <= end_date and len(buckets) < 95:
        buckets[day_cursor.strftime("%Y-%m-%d")] = {"confirmed": 0, "pending": 0, "failed": 0}
        day_cursor += timedelta(days=1)

    for t in window_txs:
        dkey = (t.get("submitted_at") or "")[:10]
        if dkey not in buckets:
            continue
        st = (t.get("status") or "").lower()
        if st == "confirmed":
            buckets[dkey]["confirmed"] += 1
        elif st == "failed":
            buckets[dkey]["failed"] += 1
        else:
            buckets[dkey]["pending"] += 1

    tx_activity = {
        "labels": list(buckets.keys()),
        "confirmed": [v["confirmed"] for v in buckets.values()],
        "pending": [v["pending"] for v in buckets.values()],
        "failed": [v["failed"] for v in buckets.values()],
    }

    # Evidence Anchoring Doughnut (mutually exclusive authorized evidence statuses)
    ev_sql = """
        SELECT e.id, e.blockchain_status
        FROM evidence_items e
        JOIN cases c ON e.case_db_id = c.id
        WHERE 1=1
    """
    ev_params: List[Any] = []
    if role != "admin":
        ev_sql += " AND (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)"
        ev_params.extend([uid, uid, uid])
    ev_rows = db.execute(ev_sql, tuple(ev_params)).fetchall()
    ev_anchored = sum(1 for r in ev_rows if (r["blockchain_status"] or "") == "Anchored")
    ev_failed = sum(1 for r in ev_rows if "fail" in (r["blockchain_status"] or "").lower())
    ev_pending = max(0, len(ev_rows) - ev_anchored - ev_failed)
    evidence_anchoring = {
        "anchored": ev_anchored,
        "pending": ev_pending,
        "failed": ev_failed,
        "total": len(ev_rows),
    }

    # Gas Consumption Chart (from actual receipt gas_used & effective_gas_price)
    gas_cats = {
        "Evidence Anchoring": {"gas": 0, "fee_wei": 0, "count": 0},
        "Custody Registration": {"gas": 0, "fee_wei": 0, "count": 0},
        "Document Registration": {"gas": 0, "fee_wei": 0, "count": 0},
        "Contract Deployment": {"gas": 0, "fee_wei": 0, "count": 0},
        "Registrar Authorization": {"gas": 0, "fee_wei": 0, "count": 0},
    }
    for t in window_txs:
        if (t.get("status") or "").lower() != "confirmed":
            continue
        tt = (t.get("tx_type") or "").lower()
        cat = "Evidence Anchoring"
        if "custody" in tt:
            cat = "Custody Registration"
        elif "doc" in tt:
            cat = "Document Registration"
        elif "deploy" in tt:
            cat = "Contract Deployment"
        elif "reg" in tt or "perm" in tt:
            cat = "Registrar Authorization"
        gu = int(t.get("gas_used") or 0)
        egp = int(t.get("effective_gas_price") or 0)
        gas_cats[cat]["gas"] += gu
        gas_cats[cat]["fee_wei"] += gu * egp
        gas_cats[cat]["count"] += 1

    # Add confirmed Custody & Document & Registrar audit fees when on selected network
    for r in db.execute(
        "SELECT gas_used FROM custody_blockchain_proofs WHERE network_key = ? AND status = 'Confirmed'",
        (net,),
    ).fetchall():
        gas_cats["Custody Registration"]["gas"] += int(r["gas_used"] or 0)
        gas_cats["Custody Registration"]["count"] += 1

    gas_consumption = {
        "labels": list(gas_cats.keys()),
        "gas_units": [v["gas"] for v in gas_cats.values()],
        "fee_eth": [round(float(Web3.from_wei(v["fee_wei"], "ether")), 6) for v in gas_cats.values()],
        "tx_count": [v["count"] for v in gas_cats.values()],
    }

    # Recent Evidence Proofs (latest 5 on selected network, checking historical block consistency)
    prf_sql = """
        SELECT bp.*, e.evidence_id AS ev_code, c.case_id
        FROM blockchain_proofs bp
        JOIN evidence_items e ON bp.evidence_db_id = e.id
        JOIN cases c ON bp.case_db_id = c.id
        WHERE bp.chain_id = ?
    """
    prf_params: List[Any] = [expected_cid]
    if role != "admin":
        prf_sql += " AND (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)"
        prf_params.extend([uid, uid, uid])
    recent_proofs = []
    latest_blk = insp.get("latest_block")
    for p in db.execute(prf_sql + " ORDER BY bp.id DESC LIMIT 5", tuple(prf_params)).fetchall():
        pd = dict(p)
        blk_no = pd.get("block_number")
        if not insp["rpc_connected"]:
            pd["consistency_status"] = "Original Network Unavailable"
        elif latest_blk is not None and blk_no is not None and int(blk_no) > int(latest_blk):
            pd["consistency_status"] = "Historical Network"
        else:
            pd["consistency_status"] = pd.get("verification_status") or "Confirmed"
        recent_proofs.append(pd)

    ev_contract = next((c for c in insp["contracts"] if c["contract_name"] == "EvidenceRegistry"), {})
    my_anchors_cnt = db.execute(
        "SELECT COUNT(*) AS c FROM blockchain_proofs bp JOIN cases c ON bp.case_db_id = c.id WHERE bp.chain_id = ?"
        + ("" if role == "admin" else " AND (c.examiner_id = ? OR c.investigator_id = ? OR c.reviewer_id = ?)"),
        (expected_cid,) if role == "admin" else (expected_cid, uid, uid, uid),
    ).fetchone()["c"]

    return {
        "active_network": active_cfg,
        "selected_network": cfg,
        "rpc_connected": insp["rpc_connected"],
        "rpc_latency_ms": rpc_latency_ms,
        "latest_block": latest_blk,
        "on_chain_proofs": ev_contract.get("total_records"),
        "my_anchors": my_anchors_cnt,
        "confirmed_tx": sum(1 for t in all_txs if (t.get("status") or "").lower() == "confirmed"),
        "pending_tx": sum(1 for t in all_txs if (t.get("status") or "").lower() in ("submitted", "pending", "confirming")),
        "failed_tx": sum(1 for t in all_txs if (t.get("status") or "").lower() == "failed"),
        "user_wallet": {
            **w_info,
            "balance_eth": bal_eth,
            "permissions": user_perms,
        },
        "contracts": insp["contracts"],
        "tx_activity": tx_activity,
        "evidence_anchoring": evidence_anchoring,
        "gas_consumption": gas_consumption,
        "recent_proofs": recent_proofs,
        "synced_at": utc_now_iso(),
    }
