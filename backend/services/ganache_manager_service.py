"""Portable Local Ganache Manager, Smart Contract Recovery, Deployment & Readiness Service."""

import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional

from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.services.blockchain_monitor_service import invalidate_monitor_cache

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_PATH = ROOT / "blockchain" / "artifacts" / "EvidenceRegistry.json"
SUPPORTED_CONTRACTS = {
    "EvidenceRegistry": {
        "artifact": ROOT / "blockchain" / "artifacts" / "EvidenceRegistry.json",
        "sepolia_deployment_file": "sepolia.json",
        "description": "Primary forensic evidence hash & commitment registry.",
    },
    "CustodyRegistry": {
        "artifact": ROOT / "blockchain" / "artifacts" / "CustodyRegistry.json",
        "sepolia_deployment_file": "custody_sepolia.json",
        "description": "Immutable chain-of-custody transfer & acknowledgement registry.",
    },
    "DocumentRegistry": {
        "artifact": ROOT / "blockchain" / "artifacts" / "DocumentRegistry.json",
        "sepolia_deployment_file": "document_sepolia.json",
        "description": "Forensic PDF report & certificate hash anchoring registry.",
    },
}
GANACHE_DATA_DIR = ROOT / "ganache-data"
MANAGED_PID_FILE = ROOT / "instance" / "ganache_managed.json"
PINNED_GANACHE_PKG = "ganache@7.9.2"


def _find_node() -> Optional[str]:
    return shutil.which("node")


def _find_npm() -> Optional[str]:
    return shutil.which("npm.cmd") or shutil.which("npm")


def _find_local_ganache_bin() -> Optional[Path]:
    for cand in (
        ROOT / "node_modules" / ".bin" / "ganache.cmd",
        ROOT / "node_modules" / ".bin" / "ganache",
    ):
        if cand.is_file():
            return cand
    global_bin = shutil.which("ganache.cmd") or shutil.which("ganache")
    return Path(global_bin) if global_bin else None


def _probe_ganache_port(port: int) -> Optional[Dict[str, Any]]:
    url = f"http://127.0.0.1:{port}"
    try:
        w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 2}))
        cid_res = w3.provider.make_request("eth_chainId", [])
        chain_id = int(cid_res["result"], 16) if "result" in cid_res else int(w3.eth.chain_id)
        blk = int(w3.eth.block_number)
        return {"url": url, "port": port, "chain_id": chain_id, "block": blk}
    except Exception:
        return None


def get_ganache_runtime_status() -> Dict[str, Any]:
    node_bin = _find_node()
    npm_bin = _find_npm()
    ganache_bin = _find_local_ganache_bin()
    running = _probe_ganache_port(7545) or _probe_ganache_port(8545)
    managed_pid = None
    if MANAGED_PID_FILE.is_file():
        try:
            managed_pid = json.loads(MANAGED_PID_FILE.read_text(encoding="utf-8")).get("pid")
        except Exception:
            managed_pid = None
    return {
        "node_installed": bool(node_bin),
        "npm_installed": bool(npm_bin),
        "ganache_installed": bool(ganache_bin),
        "running": bool(running),
        "running_info": running,
        "managed_pid": managed_pid,
    }


def start_ganache(preferred_port: int = 7545) -> Dict[str, Any]:
    """Ensure Node/Ganache is available, start managed local Ganache on 127.0.0.1, and verify RPC."""
    existing = _probe_ganache_port(preferred_port) or _probe_ganache_port(8545 if preferred_port == 7545 else 7545)
    if existing:
        return {
            "ok": True,
            "already_running": True,
            "rpc_url": existing["url"],
            "chain_id": existing["chain_id"],
            "latest_block": existing["block"],
            "message": f"Local Ganache already running at {existing['url']} (Chain ID {existing['chain_id']}).",
        }

    node_bin = _find_node()
    npm_bin = _find_npm()
    if not node_bin or not npm_bin:
        raise RuntimeError(
            "Node.js and npm are required to run Local Ganache automatically. "
            "Install Node.js LTS from https://nodejs.org/ and restart the application."
        )

    ganache_bin = _find_local_ganache_bin()
    if not ganache_bin:
        pkg_json = ROOT / "package.json"
        if not pkg_json.exists():
            pkg_json.write_text(
                json.dumps({"name": "forensic-registry-chain", "private": True, "version": "1.0.0"}, indent=2),
                encoding="utf-8",
            )
        inst = subprocess.run(
            [npm_bin, "install", "--no-audit", "--no-fund", PINNED_GANACHE_PKG],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=180,
        )
        if inst.returncode != 0:
            raise RuntimeError(f"Failed to install {PINNED_GANACHE_PKG}: {inst.stderr.strip()[:300]}")
        ganache_bin = _find_local_ganache_bin()
        if not ganache_bin:
            raise RuntimeError("Ganache installation completed, but binary was not found.")

    GANACHE_DATA_DIR.mkdir(parents=True, exist_ok=True)
    MANAGED_PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    log_path = ROOT / "instance" / "ganache_managed.log"
    log_file = log_path.open("a", encoding="utf-8")

    cmd = [
        str(ganache_bin),
        "--server.host", "127.0.0.1",
        "--server.port", str(preferred_port),
        "--chain.chainId", "1337",
        "--wallet.deterministic",
        "--database.dbPath", str(GANACHE_DATA_DIR),
        "--logging.quiet",
    ]
    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        stdout=log_file,
        stderr=subprocess.STDOUT,
        creationflags=creationflags,
    )
    MANAGED_PID_FILE.write_text(
        json.dumps({"pid": proc.pid, "port": preferred_port, "started_at": utc_now_iso()}, indent=2),
        encoding="utf-8",
    )

    for _ in range(24):
        time.sleep(0.5)
        probe = _probe_ganache_port(preferred_port)
        if probe:
            invalidate_monitor_cache()
            return {
                "ok": True,
                "already_running": False,
                "pid": proc.pid,
                "rpc_url": probe["url"],
                "chain_id": probe["chain_id"],
                "latest_block": probe["block"],
                "message": "Local Ganache started successfully.",
            }

    raise RuntimeError("Ganache process started but did not respond on 127.0.0.1 within 12 seconds.")


def stop_ganache() -> Dict[str, Any]:
    """Stop ONLY the application-managed Ganache process recorded in ganache_managed.json."""
    if not MANAGED_PID_FILE.is_file():
        return {"ok": False, "error": "No application-managed Ganache process is recorded."}
    try:
        meta = json.loads(MANAGED_PID_FILE.read_text(encoding="utf-8"))
        pid = int(meta["pid"])
    except Exception:
        MANAGED_PID_FILE.unlink(missing_ok=True)
        return {"ok": False, "error": "Invalid managed Ganache PID record."}

    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=10)
        else:
            os.kill(pid, signal.SIGTERM)
    except Exception:
        pass
    MANAGED_PID_FILE.unlink(missing_ok=True)
    invalidate_monitor_cache()
    return {"ok": True, "message": "Managed Local Ganache stopped."}


def deploy_ganache_contract(rpc_url: str) -> Dict[str, Any]:
    """Deploy EvidenceRegistry.sol to Local Ganache, verify bytecode, and save deployment record."""
    from blockchain.scripts.deploy_contract import deploy_to_ganache

    info = deploy_to_ganache(rpc_url=rpc_url, deployer_index=0)
    db = get_db()
    now_iso = utc_now_iso()
    db.execute(
        """
        INSERT INTO contract_deployments (
            network_name, rpc_url, chain_id, contract_name, contract_address,
            deployment_tx_hash, deployment_block_number, deployer_address,
            compiler_version, contract_version, gas_used, is_active, deployed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            info["networkName"],
            rpc_url,
            int(info["chainId"]),
            info["contractName"],
            info["contractAddress"],
            info["deploymentTxHash"],
            int(info["deploymentBlockNumber"]),
            info["deployerAddress"],
            info["compilerVersion"],
            info["contractVersion"],
            int(info["gasUsed"]),
            now_iso,
        ),
    )
    db.execute(
        "UPDATE blockchain_network_config SET contract_address = ?, rpc_url = ?, updated_at = ? WHERE network_key = 'ganache'",
        (info["contractAddress"], rpc_url, now_iso),
    )
    db.commit()
    invalidate_monitor_cache()
    return info


def get_contract_artifact(contract_name: str = "EvidenceRegistry") -> Dict[str, Any]:
    """Load compiled ABI, bytecode, and metadata for a supported smart contract."""
    spec = SUPPORTED_CONTRACTS.get(contract_name)
    if not spec:
        raise ValueError(f"Unsupported smart contract: {contract_name}")
    art_path = spec["artifact"]
    if not art_path.is_file():
        raise FileNotFoundError(f"Compiled {contract_name}.json artifact not found.")
    art = json.loads(art_path.read_text(encoding="utf-8"))
    bc = str(art.get("bytecode") or "").strip()
    if bc and not bc.startswith("0x"):
        bc = "0x" + bc
    ctor = [x for x in (art.get("abi") or []) if x.get("type") == "constructor"]
    return {
        "contractName": art.get("contractName", contract_name),
        "compilerVersion": art.get("compilerVersion", "0.8.20"),
        "abi": art.get("abi", []),
        "bytecode": bc,
        "hasConstructorArgs": bool(ctor and ctor[0].get("inputs")),
        "description": spec["description"],
    }


def get_sepolia_contracts_status(db) -> list[Dict[str, Any]]:
    """Return deployment status for EvidenceRegistry, CustodyRegistry, and DocumentRegistry on Sepolia."""
    rows = db.execute(
        """
        SELECT contract_name, contract_address, deployment_tx_hash, deployment_block_number,
               deployer_address, gas_used, deployed_at
        FROM contract_deployments
        WHERE chain_id = 11155111 AND is_active = 1
        ORDER BY id DESC
        """
    ).fetchall()
    by_name: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        cname = r["contract_name"]
        if cname not in by_name:
            by_name[cname] = dict(r)

    net_row = db.execute(
        "SELECT contract_address FROM blockchain_network_config WHERE network_key = 'sepolia'"
    ).fetchone()
    primary_cfg_addr = (net_row["contract_address"] or "").strip() if net_row else ""

    result = []
    for cname, spec in SUPPORTED_CONTRACTS.items():
        art_exists = spec["artifact"].is_file()
        dep_file = ROOT / "blockchain" / "deployments" / spec["sepolia_deployment_file"]
        file_info = {}
        if dep_file.is_file():
            try:
                file_info = json.loads(dep_file.read_text(encoding="utf-8"))
            except Exception:
                file_info = {}
        db_info = by_name.get(cname, {})
        addr = (
            db_info.get("contract_address")
            or file_info.get("contractAddress")
            or (primary_cfg_addr if cname == "EvidenceRegistry" else "")
            or ""
        ).strip()
        deployed = bool(addr and Web3.is_address(addr))
        result.append({
            "contract_name": cname,
            "description": spec["description"],
            "artifact_available": art_exists,
            "deployed": deployed,
            "contract_address": Web3.to_checksum_address(addr) if deployed else "",
            "tx_hash": db_info.get("deployment_tx_hash") or file_info.get("deploymentTxHash") or "",
            "block_number": db_info.get("deployment_block_number") or file_info.get("deploymentBlockNumber"),
            "deployer_address": db_info.get("deployer_address") or file_info.get("deployerAddress") or "",
            "deployed_at": db_info.get("deployed_at") or file_info.get("deployedAt") or "",
        })
    return result


def save_sepolia_deployment(
    rpc_url: str,
    tx_hash: str,
    contract_address: str,
    deployer_address: str = "",
    contract_name: str = "EvidenceRegistry",
) -> Dict[str, Any]:
    """Verify a MetaMask-deployed Sepolia contract via receipt + eth_getCode and persist it."""
    if contract_name not in SUPPORTED_CONTRACTS:
        raise ValueError(f"Unsupported smart contract: {contract_name}")
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
    if not w3.is_connected() or int(w3.eth.chain_id) != 11155111:
        raise ValueError("Cannot verify deployment: Sepolia RPC unavailable or wrong Chain ID.")
    if not Web3.is_address(contract_address):
        raise ValueError("Invalid deployed contract address.")
    if not tx_hash or not tx_hash.startswith("0x"):
        raise ValueError("Invalid deployment transaction hash.")

    checksum_addr = Web3.to_checksum_address(contract_address)
    code = w3.eth.get_code(checksum_addr)
    if not code or len(code) <= 2:
        raise ValueError("No contract bytecode found at the supplied Sepolia address.")

    receipt = w3.eth.get_transaction_receipt(tx_hash)
    if not receipt or receipt.status != 1:
        raise ValueError("Deployment transaction receipt was not confirmed.")
    receipt_addr = getattr(receipt, "contractAddress", None)
    if receipt_addr and Web3.to_checksum_address(receipt_addr) != checksum_addr:
        raise ValueError("Receipt contractAddress does not match the supplied contract address.")

    db = get_db()
    existing = db.execute(
        "SELECT contract_address FROM contract_deployments WHERE chain_id = 11155111 AND contract_name = ? AND is_active = 1 ORDER BY id DESC LIMIT 1",
        (contract_name,),
    ).fetchone()
    if existing and existing["contract_address"] and Web3.is_address(existing["contract_address"]):
        existing_cs = Web3.to_checksum_address(existing["contract_address"])
        existing_code = w3.eth.get_code(existing_cs)
        if existing_code and len(existing_code) > 2 and existing_cs != checksum_addr:
            raise ValueError(f"{contract_name} is already deployed and verified on Sepolia at {existing_cs}. Duplicate deployment prevented.")

    artifact = get_contract_artifact(contract_name)
    now_iso = utc_now_iso()
    gas_used = int(receipt.gasUsed)
    eff_gas_price = int(getattr(receipt, "effectiveGasPrice", 0) or 0)
    actual_fee_wei = gas_used * eff_gas_price
    info = {
        "networkName": "Ethereum Sepolia",
        "rpcUrl": "Configured HTTPS RPC",
        "chainId": 11155111,
        "contractName": contract_name,
        "contractAddress": checksum_addr,
        "deploymentTxHash": tx_hash,
        "deploymentBlockNumber": int(receipt.blockNumber),
        "gasUsed": gas_used,
        "effectiveGasPriceWei": str(eff_gas_price),
        "actualGasFeeWei": str(actual_fee_wei),
        "actualGasFeeEth": str(Web3.from_wei(actual_fee_wei, "ether")) if actual_fee_wei else "0",
        "deployerAddress": deployer_address or getattr(receipt, "from", ""),
        "compilerVersion": artifact.get("compilerVersion", "0.8.20"),
        "contractVersion": "1.0.0",
        "deployedAt": now_iso,
    }
    dep_path = ROOT / "blockchain" / "deployments" / SUPPORTED_CONTRACTS[contract_name]["sepolia_deployment_file"]
    dep_path.write_text(json.dumps(info, indent=2), encoding="utf-8")

    db.execute(
        "UPDATE contract_deployments SET is_active = 0 WHERE chain_id = 11155111 AND contract_name = ?",
        (contract_name,),
    )
    db.execute(
        """
        INSERT INTO contract_deployments (
            network_name, rpc_url, chain_id, contract_name, contract_address,
            deployment_tx_hash, deployment_block_number, deployer_address,
            compiler_version, contract_version, gas_used, is_active, deployed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            "Ethereum Sepolia",
            rpc_url,
            11155111,
            contract_name,
            checksum_addr,
            tx_hash,
            int(receipt.blockNumber),
            info["deployerAddress"],
            info["compilerVersion"],
            "1.0.0",
            gas_used,
            now_iso,
        ),
    )
    if contract_name == "EvidenceRegistry":
        db.execute(
            "UPDATE blockchain_network_config SET contract_address = ?, rpc_url = ?, updated_at = ? WHERE network_key = 'sepolia'",
            (checksum_addr, rpc_url, now_iso),
        )
    db.commit()
    invalidate_monitor_cache()
    return info


def get_anchoring_readiness(db, network_key: str) -> Dict[str, Any]:
    """Compute Evidence Anchoring Readiness checklist for the given network."""
    row = db.execute("SELECT * FROM blockchain_network_config WHERE network_key = ?", (network_key,)).fetchone()
    if not row:
        return {"ready": False, "checks": []}
    rpc_url = (row["rpc_url"] or "").strip()
    expected_cid = int(row["expected_chain_id"])
    addr = (row["contract_address"] or "").strip()
    abi_ok = ARTIFACT_PATH.is_file()

    rpc_ok = False
    chain_ok = False
    code_ok = False
    signer_ok = False
    balance_ok = False
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 3}))
        cid_res = w3.provider.make_request("eth_chainId", [])
        actual_cid = int(cid_res["result"], 16) if "result" in cid_res else int(w3.eth.chain_id)
        rpc_ok = True
        chain_ok = (actual_cid == expected_cid) or (network_key == "ganache" and actual_cid in (1337, 5777))
        if addr and Web3.is_address(addr):
            code = w3.eth.get_code(Web3.to_checksum_address(addr))
            code_ok = len(code) > 2
        if network_key == "ganache":
            accts = w3.eth.accounts
            signer_ok = len(accts) > 0
            if signer_ok:
                balance_ok = w3.eth.get_balance(accts[0]) > 0
        else:
            signer_ok = True  # MetaMask browser signer
            balance_ok = True  # Checked in MetaMask prior to signing
    except Exception:
        pass

    checks = [
        {"label": "RPC Connected", "ok": rpc_ok},
        {"label": f"Chain ID {expected_cid}", "ok": chain_ok},
        {"label": "Contract Configured", "ok": bool(addr and Web3.is_address(addr))},
        {"label": "Contract Bytecode Verified", "ok": code_ok},
        {"label": "Artifact ABI Compatible", "ok": abi_ok},
        {"label": "Signing Account Available", "ok": signer_ok},
        {"label": "Sufficient Gas / Balance", "ok": balance_ok},
    ]
    return {"ready": all(c["ok"] for c in checks), "checks": checks}
