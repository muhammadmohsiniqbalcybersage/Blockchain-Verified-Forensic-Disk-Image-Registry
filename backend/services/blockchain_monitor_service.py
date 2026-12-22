"""Live Blockchain Monitoring Service using Web3.py (non-blocking, cached, no secrets exposed)."""

import json
import time
from pathlib import Path
from typing import Dict, Any, List

from eth_utils import is_hex_address, to_checksum_address
from flask import current_app
from web3 import Web3

from backend.models.database import get_db, utc_now_iso

# Short in-memory cache keyed by (network_key, rpc_url, contract_address)
_MONITOR_CACHE: Dict[str, Dict[str, Any]] = {}
_CACHE_TTL_SECONDS = 10.0


def _check_artifact_compatibility() -> bool:
    """Return True if compiled registry ABI artifact exists in blockchain/artifacts."""
    artifacts_dir = Path(current_app.root_path).parent / "blockchain" / "artifacts"
    if not artifacts_dir.exists():
        return False
    for p in artifacts_dir.glob("*.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if "abi" in data:
                return True
        except Exception:
            continue
    return False


def get_active_network_config() -> Any:
    """Return the active blockchain_network_config row."""
    db = get_db()
    row = db.execute("SELECT * FROM blockchain_network_config WHERE is_active = 1 LIMIT 1").fetchone()
    if not row:
        row = db.execute("SELECT * FROM blockchain_network_config LIMIT 1").fetchone()
    return row


def poll_blockchain_status(force_refresh: bool = False) -> Dict[str, Any]:
    """Query active RPC via Web3.py with timeout, caching, and independent contract validation."""
    cfg = get_active_network_config()
    if not cfg:
        return {
            "network_key": "none",
            "network_name": "Not Configured",
            "connection_status": "Not Configured",
            "contract_status": "Contract Not Deployed",
            "expected_chain_id": None,
            "actual_chain_id": None,
            "latest_block_number": None,
            "latest_block_timestamp": None,
            "contract_address": "",
            "confirmed_txs": 0,
            "pending_txs": 0,
            "failed_txs": 0,
            "rpc_latency_ms": None,
            "last_sync": utc_now_iso(),
            "explorer_url": None,
            "stale": False,
        }

    cache_key = f"{cfg['network_key']}|{cfg['rpc_url']}|{cfg['contract_address']}"
    now_mono = time.monotonic()
    cached = _MONITOR_CACHE.get(cache_key)
    if not force_refresh and cached and (now_mono - cached["ts"]) < _CACHE_TTL_SECONDS:
        return cached["data"]

    rpc_url = (cfg["rpc_url"] or "").strip()
    contract_addr = (cfg["contract_address"] or "").strip()
    expected_chain_id = int(cfg["expected_chain_id"])

    result: Dict[str, Any] = {
        "network_key": cfg["network_key"],
        "network_name": cfg["network_name"],
        "connection_status": "Not Configured",
        "contract_status": "Contract Not Deployed",
        "expected_chain_id": expected_chain_id,
        "actual_chain_id": None,
        "latest_block_number": None,
        "latest_block_timestamp": None,
        "contract_address": contract_addr,
        "confirmed_txs": 0,
        "pending_txs": 0,
        "failed_txs": 0,
        "rpc_latency_ms": None,
        "last_sync": utc_now_iso(),
        "explorer_url": None,
        "stale": False,
    }

    db = get_db()
    # Real transaction counts from evidence_items (no fabricated numbers)
    tx_counts = db.execute(
        """
        SELECT
            SUM(CASE WHEN blockchain_status = 'Anchored' THEN 1 ELSE 0 END) AS confirmed_cnt,
            SUM(CASE WHEN blockchain_status = 'Pending' THEN 1 ELSE 0 END) AS pending_cnt,
            SUM(CASE WHEN blockchain_status = 'Failed' THEN 1 ELSE 0 END) AS failed_cnt
        FROM evidence_items
        """
    ).fetchone()
    result["confirmed_txs"] = tx_counts["confirmed_cnt"] or 0
    result["pending_txs"] = tx_counts["pending_cnt"] or 0
    result["failed_txs"] = tx_counts["failed_cnt"] or 0

    if not rpc_url:
        result["connection_status"] = "Not Configured"
        _record_sample(cfg["network_key"], "Not Configured", None, None, None)
        _MONITOR_CACHE[cache_key] = {"ts": now_mono, "data": result}
        return result

    t0 = time.perf_counter()
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 2.5}))
        if not w3.is_connected():
            result["connection_status"] = "RPC Unavailable"
            _record_sample(cfg["network_key"], "RPC Unavailable", None, None, None)
            _MONITOR_CACHE[cache_key] = {"ts": now_mono, "data": result}
            return result

        actual_chain_id = int(w3.eth.chain_id)
        latest_block = w3.eth.get_block("latest")
        latency_ms = int((time.perf_counter() - t0) * 1000)

        result["actual_chain_id"] = actual_chain_id
        result["latest_block_number"] = int(latest_block["number"])
        result["latest_block_timestamp"] = int(latest_block["timestamp"])
        result["rpc_latency_ms"] = latency_ms

        if actual_chain_id != expected_chain_id:
            result["connection_status"] = "Wrong Network"
            result["contract_status"] = "Contract Unverified"
        else:
            result["connection_status"] = "Connected"
            # Independently validate smart contract deployment
            if not contract_addr or not is_hex_address(contract_addr):
                result["contract_status"] = "Contract Not Deployed"
            else:
                checksum_addr = to_checksum_address(contract_addr)
                result["contract_address"] = checksum_addr
                code = w3.eth.get_code(checksum_addr)
                if not code or len(code) == 0:
                    result["contract_status"] = "Contract Not Deployed"
                elif _check_artifact_compatibility():
                    result["contract_status"] = "Deployed & Verified"
                else:
                    result["contract_status"] = "Contract Unverified"

                if cfg["explorer_base_url"]:
                    result["explorer_url"] = f"{cfg['explorer_base_url'].rstrip('/')}/address/{checksum_addr}"

        _record_sample(
            cfg["network_key"],
            result["connection_status"],
            actual_chain_id,
            result["latest_block_number"],
            latency_ms,
        )
    except Exception:
        result["connection_status"] = "RPC Unavailable"
        _record_sample(cfg["network_key"], "RPC Unavailable", None, None, None)

    _MONITOR_CACHE[cache_key] = {"ts": now_mono, "data": result}
    return result


def _record_sample(network_key: str, status: str, chain_id, block_number, latency_ms) -> None:
    """Persist real monitoring sample for miniature historical chart."""
    db = get_db()
    db.execute(
        """
        INSERT INTO blockchain_monitor_samples (
            network_key, status, chain_id, block_number, rpc_latency_ms, sampled_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (network_key, status, chain_id, block_number, latency_ms, utc_now_iso()),
    )
    db.commit()


def get_recent_monitor_samples(limit: int = 12) -> List[Any]:
    """Return recent real monitoring samples."""
    db = get_db()
    return db.execute(
        "SELECT * FROM blockchain_monitor_samples ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()


def invalidate_monitor_cache() -> None:
    """Clear monitor cache after network settings update."""
    _MONITOR_CACHE.clear()


def get_header_blockchain_badge(force_refresh: bool = False) -> Dict[str, Any]:
    """Single source of truth for the global header blockchain status indicator."""
    st = poll_blockchain_status(force_refresh=force_refresh)
    key = (st.get("network_key") or "none").lower()
    net_short = "Ganache" if key == "ganache" else ("Sepolia" if key == "sepolia" else "Blockchain")
    conn = st.get("connection_status") or "Not Configured"
    c_stat = st.get("contract_status") or "Contract Not Deployed"

    if conn == "Not Configured" or key == "none":
        return {"label": "Blockchain • Not Configured", "tone": "grey", **st}
    if conn in ("RPC Unavailable", "Disconnected", "Wrong Network"):
        return {"label": "Blockchain • Disconnected", "tone": "red", **st}
    if conn == "Connected":
        if c_stat == "Deployed & Verified":
            return {"label": f"{net_short} • Ready", "tone": "green", **st}
        msg = f"{net_short} • Contract Missing" if key == "ganache" else f"{net_short} • Contract Required"
        return {"label": msg, "tone": "yellow", **st}
    return {"label": "Blockchain • Connecting", "tone": "blue", **st}
