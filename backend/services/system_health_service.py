"""Live System Health Monitoring & Diagnostics Service using psutil, SQLite, and Web3."""

import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict

import psutil
from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.services.backup_restore_service import run_database_health_checks
from backend.services.storage_management_service import get_storage_overview

_APP_START_TIME = time.time()


def get_live_system_health(record_event: bool = False) -> Dict[str, Any]:
    """Collect real CPU, RAM, uptime, disk, SQLite, blockchain RPC, and background job metrics."""
    cpu_pct = psutil.cpu_percent(interval=0.1)
    mem = psutil.virtual_memory()
    uptime_sec = int(time.time() - _APP_START_TIME)

    db_health = run_database_health_checks()
    storage = get_storage_overview()

    db = get_db()
    active_net = db.execute("SELECT * FROM blockchain_network_config WHERE is_active = 1 LIMIT 1").fetchone()
    net_key = active_net["network_key"] if active_net else "ganache"
    rpc_url = (active_net["rpc_url"] if active_net else "") or os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
    expected_chain_id = active_net["expected_chain_id"] if active_net else 1337

    rpc_status = "Offline"
    latest_block = None
    actual_chain_id = None
    rpc_latency_ms = None
    gas_price_gwei = None
    contract_ok = False

    if rpc_url:
        t0 = time.time()
        try:
            w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 3}))
            if w3.is_connected():
                rpc_latency_ms = int((time.time() - t0) * 1000)
                actual_chain_id = w3.eth.chain_id
                latest_block = w3.eth.block_number
                gas_price_gwei = round(float(w3.from_wei(w3.eth.gas_price, "gwei")), 4)
                rpc_status = "Operational" if actual_chain_id == expected_chain_id else "Degraded"
                c_addr = active_net["contract_address"] if active_net else ""
                if c_addr:
                    code = w3.eth.get_code(Web3.to_checksum_address(c_addr))
                    contract_ok = len(code) > 0
            else:
                rpc_status = "Offline"
        except Exception:
            rpc_status = "Offline"
    else:
        rpc_status = "Requires Configuration"

    hash_active = db.execute("SELECT COUNT(*) FROM hash_jobs WHERE status IN ('Queued', 'Processing')").fetchone()[0]
    hash_failed = db.execute("SELECT COUNT(*) FROM hash_jobs WHERE status = 'Failed'").fetchone()[0]
    pending_txs = db.execute("SELECT COUNT(*) FROM blockchain_transactions WHERE status = 'Pending'").fetchone()[0]
    confirmed_txs = db.execute("SELECT COUNT(*) FROM blockchain_transactions WHERE status = 'Confirmed'").fetchone()[0]

    overall = "Operational"
    if not db_health["integrity_ok"] or not db_health["foreign_key_ok"]:
        overall = "Degraded"
    elif rpc_status in ("Offline", "Degraded"):
        overall = "Degraded"

    payload = {
        "overall_status": overall,
        "uptime_seconds": uptime_sec,
        "cpu_percent": cpu_pct,
        "ram_percent": mem.percent,
        "ram_used_mb": round(mem.used / (1024 * 1024), 1),
        "ram_total_mb": round(mem.total / (1024 * 1024), 1),
        "disk_total_bytes": storage["disk_total_bytes"],
        "disk_used_bytes": storage["disk_used_bytes"],
        "disk_free_bytes": storage["disk_free_bytes"],
        "evidence_storage_bytes": storage["categories"]["original_evidence_bytes"],
        "database_health": db_health,
        "blockchain": {
            "active_network": net_key,
            "rpc_status": rpc_status,
            "expected_chain_id": expected_chain_id,
            "actual_chain_id": actual_chain_id,
            "latest_block": latest_block,
            "rpc_latency_ms": rpc_latency_ms,
            "gas_price_gwei": gas_price_gwei,
            "contract_available": contract_ok,
            "pending_transactions": pending_txs,
            "confirmed_transactions": confirmed_txs,
        },
        "jobs": {
            "active_hash_jobs": hash_active,
            "failed_hash_jobs": hash_failed,
        },
        "notifications_status": "Operational",
        "sampled_at": utc_now_iso(),
    }

    if record_event:
        disk_pct = round((storage["disk_used_bytes"] / storage["disk_total_bytes"]) * 100, 1) if storage["disk_total_bytes"] else 0.0
        db.execute(
            """
            INSERT INTO system_health_events (
                event_ref, overall_status, cpu_percent, ram_percent, disk_percent,
                db_status, rpc_status, details_json, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"HLT-{uuid.uuid4().hex[:10].upper()}",
                overall,
                cpu_pct,
                mem.percent,
                disk_pct,
                db_health["health_status"],
                rpc_status,
                json.dumps(payload["blockchain"]),
                payload["sampled_at"],
            ),
        )
        db.commit()

    return payload
