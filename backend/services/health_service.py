"""Genuine System Health inspection service (no invented uptime or fake backups)."""

import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any

from flask import current_app
from backend.models.database import get_db


def get_system_health(blockchain_status: Dict[str, Any]) -> List[Dict[str, str]]:
    """Return genuine status indicators for backend, DB, storage, blockchain, and backups."""
    root_dir = Path(current_app.root_path).parent
    evidence_dir = root_dir / "storage" / "evidence"
    backups_dir = root_dir / "storage" / "backups"

    # 1. SQLite Database
    db_status = ("Healthy", "green", "Connected & responsive")
    try:
        get_db().execute("SELECT 1").fetchone()
    except Exception:
        db_status = ("Critical", "red", "Database query failed")

    # 2. Evidence Storage Availability & Remaining Capacity
    if evidence_dir.exists() and os.access(evidence_dir, os.W_OK):
        usage = shutil.disk_usage(evidence_dir)
        free_gb = round(usage.free / (1024 ** 3), 1)
        storage_status = ("Healthy" if free_gb > 2.0 else "Warning", "green" if free_gb > 2.0 else "amber", f"{free_gb} GB free")
    else:
        storage_status = ("Critical", "red", "Storage directory unavailable")

    # 3. Blockchain RPC & Contract
    conn_state = blockchain_status.get("connection_status", "Not Configured")
    if conn_state == "Connected":
        rpc_tuple = ("Healthy", "green", f"{blockchain_status.get('network_name')} ({blockchain_status.get('rpc_latency_ms')} ms)")
    elif conn_state == "Not Configured":
        rpc_tuple = ("Not Configured", "gray", "RPC URL not set")
    elif conn_state == "Wrong Network":
        rpc_tuple = ("Warning", "amber", f"Chain {blockchain_status.get('actual_chain_id')} != {blockchain_status.get('expected_chain_id')}")
    else:
        rpc_tuple = ("Critical", "red", conn_state)

    contract_state = blockchain_status.get("contract_status", "Contract Not Deployed")
    if contract_state == "Deployed & Verified":
        contract_tuple = ("Healthy", "green", "Bytecode & ABI verified")
    elif contract_state == "Contract Unverified":
        contract_tuple = ("Warning", "amber", "Bytecode present, ABI unverified")
    else:
        contract_tuple = ("Not Configured", "gray", contract_state)

    # 4. Last Successful Backup (actual file mtime in storage/backups)
    backup_tuple = ("Not Configured", "gray", "No backup files found")
    if backups_dir.exists():
        backups = sorted(backups_dir.glob("*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
        if backups:
            mtime = datetime.fromtimestamp(backups[0].stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            backup_tuple = ("Healthy", "green", f"{backups[0].name} ({mtime})")

    return [
        {"component": "Application Backend", "status": "Healthy", "tone": "green", "detail": "Flask runtime active"},
        {"component": "SQLite Database", "status": db_status[0], "tone": db_status[1], "detail": db_status[2]},
        {"component": "Evidence Storage", "status": storage_status[0], "tone": storage_status[1], "detail": storage_status[2]},
        {"component": "Blockchain RPC", "status": rpc_tuple[0], "tone": rpc_tuple[1], "detail": rpc_tuple[2]},
        {"component": "Smart Contract", "status": contract_tuple[0], "tone": contract_tuple[1], "detail": contract_tuple[2]},
        {"component": "Last Backup", "status": backup_tuple[0], "tone": backup_tuple[1], "detail": backup_tuple[2]},
    ]
