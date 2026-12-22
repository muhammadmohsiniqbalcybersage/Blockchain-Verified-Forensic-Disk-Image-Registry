"""System Settings Center, Blockchain Network Configuration, Storage, Backup/Restore, Health & Profile Blueprint."""

import json
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from eth_account import Account
from eth_account.messages import encode_defunct
from flask import Blueprint, current_app, g, jsonify, render_template, request, send_file
from web3 import Web3
from werkzeug.security import check_password_hash

from backend.models.database import get_db, utc_now_iso
from backend.security.decorators import permission_required, role_required
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.blockchain_monitor_service import get_header_blockchain_badge, invalidate_monitor_cache
from backend.services.ganache_manager_service import (
    ARTIFACT_PATH,
    deploy_ganache_contract,
    get_anchoring_readiness,
    get_contract_artifact,
    get_ganache_runtime_status,
    get_sepolia_contracts_status,
    save_sepolia_deployment,
    start_ganache,
    stop_ganache,
)
from backend.services.backup_restore_service import (
    BackupServiceError,
    configure_backup_schedule,
    create_consistent_backup,
    execute_staged_restore,
    get_backup_schedule,
    list_backups,
    preview_restore,
    run_database_health_checks,
    run_scheduled_backup_once,
    validate_backup_record,
)
from backend.services.navigation_service import build_workspace_context
from backend.services.notification_service import create_notification, get_user_notifications
from backend.services.profile_preferences_service import (
    ProfileServiceError,
    change_personal_password,
    get_notification_preferences,
    get_user_preferences,
    get_user_sessions_safe,
    remove_profile_picture,
    revoke_own_session,
    save_notification_preferences,
    save_profile_picture,
    update_personal_profile,
    update_user_preferences,
)
from backend.services.storage_management_service import (
    StorageServiceError,
    execute_storage_migration,
    get_storage_overview,
    preview_storage_migration,
    test_storage_access,
)
from backend.services.system_health_service import get_live_system_health
from backend.services.system_settings_service import (
    SettingsServiceError,
    get_all_settings,
    list_configuration_audit,
    mask_secret_value,
    reset_category_defaults,
    restore_settings_version,
    save_branding_logo,
    update_settings_category,
)
from backend.services.wallet_service import (
    WalletVerificationError,
    build_eip4361_message,
    create_admin_wallet_challenge,
    log_wallet_audit,
    normalize_wallet,
    verify_admin_wallet_signature,
)

settings_bp = Blueprint("settings_bp", __name__)

APPROVED_GANACHE_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_GANACHE_RPC = "http://127.0.0.1:7545"
DEFAULT_SEPOLIA_RPC = "https://ethereum-sepolia-rpc.publicnode.com"


def _load_known_contract_address(db, network_key: str) -> str:
    """Locate existing deployment records from SQLite or blockchain/deployments/*.json."""
    row = db.execute(
        "SELECT contract_address FROM contract_deployments WHERE LOWER(network_name) LIKE ? ORDER BY id DESC LIMIT 1",
        (f"%{network_key}%",),
    ).fetchone()
    if row and (row["contract_address"] or "").strip():
        return row["contract_address"].strip()

    dep_file = Path(current_app.root_path).parent / "blockchain" / "deployments" / f"{network_key}.json"
    if dep_file.exists():
        try:
            data = json.loads(dep_file.read_text(encoding="utf-8"))
            addr = (data.get("contractAddress") or "").strip()
            if addr and Web3.is_address(addr):
                return addr
        except Exception:
            pass
    return ""


def _load_all_contract_deployments(db) -> list:
    """Return deployed smart contracts from SQLite contract_deployments and blockchain/deployments/*.json."""
    items = []
    seen = set()
    for r in db.execute("SELECT * FROM contract_deployments ORDER BY id DESC LIMIT 20").fetchall():
        d = dict(r)
        addr = (d.get("contract_address") or "").strip()
        if not addr:
            continue
        net_label = d.get("network_key") or d.get("network_name") or f"Chain {d.get('chain_id', '')}"
        blk = d.get("block_number") or d.get("deployment_block_number")
        items.append({
            "contract_name": d.get("contract_name") or "EvidenceRegistry",
            "network_key": net_label,
            "contract_address": addr,
            "block_number": blk,
        })
        seen.add(addr.lower())

    dep_dir = Path(current_app.root_path).parent / "blockchain" / "deployments"
    if dep_dir.exists():
        for p in sorted(dep_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                addr = (data.get("contractAddress") or "").strip()
                if not addr or addr.lower() in seen:
                    continue
                chain_id = data.get("chainId")
                net_name = data.get("networkName") or p.stem
                net_label = f"{net_name} (Chain {chain_id})" if chain_id else net_name
                blk = data.get("deploymentBlockNumber") or data.get("blockNumber")
                items.append({
                    "contract_name": data.get("contractName") or p.stem,
                    "network_key": net_label,
                    "contract_address": addr,
                    "block_number": blk,
                })
                seen.add(addr.lower())
            except Exception:
                continue
    return items


def _validate_rpc_endpoint(network_key: str, rpc_url: str) -> str:
    u = (rpc_url or "").strip()
    if not u:
        return DEFAULT_GANACHE_RPC if network_key == "ganache" else DEFAULT_SEPOLIA_RPC
    if any(ch.isspace() for ch in u):
        raise ValueError("RPC endpoint URL must not contain internal whitespace.")
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("RPC URL must use http:// or https:// with a valid host.")
    host = parsed.hostname.lower()
    if network_key == "ganache":
        if host not in APPROVED_GANACHE_HOSTS:
            raise ValueError("Local Ganache RPC must use 127.0.0.1 or localhost.")
    elif network_key == "sepolia":
        if parsed.scheme != "https":
            raise ValueError("Ethereum Sepolia RPC must use HTTPS.")
        if host in APPROVED_GANACHE_HOSTS or host.startswith("10.") or host.startswith("192.168."):
            raise ValueError("Ethereum Sepolia RPC cannot point to a local/private network host.")
    else:
        raise ValueError("Unsupported network profile.")
    return u.rstrip("/")


def _probe_rpc(db, network_key: str, validated_rpc: str, expected_chain: int, contract_addr: str = "") -> dict:
    """Test RPC connectivity (with 7545<->8545 fallback for Ganache) and separately check contract bytecode."""
    candidates = [validated_rpc]
    if network_key == "ganache":
        parsed = urlparse(validated_rpc)
        if parsed.port == 7545:
            candidates.append(f"{parsed.scheme}://{parsed.hostname}:8545")
        elif parsed.port == 8545:
            candidates.append(f"{parsed.scheme}://{parsed.hostname}:7545")

    last_err = None
    resolved_rpc = None
    w3 = None
    latency_ms = 0
    actual_chain = None
    for cand in candidates:
        t0 = time.time()
        try:
            probe = Web3(Web3.HTTPProvider(cand, request_kwargs={"timeout": 5}))
            chain_resp = probe.provider.make_request("eth_chainId", [])
            if "result" in chain_resp:
                actual_chain = int(chain_resp["result"], 16)
            else:
                actual_chain = int(probe.eth.chain_id)
            resolved_rpc = cand
            w3 = probe
            latency_ms = int((time.time() - t0) * 1000)
            break
        except Exception as exc:
            last_err = exc

    if not w3 or resolved_rpc is None or actual_chain is None:
        if network_key == "ganache":
            raise ValueError("Disconnected: Local Ganache is not running on http://127.0.0.1:7545 or :8545.")
        raise ValueError(f"Disconnected: Target RPC unreachable ({mask_secret_value('rpc_url', validated_rpc)}). {last_err or ''}".strip())

    if actual_chain == 1:
        raise ValueError("Connected node reports Ethereum Mainnet (Chain ID 1), which is blocked by forensic policy.")
    if network_key == "sepolia" and actual_chain != 11155111:
        raise ValueError(f"Chain ID mismatch: expected Sepolia 11155111, node reported {actual_chain}.")
    if network_key == "ganache" and expected_chain not in (0, actual_chain) and actual_chain not in (1337, 5777):
        raise ValueError(f"Chain ID mismatch: expected {expected_chain}, node reported {actual_chain}.")

    latest_block = int(w3.eth.block_number)
    gas_gwei = round(float(w3.from_wei(w3.eth.gas_price, "gwei")), 4)

    resolved_contract = (contract_addr or "").strip()
    if not resolved_contract:
        resolved_contract = _load_known_contract_address(db, network_key)

    contract_verified = None
    contract_status = "Not Configured"
    if resolved_contract:
        if not Web3.is_address(resolved_contract):
            contract_verified = False
            contract_status = "Invalid Address"
        else:
            code = w3.eth.get_code(Web3.to_checksum_address(resolved_contract))
            contract_verified = len(code) > 0
            contract_status = "Contract Verified" if contract_verified else "Contract Missing"

    return {
        "ok": True,
        "network_key": network_key,
        "connection_status": "Connected",
        "resolved_rpc": resolved_rpc,
        "fallback_used": resolved_rpc != validated_rpc,
        "actual_chain_id": actual_chain,
        "latest_block": latest_block,
        "latency_ms": latency_ms,
        "gas_price_gwei": gas_gwei,
        "contract_address": resolved_contract,
        "contract_verified": contract_verified,
        "contract_status": contract_status,
    }


def _render_settings_ws(active_tab: str = "general"):
    user = g.current_user
    ctx = build_workspace_context(user, g.tab_token, "System Settings", ["Administration Center", "System Settings"])
    ctx["notif_data"] = get_user_notifications(user["id"])

    db = get_db()
    networks = [dict(r) for r in db.execute("SELECT * FROM blockchain_network_config ORDER BY id ASC").fetchall()]
    contracts = _load_all_contract_deployments(db)
    admin_wallet = db.execute("SELECT * FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
    all_sessions = [
        dict(r)
        for r in db.execute(
            """
            SELECT ts.id AS session_id, ts.browser_info, ts.device_type, ts.created_at, ts.last_activity_at, ts.expires_at,
                   u.full_name, u.assigned_role, u.requested_role
            FROM tab_sessions ts JOIN users u ON ts.user_id = u.id
            WHERE ts.revoked_at IS NULL
            ORDER BY ts.id DESC LIMIT 50
            """
        ).fetchall()
    ]
    versions = [dict(r) for r in db.execute("SELECT id, category, version_number, change_reason, created_at FROM settings_versions ORDER BY id DESC LIMIT 30").fetchall()]

    ctx.update({
        "active_tab": active_tab,
        "all_settings": get_all_settings(),
        "networks": networks,
        "contracts": contracts,
        "ganache_runtime": get_ganache_runtime_status(),
        "readiness_map": {
            "ganache": get_anchoring_readiness(db, "ganache"),
            "sepolia": get_anchoring_readiness(db, "sepolia"),
        },
        "admin_wallet": admin_wallet,
        "storage_overview": get_storage_overview(),
        "db_health": run_database_health_checks(),
        "backups": list_backups(),
        "backup_schedule": get_backup_schedule(),
        "system_health": get_live_system_health(record_event=False),
        "config_audit": list_configuration_audit(limit=60),
        "settings_versions": versions,
        "all_sessions": all_sessions,
        "user_notif_prefs": get_notification_preferences(user["id"]),
    })
    return render_template("admin/system_settings.html", **ctx)


@settings_bp.route("/admin/system-settings")
@permission_required("settings.manage")
def admin_system_settings():
    tab_view = request.args.get("tab_view", "general")
    return _render_settings_ws(tab_view)


@settings_bp.route("/api/admin/settings/category/<category>", methods=["POST"])
@permission_required("settings.manage")
def api_save_settings_category(category: str):
    data = request.get_json(silent=True) or {}
    if category == "security" and data.get("confirm_password"):
        if not check_password_hash(g.current_user["password_hash"], data.pop("confirm_password", "")):
            return jsonify({"ok": False, "error": "Administrator password confirmation failed."}), 403
    reason = data.pop("change_reason", f"Updated {category} settings")
    try:
        updated = update_settings_category(category, data, g.current_user, reason=reason, session_token=g.tab_token)
        return jsonify({"ok": True, "settings": updated})
    except SettingsServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/category/<category>/reset", methods=["POST"])
@permission_required("settings.manage")
def api_reset_settings_category(category: str):
    try:
        updated = reset_category_defaults(category, g.current_user, session_token=g.tab_token)
        return jsonify({"ok": True, "settings": updated})
    except SettingsServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/restore-version/<int:version_id>", methods=["POST"])
@permission_required("settings.manage")
def api_restore_settings_version(version_id: int):
    try:
        updated = restore_settings_version(version_id, g.current_user, session_token=g.tab_token)
        return jsonify({"ok": True, "settings": updated})
    except SettingsServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/upload-logo", methods=["POST"])
@permission_required("settings.manage")
def api_upload_branding_logo():
    target = request.form.get("target", "general")
    try:
        url = save_branding_logo(request.files.get("logo_file"), g.current_user, target=target)
        return jsonify({"ok": True, "logo_url": url})
    except SettingsServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/blockchain/test", methods=["POST"])
@permission_required("settings.manage")
def api_test_blockchain_network():
    data = request.get_json(silent=True) or {}
    net_key = (data.get("network_key") or "ganache").lower()
    rpc_url = data.get("rpc_url") or ""
    contract_addr = (data.get("contract_address") or "").strip()
    expected_chain = int(data.get("expected_chain_id") or (1337 if net_key == "ganache" else 11155111))

    if expected_chain == 1:
        return jsonify({"ok": False, "connection_status": "Disconnected", "error": "Ethereum Mainnet (Chain ID 1) is blocked by forensic policy."}), 400
    try:
        validated_rpc = _validate_rpc_endpoint(net_key, rpc_url)
        res = _probe_rpc(get_db(), net_key, validated_rpc, expected_chain, contract_addr)
        return jsonify(res)
    except ValueError as exc:
        return jsonify({"ok": False, "connection_status": "Disconnected", "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"ok": False, "connection_status": "Disconnected", "error": f"RPC connection error: {exc}"}), 502


@settings_bp.route("/api/admin/settings/blockchain/activate", methods=["POST"])
@permission_required("settings.manage")
def api_activate_blockchain_network():
    data = request.get_json(silent=True) or {}
    net_key = (data.get("network_key") or "ganache").lower()
    rpc_url = data.get("rpc_url") or ""
    contract_addr = (data.get("contract_address") or "").strip()
    expected_chain = int(data.get("expected_chain_id") or (1337 if net_key == "ganache" else 11155111))

    if expected_chain == 1:
        return jsonify({"ok": False, "error": "Ethereum Mainnet is blocked."}), 400
    db = get_db()
    try:
        validated_rpc = _validate_rpc_endpoint(net_key, rpc_url)
        probe = _probe_rpc(db, net_key, validated_rpc, expected_chain, contract_addr)
    except Exception as exc:
        return jsonify({"ok": False, "connection_status": "Disconnected", "error": f"{exc} Previous configuration preserved.", "preserved_previous": True}), 400

    resolved_rpc = probe["resolved_rpc"]
    actual_chain = probe["actual_chain_id"]
    final_contract = probe["contract_address"]

    now_iso = utc_now_iso()
    db.execute("UPDATE blockchain_network_config SET is_active = 0")
    db.execute(
        """
        UPDATE blockchain_network_config
        SET rpc_url = ?, expected_chain_id = ?, contract_address = ?, is_active = 1, updated_at = ?
        WHERE network_key = ?
        """,
        (resolved_rpc, actual_chain if net_key == "ganache" else expected_chain, final_contract, now_iso, net_key),
    )
    record_audit_event(
        g.current_user["id"], g.current_user["full_name"], g.current_user["assigned_role"] or g.current_user["requested_role"],
        "Blockchain", f"Activated network {net_key}", "Blockchain Settings", net_key,
        new_value=f"chain:{actual_chain} | contract:{final_contract or 'none'} ({probe['contract_status']})", result="Success", session_token=g.tab_token,
    )
    db.commit()
    invalidate_monitor_cache()
    return jsonify({
        "ok": True,
        "active_network": net_key,
        "resolved_rpc": resolved_rpc,
        "actual_chain_id": actual_chain,
        "latest_block": probe["latest_block"],
        "connection_status": probe["connection_status"],
        "contract_address": final_contract,
        "contract_status": probe["contract_status"],
        "contract_verified": probe["contract_verified"],
        "header_badge": get_header_blockchain_badge(force_refresh=True),
    })


@settings_bp.route("/api/admin/settings/blockchain/status")
@permission_required("settings.manage")
def api_blockchain_center_status():
    db = get_db()
    return jsonify({
        "ok": True,
        "header_badge": get_header_blockchain_badge(force_refresh=True),
        "ganache_runtime": get_ganache_runtime_status(),
        "readiness": {
            "ganache": get_anchoring_readiness(db, "ganache"),
            "sepolia": get_anchoring_readiness(db, "sepolia"),
        },
        "contracts": _load_all_contract_deployments(db),
    })


@settings_bp.route("/api/admin/settings/blockchain/ganache/start", methods=["POST"])
@permission_required("settings.manage")
def api_start_ganache():
    data = request.get_json(silent=True) or {}
    port = int(data.get("port") or 7545)
    if port not in (7545, 8545):
        port = 7545
    try:
        res = start_ganache(preferred_port=port)
        db = get_db()
        db.execute(
            "UPDATE blockchain_network_config SET rpc_url = ?, updated_at = ? WHERE network_key = 'ganache'",
            (res["rpc_url"], utc_now_iso()),
        )
        record_audit_event(
            g.current_user["id"], g.current_user["full_name"], g.current_user["assigned_role"] or g.current_user["requested_role"],
            "Blockchain", "Started Local Ganache", "Blockchain Settings", "ganache",
            new_value=res["rpc_url"], result="Success", session_token=g.tab_token,
        )
        db.commit()
        res["header_badge"] = get_header_blockchain_badge(force_refresh=True)
        return jsonify(res)
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@settings_bp.route("/api/admin/settings/blockchain/ganache/stop", methods=["POST"])
@permission_required("settings.manage")
def api_stop_ganache():
    res = stop_ganache()
    if res.get("ok"):
        record_audit_event(
            g.current_user["id"], g.current_user["full_name"], g.current_user["assigned_role"] or g.current_user["requested_role"],
            "Blockchain", "Stopped Local Ganache", "Blockchain Settings", "ganache",
            result="Success", session_token=g.tab_token,
        )
        get_db().commit()
    res["header_badge"] = get_header_blockchain_badge(force_refresh=True)
    return jsonify(res), (200 if res.get("ok") else 400)


@settings_bp.route("/api/admin/settings/blockchain/detect-contract", methods=["POST"])
@permission_required("settings.manage")
def api_detect_contract():
    data = request.get_json(silent=True) or {}
    net_key = (data.get("network_key") or "ganache").lower()
    rpc_url = data.get("rpc_url") or ""
    db = get_db()
    known = _load_known_contract_address(db, net_key)
    if not known:
        return jsonify({"ok": False, "error": f"No existing deployment record found for {net_key}."}), 404
    try:
        validated_rpc = _validate_rpc_endpoint(net_key, rpc_url)
        expected_chain = 1337 if net_key == "ganache" else 11155111
        probe = _probe_rpc(db, net_key, validated_rpc, expected_chain, known)
        if probe["contract_verified"]:
            db.execute(
                "UPDATE blockchain_network_config SET contract_address = ?, updated_at = ? WHERE network_key = ?",
                (known, utc_now_iso(), net_key),
            )
            db.commit()
            invalidate_monitor_cache()
        probe["header_badge"] = get_header_blockchain_badge(force_refresh=True)
        return jsonify(probe)
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@settings_bp.route("/api/admin/settings/blockchain/deploy-ganache", methods=["POST"])
@permission_required("settings.manage")
def api_deploy_ganache_contract():
    data = request.get_json(silent=True) or {}
    rpc_url = data.get("rpc_url") or DEFAULT_GANACHE_RPC
    try:
        validated_rpc = _validate_rpc_endpoint("ganache", rpc_url)
        probe = _probe_rpc(get_db(), "ganache", validated_rpc, 1337, "")
        if probe.get("contract_verified") and not data.get("force"):
            return jsonify({
                "ok": True,
                "reused": True,
                "contract_address": probe["contract_address"],
                "message": f"Existing verified EvidenceRegistry found at {probe['contract_address']}.",
                "header_badge": get_header_blockchain_badge(force_refresh=True),
            })
        info = deploy_ganache_contract(probe["resolved_rpc"])
        record_audit_event(
            g.current_user["id"], g.current_user["full_name"], g.current_user["assigned_role"] or g.current_user["requested_role"],
            "Blockchain", "Deployed EvidenceRegistry on Ganache", "Smart Contract", info["contractAddress"],
            new_value=info["deploymentTxHash"], result="Success", session_token=g.tab_token,
        )
        get_db().commit()
        return jsonify({
            "ok": True,
            "reused": False,
            "deployment": info,
            "contract_address": info["contractAddress"],
            "message": "Smart contract deployed and verified.",
            "header_badge": get_header_blockchain_badge(force_refresh=True),
        })
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@settings_bp.route("/api/admin/settings/blockchain/sepolia-wallet-context")
@permission_required("settings.manage")
def api_sepolia_wallet_context():
    db = get_db()
    uid = g.current_user["id"]
    wallet_row = db.execute(
        """
        SELECT display_wallet_address, normalized_wallet_address, wallet_provider,
               verification_method, verified_at, wallet_status
        FROM user_wallets
        WHERE user_id = ? AND wallet_status = 'Active'
        ORDER BY id DESC LIMIT 1
        """,
        (uid,),
    ).fetchone()
    admin_wallet = dict(wallet_row) if wallet_row else None
    history_rows = db.execute(
        """
        SELECT display_wallet_address, wallet_provider, verification_method, verified_at, created_at, wallet_status
        FROM user_wallets
        WHERE user_id = ?
        ORDER BY id DESC
        """,
        (uid,),
    ).fetchall()
    wallet_history = [dict(r) for r in history_rows]
    contracts = get_sepolia_contracts_status(db)
    net_row = db.execute(
        "SELECT rpc_url, expected_chain_id, contract_address, is_active FROM blockchain_network_config WHERE network_key = 'sepolia'"
    ).fetchone()
    return jsonify({
        "ok": True,
        "administrator_authorized": True,
        "user": {
            "id": uid,
            "full_name": g.current_user["full_name"],
            "email": g.current_user["email"],
            "role": g.current_user["assigned_role"] or g.current_user["requested_role"],
        },
        "admin_wallet": admin_wallet,
        "wallet_history": wallet_history,
        "expected_chain_id": int(net_row["expected_chain_id"]) if net_row else 11155111,
        "sepolia_configured": bool(net_row and (net_row["rpc_url"] or "").strip()),
        "sepolia_active": bool(net_row and net_row["is_active"]),
        "contracts": contracts,
    })


@settings_bp.route("/api/admin/settings/blockchain/wallet-ownership/challenge", methods=["POST"])
@permission_required("settings.manage")
def api_wallet_ownership_challenge():
    """Generate a single-use EIP-4361 challenge to prove live ownership of the connected MetaMask wallet."""
    data = request.get_json(silent=True) or {}
    wallet_addr = (data.get("wallet_address") or "").strip()
    chain_id = int(data.get("chain_id") or 11155111)
    try:
        normalized, checksummed = normalize_wallet(wallet_addr)
    except WalletVerificationError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code

    db = get_db()
    uid = g.current_user["id"]
    reg_row = db.execute(
        "SELECT normalized_wallet_address, display_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (uid,),
    ).fetchone()
    if not reg_row:
        return jsonify({"ok": False, "error": "No active registered wallet found for this Administrator."}), 404
    if reg_row["normalized_wallet_address"] != normalized:
        return jsonify({
            "ok": False,
            "error": f"Connected wallet {checksummed} does not match your registered Administrator wallet {reg_row['display_wallet_address']}.",
        }), 409

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=int(current_app.config.get("CHALLENGE_EXPIRY_MINUTES", 5)))
    issued_at = now_dt.isoformat()
    expires_at = exp_dt.isoformat()
    nonce = secrets.token_hex(16)
    challenge_ref = f"OWN-{uuid.uuid4().hex[:12].upper()}"
    msg = build_eip4361_message(
        checksum_address=checksummed,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        request_id=g.current_user["user_reference"],
        chain_id=chain_id,
        purpose="admin_ownership_verification",
    )
    db.execute(
        """
        INSERT INTO wallet_challenges (
            user_id, tab_binding_id, wallet_address, challenge_reference,
            nonce, expected_message, chain_id, issued_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (uid, g.tab_token, normalized, challenge_ref, nonce, msg, chain_id, issued_at, expires_at),
    )
    db.commit()
    return jsonify({
        "ok": True,
        "challenge_reference": challenge_ref,
        "message": msg,
        "wallet_address": checksummed,
        "expires_at": expires_at,
    })


@settings_bp.route("/api/admin/settings/blockchain/wallet-ownership/verify", methods=["POST"])
@permission_required("settings.manage")
def api_wallet_ownership_verify():
    """Verify EIP-4361 signature proving live MetaMask ownership of the Administrator's registered wallet."""
    data = request.get_json(silent=True) or {}
    challenge_ref = (data.get("challenge_reference") or "").strip()
    wallet_addr = (data.get("wallet_address") or "").strip()
    signature = (data.get("signature") or "").strip()
    try:
        normalized, checksummed = normalize_wallet(wallet_addr)
    except WalletVerificationError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code

    db = get_db()
    uid = g.current_user["id"]
    ch = db.execute(
        "SELECT * FROM wallet_challenges WHERE challenge_reference = ? AND user_id = ?",
        (challenge_ref, uid),
    ).fetchone()
    if not ch:
        return jsonify({"ok": False, "error": "Ownership challenge not found."}), 404
    if ch["tab_binding_id"] != g.tab_token:
        return jsonify({"ok": False, "error": "Challenge does not match the initiating tab."}), 403
    if ch["consumed_at"] is not None:
        return jsonify({"ok": False, "error": "Challenge has already been consumed."}), 400
    if datetime.fromisoformat(ch["expires_at"]) < datetime.now(timezone.utc):
        return jsonify({"ok": False, "error": "Ownership challenge has expired."}), 410
    if ch["wallet_address"] != normalized:
        return jsonify({"ok": False, "error": "Connected wallet changed during ownership verification."}), 400

    try:
        recovered = Account.recover_message(encode_defunct(text=ch["expected_message"]), signature=signature)
    except Exception:
        return jsonify({"ok": False, "error": "Signature verification failed."}), 400
    if recovered.lower() != normalized:
        return jsonify({"ok": False, "error": "Signature does not match the connected wallet."}), 400

    reg_row = db.execute(
        "SELECT normalized_wallet_address FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (uid,),
    ).fetchone()
    if not reg_row or reg_row["normalized_wallet_address"] != normalized:
        return jsonify({"ok": False, "error": "Signed wallet does not match the registered Administrator wallet."}), 409

    now_iso = utc_now_iso()
    db.execute("UPDATE wallet_challenges SET consumed_at = ? WHERE id = ?", (now_iso, ch["id"]))
    log_wallet_audit(
        g.current_user["user_reference"],
        "ADMIN_WALLET_OWNERSHIP_VERIFIED",
        checksummed,
        "Verified",
        "Live EIP-4361 ownership signature verified in System Settings.",
    )
    record_audit_event(
        uid, g.current_user["full_name"], g.current_user["assigned_role"] or g.current_user["requested_role"],
        "Blockchain", "Verified Registered Wallet Ownership", "User Wallet", checksummed,
        new_value="EIP-4361 Verified", result="Success", session_token=g.tab_token,
    )
    db.commit()
    return jsonify({
        "ok": True,
        "ownership_verified": True,
        "verified_wallet": checksummed,
        "verified_at": now_iso,
    })


@settings_bp.route("/api/admin/settings/blockchain/change-registered-wallet/challenge", methods=["POST"])
@permission_required("settings.manage")
def api_change_registered_wallet_challenge():
    """Password-gated EIP-4361 challenge to securely replace the Administrator's registered wallet."""
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password") or ""
    if not check_password_hash(g.current_user["password_hash"], current_password):
        return jsonify({"ok": False, "error": "Current password confirmation failed."}), 403
    wallet_addr = (data.get("wallet_address") or "").strip()
    chain_id = int(data.get("chain_id") or 11155111)
    try:
        res = create_admin_wallet_challenge(
            user_id=g.current_user["id"],
            user_reference=g.current_user["user_reference"],
            tab_binding_id=g.tab_token,
            wallet_address=wallet_addr,
            chain_id=chain_id,
        )
        return jsonify({"ok": True, **res})
    except WalletVerificationError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/blockchain/change-registered-wallet/verify-signature", methods=["POST"])
@permission_required("settings.manage")
def api_change_registered_wallet_verify_signature():
    """Verify off-chain EIP-4361 signature for the proposed new wallet before final confirmation."""
    data = request.get_json(silent=True) or {}
    challenge_ref = (data.get("challenge_reference") or "").strip()
    wallet_addr = (data.get("wallet_address") or "").strip()
    signature = (data.get("signature") or "").strip()
    chain_id = data.get("chain_id")
    try:
        normalized, checksummed = normalize_wallet(wallet_addr)
    except WalletVerificationError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code

    db = get_db()
    ch = db.execute(
        "SELECT * FROM wallet_challenges WHERE challenge_reference = ? AND user_id = ?",
        (challenge_ref, g.current_user["id"]),
    ).fetchone()
    if not ch:
        return jsonify({"ok": False, "error": "Wallet replacement challenge not found."}), 404
    if ch["tab_binding_id"] != g.tab_token:
        return jsonify({"ok": False, "error": "Challenge does not match the initiating tab."}), 403
    if ch["consumed_at"] is not None:
        return jsonify({"ok": False, "error": "Challenge has already been consumed."}), 400
    if datetime.fromisoformat(ch["expires_at"]) < datetime.now(timezone.utc):
        return jsonify({"ok": False, "error": "Wallet replacement challenge has expired."}), 410
    if ch["wallet_address"] != normalized:
        return jsonify({"ok": False, "error": "Connected wallet changed during verification."}), 400
    if chain_id is not None and int(ch["chain_id"]) != int(chain_id):
        return jsonify({"ok": False, "error": "Network changed during verification. Restart wallet verification."}), 400

    try:
        recovered = Account.recover_message(encode_defunct(text=ch["expected_message"]), signature=signature)
    except Exception:
        return jsonify({"ok": False, "error": "Digital signature verification failed."}), 400
    if recovered.lower() != normalized:
        return jsonify({"ok": False, "error": "Recovered signer does not match the proposed new wallet."}), 400

    return jsonify({
        "ok": True,
        "signature_verified": True,
        "recovered_signer": checksummed,
        "challenge_reference": challenge_ref,
    })


@settings_bp.route("/api/admin/settings/blockchain/change-registered-wallet/confirm", methods=["POST"])
@permission_required("settings.manage")
def api_change_registered_wallet_confirm():
    """Verify EIP-4361 signature and atomically update the Administrator's registered wallet."""
    data = request.get_json(silent=True) or {}
    if not data.get("explicit_confirm"):
        return jsonify({"ok": False, "error": "Explicit confirmation is required before updating your registered wallet."}), 400
    try:
        res = verify_admin_wallet_signature(
            user_id=g.current_user["id"],
            user_reference=g.current_user["user_reference"],
            tab_binding_id=g.tab_token,
            challenge_reference=(data.get("challenge_reference") or "").strip(),
            wallet_address=(data.get("wallet_address") or "").strip(),
            signature=(data.get("signature") or "").strip(),
        )
        record_audit_event(
            g.current_user["id"], g.current_user["full_name"], g.current_user["assigned_role"] or g.current_user["requested_role"],
            "Blockchain", "Changed Registered Administrator Wallet", "User Wallet", res["wallet_address"],
            new_value="EIP-4361 Verified", result="Success", session_token=g.tab_token,
        )
        get_db().commit()
        return jsonify({"ok": True, **res})
    except WalletVerificationError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/blockchain/sepolia-artifact")
@permission_required("settings.manage")
def api_sepolia_artifact():
    contract_name = (request.args.get("contract") or "EvidenceRegistry").strip()
    try:
        art = get_contract_artifact(contract_name)
        return jsonify({"ok": True, **art})
    except FileNotFoundError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@settings_bp.route("/api/admin/settings/blockchain/sepolia-rpc-fees", methods=["POST"])
@permission_required("settings.manage")
def api_sepolia_rpc_fees():
    """Read-only Sepolia RPC fallback for live gas fee / balance / estimateGas checks."""
    data = request.get_json(silent=True) or {}
    rpc_url = data.get("rpc_url") or DEFAULT_SEPOLIA_RPC
    sender = (data.get("from_address") or "").strip()
    contract_name = (data.get("contract_name") or "EvidenceRegistry").strip()
    try:
        validated_rpc = _validate_rpc_endpoint("sepolia", rpc_url)
        w3 = Web3(Web3.HTTPProvider(validated_rpc, request_kwargs={"timeout": 8}))
        if not w3.is_connected():
            return jsonify({"ok": False, "error": "Sepolia RPC unreachable."}), 503
        chain_id = int(w3.eth.chain_id)
        if chain_id != 11155111:
            return jsonify({"ok": False, "error": f"Unexpected RPC Chain ID {chain_id}; expected 11155111."}), 400
        block_num = int(w3.eth.block_number)
        gas_price_wei = int(w3.eth.gas_price)
        base_fee_wei = 0
        priority_fee_wei = 0
        try:
            fh = w3.eth.fee_history(1, "latest", [50])
            if fh and fh.get("baseFeePerGas"):
                base_fee_wei = int(fh["baseFeePerGas"][-1])
            if fh and fh.get("reward") and fh["reward"][0]:
                priority_fee_wei = int(fh["reward"][0][0])
        except Exception:
            pass
        if priority_fee_wei <= 0:
            try:
                priority_fee_wei = int(w3.eth.max_priority_fee)
            except Exception:
                priority_fee_wei = min(gas_price_wei, 1_500_000_000)
        if base_fee_wei <= 0:
            try:
                blk = w3.eth.get_block("latest")
                base_fee_wei = int(blk.get("baseFeePerGas") or 0)
            except Exception:
                base_fee_wei = max(0, gas_price_wei - priority_fee_wei)

        max_fee_wei = (base_fee_wei * 2 + priority_fee_wei) if base_fee_wei > 0 else gas_price_wei

        balance_wei = None
        if sender and Web3.is_address(sender):
            balance_wei = int(w3.eth.get_balance(Web3.to_checksum_address(sender)))

        estimated_gas = None
        estimate_error = None
        if sender and Web3.is_address(sender):
            try:
                art = get_contract_artifact(contract_name)
                estimated_gas = int(w3.eth.estimate_gas({
                    "from": Web3.to_checksum_address(sender),
                    "data": art["bytecode"],
                    "value": 0,
                }))
            except Exception as exc:
                estimate_error = str(exc)

        return jsonify({
            "ok": True,
            "chain_id": chain_id,
            "latest_block": block_num,
            "gas_price_wei": str(gas_price_wei),
            "base_fee_wei": str(base_fee_wei),
            "priority_fee_wei": str(priority_fee_wei),
            "max_fee_per_gas_wei": str(max_fee_wei),
            "balance_wei": str(balance_wei) if balance_wei is not None else None,
            "estimated_gas": str(estimated_gas) if estimated_gas is not None else None,
            "estimate_error": estimate_error,
        })
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@settings_bp.route("/api/admin/settings/blockchain/save-deployment", methods=["POST"])
@permission_required("settings.manage")
def api_save_sepolia_deployment():
    data = request.get_json(silent=True) or {}
    rpc_url = data.get("rpc_url") or DEFAULT_SEPOLIA_RPC
    tx_hash = (data.get("tx_hash") or "").strip()
    contract_addr = (data.get("contract_address") or "").strip()
    deployer = (data.get("deployer_address") or "").strip()
    contract_name = (data.get("contract_name") or "EvidenceRegistry").strip()
    try:
        validated_rpc = _validate_rpc_endpoint("sepolia", rpc_url)
        info = save_sepolia_deployment(validated_rpc, tx_hash, contract_addr, deployer, contract_name=contract_name)
        record_audit_event(
            g.current_user["id"], g.current_user["full_name"], g.current_user["assigned_role"] or g.current_user["requested_role"],
            "Blockchain", f"Saved Sepolia Deployment ({contract_name})", "Smart Contract", info["contractAddress"],
            new_value=tx_hash, result="Success", session_token=g.tab_token,
        )
        get_db().commit()
        return jsonify({
            "ok": True,
            "deployment": info,
            "contracts": get_sepolia_contracts_status(get_db()),
            "message": f"{contract_name} deployed and verified on Sepolia.",
            "header_badge": get_header_blockchain_badge(force_refresh=True),
        })
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@settings_bp.route("/api/admin/settings/storage/test", methods=["POST"])
@permission_required("settings.manage")
def api_test_storage():
    data = request.get_json(silent=True) or {}
    try:
        res = test_storage_access(data.get("directory_path", "storage/evidence"))
        return jsonify(res), 200 if res.get("ok") else 400
    except StorageServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/storage/migrate-preview", methods=["POST"])
@permission_required("settings.manage")
def api_storage_migrate_preview():
    data = request.get_json(silent=True) or {}
    try:
        return jsonify({"ok": True, "preview": preview_storage_migration(data.get("target_path", ""))})
    except StorageServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/storage/migrate", methods=["POST"])
@permission_required("settings.manage")
def api_storage_migrate():
    data = request.get_json(silent=True) or {}
    try:
        res = execute_storage_migration(
            data.get("target_path", ""),
            g.current_user,
            simulate_failure=bool(data.get("simulate_failure", False)),
            session_token=g.tab_token,
        )
        return jsonify(res), 200 if res.get("ok") else 500
    except StorageServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/backups/create", methods=["POST"])
@permission_required("settings.manage")
def api_create_backup():
    data = request.get_json(silent=True) or {}
    try:
        res = create_consistent_backup(
            backup_type=data.get("backup_type", "DATABASE"),
            actor_user=g.current_user,
            encrypt=bool(data.get("encrypt", False)),
            session_token=g.tab_token,
        )
        return jsonify({"ok": True, "backup": res})
    except BackupServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/backups/validate", methods=["POST"])
@permission_required("settings.manage")
def api_validate_backup():
    data = request.get_json(silent=True) or {}
    try:
        res = validate_backup_record(data.get("backup_id", ""), actor_user=g.current_user, decrypt_key=data.get("decrypt_key"))
        return jsonify({"ok": res.get("valid", False), "validation": res})
    except BackupServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/backups/preview-restore", methods=["POST"])
@permission_required("settings.manage")
def api_preview_restore():
    data = request.get_json(silent=True) or {}
    try:
        res = preview_restore(data.get("backup_id", ""), decrypt_key=data.get("decrypt_key"))
        return jsonify({"ok": True, "preview": res})
    except BackupServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/backups/restore", methods=["POST"])
@permission_required("settings.manage")
def api_execute_restore():
    data = request.get_json(silent=True) or {}
    try:
        res = execute_staged_restore(
            backup_id=data.get("backup_id", ""),
            actor_user=g.current_user,
            reason=data.get("reason", ""),
            current_password=data.get("current_password", ""),
            decrypt_key=data.get("decrypt_key"),
            session_token=g.tab_token,
        )
        return jsonify(res)
    except BackupServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/backups/download/<backup_id>")
@permission_required("settings.manage")
def api_download_backup(backup_id: str):
    db = get_db()
    rec = db.execute("SELECT * FROM backup_records WHERE backup_id = ?", (backup_id,)).fetchone()
    if not rec or not Path(rec["file_path"]).exists():
        return render_template("errors/404.html"), 404
    return send_file(Path(rec["file_path"]), as_attachment=True, download_name=Path(rec["file_path"]).name)


@settings_bp.route("/api/admin/settings/backups/schedule", methods=["POST"])
@permission_required("settings.manage")
def api_configure_backup_schedule():
    data = request.get_json(silent=True) or {}
    try:
        return jsonify({"ok": True, "schedule": configure_backup_schedule(data, g.current_user)})
    except BackupServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/admin/settings/backups/run-scheduled", methods=["POST"])
@permission_required("settings.manage")
def api_run_scheduled_backup():
    return jsonify({"ok": True, "result": run_scheduled_backup_once(g.current_user)})


@settings_bp.route("/api/admin/settings/health")
@permission_required("settings.manage")
def api_system_health():
    return jsonify({"ok": True, "health": get_live_system_health(record_event=True)})


# =========================================================
# SHARED PROFILE, PREFERENCES, NOTIFICATIONS & SESSIONS (ALL 4 ROLES)
# =========================================================
@settings_bp.route("/api/workspace/profile/update", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_profile_update():
    data = request.get_json(silent=True) or {}
    try:
        res = update_personal_profile(
            g.current_user,
            data.get("full_name", ""),
            data.get("department", ""),
            data.get("designation", ""),
            data.get("phone", ""),
            session_token=g.tab_token,
        )
        return jsonify({"ok": True, "profile": res})
    except ProfileServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/workspace/profile/password", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_profile_password():
    data = request.get_json(silent=True) or {}
    try:
        change_personal_password(
            g.current_user,
            data.get("current_password", ""),
            data.get("new_password", ""),
            data.get("confirm_password", ""),
            session_token=g.tab_token,
        )
        return jsonify({"ok": True, "message": "Password updated successfully."})
    except ProfileServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/workspace/profile/picture", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_profile_picture():
    try:
        url = save_profile_picture(g.current_user, request.files.get("picture"))
        parts = (g.current_user["full_name"] or "U").split()
        initials = ((parts[0][0] if parts else "U") + (parts[1][0] if len(parts) > 1 else "")).upper()
        return jsonify({
            "ok": True,
            "picture_url": url,
            "profile_picture_path": url,
            "user_id": g.current_user["id"],
            "initials": initials,
            "message": "Profile picture updated successfully.",
        })
    except ProfileServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@settings_bp.route("/api/workspace/profile/picture/remove", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_profile_picture_remove():
    remove_profile_picture(g.current_user)
    parts = (g.current_user["full_name"] or "U").split()
    initials = ((parts[0][0] if parts else "U") + (parts[1][0] if len(parts) > 1 else "")).upper()
    return jsonify({
        "ok": True,
        "picture_url": "",
        "profile_picture_path": "",
        "user_id": g.current_user["id"],
        "initials": initials,
        "message": "Profile picture removed.",
    })


@settings_bp.route("/api/workspace/profile/preferences", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_profile_preferences():
    data = request.get_json(silent=True) or {}
    return jsonify({"ok": True, "preferences": update_user_preferences(g.current_user["id"], data)})


@settings_bp.route("/api/workspace/notifications/preferences", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_notification_preferences():
    data = request.get_json(silent=True) or {}
    items = data.get("items") or []
    return jsonify({"ok": True, "preferences": save_notification_preferences(g.current_user["id"], items)})


@settings_bp.route("/api/workspace/notifications/test", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_test_notification():
    create_notification(
        g.current_user["id"],
        "Test Notification",
        "This is a verified in-app test notification for your workspace.",
        related_module="System",
        related_record_ref="TEST-NOTIF",
        destination_url=f"/workspace/notifications?tab={g.tab_token}",
    )
    get_db().commit()
    return jsonify({"ok": True, "message": "Test notification delivered."})


@settings_bp.route("/api/workspace/sessions/<int:session_id>/revoke", methods=["POST"])
@role_required(["admin", "investigator", "examiner", "reviewer"])
def api_revoke_own_session(session_id: int):
    ok = revoke_own_session(g.current_user["id"], session_id, g.tab_token)
    if not ok:
        return jsonify({"ok": False, "error": "Session not found or already revoked."}), 404
    return jsonify({"ok": True})
