"""Temporary Ganache Demo Wallet Assignment & Network-Isolated Resolution Service."""

from typing import Any, Dict, List, Optional
from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event
from backend.services.wallet_service import log_wallet_audit


class DemoWalletError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _get_ganache_rpc_url(db) -> str:
    row = db.execute(
        "SELECT rpc_url FROM blockchain_network_config WHERE network_key = 'ganache'"
    ).fetchone()
    return (row["rpc_url"] or "http://127.0.0.1:7545").strip() if row else "http://127.0.0.1:7545"


def _reserved_addresses(db) -> Dict[str, str]:
    """Return lowercase addresses already reserved by contract deployers, system services, or active user/demo wallets."""
    reserved: Dict[str, str] = {}
    for row in db.execute("SELECT DISTINCT deployer_address, contract_name FROM contract_deployments WHERE deployer_address IS NOT NULL").fetchall():
        addr = (row["deployer_address"] or "").strip()
        if Web3.is_address(addr):
            reserved[addr.lower()] = f"Contract Deployer ({row['contract_name']})"
    for row in db.execute("SELECT normalized_wallet_address FROM user_wallets WHERE wallet_status = 'Active'").fetchall():
        addr = (row["normalized_wallet_address"] or "").strip().lower()
        if addr:
            reserved[addr] = "Personal Verified Wallet"
    for row in db.execute("SELECT normalized_wallet_address, user_id FROM demo_wallets WHERE is_active = 1").fetchall():
        addr = (row["normalized_wallet_address"] or "").strip().lower()
        if addr:
            reserved[addr] = f"Assigned Demo Wallet (user_id={row['user_id']})"
    return reserved


def get_live_ganache_accounts(rpc_url: Optional[str] = None) -> Dict[str, Any]:
    """Connect to local Ganache (Chain ID 1337) and inspect available accounts & balances."""
    db = get_db()
    target_rpc = (rpc_url or _get_ganache_rpc_url(db)).strip()
    w3 = Web3(Web3.HTTPProvider(target_rpc, request_kwargs={"timeout": 4}))
    if not w3.is_connected():
        raise DemoWalletError(f"Local Ganache RPC unreachable at {target_rpc}.", 503)
    chain_id = int(w3.eth.chain_id)
    if chain_id != 1337:
        raise DemoWalletError(f"Expected Ganache Chain ID 1337, got {chain_id}.", 409)

    reserved = _reserved_addresses(db)
    accounts_out: List[Dict[str, Any]] = []
    for idx, raw_addr in enumerate(w3.eth.accounts):
        cs = Web3.to_checksum_address(raw_addr)
        bal_wei = int(w3.eth.get_balance(cs))
        reason = reserved.get(cs.lower())
        # Index 0 is always reserved for contract deployment / registrar operations
        if idx == 0 and not reason:
            reason = "Reserved Deployment Account (Index 0)"
        accounts_out.append({
            "index": idx,
            "address": cs,
            "balance_wei": str(bal_wei),
            "balance_eth": str(Web3.from_wei(bal_wei, "ether")),
            "is_reserved": bool(reason),
            "reserved_reason": reason or "",
        })
    return {
        "ok": True,
        "rpc_url": target_rpc,
        "chain_id": chain_id,
        "accounts": accounts_out,
    }


def get_ganache_balances_map(addresses: List[str]) -> Dict[str, str]:
    """Best-effort live Ganache ETH balance lookup for User Management table."""
    valid = [Web3.to_checksum_address(a) for a in addresses if a and Web3.is_address(a)]
    if not valid:
        return {}
    db = get_db()
    target_rpc = _get_ganache_rpc_url(db)
    w3 = Web3(Web3.HTTPProvider(target_rpc, request_kwargs={"timeout": 2}))
    if not w3.is_connected() or int(w3.eth.chain_id) != 1337:
        return {}
    out: Dict[str, str] = {}
    for cs in valid:
        try:
            bal = int(w3.eth.get_balance(cs))
            out[cs.lower()] = f"{float(Web3.from_wei(bal, 'ether')):.4f} ETH"
        except Exception:
            pass
    return out


def assign_demo_wallet(
    user_id: int,
    wallet_address: Optional[str] = None,
    preferred_index: Optional[int] = None,
    actor_user: Optional[Any] = None,
    session_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Assign an unused local Ganache test account (Chain ID 1337) to a non-admin Active demo user."""
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        raise DemoWalletError("Target user not found.", 404)
    role = target["assigned_role"] or target["requested_role"]
    if role == "Administrator":
        raise DemoWalletError("Administrators must use a personally verified MetaMask wallet, not a Ganache demo wallet.", 403)
    if target["account_status"] != "Active":
        raise DemoWalletError("Demo wallets can only be assigned to Active accounts (pending registrations are not modified).", 409)

    has_personal = db.execute(
        "SELECT id FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active'", (user_id,)
    ).fetchone()
    if has_personal:
        raise DemoWalletError("User already has a personally verified MetaMask wallet.", 409)

    ganache_info = get_live_ganache_accounts()
    accs = ganache_info["accounts"]
    chosen = None

    if wallet_address:
        if not Web3.is_address(wallet_address):
            raise DemoWalletError("Invalid Ethereum address.", 400)
        cs = Web3.to_checksum_address(wallet_address)
        chosen = next((a for a in accs if a["address"].lower() == cs.lower()), None)
        if not chosen:
            raise DemoWalletError("Selected address is not an active account on the running local Ganache node.", 400)
    elif preferred_index is not None:
        chosen = next((a for a in accs if a["index"] == int(preferred_index)), None)
        if not chosen:
            raise DemoWalletError(f"Ganache account index {preferred_index} is not available.", 404)
    else:
        chosen = next((a for a in accs if not a["is_reserved"]), None)
        if not chosen:
            raise DemoWalletError("No unused Ganache test accounts available.", 409)

    if chosen["is_reserved"]:
        # Allow re-assigning the exact same demo wallet already held by this user_id
        current_same = db.execute(
            "SELECT id FROM demo_wallets WHERE user_id = ? AND normalized_wallet_address = ? AND is_active = 1",
            (user_id, chosen["address"].lower()),
        ).fetchone()
        if not current_same:
            raise DemoWalletError(f"Ganache account {chosen['address']} is unavailable: {chosen['reserved_reason']}.", 409)

    now_iso = utc_now_iso()
    try:
        db.execute(
            "UPDATE demo_wallets SET is_active = 0, revoked_at = ? WHERE user_id = ? AND is_active = 1",
            (now_iso, user_id),
        )
        db.execute(
            """
            INSERT INTO demo_wallets (
                user_id, normalized_wallet_address, display_wallet_address,
                wallet_type, verification_type, network_key, chain_id,
                ganache_account_index, is_active, assigned_by, assigned_at
            ) VALUES (?, ?, ?, 'GANACHE_DEMO', 'LOCAL_TEST_ACCOUNT', 'ganache', 1337, ?, 1, ?, ?)
            """,
            (
                user_id,
                chosen["address"].lower(),
                chosen["address"],
                chosen["index"],
                actor_user["id"] if actor_user else None,
                now_iso,
            ),
        )
        log_wallet_audit(
            target["user_reference"],
            "DEMO_WALLET_ASSIGNED",
            chosen["address"],
            "LOCAL_TEST_ACCOUNT",
            f"Assigned Ganache demo account index {chosen['index']} (Chain ID 1337) for local demonstration.",
        )
        if actor_user:
            record_audit_event(
                actor_user["id"],
                actor_user["full_name"],
                actor_user["assigned_role"] or actor_user["requested_role"],
                "User Management",
                "Assigned Ganache Demo Wallet",
                "Demo Wallet",
                target["user_reference"],
                new_value=f"{chosen['address']} (Index {chosen['index']}, GANACHE_DEMO)",
                result="Success",
                session_token=session_token,
            )
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {
        "ok": True,
        "user_id": user_id,
        "full_name": target["full_name"],
        "role": role,
        "wallet_address": chosen["address"],
        "wallet_type": "GANACHE_DEMO",
        "verification_type": "LOCAL_TEST_ACCOUNT",
        "network": "ganache",
        "chain_id": 1337,
        "ganache_account_index": chosen["index"],
        "balance_eth": chosen["balance_eth"],
        "assigned_at": now_iso,
    }


def remove_demo_wallet(user_id: int, actor_user: Optional[Any] = None, session_token: Optional[str] = None) -> Dict[str, Any]:
    """Deactivate a user's temporary Ganache demo wallet assignment while preserving audit history."""
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        raise DemoWalletError("Target user not found.", 404)
    active = db.execute(
        "SELECT * FROM demo_wallets WHERE user_id = ? AND is_active = 1", (user_id,)
    ).fetchone()
    if not active:
        raise DemoWalletError("No active demo wallet is assigned to this user.", 404)

    now_iso = utc_now_iso()
    db.execute("UPDATE demo_wallets SET is_active = 0, revoked_at = ? WHERE id = ?", (now_iso, active["id"]))
    log_wallet_audit(
        target["user_reference"],
        "DEMO_WALLET_REMOVED",
        active["display_wallet_address"],
        "REMOVED",
        "Temporary Ganache demo wallet deactivated.",
    )
    if actor_user:
        record_audit_event(
            actor_user["id"],
            actor_user["full_name"],
            actor_user["assigned_role"] or actor_user["requested_role"],
            "User Management",
            "Removed Ganache Demo Wallet",
            "Demo Wallet",
            target["user_reference"],
            previous_value=active["display_wallet_address"],
            result="Success",
            session_token=session_token,
        )
    db.commit()
    return {"ok": True, "user_id": user_id, "removed_address": active["display_wallet_address"]}


def get_effective_signing_wallet(user_id: int, active_network: str) -> Optional[Dict[str, Any]]:
    """Resolve a user's wallet for the active network. Never returns a GANACHE_DEMO wallet on Sepolia."""
    db = get_db()
    personal = db.execute(
        "SELECT display_wallet_address, verification_method, verified_at FROM user_wallets WHERE user_id = ? AND wallet_status = 'Active' ORDER BY id DESC LIMIT 1",
        (user_id,),
    ).fetchone()
    if personal:
        return {
            "wallet_address": personal["display_wallet_address"],
            "wallet_type": "PERSONAL_METAMASK",
            "verification_type": personal["verification_method"],
            "verified_at": personal["verified_at"],
            "is_demo": False,
        }
    if (active_network or "").strip().lower() == "ganache":
        demo = db.execute(
            "SELECT display_wallet_address, wallet_type, verification_type, chain_id, ganache_account_index, assigned_at FROM demo_wallets WHERE user_id = ? AND is_active = 1",
            (user_id,),
        ).fetchone()
        if demo:
            return {
                "wallet_address": demo["display_wallet_address"],
                "wallet_type": demo["wallet_type"],
                "verification_type": demo["verification_type"],
                "chain_id": demo["chain_id"],
                "ganache_account_index": demo["ganache_account_index"],
                "assigned_at": demo["assigned_at"],
                "is_demo": True,
            }
    return None
