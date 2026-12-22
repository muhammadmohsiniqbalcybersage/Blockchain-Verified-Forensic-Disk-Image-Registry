"""Tests for Live MetaMask Wallet Monitoring, Gas Fee Estimation & Multi-Contract Sepolia Deployment."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db, init_db
from backend.services import ganache_manager_service as gms
from backend.routes import settings_bp as sbp


def _tab(resp) -> str:
    assert resp.status_code in (302, 303), f"Expected redirect, got {resp.status_code}"
    return resp.headers["Location"].split("tab=")[1].split("&")[0]


def _setup_app(tmp_path, monkeypatch):
    db_file = tmp_path / "test_wallet_mon.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)
    return app


def test_sepolia_wallet_context_and_multi_contract_artifacts(tmp_path, monkeypatch):
    app = _setup_app(tmp_path, monkeypatch)
    client = app.test_client()

    # Non-admin denied
    inv_login = client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"})
    inv_tab = _tab(inv_login)
    r_denied = client.get(f"/api/admin/settings/blockchain/sepolia-wallet-context?tab={inv_tab}")
    assert r_denied.status_code == 403

    # Admin login + register verified wallet in isolated test DB
    adm_login = client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"})
    adm_tab = _tab(adm_login)

    with app.app_context():
        db = get_db()
        admin_row = db.execute("SELECT id FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        db.execute(
            """
            INSERT INTO user_wallets (user_id, normalized_wallet_address, display_wallet_address, wallet_provider, verification_method, verified_at, created_at, wallet_status)
            VALUES (?, ?, ?, 'MetaMask', 'EIP-4361', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', 'Active')
            """,
            (admin_row["id"], "0x2222222222222222222222222222222222222222", "0x2222222222222222222222222222222222222222"),
        )
        db.commit()

    ctx_resp = client.get(f"/api/admin/settings/blockchain/sepolia-wallet-context?tab={adm_tab}")
    assert ctx_resp.status_code == 200
    ctx = ctx_resp.get_json()
    assert ctx["ok"] is True
    assert ctx["administrator_authorized"] is True
    assert ctx["expected_chain_id"] == 11155111
    assert ctx["admin_wallet"]["display_wallet_address"] == "0x2222222222222222222222222222222222222222"
    names = [c["contract_name"] for c in ctx["contracts"]]
    assert names == ["EvidenceRegistry", "CustodyRegistry", "DocumentRegistry"]

    for cname in names:
        art_resp = client.get(f"/api/admin/settings/blockchain/sepolia-artifact?contract={cname}&tab={adm_tab}")
        assert art_resp.status_code == 200
        art = art_resp.get_json()
        assert art["ok"] is True
        assert art["contractName"] == cname
        assert art["bytecode"].startswith("0x") and len(art["bytecode"]) > 100

    bad_art = client.get(f"/api/admin/settings/blockchain/sepolia-artifact?contract=UnknownContract&tab={adm_tab}")
    assert bad_art.status_code == 400


def test_sepolia_rpc_fees_and_save_deployment_mocked(tmp_path, monkeypatch):
    app = _setup_app(tmp_path, monkeypatch)
    client = app.test_client()
    adm_login = client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"})
    adm_tab = _tab(adm_login)

    # Isolate deployment JSON directory to tmp_path so real blockchain/deployments/ is untouched
    fake_root = tmp_path / "proj"
    (fake_root / "blockchain" / "deployments").mkdir(parents=True)
    monkeypatch.setattr(gms, "ROOT", fake_root)
    monkeypatch.setitem(gms.SUPPORTED_CONTRACTS["EvidenceRegistry"], "artifact", ROOT / "blockchain" / "artifacts" / "EvidenceRegistry.json")
    monkeypatch.setitem(gms.SUPPORTED_CONTRACTS["CustodyRegistry"], "artifact", ROOT / "blockchain" / "artifacts" / "CustodyRegistry.json")
    monkeypatch.setitem(gms.SUPPORTED_CONTRACTS["DocumentRegistry"], "artifact", ROOT / "blockchain" / "artifacts" / "DocumentRegistry.json")

    deployed_addr = "0x1111111111111111111111111111111111111111"
    deployer_addr = "0x2222222222222222222222222222222222222222"
    tx_hash = "0x" + ("ab" * 32)

    class FakeEth:
        def __init__(self, code_present=True, receipt_status=1, receipt_addr=deployed_addr):
            self.chain_id = 11155111
            self.block_number = 12391400
            self.gas_price = 2_000_000_000
            self.max_priority_fee = 1_500_000_000
            self._code_present = code_present
            self._receipt_status = receipt_status
            self._receipt_addr = receipt_addr

        def fee_history(self, count, blk, percentiles):
            return {"baseFeePerGas": [1_000_000_000, 1_100_000_000], "reward": [[1_200_000_000]]}

        def get_balance(self, addr):
            return 50_000_000_000_000_000  # 0.05 ETH

        def estimate_gas(self, tx):
            return 480_000

        def get_code(self, addr):
            return b"\x60\x80\x60\x40" if self._code_present else b""

        def get_transaction_receipt(self, h):
            return SimpleNamespace(
                status=self._receipt_status,
                blockNumber=12391401,
                gasUsed=479162,
                effectiveGasPrice=2_200_000_000,
                contractAddress=self._receipt_addr,
            )

    class FakeWeb3:
        HTTPProvider = staticmethod(lambda url, request_kwargs=None: None)
        is_address = staticmethod(lambda a: isinstance(a, str) and a.startswith("0x") and len(a) == 42)
        to_checksum_address = staticmethod(lambda a: a)
        from_wei = staticmethod(lambda v, unit: v / 1e18)

        def __init__(self, provider=None):
            self.eth = FakeEth()

        def is_connected(self):
            return True

    monkeypatch.setattr(sbp, "Web3", FakeWeb3)
    monkeypatch.setattr(gms, "Web3", FakeWeb3)

    # Test RPC fees endpoint
    fee_resp = client.post(
        f"/api/admin/settings/blockchain/sepolia-rpc-fees?tab={adm_tab}",
        json={"rpc_url": "https://ethereum-sepolia-rpc.publicnode.com", "from_address": deployer_addr, "contract_name": "CustodyRegistry"},
    )
    assert fee_resp.status_code == 200
    fee_data = fee_resp.get_json()
    assert fee_data["ok"] is True
    assert fee_data["chain_id"] == 11155111
    assert fee_data["estimated_gas"] == "480000"
    assert fee_data["balance_wei"] == "50000000000000000"

    # Test save deployment for CustodyRegistry
    save_resp = client.post(
        f"/api/admin/settings/blockchain/save-deployment?tab={adm_tab}",
        json={
            "contract_name": "CustodyRegistry",
            "rpc_url": "https://ethereum-sepolia-rpc.publicnode.com",
            "tx_hash": tx_hash,
            "contract_address": deployed_addr,
            "deployer_address": deployer_addr,
        },
    )
    assert save_resp.status_code == 200
    saved = save_resp.get_json()
    assert saved["ok"] is True
    assert saved["deployment"]["contractName"] == "CustodyRegistry"
    assert (fake_root / "blockchain" / "deployments" / "custody_sepolia.json").is_file()

    # Duplicate deployment prevention for same contract with a different address
    dup_resp = client.post(
        f"/api/admin/settings/blockchain/save-deployment?tab={adm_tab}",
        json={
            "contract_name": "CustodyRegistry",
            "rpc_url": "https://ethereum-sepolia-rpc.publicnode.com",
            "tx_hash": tx_hash,
            "contract_address": "0x2222222222222222222222222222222222222222",
            "deployer_address": deployer_addr,
        },
    )
    # Wait: receipt_addr in FakeEth is deployed_addr, so either receipt mismatch or duplicate check rejects it with 400
    assert dup_resp.status_code == 400
    assert dup_resp.get_json()["ok"] is False


def test_admin_wallet_ownership_verify_and_change_registered_wallet(tmp_path, monkeypatch):
    from eth_account import Account
    from eth_account.messages import encode_defunct

    app = _setup_app(tmp_path, monkeypatch)
    client = app.test_client()
    adm_login = client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"})
    adm_tab = _tab(adm_login)

    acct1 = Account.create()
    acct2 = Account.create()
    with app.app_context():
        db = get_db()
        admin_row = db.execute("SELECT id FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        db.execute(
            """
            INSERT INTO user_wallets (user_id, normalized_wallet_address, display_wallet_address, wallet_provider, verification_method, verified_at, created_at, wallet_status)
            VALUES (?, ?, ?, 'MetaMask', 'EIP-4361', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', 'Active')
            """,
            (admin_row["id"], acct1.address.lower(), acct1.address),
        )
        db.commit()

    # Mismatched wallet rejected for ownership challenge
    bad_ch = client.post(
        f"/api/admin/settings/blockchain/wallet-ownership/challenge?tab={adm_tab}",
        json={"wallet_address": acct2.address, "chain_id": 11155111},
    )
    assert bad_ch.status_code == 409

    # Valid ownership challenge + EIP-4361 signature verification
    ch_resp = client.post(
        f"/api/admin/settings/blockchain/wallet-ownership/challenge?tab={adm_tab}",
        json={"wallet_address": acct1.address, "chain_id": 11155111},
    )
    assert ch_resp.status_code == 200
    ch = ch_resp.get_json()
    sig1 = Account.sign_message(encode_defunct(text=ch["message"]), acct1.key).signature.hex()
    ver_resp = client.post(
        f"/api/admin/settings/blockchain/wallet-ownership/verify?tab={adm_tab}",
        json={"challenge_reference": ch["challenge_reference"], "wallet_address": acct1.address, "signature": "0x" + sig1.lstrip("0x")},
    )
    assert ver_resp.status_code == 200
    assert ver_resp.get_json()["ownership_verified"] is True

    # Change registered wallet: wrong password rejected
    bad_pw = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/challenge?tab={adm_tab}",
        json={"current_password": "WrongPassword", "wallet_address": acct2.address, "chain_id": 11155111},
    )
    assert bad_pw.status_code == 403

    # Change registered wallet: valid password + EIP-4361 signature + explicit confirm
    creg_ch = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/challenge?tab={adm_tab}",
        json={"current_password": "TestAdmin!Pass#01", "wallet_address": acct2.address, "chain_id": 11155111},
    ).get_json()
    assert creg_ch["ok"] is True
    assert "Previous Registered Wallet:" in creg_ch["message"]
    assert "Proposed New Wallet:" in creg_ch["message"]
    sig2 = Account.sign_message(encode_defunct(text=creg_ch["message"]), acct2.key).signature.hex()

    # Verify-signature endpoint (off-chain check before final confirmation)
    bad_sig_ver = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/verify-signature?tab={adm_tab}",
        json={"challenge_reference": creg_ch["challenge_reference"], "wallet_address": acct2.address, "signature": "0x" + ("00" * 65), "chain_id": 11155111},
    )
    assert bad_sig_ver.status_code == 400

    # Network change during verification rejected
    net_chg = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/verify-signature?tab={adm_tab}",
        json={"challenge_reference": creg_ch["challenge_reference"], "wallet_address": acct2.address, "signature": "0x" + sig2.lstrip("0x"), "chain_id": 1},
    )
    assert net_chg.status_code == 400

    ok_sig_ver = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/verify-signature?tab={adm_tab}",
        json={"challenge_reference": creg_ch["challenge_reference"], "wallet_address": acct2.address, "signature": "0x" + sig2.lstrip("0x"), "chain_id": 11155111},
    )
    assert ok_sig_ver.status_code == 200
    assert ok_sig_ver.get_json()["signature_verified"] is True

    # Missing explicit confirmation rejected (does not consume nonce)
    no_cb = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/confirm?tab={adm_tab}",
        json={"challenge_reference": creg_ch["challenge_reference"], "wallet_address": acct2.address, "signature": "0x" + sig2.lstrip("0x"), "explicit_confirm": False},
    )
    assert no_cb.status_code == 400

    creg_conf = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/confirm?tab={adm_tab}",
        json={
            "challenge_reference": creg_ch["challenge_reference"],
            "wallet_address": acct2.address,
            "signature": "0x" + sig2.lstrip("0x"),
            "explicit_confirm": True,
        },
    )
    assert creg_conf.status_code == 200
    assert creg_conf.get_json()["wallet_address"] == acct2.address
    assert creg_conf.get_json()["previous_wallet"] == acct1.address

    # Replayed signature rejected (nonce already consumed)
    replay = client.post(
        f"/api/admin/settings/blockchain/change-registered-wallet/confirm?tab={adm_tab}",
        json={
            "challenge_reference": creg_ch["challenge_reference"],
            "wallet_address": acct2.address,
            "signature": "0x" + sig2.lstrip("0x"),
            "explicit_confirm": True,
        },
    )
    assert replay.status_code in (400, 409)

    # Previous wallet preserved as Inactive; new wallet Active
    with app.app_context():
        db = get_db()
        rows = db.execute("SELECT display_wallet_address, wallet_status FROM user_wallets ORDER BY id").fetchall()
        statuses = {r["display_wallet_address"]: r["wallet_status"] for r in rows}
        assert statuses[acct1.address] == "Inactive"
        assert statuses[acct2.address] == "Active"
