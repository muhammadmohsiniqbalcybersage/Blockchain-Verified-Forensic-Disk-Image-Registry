"""Tests for Temporary Ganache Demo Wallet Assignment & Sepolia Network Guard."""

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db, init_db
from backend.services import demo_wallet_service as dws
from backend.services.blockchain_service import BlockchainServiceError, prepare_metamask_tx


def _tab(resp) -> str:
    assert resp.status_code in (302, 303), f"Expected redirect, got {resp.status_code}"
    return resp.headers["Location"].split("tab=")[1].split("&")[0]


def test_ganache_demo_wallet_assignment_and_sepolia_guard(tmp_path, monkeypatch):
    db_file = tmp_path / "test_demo_wallets.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    init_db(app)

    fake_accounts = [
        "0xF0036BAF0C6715d53575085642A13446ba7F260e",  # Index 0 (deployer reserved)
        "0xDa36bFfbbB4ed9f7350537cf991c631C81214E76",  # Index 1
        "0x866EA8f995fe6458A66Ccd5929B2F40F1ad26786",  # Index 2
        "0xac51074727818b6b6E8FF52B33fd734096ed51C6",  # Index 3
    ]

    class FakeEth:
        chain_id = 1337
        accounts = fake_accounts

        def get_balance(self, addr):
            return 1000 * 10**18

    class FakeWeb3:
        HTTPProvider = staticmethod(lambda url, request_kwargs=None: None)
        is_address = staticmethod(lambda a: isinstance(a, str) and a.startswith("0x") and len(a) == 42)
        to_checksum_address = staticmethod(lambda a: a)
        from_wei = staticmethod(lambda v, unit: v / 1e18)

        def __init__(self, provider=None):
            self.eth = FakeEth()

        def is_connected(self):
            return True

    monkeypatch.setattr(dws, "Web3", FakeWeb3)

    from werkzeug.security import generate_password_hash
    with app.app_context():
        db = get_db()
        if not db.execute("SELECT id FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone():
            db.execute(
                """
                INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
                VALUES ('USR-REV-TEST', 'Sara Khan', 'reviewer.test@example.invalid', 'Quality Assurance', 'Reviewer', 'Reviewer', ?, 'Active', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00')
                """,
                (generate_password_hash("ReviewerDemo!2026"),),
            )
            db.commit()

        inv = db.execute("SELECT * FROM users WHERE email = 'investigator.test@example.invalid'").fetchone()
        exa = db.execute("SELECT * FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()
        rev = db.execute("SELECT * FROM users WHERE email = 'reviewer.test@example.invalid'").fetchone()
        adm = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()

        # Assign index 1, 2, 3
        r1 = dws.assign_demo_wallet(inv["id"], preferred_index=1, actor_user=adm)
        r2 = dws.assign_demo_wallet(exa["id"], preferred_index=2, actor_user=adm)
        r3 = dws.assign_demo_wallet(rev["id"], preferred_index=3, actor_user=adm)
        assert r1["wallet_address"] == fake_accounts[1]
        assert r2["wallet_address"] == fake_accounts[2]
        assert r3["wallet_address"] == fake_accounts[3]
        assert r1["wallet_type"] == "GANACHE_DEMO"
        assert r1["verification_type"] == "LOCAL_TEST_ACCOUNT"

        # Cannot assign Index 0 (reserved) or duplicate Index 1
        try:
            dws.assign_demo_wallet(exa["id"], preferred_index=0, actor_user=adm)
            assert False, "Should have rejected Index 0"
        except dws.DemoWalletError:
            pass
        try:
            dws.assign_demo_wallet(exa["id"], preferred_index=1, actor_user=adm)
            assert False, "Should have rejected duplicate Index 1"
        except dws.DemoWalletError:
            pass

        # Network guard: effective wallet works on ganache, NEVER on sepolia
        assert dws.get_effective_signing_wallet(inv["id"], "ganache")["wallet_address"] == fake_accounts[1]
        assert dws.get_effective_signing_wallet(inv["id"], "sepolia") is None

        # prepare_metamask_tx rejects demo wallet on Sepolia
        try:
            prepare_metamask_tx(exa, 1, "sepolia", fake_accounts[2])
            assert False, "Should reject demo wallet on Sepolia"
        except BlockchainServiceError as exc:
            assert exc.status_code == 403

    # Admin UI + API test
    client = app.test_client()
    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}))
    users_html = client.get(f"/admin/users?tab={t_adm}").get_data(as_text=True)
    assert "Demo Wallet Assigned" in users_html
    assert "GANACHE_DEMO" in users_html

    # Remove demo wallet for Sara Khan
    rem = client.post(f"/api/admin/users/{rev['id']}/demo-wallet/remove?tab={t_adm}")
    assert rem.status_code == 200
    assert rem.get_json()["ok"] is True
