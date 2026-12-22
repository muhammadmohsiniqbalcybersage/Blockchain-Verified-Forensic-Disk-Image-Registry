"""Tests for Admin Blockchain Control Center, Global Network Sync, 3 Contracts, and Registrar Permissions."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app
from backend.models.database import get_db
from backend.security.auth_middleware import create_tab_session
from backend.services.blockchain_control_service import (
    BlockchainControlError,
    get_authoritative_network_config,
    get_blockchain_control_center_data,
    inspect_three_contracts,
    prepare_permission_tx,
)
from backend.services.blockchain_service import get_blockchain_dashboard_data


def test_global_network_sync_and_examiner_sepolia_rpc():
    app = create_app("development")
    with app.app_context():
        cfg_sep = get_authoritative_network_config("sepolia")
        assert cfg_sep["expected_chain_id"] == 11155111
        assert cfg_sep["rpc_url"].startswith("https://")
        assert cfg_sep["contract_address"].lower() == "0x3333333333333333333333333333333333333333"

        exm = get_db().execute("SELECT * FROM users WHERE email LIKE 'examiner.test%'").fetchone()
        bc_sep = get_blockchain_dashboard_data(exm, network="sepolia")
        assert bc_sep["network_key"] == "sepolia"
        assert bc_sep["status"]["sepolia_status"] == "Configured"
        assert bc_sep["status"]["rpc_url"] != "Not Configured"


def test_custody_registry_revoke_limitation_and_admin_rbac():
    app = create_app("development")
    with app.app_context():
        db = get_db()
        admin = db.execute("SELECT * FROM users WHERE email LIKE 'admin.test%'").fetchone()
        inv = db.execute("SELECT * FROM users WHERE email LIKE 'investigator.test%'").fetchone()
        exm = db.execute("SELECT * FROM users WHERE email LIKE 'examiner.test%'").fetchone()
        rev = db.execute("SELECT * FROM users WHERE email LIKE 'reviewer.test%'").fetchone()

        # CustodyRegistry v2.0.0 requires mandatory revocation reason & Admin password reauthentication
        try:
            prepare_permission_tx(
                admin,
                exm["id"],
                "CustodyRegistry",
                "ganache",
                "revoke",
                "0x1111111111111111111111111111111111111111",
                reason="",
                admin_password="",
            )
            assert False, "Expected BlockchainControlError for missing revocation reason"
        except BlockchainControlError as exc:
            assert "reason" in exc.message.lower()

        try:
            prepare_permission_tx(
                admin,
                exm["id"],
                "CustodyRegistry",
                "ganache",
                "revoke",
                "0x1111111111111111111111111111111111111111",
                reason="Officer reassigned",
                admin_password="WrongPassword123",
            )
            assert False, "Expected BlockchainControlError for invalid admin password"
        except BlockchainControlError as exc:
            assert "reauthentication" in exc.message.lower()

        bcc = get_blockchain_control_center_data(admin, network_key="sepolia")
        assert len(bcc["contracts"]) == 3
        ev_card = next(c for c in bcc["contracts"] if c["contract_name"] == "EvidenceRegistry")
        assert ev_card["contract_address"].lower() == "0x3333333333333333333333333333333333333333"

        t_admin = create_tab_session(admin["id"], admin["assigned_role"])
        t_inv = create_tab_session(inv["id"], inv["assigned_role"])
        t_exm = create_tab_session(exm["id"], exm["assigned_role"])
        t_rev = create_tab_session(rev["id"], rev["assigned_role"])

    with app.test_client() as client:
        # Admin Control Center renders for Admin across all tabs
        for btab in ("overview", "contracts", "permissions", "transactions", "audits"):
            r = client.get(f"/admin/blockchain?tab={t_admin}&btab={btab}&net=sepolia")
            assert r.status_code == 200
            assert "Admin Blockchain Control Center" in r.get_data(as_text=True)

        # Non-admins cannot access Admin Blockchain Control Center or prepare permission tx
        assert client.get(f"/admin/blockchain?tab={t_inv}").status_code == 403
        assert client.get(f"/admin/blockchain?tab={t_exm}").status_code == 403
        assert client.get(f"/admin/blockchain?tab={t_rev}").status_code == 403
        assert client.post(f"/api/admin/blockchain/permission/prepare?tab={t_exm}", json={}).status_code == 403

        # Examiner can view Sepolia blockchain explorer without "Not Configured"
        r_exm_sep = client.get(f"/examiner/blockchain?tab={t_exm}&net=sepolia")
        assert r_exm_sep.status_code == 200
        assert "Sepolia RPC Not Configured" not in r_exm_sep.get_data(as_text=True)
