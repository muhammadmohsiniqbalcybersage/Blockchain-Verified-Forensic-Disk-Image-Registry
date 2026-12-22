"""Final Deployment Readiness Verification (Read-only Sepolia + Isolated Ganache)."""

import json
import sys
from pathlib import Path

from web3 import Web3

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db
from backend.security.auth_middleware import create_tab_session
from backend.services.blockchain_control_service import (
    inspect_three_contracts,
    prepare_contract_deployment,
)


def test_sepolia_final_deployment_readiness():
    app = create_app("development")
    with app.app_context():
        db = get_db()
        admin = db.execute("SELECT * FROM users WHERE email LIKE 'admin.test%'").fetchone()
        assert admin is not None

        insp = inspect_three_contracts("sepolia")
        assert insp["rpc_connected"] is True
        assert insp["actual_chain_id"] == 11155111

        by_name = {c["contract_name"]: c for c in insp["contracts"]}
        assert by_name["EvidenceRegistry"]["readiness_label"] == "Existing Deployment Verified"
        assert by_name["EvidenceRegistry"]["contract_address"].lower() == "0x3333333333333333333333333333333333333333"
        assert by_name["CustodyRegistry"]["readiness_label"] == "Ready to Deploy"
        assert by_name["DocumentRegistry"]["readiness_label"] == "Ready to Deploy"

        # Read-only prepare-deploy check (no tx submitted)
        admin_wallet = "0x1111111111111111111111111111111111111111"
        prep_cust = prepare_contract_deployment(admin, "CustodyRegistry", "sepolia", admin_wallet)
        prep_doc = prepare_contract_deployment(admin, "DocumentRegistry", "sepolia", admin_wallet)
        assert prep_cust["estimated_gas"] > 0 and prep_cust["tx"]["data"].startswith("0x")
        assert prep_doc["estimated_gas"] > 0 and prep_doc["tx"]["data"].startswith("0x")

        t_admin = create_tab_session(admin["id"], admin["assigned_role"])

    with app.test_client() as client:
        r = client.get(f"/admin/blockchain?tab={t_admin}&btab=contracts&net=sepolia")
        assert r.status_code == 200
        html = r.get_data(as_text=True)
        assert "Existing Deployment Verified" in html
        assert "Ready to Deploy" in html
        assert "Deploy CustodyRegistry to Ethereum Sepolia Testnet" in html
        assert "Deploy DocumentRegistry to Ethereum Sepolia Testnet" in html


def test_isolated_ganache_document_registry_deployment():
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:7545", request_kwargs={"timeout": 5}))
    assert w3.is_connected()
    art = json.loads((ROOT / "blockchain" / "artifacts" / "DocumentRegistry.json").read_text(encoding="utf-8"))
    deployer = w3.eth.accounts[0]
    Factory = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
    tx_hash = Factory.constructor().transact({"from": deployer})
    rcpt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert rcpt.status == 1 and rcpt.contractAddress
    c = w3.eth.contract(address=rcpt.contractAddress, abi=art["abi"])
    assert c.functions.owner().call() == deployer
    assert c.functions.totalDocuments().call() == 0
