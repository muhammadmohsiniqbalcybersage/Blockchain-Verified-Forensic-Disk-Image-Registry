"""Verify deployed EvidenceRegistry contract on Ganache."""

import json
from pathlib import Path
from web3 import Web3


ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_PATH = ROOT / "blockchain" / "artifacts" / "EvidenceRegistry.json"
DEPLOYMENT_PATH = ROOT / "blockchain" / "deployments" / "ganache.json"


def verify_deployment() -> dict:
    dep = json.loads(DEPLOYMENT_PATH.read_text(encoding="utf-8"))
    art = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
    w3 = Web3(Web3.HTTPProvider(dep["rpcUrl"], request_kwargs={"timeout": 5}))
    if not w3.is_connected():
        raise RuntimeError(f"RPC unreachable: {dep['rpcUrl']}")
    code = w3.eth.get_code(dep["contractAddress"])
    if not code or len(code) <= 2:
        raise RuntimeError("No bytecode at deployed contract address.")
    c = w3.eth.contract(address=dep["contractAddress"], abi=art["abi"])
    return {
        "connected": True,
        "chainId": w3.eth.chain_id,
        "contractAddress": dep["contractAddress"],
        "admin": c.functions.admin().call(),
        "totalProofs": c.functions.getTotalRegisteredProofs().call(),
    }


if __name__ == "__main__":
    print(json.dumps(verify_deployment(), indent=2))
