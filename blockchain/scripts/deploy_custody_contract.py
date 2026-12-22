"""Compile and deploy CustodyRegistry.sol onto Ganache (1337) or Sepolia (11155111)."""

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import solcx
from web3 import Web3

SOLC_VERSION = "0.8.20"
ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = ROOT / "blockchain" / "contracts" / "CustodyRegistry.sol"
ARTIFACT_PATH = ROOT / "blockchain" / "artifacts" / "CustodyRegistry.json"
DEPLOY_DIR = ROOT / "blockchain" / "deployments"


def compile_custody_registry() -> dict:
    installed = [str(v) for v in solcx.get_installed_solc_versions()]
    if SOLC_VERSION not in installed:
        solcx.install_solc(SOLC_VERSION)
    solcx.set_solc_version(SOLC_VERSION)

    source = CONTRACT_PATH.read_text(encoding="utf-8")
    compiled = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": {"CustodyRegistry.sol": {"content": source}},
            "settings": {
                "optimizer": {"enabled": True, "runs": 200},
                "outputSelection": {"*": {"*": ["abi", "metadata", "evm.bytecode", "evm.deployedBytecode"]}},
            },
        },
        solc_version=SOLC_VERSION,
    )
    c_data = compiled["contracts"]["CustodyRegistry.sol"]["CustodyRegistry"]
    artifact = {
        "contractName": "CustodyRegistry",
        "compilerVersion": SOLC_VERSION,
        "sourceHash": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "abi": c_data["abi"],
        "bytecode": "0x" + c_data["evm"]["bytecode"]["object"],
        "deployedBytecode": "0x" + c_data["evm"]["deployedBytecode"]["object"],
    }
    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT_PATH.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    return artifact


def deploy_custody(network: str = "ganache") -> dict:
    artifact = compile_custody_registry()
    if network == "ganache":
        rpc_url = os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 5}))
        if not w3.is_connected():
            raise RuntimeError(f"Ganache RPC unreachable at {rpc_url}")
        deployer = w3.eth.accounts[0]
        contract = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
        tx_hash = contract.constructor().transact({"from": deployer})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        out = {
            "contractName": "CustodyRegistry",
            "networkName": "Ganache Local",
            "chainId": w3.eth.chain_id,
            "rpcUrl": rpc_url,
            "contractAddress": receipt.contractAddress,
            "deployerAddress": deployer,
            "transactionHash": tx_hash.hex(),
            "blockNumber": receipt.blockNumber,
            "compilerVersion": SOLC_VERSION,
            "deployedAt": datetime.now(timezone.utc).isoformat(),
        }
        DEPLOY_DIR.mkdir(parents=True, exist_ok=True)
        (DEPLOY_DIR / "custody_ganache.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
        return out
    raise ValueError("Only ganache deployment is enabled in local script; set SEPOLIA_* env vars for Sepolia.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--network", default="ganache")
    args = parser.parse_args()
    res = deploy_custody(args.network)
    print(json.dumps(res, indent=2))
