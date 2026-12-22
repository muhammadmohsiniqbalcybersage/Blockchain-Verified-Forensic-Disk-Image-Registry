"""Deploy EvidenceRegistry.sol to local Ganache RPC and persist deployment metadata."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from web3 import Web3


ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_PATH = ROOT / "blockchain" / "artifacts" / "EvidenceRegistry.json"
DEPLOYMENT_PATH = ROOT / "blockchain" / "deployments" / "ganache.json"


def deploy_to_ganache(rpc_url: str = None, deployer_index: int = 0) -> dict:
    url = rpc_url or os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
    w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 10}))
    if not w3.is_connected():
        raise RuntimeError(f"Cannot connect to Ganache RPC at {url}")

    artifact = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
    accounts = w3.eth.accounts
    if not accounts:
        raise RuntimeError("No unlocked Ganache accounts available.")
    deployer = accounts[deployer_index]

    contract = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    gas_est = contract.constructor().estimate_gas({"from": deployer})
    tx_hash = contract.constructor().transact({"from": deployer, "gas": int(gas_est * 1.2)})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
    if receipt.status != 1:
        raise RuntimeError("Contract deployment transaction reverted.")

    addr = receipt.contractAddress
    code = w3.eth.get_code(addr)
    if not code or len(code) <= 2:
        raise RuntimeError("Deployed contract bytecode verification failed.")

    deployed = w3.eth.contract(address=addr, abi=artifact["abi"])
    total_proofs = deployed.functions.getTotalRegisteredProofs().call()

    info = {
        "networkName": "Ganache Local",
        "rpcUrl": url,
        "chainId": w3.eth.chain_id,
        "contractName": "EvidenceRegistry",
        "contractAddress": addr,
        "deploymentTxHash": receipt.transactionHash.hex(),
        "deploymentBlockNumber": receipt.blockNumber,
        "gasUsed": receipt.gasUsed,
        "deployerAddress": deployer,
        "compilerVersion": artifact["compilerVersion"],
        "contractVersion": "1.0.0",
        "initialTotalProofs": total_proofs,
        "deployedAt": datetime.now(timezone.utc).isoformat(),
    }
    DEPLOYMENT_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEPLOYMENT_PATH.write_text(json.dumps(info, indent=2), encoding="utf-8")
    return info


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--network", default="ganache", choices=["ganache", "sepolia"])
    args = p.parse_args()
    if args.network == "sepolia":
        rpc = os.environ.get("SEPOLIA_RPC_URL", "").strip()
        pk = os.environ.get("SEPOLIA_REGISTRAR_PRIVATE_KEY", "").strip()
        if not rpc or not pk:
            raise SystemExit("SEPOLIA_RPC_URL and SEPOLIA_REGISTRAR_PRIVATE_KEY must be set in environment.")
        w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 15}))
        if not w3.is_connected() or w3.eth.chain_id != 11155111:
            raise SystemExit(f"Expected Sepolia Chain ID 11155111, got {w3.eth.chain_id if w3.is_connected() else 'disconnected'}.")
        acct = w3.eth.account.from_key(pk)
        art = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
        c = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
        tx = c.constructor().build_transaction({"from": acct.address, "nonce": w3.eth.get_transaction_count(acct.address), "chainId": 11155111})
        signed = w3.eth.account.sign_transaction(tx, private_key=pk)
        th = w3.eth.send_raw_transaction(signed.raw_transaction)
        rc = w3.eth.wait_for_transaction_receipt(th, timeout=120)
        out = {
            "networkName": "Ethereum Sepolia",
            "rpcUrl": "Configured via SEPOLIA_RPC_URL",
            "chainId": 11155111,
            "contractName": "EvidenceRegistry",
            "contractAddress": rc.contractAddress,
            "deploymentTxHash": "0x" + rc.transactionHash.hex().lstrip("0x"),
            "deploymentBlockNumber": rc.blockNumber,
            "gasUsed": rc.gasUsed,
            "deployerAddress": acct.address,
            "compilerVersion": art["compilerVersion"],
            "contractVersion": "1.0.0",
            "deployedAt": datetime.now(timezone.utc).isoformat(),
        }
        sep_path = ROOT / "blockchain" / "deployments" / "sepolia.json"
        sep_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps(out, indent=2))
    else:
        res = deploy_to_ganache()
        print(json.dumps(res, indent=2))
