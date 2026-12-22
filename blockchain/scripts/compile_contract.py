"""Compile EvidenceRegistry.sol using py-solc-x (pinned Solidity 0.8.20) and write reproducible artifact."""

import hashlib
import json
from pathlib import Path
import solcx


SOLC_VERSION = "0.8.20"
ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = ROOT / "blockchain" / "contracts" / "EvidenceRegistry.sol"
ARTIFACT_PATH = ROOT / "blockchain" / "artifacts" / "EvidenceRegistry.json"


def compile_evidence_registry() -> dict:
    installed = [str(v) for v in solcx.get_installed_solc_versions()]
    if SOLC_VERSION not in installed:
        solcx.install_solc(SOLC_VERSION)
    solcx.set_solc_version(SOLC_VERSION)

    source = CONTRACT_PATH.read_text(encoding="utf-8")
    compiled = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": {"EvidenceRegistry.sol": {"content": source}},
            "settings": {
                "optimizer": {"enabled": True, "runs": 200},
                "outputSelection": {"*": {"*": ["abi", "metadata", "evm.bytecode", "evm.deployedBytecode"]}},
            },
        },
        solc_version=SOLC_VERSION,
    )
    c_data = compiled["contracts"]["EvidenceRegistry.sol"]["EvidenceRegistry"]
    abi = c_data["abi"]
    bytecode = c_data["evm"]["bytecode"]["object"]
    deployed_bytecode = c_data["evm"]["deployedBytecode"]["object"]
    artifact = {
        "contractName": "EvidenceRegistry",
        "compilerVersion": SOLC_VERSION,
        "sourceHash": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "abi": abi,
        "bytecode": "0x" + bytecode,
        "deployedBytecode": "0x" + deployed_bytecode,
        "metadata": json.loads(c_data["metadata"]),
    }
    artifact["artifactChecksum"] = hashlib.sha256(json.dumps({"abi": abi, "bytecode": artifact["bytecode"]}, sort_keys=True).encode("utf-8")).hexdigest()
    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT_PATH.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    return artifact


if __name__ == "__main__":
    art = compile_evidence_registry()
    print(f"Compiled EvidenceRegistry.sol with solc {art['compilerVersion']}")
    print(f"Artifact: {ARTIFACT_PATH}")
    print(f"Checksum: {art['artifactChecksum']}")
