# Public Smart Contract Deployment (`EvidenceRegistry.sol`)

## Deploying to Sepolia
1. Ensure `SEPOLIA_RPC_URL` and `SEPOLIA_REGISTRAR_PRIVATE_KEY` (funded with Sepolia test ETH) are set in `.env`.
2. Run:
   ```powershell
   .\venv\Scripts\python.exe blockchain/scripts/deploy_contract.py --network sepolia
   ```
3. The script compiles `blockchain/contracts/EvidenceRegistry.sol` with `solc 0.8.20`, verifies `eth.chain_id == 11155111`, broadcasts an EIP-1559 deployment transaction, waits for the receipt, and saves the public manifest (contract address, tx hash, block number, deployer address) to `blockchain/deployments/sepolia.json` without storing any private keys.

## Roman Urdu Viva Explanation
`deploy_contract.py --network sepolia` script `EvidenceRegistry.sol` contract ko compile karke Sepolia testnet par deploy karti hai aur contract address ko `sepolia.json` mein save karti hai. Private key kisi bhi JSON file mein save nahi hoti.
