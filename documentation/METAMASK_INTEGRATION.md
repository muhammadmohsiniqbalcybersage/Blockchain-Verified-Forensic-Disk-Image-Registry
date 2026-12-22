# MetaMask Transaction Signing Integration (Phase 13)

## Hybrid Signing Modes
1. **Mode A — MetaMask Browser Signing (`METAMASK_USER`):**
   - Frontend calls `window.ethereum.request({ method: 'eth_requestAccounts' })` and `wallet_switchEthereumChain`.
   - Backend `POST /api/blockchain/prepare-tx` builds an unsigned EIP-1559 transaction payload (`to`, `data`, `chainId`, `gas`, `maxFeePerGas`, `maxPriorityFeePerGas`).
   - MetaMask prompts the Forensic Examiner to sign and broadcast (`eth_sendTransaction`).
   - Backend `POST /api/blockchain/verify-tx` fetches the on-chain receipt, decodes `EvidenceAnchored` events, verifies the `commitmentHash` matches the database baseline, and stores the confirmed proof.
2. **Mode B — Backend Registrar Signing (`BACKEND_REGISTRAR`):**
   - Used for local Ganache automation or when a dedicated server-side test registrar key is configured.

## EIP-1559 Gas & Fee Estimation
`GET /api/blockchain/fees` calculates real-time `baseFeePerGas`, `maxPriorityFeePerGas`, `maxFeePerGas`, and estimated ETH cost using `eth.fee_history` and `estimate_gas`.

## Roman Urdu Viva Explanation
Examiner jab MetaMask se evidence anchor karta hai to private key kabhi bhi backend server par nahi aati. Server sirf unsigned transaction data tayyar karta hai, MetaMask browser mein user se sign karwata hai, aur phir backend blockchain receipt verify karke proof database mein save karta hai.
