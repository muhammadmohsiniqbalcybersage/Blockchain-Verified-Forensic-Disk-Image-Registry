# Multi-Network Blockchain Architecture (Ganache + Sepolia)

## Centralized Network Manager
`backend/services/blockchain_service.py` enforces strict isolation between:
- **Network 01 — Ganache Local (`ganache`)**: Chain ID `1337`, RPC `http://127.0.0.1:8545`, deployment manifest `blockchain/deployments/ganache.json`.
- **Network 02 — Ethereum Sepolia (`sepolia`)**: Chain ID `11155111`, env-configured RPC `SEPOLIA_RPC_URL`, deployment manifest `blockchain/deployments/sepolia.json`.
- **Ethereum Mainnet (`chain_id == 1`)**: Explicitly blocked (`403` / `ValueError`) to prevent accidental real-ETH transactions.

## Database Schema Isolation
- `multi_network_proofs` stores per-network proofs with `UNIQUE(evidence_db_id, chain_id)` so a single evidence item can hold independent Ganache and Sepolia proofs without overwriting either record.
- `blockchain_transactions` records `network`, `max_fee_per_gas`, `max_priority_fee_per_gas`, `confirmation_count`, and `signing_mode`.

## Roman Urdu Viva Explanation
Humara system Ganache aur Sepolia dono ko alag-alag rakhta hai. Har network ka apna chain ID aur smart contract address hota hai. Dono networks ki transactions aur proofs `multi_network_proofs` table mein alag save hoti hain aur Mainnet (Chain ID 1) ko safety ke liye block kiya gaya hai.
