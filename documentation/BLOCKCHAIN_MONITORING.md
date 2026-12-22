# Live Blockchain Monitoring (Web3.py)

## Architecture
`backend/services/blockchain_monitor_service.py` connects to Local Ganache or Ethereum Sepolia Testnet via `Web3(Web3.HTTPProvider(..., timeout=2.5))` with 10-second response caching and 15-second frontend polling (paused automatically when the browser tab is hidden).

- **RPC Connection vs. Smart Contract Deployment:** A connected RPC node does NOT imply contract deployment. The monitor independently checks `w3.eth.chain_id == expected_chain_id` and `w3.eth.get_code(contract_address)` to distinguish `Connected`, `Wrong Network`, `RPC Unavailable`, `Contract Not Deployed`, `Contract Unverified`, and `Deployed & Verified`.
- **Security:** RPC URLs and credentials stay on the backend; no private keys or RPC secrets are ever sent to the frontend.

## Simple Roman Urdu Explanation
### Blockchain connection kaise check hota hai?
Python backend `Web3.py` ke zariye configured Ganache ya Sepolia RPC URL se connect hota hai, Chain ID aur latest block number check karta hai, aur smart contract address par bytecode verify karta hai. Agar Ganache band ho to dashboard freeze nahi hota balke `RPC Unavailable` dikhata hai.
