# MetaMask Wallet Management & Replacement

## Workflow
- The **Wallets** tab lists all linked wallets (`Verified`, `Revoked`) with full address copy and pending **Wallet Replacement Requests**.
- Users can request a wallet change by confirming their current password, connecting their new MetaMask wallet, and signing a fresh EIP-4361 challenge (`/api/workspace/wallet-change/challenge` + `/api/workspace/wallet-change/submit`).
- Administrator approval atomically activates the new wallet, revokes the previous active wallet (preserving history), and revokes active sessions.

## Simple Roman Urdu Explanation
### Wallet verify kaise hota hai?
User MetaMask connect kar ke EIP-4361 message sign karta hai, aur Python backend `eth_account` se signature recover kar ke confirm karta hai ke user hi us wallet ka malik hai.
