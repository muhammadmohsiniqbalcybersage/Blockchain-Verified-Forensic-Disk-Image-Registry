# Transaction Confirmation & Finality Tracking

## Confirmation Thresholds
- Local Ganache mines immediately (`confirmation_count >= 1`).
- Ethereum Sepolia computes live confirmations as `max(0, latest_block - tx_block + 1)` against `SEPOLIA_CONFIRMATION_THRESHOLD` (default `2`).
- `verify_and_record_submitted_tx` waits for `eth.wait_for_transaction_receipt(tx_hash, timeout=180)` and validates `receipt.status == 1` before recording a `Confirmed` proof.

## Roman Urdu Viva Explanation
Sepolia aik public network hai jahan block confirm hone mein kuch seconds lagte hain. System transaction receipt ka wait karta hai, `status == 1` check karta hai, aur `latest_block - tx_block + 1` se confirmation count calculate karta hai.
