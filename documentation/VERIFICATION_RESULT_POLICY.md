# Verification Result Classification Policy

## Precise Classifications
- `INTEGRITY_VERIFIED`: All mandatory local and on-chain checks (A–J) passed.
- `FILE_INTEGRITY_MISMATCH`: Freshly recalculated SHA-256/SHA-512 or size differs from baseline.
- `BASELINE_COMMITMENT_MISMATCH`: Reconstructed baseline commitment differs from on-chain commitment.
- `BLOCKCHAIN_PROOF_INVALID` / `BLOCKCHAIN_PROOF_NOT_FOUND`: Contract/receipt/event/block validation failed or missing.
- `LOCAL_INTEGRITY_VERIFIED`: Local-only or blockchain-only mode passed (never labeled complete three-way).
- `VERIFICATION_INCOMPLETE` / `NETWORK_UNAVAILABLE` / `FILE_UNAVAILABLE` / `INCOMPATIBLE_SCOPE`.

## Roman Urdu Viva Explanation
- **Network unavailable aur evidence mismatch mein kya farq hai?** Agar blockchain RPC offline ho (jaise Sepolia configure na ho) to system `VERIFICATION_INCOMPLETE` ya `NETWORK_UNAVAILABLE` dikhata hai—use kabhi evidence tampering nahi kehta. Evidence mismatch sirf tab aata hai jab file ke bytes asli baseline se match na karein.
