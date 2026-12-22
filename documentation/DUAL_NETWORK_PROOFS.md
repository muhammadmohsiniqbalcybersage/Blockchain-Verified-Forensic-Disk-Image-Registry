# Dual-Network Proof Comparison (Ganache vs Sepolia)

## Deterministic Commitment Equivalence
`build_evidence_commitment(ev_row, baseline_row)` computes the exact same Keccak-256 commitment regardless of target blockchain. Therefore, the commitment stored on Ganache (`1337`) and Sepolia (`11155111`) for the same evidence item must match byte-for-byte.

## Comparison States
`compare_dual_network_proofs(evidence_db_id)` evaluates:
- `Not Anchored`
- `Ganache Proof Only`
- `Sepolia Proof Only`
- `Both Proofs Match`
- `Commitment Mismatch` (flags tampering or cross-version discrepancy)

## Roman Urdu Viva Explanation
Dual-Network Compare tab mein hum dekh sakte hain ke aik hi evidence ka Keccak-256 commitment Ganache aur Sepolia dono par bilkul same hai ya nahi. Agar dono match karein to `Both Proofs Match` dikhta hai.
