# Independent Verification, Blockchain Proof Inspection & Custody Review

## Technical Overview
- **`/reviewer/evidence-verification`**: Three-way comparison (`Original Registered`, `Independently Recalculated`, `Blockchain Proof`) recorded separately in `independent_verifications` without modifying original `evidence_items` or Examiner records.
- **`/reviewer/blockchain-proofs`**: Read-only inspection of network, expected vs actual Chain ID, latest block, contract status, and transaction receipts via `poll_blockchain_status()`.
- **`/reviewer/chain-of-custody`**: Chronological custody audit (`custody_events` + `custody_transfers`) with `Mark Custody Review Complete` (blocked if pending transfers remain unresolved).

---

## Simple Roman Urdu Guide
- **Reviewer evidence independently kyun check karta hai?** Taake kisi ek shakhs par bharosa karne ke bajaye doosri independent verification confirm kare ke disk image ke SHA-256/SHA-512 hashes bilkul sahi aur unchanged hain.
- **Blockchain proof kaise inspect hota hai?** Reviewer read-only mode mein network, Chain ID, block number aur smart contract status check karta hai; Reviewer khud koi blockchain transaction submit ya change nahi kar sakta.
- **Chain of custody review kyun zaroori hai?** Ye confirm karta hai ke evidence ki har handover transfer proper acceptance aur remarks ke saath hui aur beech mein koi missing link nahi hai.
