# Real-Time Tamper Detection Architecture

## 5-Layer Monitoring
1. **Layer 1 — File Availability**: Detects missing DD images or E01 segments (`FILE_MISSING`, `E01_SEGMENT_MISSING`).
2. **Layer 2 — File Metadata**: Detects size/timestamp shifts (`FILE_SIZE_DISCREPANCY`, `FILE_IDENTITY_CHANGE`) and automatically schedules Layer 3+4 cryptographic verification.
3. **Layer 3 — Cryptographic Integrity**: Streams actual bytes via Python `hashlib` (`SHA-256` & `SHA-512`).
4. **Layer 4 — Blockchain Commitment**: Retrieves on-chain commitment directly from `EvidenceRegistry.sol`.
5. **Layer 5 — Operational Integrity**: Tracks protection holds, audit logs, and policy compliance.

## Roman Urdu Viva Explanation
- **Evidence tampering kya hoti hai?** Agar kisi digital forensic disk image (DD ya E01) ke bytes mein registration ke baad koi tabdeeli ki jaye ya file delete/replace ho jaye to use evidence tampering kehte hain.
- **Aik byte change honay se system kaise detect karta hai?** Pehle lightweight Layer 2 check size ya timestamp change pakarta hai aur phir Layer 3 streaming hash engine dubara SHA-256 aur SHA-512 nikal kar baseline aur blockchain se match karta hai.
