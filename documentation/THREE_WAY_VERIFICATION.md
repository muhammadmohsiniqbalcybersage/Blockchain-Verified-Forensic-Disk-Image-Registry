# Three-Way Forensic Integrity Verification

## Overview
Phase 14 implements a genuine three-way forensic integrity verification engine (`backend/services/integrity_verification_service.py`) that independently checks:
1. **Protected Original Baseline** (`evidence_baselines`)
2. **Freshly Recalculated File Bytes** (read-only Python `hashlib` streaming of E01/DD bytes)
3. **Direct On-Chain Smart Contract Commitment** (`EvidenceRegistry.sol` via Web3.py)

## Easy Roman Urdu Explanations
- **Evidence integrity kya hoti hai?** Evidence integrity ka matlab hai ke digital disk image (DD ya E01) bilkul asli haalat mein mehfooz hai aur us mein aik byte ki bhi tabdeeli nahi hui.
- **Three-way verification kya hoti hai?** Is mein hum teen cheezein aapas mein match karte hain: (1) purana protected baseline hash, (2) file ko dubara read karke nikala gaya taza hash, aur (3) blockchain smart contract par darj commitment.
- **Original baseline hash kya hota hai?** Jab evidence pehli baar register aur hash hota hai to uska SHA-256 aur SHA-512 database mein protected baseline ke taur par save hota hai.
- **Recalculated hash kya hota hai?** Verification ke waqt Python disk image ko dubara byte-by-byte read karke naya SHA-256 aur SHA-512 hash calculate karta hai.
- **Blockchain commitment kya hota hai?** Ye Keccak-256 cryptographic proof hota hai jo evidence reference, SHA-256, SHA-512, file size aur scope se ban kar Ethereum smart contract par hamesha ke liye save hota hai.
