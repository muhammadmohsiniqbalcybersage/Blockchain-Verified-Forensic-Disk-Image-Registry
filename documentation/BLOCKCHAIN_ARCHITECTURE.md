# Blockchain Architecture (`EvidenceRegistry.sol` + Ganache + Web3.py)

## Technical Overview
The Blockchain-Verified Forensic Disk Image Registry separates heavy disk image storage from immutable verification proofs:
1. **Local Storage (`storage/evidence/`)**: Original E01/DD forensic disk images remain local and private.
2. **Python Hash Engine (`hashlib`)**: Computes SHA-256 and SHA-512 digests into protected `evidence_baselines`.
3. **Deterministic Commitment (`Web3.keccak`)**: Binds `FR_EVIDENCE_V1|evidence_uid|scope|size|sha256|sha512` into a 32-byte Keccak-256 commitment.
4. **Solidity Smart Contract (`EvidenceRegistry.sol`)**: Append-only commitment registry on Ganache (`http://127.0.0.1:8545`, Chain ID `1337`).

---

## Simple Roman Urdu Viva Guide (Q&A)
1. **Blockchain kya hai?** Blockchain ek distributed, append-only digital ledger hai jis mein har naya record ek block ke andar cryptographically lock hota hai aur purana record edit ya delete nahi kiya ja sakta.
2. **Block kya hota hai?** Block ek data container hota hai jis mein confirmed transactions, block number, timestamp, aur pichlay block ka hash store hota hai.
3. **Genesis block kya hota hai?** Blockchain ka sab se pehla block (`Block #0`) Genesis block kehlata hai jis ka koi parent block nahi hota.
4. **Block hash kya hota hai?** Har block ke tamam data aur header ka ek unique cryptographic fingerprint hota hai jo us block ki pehchan hota hai.
5. **Previous block hash kya hota hai?** Har naye block ke header mein us se pichlay block ka hash (`parentHash`) save hota hai.
6. **Blocks aik doosray se kaise connected hotay hain?** Har block apnay `parentHash` ke zariye pichlay block ke `hash` se jura hota hai — is tarah ek unbroken chain banti hai.
7. **Original forensic image blockchain par kyun store nahi hoti?** Kyunke disk images GBs/TBs ki hoti hain aur un mein sensitive/private data hota hai; blockchain sirf chhota 32-byte cryptographic proof (commitment) store karta hai.
8. **Ganache aur Sepolia mein kya farq hai?** Ganache ek local development blockchain hai jo sirf test ETH ke saath developer PC par chalta hai, jabke Sepolia ek public Ethereum testnet hai.
