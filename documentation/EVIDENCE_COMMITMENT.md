# Deterministic Evidence Commitment (`FR_EVIDENCE_V1`)

## Canonical Encoding
- `evidenceRef = keccak256("FR_REF_V1|" + evidence_uid)`
- `commitment = keccak256("FR_EVIDENCE_V1|" + evidence_uid + "|" + scope + "|" + size_bytes + "|" + sha256 + "|" + sha512)`
- Uses Ethereum `Web3.keccak` (Keccak-256), never Python `hashlib.sha3_256`.

## Simple Roman Urdu
- **SHA-256 aur SHA-512 kya hain?** Ye cryptographic hash algorithms hain jo file ki exact digital fingerprint banatay hain.
- **Evidence hash aur block hash mein kya farq hai?** Evidence hash disk image ki file ka hash hota hai, jabke block hash poore Ethereum block ka hash hota hai.
- **Evidence commitment kya hota hai?** Evidence UID, hashing scope, file size, SHA-256 aur SHA-512 ko mila kar banaya gaya ek 32-byte Keccak-256 proof jo blockchain par save hota hai.
- **Transaction hash kya hota hai?** Jab evidence commitment blockchain par bheja jata hai to us transaction ki unique receipt ID ko Transaction Hash kehtay hain.
- **Evidence blockchain par kaise register hota hai?** Examiner hash calculate kar ke `Anchor Commitment` dabata hai, Web3.py smart contract ka `registerEvidence()` call karta hai, transaction block mein mine hoti hai aur receipt save ho jati hai.
