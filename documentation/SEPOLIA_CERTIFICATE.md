# Sepolia Public Testnet Certificate (PDF Reporting)

## Certificate Contents
`backend/services/report_service.py` supports generating `"Sepolia Public Testnet Certificate"` PDFs containing:
- Case Reference & Evidence Identifier
- Cryptographic Baselines (`SHA-256`, `SHA-512`, and `Keccak-256 Commitment`)
- Sepolia Chain ID (`11155111`), Contract Address, Block Number, Transaction Hash, & Etherscan Verification URL
- Verification Reference (`/verify/proof/<verification_ref>`) & embedded QR Code

## Roman Urdu Viva Explanation
Examiner jab `"Sepolia Public Testnet Certificate"` generate karta hai to ReportLab PDF mein evidence ke hashes, Sepolia transaction hash, block number, aur QR code shamil hota hai jo court ya auditor ko independent verification ki sahulat deta hai.
