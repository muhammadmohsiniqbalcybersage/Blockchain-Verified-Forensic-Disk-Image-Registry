# Public Blockchain Privacy Model

## Zero-PII Public Proof Page (`/verify/proof/<verification_ref>`)
Public verification (`get_public_proof_by_ref`) exposes **only** non-sensitive cryptographic verification fields:
- Verification Reference (`verification_ref`)
- Network Name & Chain ID
- Smart Contract Address, Transaction Hash, Block Number, & Etherscan Link
- Keccak-256 Commitment Hash, SHA-256, & SHA-512
- Anchor Timestamp

It **strictly omits** original disk image files, filenames, case titles, suspect/victim details, and user emails/PII.

## Roman Urdu Viva Explanation
Public verification page (`/verify/proof/<ref>`) par sirf cryptographic hashes, commitment, aur transaction details dikhti hain. Koi bhi confidential case title, file ka naam, ya user ki personal information public nahi hoti.
