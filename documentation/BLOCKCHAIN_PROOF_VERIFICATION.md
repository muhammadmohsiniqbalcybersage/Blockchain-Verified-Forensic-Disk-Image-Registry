# Direct Blockchain Proof Verification

## On-Chain Retrieval (`_retrieve_on_chain_proof`)
Never substitutes cached database commitments. Directly queries `EvidenceRegistry.sol` via `getEvidenceProof(evidenceRef)` on Ganache (`1337`) or Sepolia (`11155111`), validates `eth.get_transaction_receipt(tx_hash)`, `EvidenceRegistered` event logs, canonical block inclusion, and confirmation count.

## Roman Urdu Viva Explanation
- **Blockchain proof independently kaise verify hota hai?** System database cache par bharosa karne ke bajaye direct deployed Solidity smart contract se `getEvidenceProof` call karta hai aur transaction receipt, block hash aur confirmations check karta hai.
- **Blockchain proof legal admissibility ki guarantee kyun nahi hai?** Blockchain sirf ye sabit karta hai ke aik khas waqt par ye hash exist karta tha; court mein legal admissibility ke liye proper physical acquisition, chain of custody, aur forensic procedure zaroori hote hain.
