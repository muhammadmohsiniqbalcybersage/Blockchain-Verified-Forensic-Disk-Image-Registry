# Solidity Smart Contract (`EvidenceRegistry.sol`)

## Contract Details
- **Compiler:** `solc 0.8.20` (pinned via `py-solc-x`)
- **Deployed Address:** `0x0290FB167208Af455bB137780163b7B7a9a10C16` (Ganache Block `#10`)
- **Functions:** `registerEvidence`, `getEvidenceProof`, `evidenceExists`, `verifyEvidenceCommitment`, `grantRegistrarRole`, `revokeRegistrarRole`, `getTotalRegisteredProofs`.
- **Events:** `EvidenceRegistered`, `RegistrarAuthorized`, `RegistrarRevoked`.

## Simple Roman Urdu
- **Solidity smart contract kya hota hai?** Ye blockchain par chalnay wala ek permanent program hota hai jo rules enforce karta hai — jaise sirf authorized registrar hi evidence register kar sakta hai aur koi proof delete ya overwrite nahi kar sakta.
