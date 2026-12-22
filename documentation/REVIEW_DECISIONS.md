# Controlled Review Decisions & Approval Gate

## Technical Overview
`backend/services/reviewer_service.py` enforces strict backend validation before enabling **Approve Review**:
1. Reviewer is assigned and independent (neither Investigator nor Examiner on the case).
2. Independent Evidence Verification (`independent_verifications`) passed for all case evidence.
3. Blockchain Proof check passed (`blockchain_status` confirmed/anchored and RPC connected).
4. Chain of Custody review marked complete with zero pending transfers.
5. Zero unresolved `Critical`/`High` review findings or open integrity incidents.

### Three Primary Decisions
- **Approve Review**: Moves case to `Awaiting Final Approval` (Reviewer never closes a case directly).
- **Return for Correction**: Preserves existing report version and routes the case back to Investigator (`Returned Cases`).
- **Request Re-examination**: Creates a linked `Re-examination` request for the Forensic Examiner without overwriting prior hashes or incidents.

---

## Simple Roman Urdu Guide
- **Correction aur re-examination mein kya farq hai?** Agar report ya documentation mein ghalti ho to Investigator ko **Return for Correction** bheja jata hai; agar disk image, hashing, ya technical verification dobara karni ho to Examiner ko **Re-examination** bheja jata hai.
- **Reviewer investigation kab approve kar sakta hai?** Jab teeno checks (Evidence Verification, Blockchain Proofs, Chain of Custody) pass hon aur koi Critical/High finding baqi na ho.
- **Administrator final case closure kyun karta hai?** Separation of duties ke liye — Reviewer technical/quality approval deta hai, aur Administrator final governance check kar ke case close karta hai.
