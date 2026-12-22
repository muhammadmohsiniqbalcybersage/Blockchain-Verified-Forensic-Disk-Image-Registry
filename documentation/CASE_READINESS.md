# Case Readiness Engine

## Technical Architecture
The Case Readiness Engine (`backend/services/readiness_service.py`) computes real-time readiness for an investigation case from persisted database records—never hardcoded or manually overridden.

### The 8 Default Requirements
1. **Investigation Accepted** — Case stage is beyond `assigned` / Investigator accepted assignment.
2. **Required Examination Completed** — All examination requests for the case are completed (or case has progressed past examination with registered evidence).
3. **Required Evidence Registered** — At least one forensic evidence item is registered in `evidence_items`.
4. **Required Hashes Generated** — Every registered evidence item has both `sha256_hash` and `sha512_hash`.
5. **Required Blockchain Proofs Confirmed** — Every registered evidence item has `blockchain_status == 'confirmed'` (or anchored proof).
6. **Required Integrity Checks Passed** — Every evidence item has `integrity_status == 'verified'` with zero unresolved mismatches.
7. **Required Evidence Custody Accepted** — All pending incoming transfers to the Investigator are accepted and evidence is held cleanly.
8. **Investigation Findings Completed** — Structured findings record exists and all 5 required sections are completed (`status` is `completed` or `submitted`).

### Formula
`Readiness % = round((Completed Applicable Requirements / Total Applicable Requirements) * 100)`

> Note: A `100%` readiness score is a progress indicator only; it never automatically approves or closes a case.

---

## Simple Roman Urdu Guide (Case Readiness)
- **Case Readiness kya batata hai?** Ye bar aur percentage batata hai ke case review ke liye kitna tayyar hai. Is mein 8 real checkpoints hotay hain (jaise Case Accept hua ya nahi, Examination complete hui, Evidence register hua, Hashes aur Blockchain proof confirm huay, Custody accept hui, aur Findings complete huin).
- **View Checklist:** `View Checklist` par click karnay se aap har ek requirement ka status (Completed, Pending, In Progress, Blocked) aur agla zaroori action button dekh saktay hain.
- **Important Rule:** 100% readiness ka matlab sirf ye hai ke aap **Submit for Review** kar saktay hain — case khud ba khud approve ya close nahi hota.
