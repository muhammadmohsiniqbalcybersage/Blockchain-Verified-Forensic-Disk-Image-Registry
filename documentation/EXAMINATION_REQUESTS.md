# Examination Request Management & Clarification Workflow

## Technical Overview
`backend/services/examiner_service.py` integrates directly with the `examination_requests` table created in Phase 07.1 and adds `examination_clarifications` for multi-round Examiner ↔ Investigator communication.

### Workflow States
- `Pending` → `Clarification Required` ↔ `Clarification Responded` → `Accepted` → `In Progress` → `Completed` (or `Returned`).
- **Accept Examination** atomically updates the request, transitions the case stage to `Examination`, resolves the pending task, records `case_history` + `audit_logs`, and notifies the Investigator.
- **Clarification & Return** preserve every chronological message in `examination_clarifications` without overwriting prior rounds.

---

## Simple Roman Urdu Guide
- **Examination request kaise receive hogi?** Jab Investigator apnay dashboard se `Request Examination` submit karta hai, to assigned Forensic Examiner ko notification aur dashboard par `New Requests` badge milta hai.
- **Examiner case kaise accept karega?** Examiner `Examination Requests` page (`/examiner/requests`) par request ki details aur scope dekhta hai. Agar koi maloomat kam ho to `Request Clarification` bhej sakta hai; sab clear honay par `Accept Examination` click kar ke kaam shuru karta hai.
