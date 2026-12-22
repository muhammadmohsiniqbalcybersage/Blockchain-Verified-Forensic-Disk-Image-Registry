# Case Lifecycle, Closure Protection & Archiving

## Lifecycle & Prerequisites
`backend/services/case_workflow_service.py` derives the 9-stage Progress Tracker and Next Required Action dynamically from database state. Final case closure validates 6 mandatory prerequisites (team assigned, evidence registered, blockchain proofs confirmed, independent review verified, zero unresolved integrity mismatches, zero pending corrections) and blocks closure if any prerequisite is incomplete.

## Simple Roman Urdu Explanation
### Case close aur archive mein kya difference hai?
- **Close Case:** Investigation mukammal hone ke baad case ko read-only final state mein band karna (lekin zaroorat parne par justification ke sath Reopen ho sakta hai).
- **Archive Case:** Sirf pehle se Closed cases ko long-term storage/archive tab mein move karna taa-ke active list saaf rahe, jabke tamam forensic records aur timeline mehfooz rehte hain.
