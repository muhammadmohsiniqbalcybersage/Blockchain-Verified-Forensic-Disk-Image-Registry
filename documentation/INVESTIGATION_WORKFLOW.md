# Investigation Lifecycle Workflow Foundation

Defined centrally in `backend/services/workflow_service.py`:
1. `CREATED` (Admin) -> 2. `TEAM_ASSIGNED` (Admin) -> 3. `AWAITING_INVESTIGATOR_ACCEPTANCE` (Investigator) -> 4. `INVESTIGATION_ACTIVE` (Investigator) -> 5. `EXAMINATION_REQUESTED` (Investigator -> Examiner) -> 6. `EXAMINATION_ACCEPTED` (Examiner) -> 7. `EVIDENCE_REGISTERED` (Examiner) -> 8. `HASHING_COMPLETED` (Examiner) -> 9. `BLOCKCHAIN_CONFIRMATION_PENDING` (Examiner) -> 10. `EVIDENCE_ANCHORED` (Examiner) -> 11. `CUSTODY_TRANSFER_PENDING` (Examiner -> Investigator) -> 12. `EVIDENCE_RECEIVED` (Investigator) -> 13. `INVESTIGATION_SUBMITTED` (Investigator -> Reviewer) -> 14. `UNDER_INDEPENDENT_REVIEW` (Reviewer) -> **15. `RE_EXAMINATION_REQUIRED` (Conditional Return Path)** or 16. `REVIEW_APPROVED` (Reviewer -> Admin) -> 17. `AWAITING_FINAL_CLOSURE` (Admin) -> 18. `CLOSED` (Admin).

Evidence item states (`REGISTERED`, `HASHED_LOCALLY`, `ANCHOR_PENDING`, `ANCHORED`, `VERIFIED`, `MISMATCH_DETECTED`) and custody states (`NOT_TRANSFERRED`, `HANDOVER_REQUESTED`, `ACCEPTED`, `REJECTED`) are modeled independently per evidence record.
