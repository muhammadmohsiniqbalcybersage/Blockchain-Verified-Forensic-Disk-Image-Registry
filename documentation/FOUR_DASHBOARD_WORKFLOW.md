# Four-Dashboard Connected Workflow (Admin → Investigator → Examiner → Reviewer)

## Technical Overview
All four role workspaces operate in independent browser tabs (`?tab=<token>`) backed by shared SQLite tables:
1. **Administrator (`/admin/dashboard`)**: Creates case, assigns Investigator + Examiner + Reviewer, performs final case closure after Reviewer approval.
2. **Investigator (`/investigator/dashboard`)**: Accepts case, submits examination request, accepts custody, completes 5-section findings, generates report, and submits for review.
3. **Forensic Examiner (`/examiner/dashboard`)**: Accepts examination request, processes evidence/hashes/blockchain, publishes 7-section technical findings, and hands over custody.
4. **Independent Reviewer (`/reviewer/dashboard`)**: Independently verifies hashes, inspects blockchain proofs, audits custody timeline, records findings, and approves or returns/re-examines.
