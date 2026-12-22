# Administrator Approval Workflow

## Overview
All public registrations enter the system with `account_status = 'Pending'` and cannot log in until reviewed by an active Administrator.

- **Approval List (`/admin/approvals`):** Displays KPI counters (Total, Pending, Approved, Rejected), search by name/email/department/wallet, role filter, and status filter.
- **Review Request (`/admin/approvals/<id>`):** Displays applicant details, initials avatar, connected wallet address, verification timestamp, `Wallet Signature Verified` badge, **Assign Role** dropdown (`Forensic Examiner`, `Investigator`, `Reviewer` — `Administrator` is strictly excluded), **Approve Account**, and **Reject Account** (requiring a rejection reason).
- **Concurrency & Audit Safety:** Approval and rejection execute inside SQLite `BEGIN IMMEDIATE` transactions to prevent duplicate approvals and record entries in `wallet_audit_events`.

## Simple Roman Urdu Explanation

### Administrator approval kyun zaroori hai?
Digital signature sirf yeh sabit karti hai ke user ke paas wallet ka control hai — yeh user ki asli forensic authority ya department identity sabit nahi karti. Is liye Administrator manual review kar ke confirm karta hai ke applicant authorized hai aur usay sahi role assign karta hai.
