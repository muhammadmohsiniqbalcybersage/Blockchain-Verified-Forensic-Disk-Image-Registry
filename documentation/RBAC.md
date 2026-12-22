# Role-Based Access Control (RBAC) — Phase 03

## Four Canonical Roles
| Internal ID | Display Name | Workspace Name | Theme Accent | Dashboard Route |
|---|---|---|---|---|
| `admin` | Administrator | Administration Center | Royal Blue (`#2563EB`) | `/admin/dashboard` |
| `investigator` | Investigator | Investigation Center | Emerald (`#10B981`) | `/investigator/dashboard` |
| `examiner` | Forensic Examiner | Forensic Laboratory | Cyan (`#06B6D4`) | `/examiner/dashboard` |
| `reviewer` | Reviewer | Review Center | Purple (`#8B5CF6`) | `/reviewer/dashboard` |

## Security Enforcement
- **Default-Deny:** Every protected route uses `@permission_required(...)` or `@role_required(...)` in `backend/security/decorators.py`.
- **Trusted Identity Resolution:** Role and active account status are resolved strictly from server-side SQLite `tab_sessions` + `users`. Client-supplied role parameters, hidden inputs, `localStorage`, or MetaMask accounts are never trusted for authorization.
- **Record-Level Policies:** `backend/security/policies.py` enforces ownership on notifications and pending tasks.

## Simple Roman Urdu Explanation
- **Administrator:** Pure system ka head hota hai — cases create karta hai, teams assign karta hai, naye users ki registration approve/reject karta hai, aur audit logs dekhta hai. Lekin yeh khud forensic hashing ya independent review nahi kar sakta.
- **Investigator:** Assigned cases accept karta hai, Forensic Examiner ko disk examination ki request bhejta hai, evidence custody receive karta hai, investigation notes likhta hai, aur complete case Reviewer ko bhejta hai.
- **Forensic Examiner:** Technical core role hai — E01/DD disk images register karta hai, Python se local SHA-256/SHA-512 hashes calculate karta hai, blockchain par proof anchor karta hai, aur evidence Investigator ko handover karta hai.
- **Reviewer:** Independent checker hota hai — evidence hashes ko dobara verify karta hai, blockchain proofs aur custody timeline check karta hai, aur investigation ko approve ya wapas correction ke liye return karta hai.
