# Centralized Permission Matrix — Phase 03

| Module | Permission | Admin | Investigator | Examiner | Reviewer | Record-Level Restrictions |
|---|---|---|---|---|---|---|
| Users | `users.view` | Yes | No | No | No | Cannot self-suspend |
| Users | `users.approve` | Yes | No | No | No | Cannot assign `Administrator` role |
| Users | `users.suspend` | Yes | No | No | No | Revokes active tab sessions immediately |
| Cases | `cases.create` | Yes | No | No | No | Admin governance only |
| Cases | `cases.assign` | Yes | No | No | No | Assigns Investigator, Examiner, Reviewer |
| Cases | `cases.view_all` | Yes | No | No | No | Global oversight |
| Cases | `cases.view_assigned` | No | Yes | Yes | No | Assigned cases only |
| Cases | `cases.accept` | No | Yes | No | No | Assigned Investigator only |
| Cases | `cases.close` / `cases.reopen` | Yes | No | No | No | Requires documented reason |
| Examinations | `examinations.request` | No | Yes | No | No | Assigned Investigator only |
| Examinations | `examinations.accept` | No | No | Yes | No | Assigned Examiner only |
| Evidence | `evidence.register` | No | No | Yes | No | Examiner cannot alter immutable baselines |
| Evidence | `evidence.hash` | No | No | Yes | No | Local SHA-256 / SHA-512 only |
| Evidence | `evidence.verify` | No | No | Yes | Yes | Reviewer verification creates new record |
| Evidence | `evidence.view` | Yes | Yes | Yes | Yes | Scoped to authorized/assigned cases |
| Blockchain | `blockchain.deploy` | Yes | No | No | No | Network/contract config only |
| Blockchain | `blockchain.anchor` | No | No | Yes | No | Examiner anchors proofs |
| Blockchain | `blockchain.read` | Yes | No | Yes | Yes | Read-only proof inspection |
| Custody | `custody.request` | No | No | Yes | No | Examiner initiates handover |
| Custody | `custody.accept` / `custody.reject` | No | Yes | No | No | Assigned Investigator only |
| Review | `review.perform` / `review.approve` / `review.return` | No | No | No | Yes | Assigned Reviewer only; cannot modify evidence |
| Reports | `reports.generate` / `reports.download` | View/DL | Yes | Yes | Yes | Scoped to role & authorized records |
| Settings & Audit | `settings.manage` / `audit.view` | Yes | No | No | No | Admin governance only |
