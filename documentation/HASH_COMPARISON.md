# Hash Comparison & Tamper Detection Foundation

## Technical Overview
`/api/examiner/hash/compare` validates hexadecimal formatting (`64` hex chars for SHA-256, `128` for SHA-512), normalizes case, verifies scope compatibility, and returns `MATCH`, `MISMATCH`, `INVALID HASH`, `INCOMPATIBLE SCOPE`, or `VERIFICATION INCOMPLETE`.

On `MISMATCH`, the service automatically records an `integrity_incidents` entry, updates `evidence_items.integrity_status = 'Mismatch'`, notifies Investigator/Reviewer/Admins, creates a `REEXAMINATION` task, and preserves both original and mismatched digests.
