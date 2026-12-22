# Live Security Alerts & Deduplication

## Fingerprinted Alerting
`register_or_deduplicate_incident` hashes `(evidence_db_id, category, network, baseline_hash)` into a deterministic fingerprint so repeated checks increment `occurrence_count` and append `incident_occurrences` instead of flooding notifications.

## Roman Urdu Viva Explanation
- **Critical alert kya hota hai?** Jab cryptographic SHA-256/SHA-512 hash ya blockchain commitment mismatch ho jaye to system foran Critical alert aur notification bell par warning bhejta hai.
- **Blockchain unavailable aur evidence tampering mein kya farq hai?** Agar blockchain RPC band ho to network unavailability ka alert aata hai, file ko tampered nahi kaha jata.
