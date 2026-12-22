# Structured Evidence Metadata & Identifiers

## Technical Overview
- `evidence_id` (`EVD-2026-00001`): Human-readable sequential registry identifier.
- `evidence_uid`: Random 32-byte (64-hex) immutable identifier generated via `secrets.token_hex(32)` for future blockchain commitment binding (never derived from personal data).
- Normalized tables: `evidence_device_metadata`, `evidence_acquisition_metadata`, `evidence_segments`, and `evidence_registration_history`.

---

## Simple Roman Urdu Guide
- **Evidence UID aur Evidence ID mein kya farq hai?** `Evidence ID` (`EVD-2026-00001`) human-readable serial number hai, jabke `Evidence UID` ek random 32-byte cryptographic ID hai jo aagay blockchain par record bind karnay ke liye use hogi.
