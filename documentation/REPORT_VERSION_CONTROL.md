# Report Version Control & Integrity

## Technical Architecture
Every generated PDF report is tracked across two normalized tables:
- `investigation_reports`: Logical report record (`report_ref`, `case_id`, `report_type`, `title`, `latest_version`, `status`, `created_by`).
- `report_versions`: Immutable per-version snapshot (`version_label` e.g. `1.0`, `2.0`, `file_path`, `pdf_sha256`, `verification_ref`, `qr_payload_url`, `is_draft`, `generated_by`, `created_at`).

### Integrity Guarantees
- On generation, the exact bytes of the PDF file are hashed using Python `hashlib.sha256()`.
- Regenerating or updating a report increments the version (`1.0` -> `2.0`) while preserving all prior PDF files and SHA-256 digests in `report_versions`.
- Download endpoints verify that the file exists on disk and recompute/compare its SHA-256 digest against the stored `pdf_sha256`.

---

## Simple Roman Urdu Guide (Report Version Control)
- **Versioning kaise kaam karti hai?** Jab aap pehli baar report banatay hain to uska version `v1.0` hota hai. Agar aap baad mein usi report ka naya version generate karein to `v2.0` banta hai aur purana `v1.0` bhi history mein mehfooz rehta hai.
- **PDF Integrity:** Har PDF version ka `SHA-256` hash calculate kar ke database mein save hota hai. Agar file ke andar ek byte bhi badal jaye to integrity check foran mismatch dikha deta hai.
