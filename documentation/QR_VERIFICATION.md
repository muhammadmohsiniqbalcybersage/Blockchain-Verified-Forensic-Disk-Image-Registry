# QR Code Report Verification (`/verify/report/<verification_ref>`)

## Technical Architecture
`backend/services/report_verification_service.py` powers public/authorized verification of generated forensic PDF reports.

### How It Works
1. During PDF generation, a unique `verification_ref` (e.g. `RPTV-...`) is created and encoded into a QR code pointing to `/verify/report/<verification_ref>`.
2. The QR code is embedded directly onto the PDF report via ReportLab.
3. Scanning the QR code or visiting `/verify/report/<verification_ref>` looks up the `report_versions` row, checks the PDF file on disk, recomputes its live SHA-256 hash, and compares it against the stored `pdf_sha256`.
4. Returns a clear verification status (`VERIFIED` if file exists and SHA-256 matches, `MISMATCH` if altered, `FILE_MISSING` if absent, or `NOT_FOUND` if invalid reference).

### Privacy & Security
- Sensitive raw disk images are never exposed.
- Verification confirms authenticity of the generated PDF document and its metadata without leaking private credentials.

---

## Simple Roman Urdu Guide (QR Code Verification)
- **QR Code kis kaam aata hai?** Har generated PDF report ke upar ek QR code print hota hai.
- **Verify kaise karein?** QR code scan karnay ya verification link (`/verify/report/...`) kholnay par system check karta hai ke ye report waqai Forensic Registry ne banayi hai aur uski PDF file ka SHA-256 hash bilkul intact hai ya nahi.
