# Examiner Technical Reports (`/examiner/reports/generate`)

## Technical Overview
Examiners reuse the centralized ReportLab A4 PDF engine (`backend/services/report_service.py` and `backend/routes/reports.py`) without duplicating PDF generation code.

### Examiner Report Types Added
- Forensic Examination Report
- Evidence Registration Certificate
- SHA-256 and SHA-512 Hash Certificate
- Blockchain Anchoring Certificate
- Integrity Verification Report
- Integrity Mismatch Incident Report
- Re-examination Report
- Examination Progress Report
- Technical Findings Report

Every generated PDF includes a unique `RPT-...` identifier, SHA-256 file digest, and embedded QR verification link (`/verify/report/<verification_ref>`).

---

## Simple Roman Urdu Guide
- **Technical report kaise generate hoti hai?** Sidebar ya Dashboard par `Generate Report` par click karein, 4-step wizard mein Case, Report Type aur sections select karein, aur `Generate & Save PDF` dabayen. Real A4 PDF QR code aur SHA-256 hash ke saath tayyar ho jati hai.
