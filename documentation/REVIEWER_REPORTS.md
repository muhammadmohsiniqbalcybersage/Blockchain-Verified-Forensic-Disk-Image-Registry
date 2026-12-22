# Reviewer Report Generation (`/reviewer/reports/generate`)

## Technical Overview
Reviewers reuse the centralized ReportLab A4 PDF engine (`backend/services/report_service.py` and `backend/routes/reports.py`) to generate Independent Review Reports, Verification Reports, Custody Review Reports, Correction/Re-examination Reports, and Final Review Decision Reports with SHA-256 checksums and QR verification (`/verify/report/<verification_ref>`).

---

## Simple Roman Urdu Guide
- **Review report kaise generate hoti hai?** Sidebar ya Dashboard par `Generate Report` par click karein, 4-step wizard mein Case aur Review Report type select karein, aur PDF generate karein — har PDF ke saath QR verification code aur SHA-256 hash automatically banta hai.
