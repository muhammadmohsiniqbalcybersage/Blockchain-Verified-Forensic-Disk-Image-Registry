# Centralized PDF Report Generation Engine

## Technical Architecture
`backend/services/report_service.py` generates court/enterprise-grade A4 forensic PDF reports using **ReportLab** (`reportlab-5.1.3`) and **QRCode** (`qrcode-8.3.1` + `Pillow`), storing generated files under `storage/reports/`.

### 4-Step Report Wizard (`/investigator/reports/generate`)
1. **Step 1 — Report Type & Case**: Choose `Investigation Progress Report`, `Final Investigation Report`, `Chain of Custody Summary Report`, or `Evidence Verification & Findings Report`, plus target case.
2. **Step 2 — Sections Selection**: Toggle Executive Summary, Case & Team Details, Evidence & Hashes, Blockchain Proof Summary, Chain of Custody Timeline, Integrity Verification Results, Investigation Findings, and Conclusion.
3. **Step 3 — Metadata & Sign-off**: Title, confidentiality level, optional Investigator remarks, and optional MetaMask sign-off reference.
4. **Step 4 — Review & Generate**: Confirms selections, renders the A4 PDF with cover header, watermark (`DRAFT` or `OFFICIAL`), tables, SHA-256 checksum footer, and embedded QR verification block.

### Routes
- `/investigator/reports/generate` — 4-Step Wizard
- `/investigator/reports` — My Reports directory
- `/investigator/reports/<report_ref>` — Report Preview, Version History & Metadata
- `/investigator/reports/<report_ref>/download` — Authenticated PDF file download (streams real PDF from `storage/reports/`)

---

## Simple Roman Urdu Guide (PDF Report Engine)
- **PDF Report kaise banayen?** Sidebar mein `Generate Report` (ya dashboard par green button) par click karein. 4-step wizard open hoga:
  1. Report ki type aur Case select karein.
  2. Jo sections report mein shamil karnay hain unko tick karein.
  3. Report title aur confidentiality level dein.
  4. **Generate PDF Report** dabayen — real A4 PDF file `storage/reports/` mein ban jaye gi aur preview khul jaye ga.
- **Asli Data:** Report mein database se asli case details, evidence hashes, custody timeline, aur findings shamil hotay hain.
