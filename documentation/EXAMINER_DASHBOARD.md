# Phase 08 — Forensic Examiner Dashboard (`Forensic Laboratory`)

## Technical Overview
The Forensic Examiner workspace (`/examiner/dashboard`) is the core technical laboratory of the **Blockchain-Verified Forensic Disk Image Registry**, themed with Cyan (`#06B6D4` / `#22D3EE`) inside the shared single-sidebar workspace architecture.

### Key Components
1. **Single Collapsible Sidebar (`navigation_service.py`)**:
   - `WORKSPACE`: Dashboard, Examination Requests, Assigned Cases
   - `FORENSIC TOOLS`: Evidence Registry, Hash Engine, Processing Queue, Blockchain Registry, Integrity Verification, Integrity Alerts
   - `CUSTODY`: Chain of Custody, Evidence Handover
   - `REPORTING`: Technical Findings, Generate Report, My Reports, Lab Activity
   - `BOTTOM`: My Profile, Sign Out
2. **4 Primary Laboratory Stat Cards**: `New Requests`, `Registered Evidence`, `Pending Anchors`, `Integrity Alerts` (computed from live SQLite tables for the authenticated Examiner).
3. **Dynamic Case & Evidence Selector**: Switches the active case (`CASE-...`) and evidence item (`EVD-...`) per tab, dynamically updating the 5-stage **Evidence Workflow Tracker**, SHA-256 / SHA-512 hash copy cards, Blockchain status, Processing Queue card, and Chain of Custody card.
4. **Expandable Laboratory Overview & Health**: Shows secondary metrics and real disk/RPC/ReportLab availability without overcrowding the initial viewport.

---

## Simple Roman Urdu Guide
- **Forensic Examiner ka main kaam kya hai?** Examiner ka main kaam digital evidence (E01/DD forensic disk images) ko laboratory mein receive karna, unke SHA-256 aur SHA-512 cryptographic hashes calculate karna, blockchain proof anchor karna, integrity verify karna, aur technical findings likh kar Investigator ko wapas handover karna hai.
- **Investigator aur Examiner mein kya difference hai?** Investigator case ki investigation manage karta hai, examination request bhejta hai, investigation notes likhta hai, aur final case review ke liye submit karta hai. Examiner technical specialist hota hai jo disk images par hashing, blockchain anchoring, integrity verification, aur technical examination perform karta hai.
