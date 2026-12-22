# Phase 10 — Advanced Evidence Registry (`/examiner/evidence`)

## Technical Overview
The Evidence Registry implements real local E01 and DD forensic disk image selection, bounded-memory chunked import, validation, protected storage, and case/examination linking.

### Key Routes
- `/examiner/evidence` — 4 tabs (`Registered Evidence`, `Register Evidence`, `Import Queue`, `Registration History`), 8 statistics, CSV export.
- `/examiner/evidence/register` — 4-step Registration Wizard (`Link Case`, `Select Files`, `Metadata`, `Review & Register`).
- `/examiner/evidence/<evidence_id>` — 11-tab Evidence Details view.
- `/api/examiner/evidence/import/*` — `start`, `chunk`, `status`, `cancel`, `retry`, `finalize`.

---

## Simple Roman Urdu Guide
- **Forensic disk image kya hoti hai?** Ye kisi hard drive, SSD, ya USB ki exact bit-by-bit digital copy hoti hai taake investigation ke waqt asli device ko nuqsan na pohanchay.
- **Examiner file kaise select karega?** `Register Evidence` wizard ke Step 02 mein Examiner real browser file picker ya drag-and-drop se apnay computer ya external drive se `.E01` ya `.DD` file select karta hai.
- **Evidence case ke saath kaise link hota hai?** Step 01 mein Examiner sirf apna assigned active case aur uski **Accepted** Examination Request select karta hai; uske baghair registration block hoti hai.
- **Registration ke baad next step kya hoga?** Registration ke baad Hashing (Phase 11) aur phir Blockchain Proof Anchoring (Phases 12–13) perform hoti hai.
