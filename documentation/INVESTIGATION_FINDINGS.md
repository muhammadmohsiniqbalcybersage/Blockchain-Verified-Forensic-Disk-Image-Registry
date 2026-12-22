# Structured Investigation Findings & Revision History

## Technical Architecture
`backend/services/findings_service.py` manages the 5-section structured Investigation Findings workflow for each case:

1. **Executive Summary** (`executive_summary`)
2. **Evidence & Examination Summary** (`evidence_summary`)
3. **Key Findings & Artifacts** (`key_findings`)
4. **Limitations & Assumptions** (`limitations`)
5. **Conclusion & Recommendations** (`conclusion`)

### Tables
- `investigation_findings`: Stores current draft/completed sections, completion count (`sections_completed` / 5), `status` (`draft`, `completed`, `submitted`, `returned`), and timestamps.
- `findings_revisions`: Immutable revision snapshots recorded whenever findings are saved or finalized (`revision_number`, `snapshot_json`, `saved_by`, `created_at`).

### Routes
- `/investigator/findings` — Editor with section completion progress, autosave/draft save, finalize action, and revision history viewer.

---

## Simple Roman Urdu Guide (Investigation Findings)
- **Findings Workspace:** Investigator apni tehqeeqat (investigation) ko 5 clear sections mein likhta hai: Executive Summary, Evidence Summary, Key Findings, Limitations, aur Conclusion.
- **Draft & Finalize:** Aap kisi bhi waqt **Save Draft** kar saktay hain. Jab paanchon sections mukammal ho jayen to **Mark Findings Complete** kar dein taake Case Readiness aur Report Generation mein shamil ho saken.
- **Revision History:** Har save par ek revision snapshot mehfooz hota hai taake baad mein changes ka record dekha ja sakay.
