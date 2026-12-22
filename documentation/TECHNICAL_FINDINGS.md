# Structured Technical Findings (7 Sections & Revision Control)

## Technical Overview
`technical_findings` and `technical_findings_revisions` store the Examiner's 7-section laboratory report:
1. Examination Objective
2. Evidence Identification
3. Examination Environment
4. Technical Methodology
5. Technical Results
6. Limitations and Discrepancies
7. Technical Conclusion and Recommendations

### Immutability Rule
Published technical findings cannot be silently overwritten. Any update to a `Published` record requires an explicit `amendment_reason` and creates a new version (`v1` → `v2`) while preserving all prior snapshots in `technical_findings_revisions`.

---

## Simple Roman Urdu Guide
- **Technical Findings module kya hai?** Examiner apni technical examination ke nateejay 7 structured sections mein likhta hai. Draft save kar saktay hain, aur jab mukammal ho jayen to Publish kar saktay hain. Publish honay ke baad bina wajah aur bina amendment reason ke purana record overwrite nahi ho sakta.
