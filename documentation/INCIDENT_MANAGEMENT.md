# Automated Incident Management Workflow

## Controlled Lifecycle
Supports `Detected`, `Open`, `Acknowledged`, `Assigned`, `Under Investigation`, `Re-examination Requested`, `Re-examination In Progress`, `Awaiting Independent Review`, `Resolved`, `Closed`, and `Reopened` with mandatory reasons in `incident_status_history`.

## Roman Urdu Viva Explanation
- **Integrity incident kya hota hai?** Jab monitoring ya verification mein koi discrepancy pakri jaye to system aik unique `INC-YYYY-NNNNN` incident record banata hai jismein hashes, timeline aur assigned team save hoti hai.
- **Investigator incident ko kaise handle karta hai?** Investigator case-level alert dekhta hai, re-examination ki request karta hai, aur investigation notes record karta hai bina original evidence ya baseline ko badlay.
- **Examiner re-examination kaise karta hai?** Forensic Examiner dubara file bytes hash karta hai, hash difference dekhta hai, aur technical findings darj karta hai.
- **Independent Reviewer ka kya role hai?** Independent Reviewer Examiner ke alawa khud verification aur blockchain proof check karta hai aur Critical incident ko resolve/approve karta hai.
