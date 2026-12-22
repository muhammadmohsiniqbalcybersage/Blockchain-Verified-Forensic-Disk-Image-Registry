# Review Findings Management (`FND-YYYY-00001`)

## Technical Overview
`review_findings` stores quality, documentary, custody, and technical discrepancies identified by the Reviewer (`Critical`, `High`, `Medium`, `Low`, `Observation`). Only the assigned Reviewer can resolve findings; unresolved `Critical` or `High` findings automatically block review approval on the backend.

---

## Simple Roman Urdu Guide
- **Review finding kya hoti hai?** Agar Reviewer ko report, documentation, custody, ya hashes mein koi kami ya masla nazar aaye to wo ek formal Finding (`FND-2026-...`) record karta hai jis mein required corrective action aur responsible role likha hota hai.
