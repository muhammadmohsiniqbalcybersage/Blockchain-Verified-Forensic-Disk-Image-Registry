# Automated Evidence Protection Hold

## Application-Level Hold (`evidence_protection_holds`)
When a `Critical` or `High` incident is registered, an active `HLD-*` protection hold is applied, recorded in `custody_events` (`Evidence Protection Hold Applied`), and blocks ordinary case closure in `check_case_closure_prerequisites` until the incident is resolved by an Administrator or Independent Reviewer.

## Roman Urdu Viva Explanation
- **Evidence protection hold kya hota hai?** Jab koi Critical ya High incident aaye to system affected evidence par protection hold laga deta hai taake case close na ho sakay aur original baseline aur blockchain proof mehfooz rahein.
- **Original blockchain proof unchanged kyun rehta hai?** Blockchain append-only aur immutable hota hai—agar local file mein 1 byte change ho bhi jaye tab bhi smart contract par darj original commitment hamesha wahi rehta hai.
