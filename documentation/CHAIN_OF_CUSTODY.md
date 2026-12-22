# Centralized Chain of Custody & Digital Handover

## Technical Architecture
The Chain of Custody module (`backend/services/custody_service.py`) provides a shared, role-aware custody ledger backed by SQLite tables:
- `custody_transfers`: Stores transfer requests, purpose, location, method, evidence condition, packaging/seal reference, status (`pending_acceptance`, `accepted`, `rejected`, `clarification_requested`, `returned`), and timestamps.
- `custody_events`: Protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`trg_custody_events_no_update`, `trg_custody_events_no_delete`) to enforce append-only immutability.
- `custody_acknowledgements`: Stores off-chain EIP-4361 / personal_sign MetaMask signature proofs (`challenge_reference`, `nonce`, `expected_message`, `signature`, `wallet_address`, `verified_at`) linked to custody acceptance/rejection.

### Routes & APIs
- `/investigator/custody` — Full Chain of Custody workspace with Overview, Incoming Transfers, Outgoing Transfers, Received Evidence, Custody Timeline, and Transfer History tabs.
- `/investigator/custody-inbox` — Direct shortcut to Incoming Transfers.
- `/api/custody/transfer` (`POST`) — Initiate transfer request (current custodian only).
- `/api/custody/<transfer_ref>/decide` (`POST`) — Accept, reject, or request clarification with mandatory remarks and rejection reason.
- `/api/custody/<transfer_ref>/ack/challenge` (`POST`) & `/api/custody/<transfer_ref>/ack/verify` (`POST`) — MetaMask wallet signature challenge & eth-account verification for handover acknowledgement.

---

## Simple Roman Urdu Guide (Chain of Custody)
- **Chain of Custody kya hai?** Jab forensic disk image (E01/DD) ek person (jaise Forensic Examiner) se doosray person (jaise Investigator) ko hand over hota hai, to har qadam ka pakka record rakha jata hai.
- **Accept / Reject Transfer:** Jab Examiner aapko evidence transfer bhejta hai, to wo **Custody Inbox** mein aata hai. Aap evidence details, hashes aur blockchain status dekh kar **Accept** ya **Reject** kar saktay hain (reason likhna zaroori hai).
- **MetaMask Handover Signature:** Agar aap chahen to MetaMask wallet se off-chain digital signature kar ke handover ko cryptographically confirm bhi kar saktay hain (is mein koi gas fee nahi lagti).
- **Immutability:** Custody timeline ke records append-only hain — unko edit ya delete nahi kiya ja sakta.
