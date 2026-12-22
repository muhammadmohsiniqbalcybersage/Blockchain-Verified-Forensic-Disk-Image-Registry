# Evidence & Case Correction Management

## Non-Destructive Versioning
- Editable fields: `case` (`title`, `description`, `department`) and `evidence` (`description`, `manufacturer`, `model`, `serial_number`).
- Protected fields (never editable): `sha256_hash`, `sha512_hash`, `evidence_id`, `tx_hash`, `blockchain_status`, `registered_at`, `filename`.
- Approving a correction increments `version_number`, creates an immutable `record_versions` JSON snapshot, flags `requires_reanchor = 1` if the evidence was already anchored on-chain, and records an audit event.

## Simple Roman Urdu Explanation
### Correction request kaise approve hoti hai?
Jab koi metadata ghalat enter ho jaye to user Correction Request submit karta hai. Admin Before/After comparison modal mein Original (amber) aur Proposed (green) values aur reason check kar ke Approve ya Reject karta hai.

### Original evidence protected kyun rehta hai?
Original disk image aur uske SHA-256/SHA-512 hashes forensic saboot hote hain. Agar unhein direct overwrite kiya jaye to court ya audit mein integrity khatam ho jati hai, is liye system hamesha naya metadata version banata hai aur purana record mehfooz rakhta hai.
