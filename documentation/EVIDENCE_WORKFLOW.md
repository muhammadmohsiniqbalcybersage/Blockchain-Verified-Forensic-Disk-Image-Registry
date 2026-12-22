# Evidence Workflow, Processing Queue, Blockchain & Integrity Verification

## Technical Overview
The **Evidence Workflow Tracker** on `/examiner/dashboard` computes 5 stages strictly from persisted database records:
1. **Registered** (`evidence_items` row)
2. **Hashed** (SHA-256 & SHA-512 present)
3. **Anchor Proof** (`blockchain_status` confirmed/submitted)
4. **Verify** (`integrity_status` verified/mismatch)
5. **Handover** (`custody_transfers` accepted)

### Dedicated Tool Workspaces
- `/examiner/evidence` — Evidence Registry foundation (Phase 10 local E01/DD ingestion)
- `/examiner/hash-engine` — Hash Engine workspace (Phase 11 streaming `hashlib` worker)
- `/examiner/processing-queue` — Persistent `processing_jobs` queue with Cancel support
- `/examiner/blockchain` — Read-only `poll_blockchain_status()` monitor (Phase 12/13 Solidity anchoring)
- `/examiner/verification` — Three-way comparison interface (Phase 14)
- `/examiner/integrity-alerts` — `integrity_incidents` directory with documented technical explanations
- `/examiner/custody` & `/examiner/handover` — Shared Chain of Custody module

---

## Simple Roman Urdu Guide
- **Evidence Registry ka kya purpose hai?** Yahan E01 aur DD forensic disk images ki metadata (filename, device, size, format) aur cryptographic baseline mehfooz hoti hai, jabke asli disk image file hamesha local rehti hai.
- **Hash Engine kya karta hai?** Ye disk image ka SHA-256 aur SHA-512 digital fingerprint nikalta hai taake agar ek bit bhi change ho to foran pata chal jaye.
- **Processing Queue ki kya importance hai?** Bari disk images (GBs/TBs) ko hash karnay mein waqt lagta hai; Processing Queue har job ki progress, status aur error safely track karta hai.
- **Blockchain proof kya hota hai?** Evidence ke hash ka cryptographic commitment Ethereum testnet par register hota hai taake koi bhi record ki authenticity independently verify kar sakay.
- **Integrity Verification kaise kaam karegi?** Original registered hashes, dobara calculate kiye gaye local hashes, aur blockchain proof ko teenon taraf se match kiya jata hai.
- **Chain of Custody kyun zaroori hai?** Ye sabit karta hai ke har waqt evidence kis ke paas tha aur handover kab aur kis condition mein hua — taake evidence par koi shak na rahay.
