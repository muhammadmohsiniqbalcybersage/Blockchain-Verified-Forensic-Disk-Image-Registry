# Phase 11 — Advanced Forensic Hash Engine (`/examiner/hash-engine`)

## Technical Overview
`backend/services/hash_engine_service.py` implements genuine Python `hashlib` streaming (`sha256()`, `sha512()`, and single-pass `BOTH`) over locally registered DD and E01 forensic images using read-only binary access (`open(..., "rb")`), configurable `4 MiB` chunks, before-and-after `stat()` stability checks, and background worker threads (`threading.Thread`).

### Baseline Protection & Blockchain Commitment
- First authorized Examiner calculation creates an immutable `evidence_baselines` record (`BSL-2026-xxxxx`) and deterministic v1 commitment digest (`FR_COMMITMENT_V1|evidence_uid|scope|size|sha256|sha512`).
- Subsequent calculations create separate verification `hash_records` without overwriting the baseline.
