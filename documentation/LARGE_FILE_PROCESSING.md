# Large File Streaming & Processing Queue

## Technical Overview
- Reads forensic images incrementally in `4 MiB` chunks (never loads entire images into RAM).
- Updates `hash_jobs` (`processed_bytes`, `total_bytes`, `speed_mbps`, `eta_seconds`, `status`) so refreshing the browser never loses job state.
- Supports `Cancel Processing`, `Retry Failed Job`, and startup reconciliation of interrupted jobs (`Interrupted`).
