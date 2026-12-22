# E01 and DD Hashing Scope

## Technical Overview
- **DD Images (`RAW_FILE_BYTES`)**: SHA-256 and SHA-512 of raw disk image bytes.
- **E01 Containers (`E01_CONTAINER_BYTES`)**: SHA-256 and SHA-512 of ordered `.E01/.E02/...` container segment bytes.
- Incompatible scopes (e.g., `E01_CONTAINER_BYTES` vs `RECONSTRUCTED_MEDIA_BYTES`) are explicitly blocked with `INCOMPATIBLE SCOPE`.
