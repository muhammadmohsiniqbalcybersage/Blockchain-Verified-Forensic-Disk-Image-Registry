# E01 and DD Forensic Image Processing

## Technical Overview
- **DD Raw Images (`RAW_FILE_BYTES`)**: Validated as non-empty readable raw byte streams without requiring a partition table (supports encrypted/unallocated/partial images).
- **E01 Containers (`E01_CONTAINER_BYTES`)**: Validated via the official 8-byte EVF/EWF signature (`EVF\x09\x0d\x0a\xff\x00`), segment sequence validation (`.E01`, `.E02`, ... ordered manifest), and EWF section descriptor parsing.
- **Host Tooling Note**: On Windows Python 3.14, `pyewf` and `ewfinfo` are not installed; therefore `RECONSTRUCTED_MEDIA_BYTES` requires installing `libewf` / `ewf-tools` (`ewfinfo`) in future phases, while container validation and DD processing are 100% operational.

---

## Simple Roman Urdu Guide
- **E01 aur DD mein kya difference hai?** `DD` ek seedhi raw byte-for-byte copy hoti hai (bina compression/header ke), jabke `E01` (Expert Witness Format) ek forensic container hota hai jis mein header signature, metadata, aur segments (`.E01`, `.E02`...) ho saktay hain.
- **E01 segments kya hote hain?** Jab bari disk image ko chhotay hisson mein split kiya jaye to unhein segments kehtay hain (`Laptop.E01`, `Laptop.E02`...). Agar koi segment missing ho to system registration reject kar deta hai.
- **Container hash aur media hash mein kya farq hai?** Container hash poori `.E01` file bytes ka hash hota hai (`E01_CONTAINER_BYTES`), jabke media hash EWF parser ke zariye andar se nikali gayi logical disk bytes ka hash hota hai (`RECONSTRUCTED_MEDIA_BYTES`).
