# Verification Algorithms & Streaming Hashing

## Dual-Algorithm Single-Pass Streaming
`_compute_stream_hashes` opens registered E01/DD files in binary read-only mode (`rb`), reads `4 MB` chunks, and updates both `hashlib.sha256()` and `hashlib.sha512()` in a single pass. Before-and-after `(st_size, st_mtime_ns)` checks detect mid-run file changes.

## Roman Urdu Viva Explanation
- **Aik byte change honay se hash kyun change hota hai?** Cryptographic hash functions mein "avalanche effect" hota hai—agar disk image ka sirf aik bit ya aik byte bhi badal jaye to poora SHA-256 aur SHA-512 digest bilkul badal jata hai.
- **Hash match ka kya matlab hai?** Iska matlab hai ke file ke bytes bilkul wahi hain jo baseline registration ke waqt thay.
- **Hash mismatch ka kya matlab hai?** Iska matlab hai ke file ke bytes original baseline se mukhtalif hain (lekin ye khud-ba-khud kisi shakhs par tampering ka ilzaam nahi lagata, balkay incident create karta hai).
