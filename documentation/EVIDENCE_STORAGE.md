# Protected Local Evidence Storage

## Technical Overview
- Staging chunks are written to `storage/staging/<job_ref>/seg_<idx>.part`.
- On final validation, segments are moved into `storage/evidence/<case_id>/<evidence_id>/seg_<idx>_<random>.dat` using internally generated filenames (never trusting raw user filenames as paths).
- Original source files are never modified, renamed, or uploaded to Ethereum or external servers.
- Binary disk images are never stored inside SQLite.

---

## Simple Roman Urdu Guide
- **Original file safe kaise rehti hai?** File ko read-only tareeqay se chunks mein copy kar ke protected local `storage/evidence/` folder mein rakha jata hai; source file ko kabhi edit ya delete nahi kiya jata, aur image kabhi internet ya blockchain par upload nahi hoti.
