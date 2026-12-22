# Continuous Evidence Monitoring

## Single-Scheduler Architecture
`start_background_scheduler_once(app)` runs lightweight metadata checks on a configurable schedule without duplicating across Flask reloader processes (`WERKZEUG_RUN_MAIN`) and without needlessly re-hashing multi-gigabyte images.

## Roman Urdu Viva Explanation
- **Automatic monitoring kaise kaam karti hai?** Background scheduler har muqarrar waqt par protected evidence ki availability aur metadata check karta hai; agar koi tabdeeli nazar aaye tabhi full SHA-256/SHA-512 verification chalai jati hai.
- **File metadata aur cryptographic verification mein kya farq hai?** Metadata check sirf file ka size aur timestamp dekhta hai (ye preliminary signal hai), jabke cryptographic verification poore file bytes ka SHA-256 aur SHA-512 nikal kar asli sabot deta hai.
