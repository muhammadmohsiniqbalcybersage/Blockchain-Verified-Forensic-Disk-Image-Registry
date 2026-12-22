# Three-Way Integrity Verification Reports

## A4 PDF Reporting (`Three-Way Integrity Verification Report`)
`POST /api/integrity/report` reuses `generate_pdf_report` to produce an A4 PDF containing the Verification ID, Case/Evidence IDs, Original & Recalculated SHA-256/SHA-512, On-Chain Commitment, Network/Block details, and a QR verification reference. Non-verified outcomes receive a `DRAFT` watermark and non-certified notice.

## Roman Urdu Viva Explanation
Verification complete honay par ReportLab se aik A4 PDF report banti hai jis mein asli hashes, recalculated hashes, blockchain transaction aur QR verification code hota hai. Agar verification incomplete ya mismatch ho to us par success certificate jari nahi hota.
