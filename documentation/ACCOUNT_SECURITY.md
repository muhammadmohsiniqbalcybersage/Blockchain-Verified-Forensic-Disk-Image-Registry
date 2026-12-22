# Account Security, Suspension & Archiving

## Controls
- **Password Reset:** Single-use SHA-256 hashed reset tokens (`/reset-password/<token>`), revoking all previous sessions upon completion.
- **Account Suspension:** Requires category + written reason, blocks login immediately, revokes all active sessions, and blocks self-suspension or suspending the last active Administrator.
- **Reactivation & Archiving:** Requires documented reason; preserves full forensic and audit history.

## Simple Roman Urdu Explanation
### Account suspend karne se kya hota hai?
Account suspend karne se user ka login foran band ho jata hai aur uske tamam active sessions revoke ho jate hain, lekin uski purani forensic history aur audit logs bilkul mehfooz rehte hain.
