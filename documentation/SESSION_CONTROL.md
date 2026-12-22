# Active Session Control & Login History

## Multi-Tab Session Architecture
- Each browser tab holds an independent `tab_sessions` token in SQLite with `browser_info`, `device_type`, `created_at`, `last_activity_at`, and `expires_at`.
- Administrators can selectively revoke a single tab session or all sessions for a specific user without affecting any other user's tabs.
- **Login History** records `Successful Login`, `Failed Login`, `Pending Approval Attempt`, `Suspended Account Attempt`, `Manual Logout`, and `Administrator Forced Logout` with CSV export.

## Simple Roman Urdu Explanation
### Active session kya hota hai?
Jab aap browser ke kisi tab mein login karte hain to server us tab ke liye aik alag session banata hai — isay Active Session kehte hain.

### Force Logout kaise kaam karta hai?
Admin Active Sessions tab mein kisi bhi session par `Revoke` click karta hai to sirf wahi session server par cancel hota hai; user ka doosra tab ya baqi users bilkul mutasir nahi hote.
