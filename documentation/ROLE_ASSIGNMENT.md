# Advanced Role Assignment & Separation of Duties

## Workflow
- `backend/services/role_assignment_service.py` compares permissions between the current and proposed roles (`gained` vs `lost` via `/api/admin/roles/compare`).
- Blocks self-role-change, blocks demoting the last active Administrator, and blocks role changes when the user holds active case assignments (requiring reassignment first).
- Revokes active sessions on role change so new permissions take effect on a fresh login.

## Simple Roman Urdu Explanation
### User ka role kaise change hota hai?
Admin user profile mein ja kar naya role select karta hai, gained/removed permissions compare karta hai, aur documented reason likh kar confirm karta hai. Purane active sessions automatically revoke ho jate hain.
