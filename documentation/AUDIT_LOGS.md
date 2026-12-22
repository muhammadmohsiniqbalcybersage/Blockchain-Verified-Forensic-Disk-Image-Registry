# Centralized Append-Only Audit Logs

## Design & Limitations
`audit_logs` records UTC timestamps, actor ID/name/role, category, action, module, record reference, previous/new values, reason, result, and masked session reference. SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`prevent_audit_logs_update`, `prevent_audit_logs_delete`) enforce append-only behavior at the database layer.

**Limitation:** Local SQLite triggers protect against normal application SQL `UPDATE`/`DELETE` operations, but do not provide absolute cryptographic immutability against privileged OS-level file modification of the `.db` file itself.

## Simple Roman Urdu Explanation
### Audit logs ka kya purpose hai?
Audit logs har important action (login, approval, case creation, correction, session revoke) ka permanent record rakhte hain taa-ke pata chal sake kis ne, kab, aur kya change kiya.
