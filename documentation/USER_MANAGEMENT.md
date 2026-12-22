# User Management Module — Phase 05

## Overview
`/admin/users` provides a single-sidebar, 5-tab enterprise directory (`All Users`, `Roles & Permissions`, `Wallets`, `Active Sessions`, `Login History`) with server-side search, filtering, sorting, pagination, clickable KPI cards, and an invitation-based `+ Add User` workflow.

## Simple Roman Urdu Explanation

### Admin user kaise create karega?
Admin `+ Add User` button par click kar ke user ka naam, email, department aur role (Investigator, Examiner ya Reviewer) select karta hai. System aik single-use invitation link banata hai.

### User invitation kaise kaam karti hai?
Invited user us link ko khol kar apna password khud set karta hai, MetaMask connect kar ke digital signature verify karta hai, aur Admin approval ke baad account Active ho jata hai. Admin kisi user ki jagah fake wallet verification nahi kar sakta.

### User permanently delete kyun nahi hota?
Digital forensics mein har case aur audit log ka record mehfooz rehna zaroori hai. Agar user delete ho jaye to purane saboot aur custody history toot jayegi — is liye system `Archive Account` use karta hai jo login band kar deta hai lekin forensic history ko zinda rakhta hai.

### Audit logs ki forensic importance kya hai?
Audit logs har user creation, edit, role change, suspension, aur forced logout ka permanent saboot rakhte hain taa-ke investigation ki credibility par koi shak na ho.
