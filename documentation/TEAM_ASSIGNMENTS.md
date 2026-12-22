# Investigation Team Assignment & Separation of Duties

## Assignment Rules
- Only `Active` users with matching roles (`investigator`, `examiner`, `reviewer`) can be assigned.
- Self-review is strictly blocked (`investigator_id != reviewer_id` and `examiner_id != reviewer_id`).
- Reassignment records `case_assignments` history and sends notifications without silently transferring evidence custody.

## Simple Roman Urdu Explanation
- **Investigator assign kaise hoga?** Admin Team Assignment tab ya wizard ke Step 03 se active Investigator select karta hai; Investigator ko notification aur `Accept Case` task milta hai.
- **Examiner ki responsibility kya hogi?** E01/DD disk images register karna, hashes calculate karna, aur blockchain proofs anchor karna.
- **Reviewer ka role kya hoga?** Independent verification aur review decision record karna.
- **Team assignment aur evidence custody mein kya difference hai?** Team assignment sirf user ko case par assign karta hai, jabke evidence custody physical/logical disk image ki handover zimmedari hoti hai jo alag documented workflow se hoti hai.
