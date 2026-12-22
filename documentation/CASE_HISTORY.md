# Append-Only Case History & Timeline

## Design
`case_history` records every meaningful lifecycle event (`Case Created`, `Team Assigned`, `Case Accepted`, `Priority Changed`, `Deadline Updated`, `Case Edited`, `Case Closed`, `Case Reopened`, `Case Archived`, `Case Restored`) protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers.

## Simple Roman Urdu Explanation
### Case history ka kya faida hai?
Case history aik permanent timeline hai jo dikhati hai ke case mein kab, kis ne, aur kis reason se koi tabdeeli ki — isay koi bhi edit ya delete nahi kar sakta.
