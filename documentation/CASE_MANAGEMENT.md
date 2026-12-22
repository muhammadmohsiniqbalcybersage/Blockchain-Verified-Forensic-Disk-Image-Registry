# Case Management Module — Phase 06

## Overview
`/admin/cases` implements the centralized forensic Case Management directory with 4 clickable KPI cards, 4 horizontal tabs (`All Cases`, `Team Assignment`, `Case History`, `Archived`), concurrency-safe `CASE-YYYY-00001` IDs, a 4-step Case Creation Wizard (`/admin/cases/create`), and a 10-tab Case Details view (`/cases/<case_id>`).

## Simple Roman Urdu Explanation

### Investigation case kya hota hai?
Investigation case aik digital forensic inquiry ka official record hota hai jis mein incident ki details, assigned team (Investigator, Examiner, Reviewer), priority, deadline, aur evidence tracking jama hoti hai.

### Administrator case kaise create karega?
Admin `+ Create New Case` par click kar ke 4-step wizard complete karta hai: (1) Case Information, (2) Incident & Expected Evidence, (3) Investigation Team, aur (4) Review & Confirm. System concurrency-safe `CASE-YYYY-00001` ID generate karta hai.

### Administrator case ka progress kaise dekhega?
Case Details page par 9-stage visual Progress Tracker aur Next Required Action panel mojood hota hai jo database state se automatically dikhata hai ke case kis stage par hai aur ab kis ki zimmedari hai.
