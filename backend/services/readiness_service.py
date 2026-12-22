"""Dynamic Case Readiness Engine calculated strictly from persisted workflow & evidence records."""

import json
from typing import Dict, Any, List
from backend.models.database import get_db


def compute_case_readiness(case_row) -> Dict[str, Any]:
    """Evaluate all 8 investigation readiness requirements from real database records."""
    db = get_db()
    cid = case_row["id"]

    accepted = bool(case_row["accepted_at"]) or case_row["status"] not in (
        "Created", "Unassigned", "Team Assigned", "Awaiting Acceptance", "Draft"
    )

    exams = db.execute("SELECT status FROM examination_requests WHERE case_db_id = ?", (cid,)).fetchall()
    exam_completed = len(exams) > 0 and all(e["status"] == "Completed" for e in exams)
    exam_in_progress = len(exams) > 0 and not exam_completed

    ev_items = db.execute("SELECT * FROM evidence_items WHERE case_db_id = ?", (cid,)).fetchall()
    ev_registered = len(ev_items) > 0
    hashes_done = ev_registered and all(bool(e["sha256_hash"]) and bool(e["sha512_hash"]) for e in ev_items)
    proofs_confirmed = ev_registered and all(e["blockchain_status"] == "Anchored" for e in ev_items)
    integrity_passed = ev_registered and all(e["integrity_status"] == "Verified" for e in ev_items)
    integrity_mismatch = any(e["integrity_status"] == "Mismatch" for e in ev_items)

    pending_transfers = db.execute(
        "SELECT COUNT(*) AS cnt FROM custody_transfers WHERE case_db_id = ? AND status = 'Pending'",
        (cid,),
    ).fetchone()["cnt"]
    held_by_inv = ev_registered and any(e["current_custodian_id"] == case_row["investigator_id"] for e in ev_items)
    custody_accepted = held_by_inv and pending_transfers == 0

    findings = db.execute("SELECT * FROM investigation_findings WHERE case_db_id = ?", (cid,)).fetchone()
    completed_secs = json.loads(findings["completed_sections_json"]) if findings else []
    findings_done = len(completed_secs) == 5

    requirements: List[Dict[str, Any]] = [
        {
            "num": 1,
            "title": "Investigation Accepted",
            "status": "Completed" if accepted else "Pending",
            "responsible": "Investigator",
            "missing": "" if accepted else "Accept the assigned case to begin investigation.",
            "action_label": "Accept Case",
            "action_type": "accept_case",
        },
        {
            "num": 2,
            "title": "Required Examination Completed",
            "status": "Completed" if exam_completed else ("In Progress" if exam_in_progress else "Pending"),
            "responsible": "Forensic Examiner",
            "missing": "" if exam_completed else ("Examination in progress" if exam_in_progress else "Request forensic examination."),
            "action_label": "View Examination" if exam_in_progress else "Request Examination",
            "action_type": "view_exam" if exam_in_progress else "request_exam",
        },
        {
            "num": 3,
            "title": "Required Evidence Registered",
            "status": "Completed" if ev_registered else "Pending",
            "responsible": "Forensic Examiner",
            "missing": "" if ev_registered else "No E01/DD forensic image registered yet.",
            "action_label": "View Evidence",
            "action_type": "view_evidence",
        },
        {
            "num": 4,
            "title": "Required Hashes Generated",
            "status": "Completed" if hashes_done else "Pending",
            "responsible": "Forensic Examiner",
            "missing": "" if hashes_done else "SHA-256 and SHA-512 hashes pending.",
            "action_label": "View Integrity",
            "action_type": "view_integrity",
        },
        {
            "num": 5,
            "title": "Required Blockchain Proofs Confirmed",
            "status": "Completed" if proofs_confirmed else "Pending",
            "responsible": "Forensic Examiner",
            "missing": "" if proofs_confirmed else "On-chain verification commitment pending.",
            "action_label": "View Integrity",
            "action_type": "view_integrity",
        },
        {
            "num": 6,
            "title": "Required Integrity Checks Passed",
            "status": "Blocked" if integrity_mismatch else ("Completed" if integrity_passed else "Pending"),
            "responsible": "Forensic Examiner",
            "missing": "Hash mismatch detected — re-examination required." if integrity_mismatch else ("" if integrity_passed else "Integrity verification pending."),
            "action_label": "View Integrity",
            "action_type": "view_integrity",
        },
        {
            "num": 7,
            "title": "Required Evidence Custody Accepted",
            "status": "Completed" if custody_accepted else ("In Progress" if pending_transfers > 0 else "Pending"),
            "responsible": "Investigator",
            "missing": "" if custody_accepted else ("Incoming custody transfer awaiting acceptance." if pending_transfers > 0 else "Evidence custody not yet transferred to Investigator."),
            "action_label": "Review Transfer",
            "action_type": "review_custody",
        },
        {
            "num": 8,
            "title": "Investigation Findings Completed",
            "status": "Completed" if findings_done else ("In Progress" if len(completed_secs) > 0 else "Pending"),
            "responsible": "Investigator",
            "missing": "" if findings_done else f"{5 - len(completed_secs)} findings section(s) remaining.",
            "action_label": "Complete Findings",
            "action_type": "complete_findings",
        },
    ]

    completed_count = sum(1 for r in requirements if r["status"] == "Completed")
    total_count = len(requirements)
    pct = int(round((completed_count / total_count) * 100)) if total_count else 0
    remaining = [r for r in requirements if r["status"] != "Completed"]

    return {
        "percentage": pct,
        "completed_count": completed_count,
        "total_count": total_count,
        "requirements": requirements,
        "remaining": remaining,
        "is_ready_for_review": completed_count == total_count and not integrity_mismatch,
    }
