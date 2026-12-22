"""Centralized Case Progress Tracker, Next Required Action Engine, and State Transitions."""

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List
from backend.models.database import get_db


PRIORITY_LEVELS = ("Critical", "High", "Medium", "Low")

CASE_CATEGORIES = (
    "Unauthorized Data Access",
    "Data Theft",
    "Financial Fraud",
    "Digital Document Forgery",
    "Deleted Data Investigation",
    "Insider Threat Investigation",
    "Corporate Data Leakage",
    "Unauthorized USB Activity",
    "Suspicious Computer Activity",
    "Digital Evidence Recovery",
    "Mobile Device Investigation",
    "Other",
)

DEVICE_TYPES = (
    "Desktop Computer",
    "Laptop",
    "Hard Disk Drive",
    "Solid State Drive",
    "USB Flash Drive",
    "Memory Card",
    "External Storage",
    "Server",
    "Other",
)

EXPECTED_EVIDENCE_FORMATS = (
    "E01 Forensic Image",
    "DD Raw Disk Image",
    "Other",
    "Not Yet Acquired",
)

ACQUISITION_STATUSES = (
    "Not Yet Acquired",
    "Acquisition Pending",
    "Acquired",
    "Awaiting Forensic Examination",
)

CONFIDENTIALITY_LEVELS = ("Restricted", "Confidential", "Internal", "Top Secret")


def format_karachi_time(utc_iso: str) -> str:
    """Convert UTC ISO timestamp to Asia/Karachi (PKT, UTC+5) display string."""
    if not utc_iso:
        return "—"
    try:
        dt = datetime.fromisoformat(utc_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        pkt = dt.astimezone(timezone(timedelta(hours=5)))
        return pkt.strftime("%Y-%m-%d %H:%M PKT")
    except Exception:
        return utc_iso


def _resolve_active_exam_request(exams: List[Any]):
    """Pick the most relevant active examination request when multiple exist."""
    if not exams:
        return None
    priority_order = {
        "In Progress": 1,
        "Accepted": 2,
        "Clarification Requested": 3,
        "Pending": 4,
        "Returned": 5,
        "Completed": 6,
    }
    return sorted(exams, key=lambda r: (priority_order.get(r["status"], 99), -(r["id"] or 0)))[0]


def compute_next_action(case_row) -> Dict[str, Any]:
    """Derive the current stage, responsible person/role, and next required action from DB state."""
    db = get_db()
    status = case_row["status"]
    cid = case_row["id"]

    def _user_name(uid):
        if not uid:
            return None
        r = db.execute("SELECT full_name FROM users WHERE id = ?", (uid,)).fetchone()
        return r["full_name"] if r else None

    inv_name = _user_name(case_row["investigator_id"])
    exa_name = _user_name(case_row["examiner_id"])
    rev_name = _user_name(case_row["reviewer_id"])

    if status in ("Created", "Unassigned", "Draft") or not case_row["investigator_id"]:
        return {
            "stage": "Unassigned" if not case_row["investigator_id"] else status,
            "responsible_name": "Administrator",
            "responsible_role": "Administrator",
            "next_action": "Assign Team",
            "action_role": "admin",
            "action_type": "assign_team",
        }
    if status in ("Team Assigned", "Awaiting Acceptance"):
        return {
            "stage": "Awaiting Acceptance",
            "responsible_name": inv_name or "Unassigned",
            "responsible_role": "Investigator",
            "next_action": "Accept Case",
            "action_role": "investigator",
            "action_type": "accept_case",
        }
    if status in ("Closed", "Archived"):
        return {
            "stage": status,
            "responsible_name": "—",
            "responsible_role": "—",
            "next_action": "View History",
            "action_role": "any",
            "action_type": "view_history",
        }
    if status == "Awaiting Final Approval":
        return {
            "stage": "Awaiting Final Approval",
            "responsible_name": "Administrator",
            "responsible_role": "Administrator",
            "next_action": "Review & Close Case",
            "action_role": "admin",
            "action_type": "close_case",
        }
    if status in ("Submitted for Review", "Under Review"):
        return {
            "stage": status,
            "responsible_name": rev_name or "Reviewer",
            "responsible_role": "Reviewer",
            "next_action": "Perform Independent Review",
            "action_role": "reviewer",
            "action_type": "verify_integrity",
        }
    if status == "Re-examination Required":
        return {
            "stage": "Re-examination Required",
            "responsible_name": exa_name or "Examiner",
            "responsible_role": "Forensic Examiner",
            "next_action": "Re-examine & Verify Evidence",
            "action_role": "examiner",
            "action_type": "recheck_image",
        }

    # Inspect live examination requests, evidence, proofs, verifications, and custody
    exams = db.execute(
        "SELECT * FROM examination_requests WHERE case_db_id = ? ORDER BY id DESC", (cid,)
    ).fetchall()
    ev_items = db.execute(
        "SELECT * FROM evidence_items WHERE case_db_id = ? ORDER BY id DESC", (cid,)
    ).fetchall()
    proofs = db.execute(
        "SELECT * FROM blockchain_proofs WHERE case_db_id = ? ORDER BY id DESC", (cid,)
    ).fetchall()
    verifs = db.execute(
        "SELECT * FROM three_way_verifications WHERE case_db_id = ? ORDER BY id DESC", (cid,)
    ).fetchall()
    pending_transfers = db.execute(
        "SELECT COUNT(*) AS cnt FROM custody_transfers WHERE case_db_id = ? AND status = 'Pending'", (cid,)
    ).fetchone()["cnt"]
    pending_handovers = db.execute(
        "SELECT COUNT(*) AS cnt FROM handover_requests WHERE case_db_id = ? AND status IN ('Pending Sender Signature', 'Pending Receiver Signature', 'Awaiting Blockchain')",
        (cid,),
    ).fetchone()["cnt"]

    active_req = _resolve_active_exam_request(exams)
    all_exams_completed = len(exams) > 0 and all(e["status"] == "Completed" for e in exams)

    if active_req and active_req["status"] != "Completed":
        req_meta = {
            "id": active_req["id"],
            "request_ref": active_req["request_ref"],
            "status": active_req["status"],
        }
        if active_req["status"] == "Pending":
            return {
                "stage": f"Examination Requested ({active_req['request_ref']})",
                "responsible_name": exa_name or "Forensic Examiner",
                "responsible_role": "Forensic Examiner",
                "next_action": "Accept Examination Request",
                "action_role": "examiner",
                "action_type": "accept_examination",
                "active_request": req_meta,
            }
        if active_req["status"] == "Clarification Requested":
            return {
                "stage": f"Clarification Requested ({active_req['request_ref']})",
                "responsible_name": inv_name or "Investigator",
                "responsible_role": "Investigator",
                "next_action": "Respond to Examination Clarification",
                "action_role": "investigator",
                "action_type": "respond_clarification",
                "active_request": req_meta,
            }
        if active_req["status"] == "Returned":
            return {
                "stage": f"Examination Returned ({active_req['request_ref']})",
                "responsible_name": inv_name or "Investigator",
                "responsible_role": "Investigator",
                "next_action": "Review Returned Request & Resubmit",
                "action_role": "investigator",
                "action_type": "request_examination",
                "active_request": req_meta,
            }
        # Active request is Accepted or In Progress
        if not ev_items:
            return {
                "stage": f"Forensic Examination ({active_req['status']})",
                "responsible_name": exa_name or "Forensic Examiner",
                "responsible_role": "Forensic Examiner",
                "next_action": "Register Forensic Evidence",
                "action_role": "examiner",
                "action_type": "register_evidence",
                "active_request": req_meta,
            }
        if any(not e["sha256_hash"] or not e["sha512_hash"] for e in ev_items):
            return {
                "stage": f"Forensic Examination ({active_req['status']})",
                "responsible_name": exa_name or "Forensic Examiner",
                "responsible_role": "Forensic Examiner",
                "next_action": "Calculate Cryptographic Hashes",
                "action_role": "examiner",
                "action_type": "hash_evidence",
                "active_request": req_meta,
            }
        has_confirmed_proof = len(proofs) > 0 and any(p["verification_status"] == "Confirmed" for p in proofs)
        if any(e["blockchain_status"] != "Anchored" for e in ev_items) and not has_confirmed_proof:
            return {
                "stage": f"Forensic Examination ({active_req['status']})",
                "responsible_name": exa_name or "Forensic Examiner",
                "responsible_role": "Forensic Examiner",
                "next_action": "Anchor Evidence Commitment on Blockchain",
                "action_role": "examiner",
                "action_type": "anchor_evidence",
                "active_request": req_meta,
            }
        if any(e["integrity_status"] == "Mismatch" for e in ev_items) or (
            verifs and verifs[0]["overall_result"] in ("INTEGRITY_MISMATCH", "TAMPER_DETECTED")
        ):
            return {
                "stage": "Integrity Mismatch Detected",
                "responsible_name": exa_name or "Forensic Examiner",
                "responsible_role": "Forensic Examiner",
                "next_action": "Investigate Integrity Mismatch",
                "action_role": "examiner",
                "action_type": "resolve_mismatch",
                "active_request": req_meta,
            }
        has_verified = all(e["integrity_status"] == "Verified" for e in ev_items) or any(
            v["overall_result"] == "INTEGRITY_VERIFIED" for v in verifs
        )
        if not has_verified:
            return {
                "stage": f"Forensic Examination ({active_req['status']})",
                "responsible_name": exa_name or "Forensic Examiner",
                "responsible_role": "Forensic Examiner",
                "next_action": "Run Three-Way Integrity Verification",
                "action_role": "examiner",
                "action_type": "verify_integrity",
                "active_request": req_meta,
            }
        return {
            "stage": f"Forensic Examination ({active_req['status']})",
            "responsible_name": exa_name or "Forensic Examiner",
            "responsible_role": "Forensic Examiner",
            "next_action": "Add Technical Findings & Complete Examination",
            "action_role": "examiner",
            "action_type": "complete_examination",
            "active_request": req_meta,
        }

    # All examination requests completed
    if all_exams_completed:
        if pending_transfers > 0 or pending_handovers > 0:
            return {
                "stage": "Evidence Handover Pending",
                "responsible_name": inv_name or "Investigator",
                "responsible_role": "Investigator",
                "next_action": "Accept Evidence Handover",
                "action_role": "investigator",
                "action_type": "accept_custody",
            }
        if ev_items and any(e["current_custodian_id"] == case_row["examiner_id"] for e in ev_items):
            return {
                "stage": "Examination Completed",
                "responsible_name": exa_name or "Forensic Examiner",
                "responsible_role": "Forensic Examiner",
                "next_action": "Initiate Evidence Handover to Investigator",
                "action_role": "examiner",
                "action_type": "initiate_handover",
            }
        return {
            "stage": "Ready for Investigation Submission",
            "responsible_name": inv_name or "Investigator",
            "responsible_role": "Investigator",
            "next_action": "Complete Investigation Findings & Submit for Review",
            "action_role": "investigator",
            "action_type": "submit_review",
        }

    if status in ("Investigation Active", "Investigation In Progress"):
        return {
            "stage": status,
            "responsible_name": inv_name or "Investigator",
            "responsible_role": "Investigator",
            "next_action": "Request Examination",
            "action_role": "investigator",
            "action_type": "request_examination",
        }
    return {
        "stage": status,
        "responsible_name": inv_name or "Administrator",
        "responsible_role": "Investigator" if inv_name else "Administrator",
        "next_action": "Review Case",
        "action_role": "admin",
        "action_type": "view_case",
    }


def compute_progress_tracker(case_row, history_rows: List[Any]) -> List[Dict[str, Any]]:
    """Build the 9-stage progress tracker strictly from actual DB records and workflow events."""
    db = get_db()
    cid = case_row["id"]
    status = case_row["status"]
    hist_by_type = {}
    for h in history_rows:
        if h["event_type"] not in hist_by_type:
            hist_by_type[h["event_type"]] = h

    exams = db.execute("SELECT * FROM examination_requests WHERE case_db_id = ? ORDER BY id DESC", (cid,)).fetchall()
    ev_items = db.execute("SELECT * FROM evidence_items WHERE case_db_id = ?", (cid,)).fetchall()
    verifs = db.execute("SELECT * FROM three_way_verifications WHERE case_db_id = ? ORDER BY id DESC", (cid,)).fetchall()
    review_subs = db.execute("SELECT * FROM review_submissions WHERE case_db_id = ? ORDER BY id DESC", (cid,)).fetchall()
    review_decs = db.execute("SELECT * FROM review_decisions_log WHERE case_db_id = ? ORDER BY id DESC", (cid,)).fetchall()

    has_team = bool(case_row["investigator_id"] and case_row["examiner_id"] and case_row["reviewer_id"])
    has_accepted = bool(case_row["accepted_at"]) or status not in ("Created", "Unassigned", "Team Assigned", "Awaiting Acceptance", "Draft")

    # 04 Forensic Examination: NEVER mark completed merely because verification succeeded
    exam_all_done = len(exams) > 0 and all(e["status"] == "Completed" for e in exams)
    exam_in_prog = any(e["status"] in ("In Progress", "Accepted") for e in exams)
    exam_pending = any(e["status"] in ("Pending", "Clarification Requested") for e in exams)
    exam_returned = len(exams) > 0 and all(e["status"] == "Returned" for e in exams)

    if status in ("Submitted for Review", "Under Review", "Awaiting Final Approval", "Closed", "Archived") or exam_all_done:
        exam_state = "completed"
    elif status == "Re-examination Required" or exam_returned:
        exam_state = "failed" if exam_returned else "pending"
    elif exam_in_prog or status in ("Examination Pending", "Examination In Progress"):
        exam_state = "active"
    elif exam_pending:
        exam_state = "pending"
    else:
        exam_state = "upcoming"

    # 05 Evidence Verification: derived from actual verification & integrity records
    has_mismatch = any(e["integrity_status"] == "Mismatch" for e in ev_items) or (
        verifs and verifs[0]["overall_result"] in ("INTEGRITY_MISMATCH", "TAMPER_DETECTED", "BLOCKCHAIN_VERIFICATION_FAILED")
    )
    has_verified = len(ev_items) > 0 and (
        all(e["integrity_status"] == "Verified" for e in ev_items)
        or any(v["overall_result"] == "INTEGRITY_VERIFIED" for v in verifs)
    )
    if has_mismatch:
        verif_state = "failed"
    elif has_verified:
        verif_state = "completed"
    elif len(ev_items) > 0 and (any(e["sha256_hash"] for e in ev_items) or len(verifs) > 0):
        verif_state = "active"
    elif len(ev_items) > 0:
        verif_state = "pending"
    else:
        verif_state = "upcoming"

    # 06 Investigation Submitted
    if status in ("Submitted for Review", "Under Review", "Awaiting Final Approval", "Closed", "Archived") or (
        review_subs and review_subs[0]["status"] not in ("Returned", "Rejected")
    ):
        sub_state = "completed"
    elif exam_all_done:
        sub_state = "pending"
    else:
        sub_state = "upcoming"

    # 07 Independent Review
    latest_dec = review_decs[0]["decision"] if review_decs else ""
    if latest_dec in ("Rejected", "Returned for Correction") or status == "Re-examination Required":
        rev_state = "failed"
    elif status in ("Awaiting Final Approval", "Closed", "Archived") or latest_dec == "Approved":
        rev_state = "completed"
    elif status in ("Submitted for Review", "Under Review"):
        rev_state = "active"
    else:
        rev_state = "upcoming"

    # 08 Final Approval & 09 Case Closed
    final_state = "completed" if status in ("Closed", "Archived") else ("pending" if status == "Awaiting Final Approval" else "upcoming")
    closed_state = "completed" if status in ("Closed", "Archived") else "upcoming"

    stage_defs = [
        ("Case Created", "Administrator", "Case Created", "completed"),
        ("Team Assigned", "Administrator", "Team Assigned", "completed" if has_team else "pending"),
        ("Investigation Started", "Investigator", "Case Accepted", "completed" if has_accepted else ("pending" if has_team else "upcoming")),
        ("Forensic Examination", "Forensic Examiner", "Examination Completed" if exam_state == "completed" else "Examination Accepted", exam_state),
        ("Evidence Verification", "Forensic Examiner", "Integrity Verification Completed", verif_state),
        ("Investigation Submitted", "Investigator", "Investigation Submitted", sub_state),
        ("Independent Review", "Reviewer", "Review Approved", rev_state),
        ("Final Approval", "Administrator", "Case Closed", final_state),
        ("Case Closed", "Administrator", "Case Closed", closed_state),
    ]

    result = []
    for idx, (label, resp_role, ev_key, state) in enumerate(stage_defs, start=1):
        ev = hist_by_type.get(ev_key)
        is_done = state == "completed"
        result.append({
            "step": idx,
            "label": label,
            "responsible_role": resp_role,
            "state": state,
            "completed_by": ev["actor_name"] if ev and is_done else None,
            "timestamp": format_karachi_time(ev["timestamp"]) if ev and is_done else None,
        })
    return result


def get_case_details_context(case_row) -> Dict[str, Any]:
    """Load real database records for all 10 Case Details tabs."""
    db = get_db()
    cid = case_row["id"]

    evidence_rows = db.execute(
        """
        SELECT ev.*,
               u_reg.full_name AS registered_by_name,
               u_cust.full_name AS custodian_name
        FROM evidence_items ev
        LEFT JOIN users u_reg ON ev.registered_by = u_reg.id
        LEFT JOIN users u_cust ON ev.current_custodian_id = u_cust.id
        WHERE ev.case_db_id = ?
        ORDER BY ev.id DESC
        """,
        (cid,),
    ).fetchall()

    # Attach latest verification per evidence item
    verif_rows = db.execute(
        """
        SELECT tv.*, ev.evidence_id, ev.filename, u.full_name AS verifier_name
        FROM three_way_verifications tv
        LEFT JOIN evidence_items ev ON tv.evidence_db_id = ev.id
        LEFT JOIN users u ON tv.verified_by = u.id
        WHERE tv.case_db_id = ?
        ORDER BY tv.id DESC
        """,
        (cid,),
    ).fetchall()
    latest_verif_by_ev = {}
    for v in verif_rows:
        if v["evidence_db_id"] not in latest_verif_by_ev:
            latest_verif_by_ev[v["evidence_db_id"]] = dict(v)

    evidence_list = []
    for ev in evidence_rows:
        d = dict(ev)
        d["latest_verification"] = latest_verif_by_ev.get(ev["id"])
        evidence_list.append(d)

    exam_rows = db.execute(
        """
        SELECT er.*,
               u_req.full_name AS requester_name,
               u_ex.full_name AS examiner_name
        FROM examination_requests er
        LEFT JOIN users u_req ON er.requested_by = u_req.id
        LEFT JOIN users u_ex ON er.examiner_id = u_ex.id
        WHERE er.case_db_id = ?
        ORDER BY er.id DESC
        """,
        (cid,),
    ).fetchall()
    exam_list = [dict(r) for r in exam_rows]
    active_exam_request = _resolve_active_exam_request(exam_list)

    proof_rows = db.execute(
        """
        SELECT bp.*, ev.evidence_id, ev.filename
        FROM blockchain_proofs bp
        LEFT JOIN evidence_items ev ON bp.evidence_db_id = ev.id
        WHERE bp.case_db_id = ?
        ORDER BY bp.id DESC
        """,
        (cid,),
    ).fetchall()

    custody_events = db.execute(
        """
        SELECT ce.*, ev.evidence_id, ev.filename,
               u_from.full_name AS from_name, u_to.full_name AS to_name
        FROM custody_events ce
        LEFT JOIN evidence_items ev ON ce.evidence_db_id = ev.id
        LEFT JOIN users u_from ON ce.from_user_id = u_from.id
        LEFT JOIN users u_to ON ce.to_user_id = u_to.id
        WHERE ce.case_db_id = ?
        ORDER BY ce.id DESC
        """,
        (cid,),
    ).fetchall()

    custody_transfers = db.execute(
        """
        SELECT ct.*, ev.evidence_id, ev.filename,
               u_from.full_name AS from_name, u_to.full_name AS to_name
        FROM custody_transfers ct
        LEFT JOIN evidence_items ev ON ct.evidence_db_id = ev.id
        LEFT JOIN users u_from ON ct.from_user_id = u_from.id
        LEFT JOIN users u_to ON ct.to_user_id = u_to.id
        WHERE ct.case_db_id = ?
        ORDER BY ct.id DESC
        """,
        (cid,),
    ).fetchall()

    handover_rows = db.execute(
        """
        SELECT hr.*, ev.evidence_id, ev.filename,
               u_s.full_name AS sender_name, u_r.full_name AS receiver_name
        FROM handover_requests hr
        LEFT JOIN evidence_items ev ON hr.evidence_db_id = ev.id
        LEFT JOIN users u_s ON hr.sender_user_id = u_s.id
        LEFT JOIN users u_r ON hr.receiver_user_id = u_r.id
        WHERE hr.case_db_id = ?
        ORDER BY hr.id DESC
        """,
        (cid,),
    ).fetchall()

    notes_rows = db.execute(
        """
        SELECT n.*, u.full_name AS author_name, u.assigned_role AS author_role
        FROM investigation_notes n
        LEFT JOIN users u ON n.author_id = u.id
        WHERE n.case_db_id = ?
        ORDER BY n.id DESC
        """,
        (cid,),
    ).fetchall()

    tech_findings = db.execute(
        """
        SELECT tf.*, u.full_name AS examiner_name
        FROM technical_findings tf
        LEFT JOIN users u ON tf.examiner_id = u.id
        WHERE tf.case_db_id = ?
        ORDER BY tf.version_number DESC LIMIT 1
        """,
        (cid,),
    ).fetchone()

    inv_findings = db.execute(
        """
        SELECT * FROM investigation_findings WHERE case_db_id = ? ORDER BY id DESC LIMIT 1
        """,
        (cid,),
    ).fetchone()

    review_decisions = db.execute(
        """
        SELECT rd.*, u.full_name AS reviewer_name
        FROM review_decisions_log rd
        LEFT JOIN users u ON rd.reviewer_id = u.id
        WHERE rd.case_db_id = ?
        ORDER BY rd.id DESC
        """,
        (cid,),
    ).fetchall()

    review_submissions = db.execute(
        """
        SELECT rs.*, u_sub.full_name AS submitted_by_name, u_rev.full_name AS reviewer_name
        FROM review_submissions rs
        LEFT JOIN users u_sub ON rs.submitted_by = u_sub.id
        LEFT JOIN users u_rev ON rs.reviewer_id = u_rev.id
        WHERE rs.case_db_id = ?
        ORDER BY rs.id DESC
        """,
        (cid,),
    ).fetchall()

    report_rows = db.execute(
        """
        SELECT ir.*, rv.id AS version_id, rv.version_label, rv.verification_ref,
               rv.sha256_digest, rv.blockchain_status AS version_blockchain_status,
               rv.tx_hash AS version_tx_hash, rv.created_at AS version_created_at,
               u.full_name AS author_name
        FROM investigation_reports ir
        LEFT JOIN report_versions rv ON rv.report_db_id = ir.id
            AND rv.id = (SELECT MAX(rv2.id) FROM report_versions rv2 WHERE rv2.report_db_id = ir.id)
        LEFT JOIN users u ON ir.author_id = u.id
        WHERE ir.case_db_id = ?
        ORDER BY ir.id DESC
        """,
        (cid,),
    ).fetchall()

    return {
        "evidence_list": evidence_list,
        "verifications_list": [dict(v) for v in verif_rows],
        "examination_requests": exam_list,
        "active_exam_request": active_exam_request,
        "blockchain_proofs": [dict(p) for p in proof_rows],
        "custody_events": [dict(e) for e in custody_events],
        "custody_transfers": [dict(t) for t in custody_transfers],
        "handover_requests": [dict(h) for h in handover_rows],
        "investigation_notes": [dict(n) for n in notes_rows],
        "technical_findings": dict(tech_findings) if tech_findings else None,
        "investigation_findings": dict(inv_findings) if inv_findings else None,
        "review_decisions": [dict(d) for d in review_decisions],
        "review_submissions": [dict(s) for s in review_submissions],
        "reports_list": [dict(r) for r in report_rows],
    }
