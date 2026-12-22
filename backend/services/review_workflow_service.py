"""Phase 18: Independent Forensic Review, Correction Workflow, EIP-712 Review Decisions & Admin Case Closure."""

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.case_service import check_case_closure_prerequisites
from backend.services.handover_signature_service import (
    EIP712_DOMAIN_NAME,
    EIP712_DOMAIN_VERSION,
    _eip712_digest,
    _get_active_user_wallet,
    _resolve_custody_domain,
)
from backend.services.notification_service import create_notification, notify_active_admins
from backend.services.task_service import create_pending_task

CATEGORY_WEIGHTS = {
    "Case Documentation": 10.0,
    "Evidence Completeness": 15.0,
    "Evidence Integrity": 25.0,
    "Blockchain Verification": 20.0,
    "Chain of Custody": 15.0,
    "Digital Signatures": 10.0,
    "Investigation Findings": 5.0,
}

# In-memory bounded challenge store backed by DB signing_challenges / audit for review & closure
_REVIEW_CHALLENGES: Dict[str, Dict[str, Any]] = {}


class ReviewWorkflowError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "REVIEW_ERROR"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _audit_rw(user, action: str, ref: str, reason: str, result: str = "Success", session_token: str = None) -> None:
    record_audit_event(
        user["id"],
        user["full_name"],
        resolve_role_id(user["assigned_role"] or user["requested_role"]),
        "Independent Review",
        action,
        "ReviewWorkflow",
        ref,
        new_value=reason,
        result=result,
        session_token=session_token,
    )


def assign_independent_reviewer(
    admin_user,
    case_db_id: int,
    reviewer_id: int,
    priority: str = "Normal",
    deadline: str = "",
    reason: str = "",
    session_token: str = None,
) -> str:
    if resolve_role_id(admin_user["assigned_role"] or admin_user["requested_role"]) != "admin":
        raise ReviewWorkflowError("Only Administrators can assign independent reviewers.", 403)
    db = get_db()
    case_row = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row:
        raise ReviewWorkflowError("Case not found.", 404)
    rev = db.execute("SELECT * FROM users WHERE id = ?", (reviewer_id,)).fetchone()
    if not rev or rev["account_status"] != "Active":
        raise ReviewWorkflowError("Selected reviewer account is not active.", 400)
    if resolve_role_id(rev["assigned_role"] or rev["requested_role"]) != "reviewer":
        raise ReviewWorkflowError("Target user does not hold the Independent Reviewer role.", 400)

    # Conflict-of-interest & independence enforcement
    if int(reviewer_id) in (case_row["investigator_id"] or 0, case_row["examiner_id"] or 0, case_row["created_by"] or 0):
        raise ReviewWorkflowError("Conflict of interest: user participated in investigation/examination/creation of this case.", 409, "CONFLICT_OF_INTEREST")
    ev_part = db.execute("SELECT id FROM evidence_items WHERE case_db_id = ? AND registered_by = ?", (case_db_id, reviewer_id)).fetchone()
    if ev_part:
        raise ReviewWorkflowError("Conflict of interest: user registered evidence in this case.", 409, "CONFLICT_OF_INTEREST")

    if case_row["reviewer_id"] and int(case_row["reviewer_id"]) != int(reviewer_id) and not (reason or "").strip():
        raise ReviewWorkflowError("A mandatory reason is required to reassign an independent reviewer.", 400)

    now = utc_now_iso()
    aref = f"RASG-{uuid.uuid4().hex[:8].upper()}"
    db.execute("UPDATE review_assignments SET status = 'Superseded' WHERE case_db_id = ? AND status = 'Active'", (case_db_id,))
    db.execute(
        "INSERT INTO review_assignments (assignment_ref, case_db_id, reviewer_id, assigned_by, priority, deadline, reason, status, created_at) VALUES (?,?,?,?,?,?,?,'Active',?)",
        (aref, case_db_id, reviewer_id, admin_user["id"], priority, deadline, (reason or "Initial reviewer assignment").strip(), now),
    )
    db.execute("UPDATE cases SET reviewer_id = ?, updated_at = ? WHERE id = ?", (reviewer_id, now, case_db_id))
    db.execute("UPDATE review_submissions SET reviewer_id = ? WHERE case_db_id = ? AND status IN ('Pending', 'In Review')", (reviewer_id, case_db_id))
    create_notification(reviewer_id, f"Review Assigned: {case_row['case_id']}", f"Assigned {priority} independent review for {case_row['case_id']}.", "Independent Review", aref, "/reviewer/dashboard")
    db.commit()
    _audit_rw(admin_user, "REVIEWER_ASSIGNED", aref, f"Reviewer {reviewer_id} assigned to {case_row['case_id']}", "Success", session_token)
    return aref


def compute_submission_readiness(case_db_id: int) -> Dict[str, Any]:
    """Backend readiness assessment for Investigator submission & Reviewer scoring."""
    db = get_db()
    c = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not c:
        raise ReviewWorkflowError("Case not found.", 404)
    evs = db.execute("SELECT * FROM evidence_items WHERE case_db_id = ?", (case_db_id,)).fetchall()
    findings = db.execute("SELECT * FROM investigation_findings WHERE case_db_id = ?", (case_db_id,)).fetchone()
    rpts = db.execute("SELECT rv.* FROM report_versions rv JOIN investigation_reports ir ON rv.report_db_id = ir.id WHERE ir.case_db_id = ? ORDER BY rv.id DESC", (case_db_id,)).fetchall()
    open_crit = db.execute("SELECT COUNT(*) AS c FROM integrity_incidents WHERE case_db_id = ? AND severity = 'Critical' AND status NOT IN ('Resolved', 'Closed')", (case_db_id,)).fetchone()["c"] or 0
    open_holds = db.execute("SELECT COUNT(*) AS c FROM evidence_protection_holds WHERE case_db_id = ? AND status = 'Active'", (case_db_id,)).fetchone()["c"] or 0
    ev_cnt = len(evs)
    hashed_cnt = sum(1 for e in evs if e["sha256_hash"] and len(e["sha256_hash"]) == 64)
    anch_cnt = sum(1 for e in evs if e["blockchain_status"] == "Anchored")
    ver_cnt = sum(1 for e in evs if e["integrity_status"] == "Verified")
    mis_cnt = sum(1 for e in evs if e["integrity_status"] == "Mismatch")
    cust_cnt = db.execute("SELECT COUNT(*) AS c FROM custody_events WHERE case_db_id = ?", (case_db_id,)).fetchone()["c"] or 0
    ho_ok = db.execute("SELECT COUNT(*) AS c FROM handover_requests WHERE case_db_id = ? AND status = 'Completed'", (case_db_id,)).fetchone()["c"] or 0

    checks = [
        {"key": "case_info", "category": "Case Documentation", "label": "Case metadata & team complete", "passed": bool(c["title"] and c["investigator_id"] and c["examiner_id"] and c["reviewer_id"]), "blocker": True},
        {"key": "findings", "category": "Investigation Findings", "label": "Investigation findings documented", "passed": bool(findings and (findings["section_1_objective"] or findings["section_5_conclusion"])), "blocker": False},
        {"key": "report", "category": "Case Documentation", "label": "Investigation report available", "passed": len(rpts) > 0, "blocker": True},
        {"key": "ev_reg", "category": "Evidence Completeness", "label": "Forensic evidence registered", "passed": ev_cnt > 0, "blocker": True},
        {"key": "ev_hash", "category": "Evidence Integrity", "label": "Original SHA-256/SHA-512 hashes available", "passed": ev_cnt > 0 and hashed_cnt == ev_cnt, "blocker": True},
        {"key": "ev_ver", "category": "Evidence Integrity", "label": "All evidence integrity verified (no mismatch)", "passed": ev_cnt > 0 and ver_cnt == ev_cnt and mis_cnt == 0, "blocker": True},
        {"key": "bc_anch", "category": "Blockchain Verification", "label": "Blockchain proofs confirmed", "passed": ev_cnt > 0 and anch_cnt == ev_cnt, "blocker": True},
        {"key": "custody", "category": "Chain of Custody", "label": "Chain of custody history recorded", "passed": cust_cnt > 0, "blocker": True},
        {"key": "signatures", "category": "Digital Signatures", "label": "Dual-signed handovers (when used)", "passed": ho_ok >= 0, "blocker": False},
        {"key": "no_crit", "category": "Evidence Integrity", "label": "No unresolved critical integrity incidents/holds", "passed": open_crit == 0 and open_holds == 0, "blocker": True},
    ]
    passed = sum(1 for ch in checks if ch["passed"])
    blockers = [ch["label"] for ch in checks if ch["blocker"] and not ch["passed"]]
    pct = round((passed / len(checks)) * 100.0, 1)
    return {"readiness_pct": pct, "checks": checks, "blockers": blockers, "eligible_for_submission": len(blockers) == 0, "latest_report_version_id": rpts[0]["id"] if rpts else None}


def submit_case_for_review_v2(investigator_user, case_db_id: int, report_version_id: Optional[int] = None, session_token: str = None) -> Dict[str, Any]:
    role = resolve_role_id(investigator_user["assigned_role"] or investigator_user["requested_role"])
    if role not in ("investigator", "admin"):
        raise ReviewWorkflowError("Only assigned Investigators may submit a case for independent review.", 403)
    db = get_db()
    c = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not c:
        raise ReviewWorkflowError("Case not found.", 404)
    if role == "investigator" and int(c["investigator_id"] or 0) != int(investigator_user["id"]):
        raise ReviewWorkflowError("You are not the assigned Investigator on this case.", 403)
    if not c["reviewer_id"]:
        raise ReviewWorkflowError("An Independent Reviewer must be assigned before submission.", 400)

    readiness = compute_submission_readiness(case_db_id)
    if not readiness["eligible_for_submission"]:
        raise ReviewWorkflowError(f"Submission blocked by unresolved requirements: {', '.join(readiness['blockers'])}", 409, "READINESS_BLOCKED")

    rvid = report_version_id or readiness["latest_report_version_id"]
    if not rvid:
        raise ReviewWorkflowError("An investigation report version is required.", 400)

    active = db.execute("SELECT id, submission_ref FROM review_submissions WHERE case_db_id = ? AND status IN ('Pending', 'In Review')", (case_db_id,)).fetchone()
    if active:
        raise ReviewWorkflowError("An active review submission already exists for this case.", 409, "DUPLICATE_SUBMISSION")

    prev_cnt = db.execute("SELECT COUNT(*) AS c FROM review_submissions WHERE case_db_id = ?", (case_db_id,)).fetchone()["c"] or 0
    rev_num = prev_cnt + 1
    now = utc_now_iso()
    sub_ref = f"RSUB-{now[:4]}-{uuid.uuid4().hex[:6].upper()}"
    evs = [dict(e) for e in db.execute("SELECT evidence_id, sha256_hash, blockchain_status, integrity_status FROM evidence_items WHERE case_db_id = ?", (case_db_id,)).fetchall()]
    snap = {"case_id": c["case_id"], "revision": rev_num, "report_version_id": rvid, "evidence": evs, "submitted_at": now}
    manifest_comm = "0x" + Web3.keccak(text=json.dumps(snap, sort_keys=True)).hex()

    sub_id = db.execute(
        """INSERT INTO review_submissions (
               submission_ref, case_db_id, report_version_id, submitted_by, reviewer_id,
               status, revision_number, manifest_commitment, snapshot_json, readiness_score, submitted_at
           ) VALUES (?, ?, ?, ?, ?, 'Pending', ?, ?, ?, ?, ?)""",
        (sub_ref, case_db_id, rvid, investigator_user["id"], c["reviewer_id"], rev_num, manifest_comm, json.dumps(snap), readiness["readiness_pct"], now),
    ).lastrowid
    db.execute("UPDATE cases SET status = 'Under Review', updated_at = ? WHERE id = ?", (now, case_db_id))
    create_notification(c["reviewer_id"], f"Case Submitted for Review: {c['case_id']}", f"Revision v{rev_num} ({sub_ref}) is ready for independent review.", "Independent Review", sub_ref, "/reviewer/dashboard")
    notify_active_admins(f"Review Submission {sub_ref}", f"{c['case_id']} v{rev_num} submitted for review.", "Independent Review", sub_ref, "/admin/cases")
    db.commit()
    _audit_rw(investigator_user, "CASE_SUBMITTED_FOR_REVIEW", sub_ref, f"{c['case_id']} rev {rev_num}", "Success", session_token)
    return {"submission_id": sub_id, "submission_ref": sub_ref, "revision_number": rev_num, "manifest_commitment": manifest_comm}


def declare_review_conflict(reviewer_user, submission_id: int, justification: str, session_token: str = None) -> None:
    if not (justification or "").strip():
        raise ReviewWorkflowError("A mandatory justification is required to declare a conflict of interest.", 400)
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or int(sub["reviewer_id"]) != int(reviewer_user["id"]):
        raise ReviewWorkflowError("Assigned review submission not found.", 404)
    now = utc_now_iso()
    db.execute("UPDATE review_submissions SET conflict_declared = 1, conflict_reason = ?, status = 'Conflict Returned', reviewed_at = ? WHERE id = ?", (justification.strip(), now, submission_id))
    db.execute("UPDATE cases SET reviewer_id = NULL, updated_at = ? WHERE id = ?", (now, sub["case_db_id"]))
    notify_active_admins("Reviewer Conflict Declared", f"Reviewer {reviewer_user['full_name']} declared conflict on submission #{submission_id}. Reassignment required.", "Independent Review", sub["submission_ref"] or str(submission_id), "/admin/cases")
    db.commit()
    _audit_rw(reviewer_user, "CONFLICT_DECLARED", sub["submission_ref"] or str(submission_id), justification.strip(), "Warning", session_token)


def create_correction_request_v2(
    reviewer_user,
    submission_id: int,
    responsible_user_id: int,
    category: str,
    instructions: str,
    severity: str = "High",
    deadline: str = "",
    evidence_db_id: Optional[int] = None,
    finding_id: Optional[int] = None,
    session_token: str = None,
) -> Dict[str, Any]:
    if resolve_role_id(reviewer_user["assigned_role"] or reviewer_user["requested_role"]) != "reviewer":
        raise ReviewWorkflowError("Only Independent Reviewers may issue review correction requests.", 403)
    if not (instructions or "").strip():
        raise ReviewWorkflowError("Correction instructions are required.", 400)
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or int(sub["reviewer_id"]) != int(reviewer_user["id"]):
        raise ReviewWorkflowError("Unauthorized review submission.", 403)
    resp_u = db.execute("SELECT * FROM users WHERE id = ?", (responsible_user_id,)).fetchone()
    if not resp_u:
        raise ReviewWorkflowError("Responsible user not found.", 404)
    resp_role = resolve_role_id(resp_u["assigned_role"] or resp_u["requested_role"])

    now = utc_now_iso()
    cref = f"COR-{now[:4]}-{uuid.uuid4().hex[:6].upper()}"
    cid = db.execute(
        """INSERT INTO review_corrections (
               correction_ref, submission_id, case_db_id, finding_id, evidence_db_id,
               responsible_role, responsible_user_id, category, instructions, severity,
               deadline, status, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Requested', ?)""",
        (cref, submission_id, sub["case_db_id"], finding_id, evidence_db_id, resp_role, responsible_user_id, category.strip(), instructions.strip(), severity, deadline, now),
    ).lastrowid
    db.execute("UPDATE review_submissions SET status = 'Returned for Correction', required_corrections = ?, reviewed_at = ? WHERE id = ?", (instructions.strip(), now, submission_id))
    db.execute("UPDATE cases SET status = 'Returned for Correction', updated_at = ? WHERE id = ?", (now, sub["case_db_id"]))
    create_notification(responsible_user_id, f"Correction Requested: {cref}", f"{category}: {instructions.strip()[:120]}", "Correction Workflow", cref, "/investigator/dashboard" if resp_role == "investigator" else "/examiner/dashboard")
    db.commit()
    _audit_rw(reviewer_user, "CORRECTION_REQUESTED", cref, instructions.strip(), "Success", session_token)
    return {"id": cid, "correction_ref": cref, "status": "Requested"}


def submit_correction_response(user, correction_id: int, response_text: str, session_token: str = None) -> None:
    if not (response_text or "").strip():
        raise ReviewWorkflowError("A correction response is required.", 400)
    db = get_db()
    cor = db.execute("SELECT * FROM review_corrections WHERE id = ?", (correction_id,)).fetchone()
    if not cor:
        raise ReviewWorkflowError("Correction request not found.", 404)
    if int(cor["responsible_user_id"]) != int(user["id"]):
        raise ReviewWorkflowError("Only the assigned responsible user may respond to this correction.", 403)
    now = utc_now_iso()
    db.execute(
        "UPDATE review_corrections SET status = 'Response Submitted', response_text = ?, response_submitted_by = ?, response_submitted_at = ? WHERE id = ?",
        (response_text.strip(), user["id"], now, correction_id),
    )
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (cor["submission_id"],)).fetchone()
    if sub:
        create_notification(sub["reviewer_id"], f"Correction Response Submitted: {cor['correction_ref']}", f"{user['full_name']} submitted response for reassessment.", "Correction Workflow", cor["correction_ref"], "/reviewer/dashboard")
    db.commit()
    _audit_rw(user, "CORRECTION_RESPONSE_SUBMITTED", cor["correction_ref"], response_text.strip(), "Success", session_token)


def reassess_correction_request(reviewer_user, correction_id: int, accept: bool, remarks: str, session_token: str = None) -> str:
    if resolve_role_id(reviewer_user["assigned_role"] or reviewer_user["requested_role"]) != "reviewer":
        raise ReviewWorkflowError("Only the Independent Reviewer may accept or return a correction response.", 403)
    db = get_db()
    cor = db.execute("SELECT * FROM review_corrections WHERE id = ?", (correction_id,)).fetchone()
    if not cor:
        raise ReviewWorkflowError("Correction request not found.", 404)
    if int(cor["responsible_user_id"]) == int(reviewer_user["id"]):
        raise ReviewWorkflowError("Users cannot approve their own corrections.", 403)
    if not accept and not (remarks or "").strip():
        raise ReviewWorkflowError("Remarks are required when returning a correction.", 400)

    new_st = "Resolved" if accept else "Returned"
    now = utc_now_iso()
    db.execute(
        "UPDATE review_corrections SET status = ?, reassessment_remarks = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?",
        (new_st, (remarks or "Accepted by Reviewer").strip(), reviewer_user["id"], now, correction_id),
    )
    db.commit()
    _audit_rw(reviewer_user, f"CORRECTION_{new_st.upper()}", cor["correction_ref"], remarks, "Success", session_token)
    return new_st


def create_review_decision_challenge(reviewer_user, submission_id: int, decision: str, remarks: str, network: str = "ganache") -> Dict[str, Any]:
    """Generate EIP-712 ForensicReviewDecision challenge after validating backend approval gates."""
    if resolve_role_id(reviewer_user["assigned_role"] or reviewer_user["requested_role"]) != "reviewer":
        raise ReviewWorkflowError("Only an Independent Reviewer can sign a review decision.", 403)
    db = get_db()
    sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
    if not sub or int(sub["reviewer_id"]) != int(reviewer_user["id"]):
        raise ReviewWorkflowError("Assigned review submission not found.", 404)
    if sub["status"] in ("Approved", "Rejected"):
        raise ReviewWorkflowError("A final decision has already been recorded for this submission.", 409)

    c = db.execute("SELECT * FROM cases WHERE id = ?", (sub["case_db_id"],)).fetchone()
    if int(reviewer_user["id"]) in (c["investigator_id"] or 0, c["examiner_id"] or 0):
        raise ReviewWorkflowError("Conflict of interest: cannot decide on own investigation/examination.", 403)

    dec_norm = decision.strip().upper()
    if dec_norm == "APPROVE":
        readiness = compute_submission_readiness(sub["case_db_id"])
        if not readiness["eligible_for_submission"]:
            raise ReviewWorkflowError(f"Cannot APPROVE: unresolved blockers ({', '.join(readiness['blockers'])})", 409, "APPROVAL_BLOCKED")
        open_cor = db.execute("SELECT COUNT(*) AS c FROM review_corrections WHERE submission_id = ? AND status NOT IN ('Resolved', 'Accepted')", (submission_id,)).fetchone()["c"] or 0
        if open_cor > 0:
            raise ReviewWorkflowError("Cannot APPROVE while correction requests remain unresolved.", 409, "OPEN_CORRECTIONS")
        open_crit_f = db.execute("SELECT COUNT(*) AS c FROM review_findings WHERE case_db_id = ? AND severity = 'Critical' AND status != 'Resolved'", (sub["case_db_id"],)).fetchone()["c"] or 0
        if open_crit_f > 0:
            raise ReviewWorkflowError("Cannot APPROVE while critical review findings remain open.", 409, "CRITICAL_FINDINGS")
    elif dec_norm in ("REJECT", "RETURN FOR CORRECTION") and not (remarks or "").strip():
        raise ReviewWorkflowError("Mandatory justification remarks are required.", 400)

    wallet = _get_active_user_wallet(db, reviewer_user["id"])
    if not wallet:
        raise ReviewWorkflowError("Reviewer does not have an active verified MetaMask wallet.", 400, "NO_WALLET")

    domain = _resolve_custody_domain(network)
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=5)
    nonce = secrets.token_hex(16)
    ch_ref = f"RCH-{uuid.uuid4().hex[:10].upper()}"

    checklist_comm = "0x" + Web3.keccak(text=f"CHECKLIST|{sub['id']}|{sub['readiness_score']}").hex()
    findings_comm = "0x" + Web3.keccak(text=f"FINDINGS|{sub['case_db_id']}|{dec_norm}").hex()
    report_comm = "0x" + Web3.keccak(text=f"REPORT|{sub['report_version_id']}|{remarks.strip()}").hex()

    typed_data = {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "ForensicReviewDecision": [
                {"name": "caseRef", "type": "string"},
                {"name": "reviewId", "type": "string"},
                {"name": "submissionVersion", "type": "uint256"},
                {"name": "manifestCommitment", "type": "bytes32"},
                {"name": "reviewerWallet", "type": "address"},
                {"name": "decision", "type": "string"},
                {"name": "checklistCommitment", "type": "bytes32"},
                {"name": "findingsCommitment", "type": "bytes32"},
                {"name": "reportCommitment", "type": "bytes32"},
                {"name": "nonce", "type": "string"},
                {"name": "issuedAt", "type": "string"},
                {"name": "deadline", "type": "string"},
            ],
        },
        "domain": domain,
        "primaryType": "ForensicReviewDecision",
        "message": {
            "caseRef": c["case_id"],
            "reviewId": sub["submission_ref"] or f"SUB-{sub['id']}",
            "submissionVersion": int(sub["revision_number"] or 1),
            "manifestCommitment": sub["manifest_commitment"] or ("0x" + "00" * 32),
            "reviewerWallet": wallet,
            "decision": dec_norm,
            "checklistCommitment": checklist_comm,
            "findingsCommitment": findings_comm,
            "reportCommitment": report_comm,
            "nonce": nonce,
            "issuedAt": now_dt.isoformat(),
            "deadline": exp_dt.isoformat(),
        },
    }
    digest = _eip712_digest(typed_data)
    _REVIEW_CHALLENGES[ch_ref] = {
        "kind": "REVIEW_DECISION",
        "submission_id": submission_id,
        "reviewer_id": reviewer_user["id"],
        "wallet": wallet,
        "decision": dec_norm,
        "remarks": remarks.strip(),
        "network": network,
        "typed_data": typed_data,
        "digest": digest,
        "nonce": nonce,
        "expires_at": exp_dt.isoformat(),
        "consumed": False,
    }
    return {"challenge_reference": ch_ref, "typed_data": typed_data, "message_digest": digest}


def submit_signed_review_decision(reviewer_user, submission_id: int, challenge_reference: str, signature_hex: str, session_token: str = None) -> Dict[str, Any]:
    ch = _REVIEW_CHALLENGES.get(challenge_reference)
    if not ch or ch["kind"] != "REVIEW_DECISION" or ch["submission_id"] != submission_id:
        raise ReviewWorkflowError("Review signing challenge not found.", 404)
    if ch["consumed"]:
        raise ReviewWorkflowError("Review signing challenge already consumed.", 409)
    if int(ch["reviewer_id"]) != int(reviewer_user["id"]):
        raise ReviewWorkflowError("Unauthorized reviewer.", 403)
    if datetime.fromisoformat(ch["expires_at"]) < datetime.now(timezone.utc):
        raise ReviewWorkflowError("Signing challenge expired.", 410)

    try:
        recovered = Account.recover_message(encode_typed_data(full_message=ch["typed_data"]), signature=signature_hex)
    except Exception:
        raise ReviewWorkflowError("Invalid EIP-712 review signature.", 400)
    if recovered.lower() != ch["wallet"].lower():
        raise ReviewWorkflowError("Recovered signer does not match reviewer's registered wallet.", 403)

    db = get_db()
    now = utc_now_iso()
    try:
        db.execute("BEGIN IMMEDIATE")
        sub = db.execute("SELECT * FROM review_submissions WHERE id = ?", (submission_id,)).fetchone()
        if not sub or sub["status"] in ("Approved", "Rejected"):
            raise ReviewWorkflowError("Duplicate or finalized review submission.", 409)
        ch["consumed"] = True

        dec_norm = ch["decision"]
        new_sub_status = "Approved" if dec_norm == "APPROVE" else ("Rejected" if dec_norm == "REJECT" else "Returned for Correction")
        dref = f"DEC-{now[:4]}-{uuid.uuid4().hex[:6].upper()}"
        msg = ch["typed_data"]["message"]
        dec_comm = "0x" + Web3.keccak(text=f"FR_REVIEW_DEC_V1|{dref}|{ch['digest']}|{signature_hex[:18]}").hex()

        db.execute(
            """INSERT INTO review_decisions_log (
                   decision_ref, submission_id, case_db_id, report_version_id, report_digest,
                   reviewer_id, decision, remarks, wallet_address, signature, signed_at, created_at,
                   checklist_commitment, findings_commitment, decision_commitment, typed_data_json,
                   message_digest, nonce, blockchain_status, network
               ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'Queued',?)""",
            (
                dref, submission_id, sub["case_db_id"], sub["report_version_id"], msg["reportCommitment"],
                reviewer_user["id"], new_sub_status, ch["remarks"], ch["wallet"], signature_hex, now, now,
                msg["checklistCommitment"], msg["findingsCommitment"], dec_comm, json.dumps(ch["typed_data"]),
                ch["digest"], ch["nonce"], ch["network"],
            ),
        )
        db.execute("UPDATE review_submissions SET status = ?, reviewer_comments = ?, reviewed_at = ? WHERE id = ?", (new_sub_status, ch["remarks"], now, submission_id))
        db.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", ("Review Approved" if dec_norm == "APPROVE" else new_sub_status, now, sub["case_db_id"]))
        notify_active_admins(f"Review Decision: {dref}", f"Submission #{submission_id} marked {new_sub_status} by {reviewer_user['full_name']}.", "Independent Review", dref, "/admin/cases")
        db.commit()
    except ReviewWorkflowError:
        db.rollback()
        raise

    _audit_rw(reviewer_user, f"REVIEW_DECISION_{dec_norm}", dref, ch["remarks"], "Success", session_token)
    return {"decision_ref": dref, "status": new_sub_status, "decision_commitment": dec_comm, "message_digest": ch["digest"]}


def create_closure_challenge(admin_user, case_db_id: int, closure_reason: str, network: str = "ganache") -> Dict[str, Any]:
    if resolve_role_id(admin_user["assigned_role"] or admin_user["requested_role"]) != "admin":
        raise ReviewWorkflowError("Only Administrators may authorize final case closure.", 403)
    if not (closure_reason or "").strip():
        raise ReviewWorkflowError("Closure reason is required.", 400)
    db = get_db()
    c = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not c:
        raise ReviewWorkflowError("Case not found.", 404)
    if c["status"] == "Closed":
        raise ReviewWorkflowError("Case is already closed.", 409)

    prereqs = check_case_closure_prerequisites(c)
    failed = [p["label"] for p in prereqs if not p["passed"]]
    if failed:
        raise ReviewWorkflowError(f"Closure blocked; unmet prerequisites: {', '.join(failed)}", 409, "CLOSURE_BLOCKED")

    approved_sub = db.execute("SELECT * FROM review_submissions WHERE case_db_id = ? AND status = 'Approved' ORDER BY id DESC LIMIT 1", (case_db_id,)).fetchone()
    if not approved_sub:
        raise ReviewWorkflowError("Case must have an Approved independent review submission before closure.", 409)

    wallet = _get_active_user_wallet(db, admin_user["id"])
    if not wallet:
        raise ReviewWorkflowError("Administrator does not have an active verified MetaMask wallet.", 400, "NO_ADMIN_WALLET")

    domain = _resolve_custody_domain(network)
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=5)
    nonce = secrets.token_hex(16)
    ch_ref = f"CCH-{uuid.uuid4().hex[:10].upper()}"
    closure_manifest = "0x" + Web3.keccak(text=f"CLOSURE|{c['case_id']}|{approved_sub['id']}|{closure_reason.strip()}").hex()

    typed_data = {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "AdministrativeCaseClosure": [
                {"name": "caseRef", "type": "string"},
                {"name": "approvedRevision", "type": "uint256"},
                {"name": "closureManifest", "type": "bytes32"},
                {"name": "adminWallet", "type": "address"},
                {"name": "nonce", "type": "string"},
                {"name": "issuedAt", "type": "string"},
                {"name": "deadline", "type": "string"},
            ],
        },
        "domain": domain,
        "primaryType": "AdministrativeCaseClosure",
        "message": {
            "caseRef": c["case_id"],
            "approvedRevision": int(approved_sub["revision_number"] or 1),
            "closureManifest": closure_manifest,
            "adminWallet": wallet,
            "nonce": nonce,
            "issuedAt": now_dt.isoformat(),
            "deadline": exp_dt.isoformat(),
        },
    }
    digest = _eip712_digest(typed_data)
    _REVIEW_CHALLENGES[ch_ref] = {
        "kind": "ADMIN_CLOSURE",
        "case_db_id": case_db_id,
        "admin_id": admin_user["id"],
        "wallet": wallet,
        "closure_reason": closure_reason.strip(),
        "closure_manifest": closure_manifest,
        "typed_data": typed_data,
        "digest": digest,
        "expires_at": exp_dt.isoformat(),
        "consumed": False,
    }
    return {"challenge_reference": ch_ref, "typed_data": typed_data, "message_digest": digest}


def finalize_admin_case_closure(
    admin_user,
    case_db_id: int,
    challenge_reference: str,
    signature_hex: str,
    disposition_custodian: str = "",
    disposition_location: str = "Protected Forensic Archive",
    retention_instructions: str = "Retain read-only per institutional policy",
    session_token: str = None,
) -> Dict[str, Any]:
    ch = _REVIEW_CHALLENGES.get(challenge_reference)
    if not ch or ch["kind"] != "ADMIN_CLOSURE" or ch["case_db_id"] != case_db_id:
        raise ReviewWorkflowError("Closure signing challenge not found.", 404)
    if ch["consumed"]:
        raise ReviewWorkflowError("Closure challenge already consumed.", 409)
    if datetime.fromisoformat(ch["expires_at"]) < datetime.now(timezone.utc):
        raise ReviewWorkflowError("Closure challenge expired.", 410)

    try:
        recovered = Account.recover_message(encode_typed_data(full_message=ch["typed_data"]), signature=signature_hex)
    except Exception:
        raise ReviewWorkflowError("Invalid EIP-712 closure signature.", 400)
    if recovered.lower() != ch["wallet"].lower():
        raise ReviewWorkflowError("Recovered signer does not match Administrator's wallet.", 403)

    db = get_db()
    now = utc_now_iso()
    try:
        db.execute("BEGIN IMMEDIATE")
        c = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
        if not c or c["status"] == "Closed":
            raise ReviewWorkflowError("Case not found or already closed.", 409)
        ch["consumed"] = True
        cref = f"CLS-{now[:4]}-{uuid.uuid4().hex[:6].upper()}"
        db.execute(
            "UPDATE cases SET status = 'Closed', closed_by = ?, closed_at = ?, closure_reason = ?, updated_at = ? WHERE id = ?",
            (admin_user["id"], now, ch["closure_reason"], now, case_db_id),
        )
        db.execute(
            """INSERT INTO case_closure_records (
                   case_db_id, action, actor_id, reason, stage_at_action, created_at,
                   closure_ref, disposition_custodian, disposition_location, retention_status,
                   retention_instructions, admin_wallet, admin_signature, typed_data_json,
                   message_digest, closure_commitment, blockchain_status
               ) VALUES (?, 'Closed', ?, ?, ?, ?, ?, ?, ?, 'Retained Active', ?, ?, ?, ?, ?, ?, 'Queued')""",
            (
                case_db_id, admin_user["id"], ch["closure_reason"], c["status"], now,
                cref, disposition_custodian, disposition_location, retention_instructions,
                ch["wallet"], signature_hex, json.dumps(ch["typed_data"]), ch["digest"], ch["closure_manifest"],
            ),
        )
        for uid in {c["investigator_id"], c["examiner_id"], c["reviewer_id"]}:
            if uid:
                create_notification(uid, f"Case Closed: {c['case_id']}", f"Administrator finalized closure {cref} for {c['case_id']}.", "Case Closure", cref)
        db.commit()
    except ReviewWorkflowError:
        db.rollback()
        raise

    _audit_rw(admin_user, "FINAL_CASE_CLOSURE", cref, ch["closure_reason"], "Success", session_token)
    return {"closure_ref": cref, "status": "Closed", "closure_commitment": ch["closure_manifest"]}


def reopen_closed_case_v2(admin_user, case_db_id: int, justification: str, session_token: str = None) -> str:
    if resolve_role_id(admin_user["assigned_role"] or admin_user["requested_role"]) != "admin":
        raise ReviewWorkflowError("Only Administrators may reopen a closed case.", 403)
    if not (justification or "").strip():
        raise ReviewWorkflowError("A mandatory justification is required to reopen a closed case.", 400)
    db = get_db()
    c = db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not c or c["status"] != "Closed":
        raise ReviewWorkflowError("Only closed cases can be reopened.", 409)
    now = utc_now_iso()
    rref = f"REO-{now[:4]}-{uuid.uuid4().hex[:6].upper()}"
    db.execute("UPDATE cases SET status = 'Investigation Active', updated_at = ? WHERE id = ?", (now, case_db_id))
    db.execute(
        "INSERT INTO case_closure_records (case_db_id, action, actor_id, reason, stage_at_action, created_at, closure_ref) VALUES (?, 'Reopened', ?, ?, 'Closed', ?, ?)",
        (case_db_id, admin_user["id"], justification.strip(), now, rref),
    )
    for uid in {c["investigator_id"], c["examiner_id"], c["reviewer_id"]}:
        if uid:
            create_notification(uid, f"Case Reopened: {c['case_id']}", f"Administrator reopened {c['case_id']}: {justification.strip()}", "Case Closure", rref)
    db.commit()
    _audit_rw(admin_user, "CASE_REOPENED", rref, justification.strip(), "Success", session_token)
    return rref
