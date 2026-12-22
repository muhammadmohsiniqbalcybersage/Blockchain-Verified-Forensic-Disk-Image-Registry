"""Centralized Administrator Reports Center, Global Search, 16-Stage Progress Tracker, and Case 360 View."""

from typing import Any, Dict, List, Optional, Tuple
from backend.models.database import get_db
from backend.services.case_service import check_case_closure_prerequisites
from backend.services.case_workflow_service import (
    compute_next_action,
    format_karachi_time,
)

ADMIN_REPORT_CATEGORIES: List[Dict[str, Any]] = [
    {"id": "all", "num": "01", "label": "All Reports", "report_types": [], "source_table": "all"},
    {"id": "case_reports", "num": "02", "label": "Case Reports", "report_types": ["Complete Case Summary Report", "Investigation Progress Report", "Case Timeline Report"], "source_table": "cases"},
    {"id": "investigation_reports", "num": "03", "label": "Investigation Reports", "report_types": ["Investigation Progress Report", "Final Investigation Report", "Investigation Notes Report", "Investigation Summary Report"], "source_table": "investigation_findings"},
    {"id": "examination_reports", "num": "04", "label": "Examination Reports", "report_types": ["Forensic Examination Report", "Examination Progress Report", "Technical Findings Report", "Re-examination Report", "Forensic Examination & Technical Findings Report"], "source_table": "examination_requests"},
    {"id": "evidence_reports", "num": "05", "label": "Evidence Reports", "report_types": ["Evidence Summary Report", "Evidence Registration Summary", "Evidence Registration Certificate"], "source_table": "evidence_items"},
    {"id": "hash_reports", "num": "06", "label": "Hash Reports", "report_types": ["SHA-256 and SHA-512 Hash Certificate", "Cryptographic Hash Verification Certificate"], "source_table": "hash_records"},
    {"id": "blockchain_reports", "num": "07", "label": "Blockchain Reports", "report_types": ["Blockchain Proof Summary", "Blockchain Evidence Anchoring Certificate", "Sepolia Public Testnet Certificate"], "source_table": "blockchain_proofs"},
    {"id": "integrity_reports", "num": "08", "label": "Integrity Verification Reports", "report_types": ["Integrity Verification Report", "Three-Way Integrity Verification Report", "Integrity Incident Report", "Integrity Mismatch Incident Report", "Forensic Evidence Integrity Incident Report", "Three-Way Forensic Integrity Verification Report"], "source_table": "three_way_verifications"},
    {"id": "custody_reports", "num": "09", "label": "Chain of Custody Reports", "report_types": ["Forensic Chain of Custody Certificate", "Chain of Custody Log Report", "Chain of Custody Review Report"], "source_table": "custody_events"},
    {"id": "handover_reports", "num": "10", "label": "Evidence Handover Reports", "report_types": ["DIGITALLY SIGNED FORENSIC EVIDENCE HANDOVER CERTIFICATE", "Dual-Signed Evidence Handover Certificate"], "source_table": "handover_requests"},
    {"id": "signature_reports", "num": "11", "label": "Digital Signature Reports", "report_types": ["Dual-Signed Evidence Handover Certificate", "DIGITALLY SIGNED FORENSIC EVIDENCE HANDOVER CERTIFICATE"], "source_table": "handover_signatures"},
    {"id": "review_reports", "num": "12", "label": "Independent Review Reports", "report_types": ["Independent Review Report", "Blockchain Proof Review Report", "Quality Assurance Findings Report", "Final Review Decision Report", "Review Progress Report", "Review Decision Certificate", "Independent Forensic Review Report"], "source_table": "review_decisions_log"},
    {"id": "correction_reports", "num": "13", "label": "Correction and Resolution Reports", "report_types": ["Correction Request Report", "Re-examination Request Report", "Correction & Resolution Report"], "source_table": "correction_requests"},
    {"id": "audit_reports", "num": "14", "label": "Audit Reports", "report_types": ["System Security & Administrative Audit Report", "Case Timeline Report"], "source_table": "audit_logs"},
    {"id": "closure_reports", "num": "15", "label": "Case Closure Reports", "report_types": ["Final Case Closure & Archive Certificate", "Final Investigation Report"], "source_table": "case_closure_records"},
    {"id": "complete_dossier", "num": "16", "label": "Complete Case Dossier", "report_types": ["Complete Forensic Case Dossier", "Complete Case Summary Report"], "source_table": "cases"},
]

CATEGORY_MAP = {c["id"]: c for c in ADMIN_REPORT_CATEGORIES}

HUMAN_EVENT_LABELS: Dict[str, str] = {
    "CASE_CREATED": "Case Created",
    "Case Created": "Case Created",
    "TEAM_ASSIGNED": "Team Assigned",
    "Team Assigned": "Team Assigned",
    "INVESTIGATOR_REASSIGNED": "Investigator Reassigned",
    "Investigator Reassigned": "Investigator Reassigned",
    "CASE_ACCEPTED": "Investigator Accepted Case",
    "Case Accepted": "Investigator Accepted Case",
    "EXAMINATION_REQUESTED": "Examination Requested",
    "Examination Requested": "Examination Requested",
    "CLARIFICATION_REQUESTED": "Clarification Requested",
    "Clarification Requested": "Clarification Requested",
    "CLARIFICATION_RESPONDED": "Clarification Responded",
    "Clarification Responded": "Clarification Responded",
    "EXAMINATION_ACCEPTED": "Examination Accepted",
    "Examination Accepted": "Examination Accepted",
    "EXAMINATION_IN_PROGRESS": "Examination Started",
    "EXAMINATION_COMPLETED": "Examination Completed",
    "Examination Completed": "Examination Completed",
    "EVIDENCE_REGISTERED": "Evidence Registered",
    "Evidence Registered": "Evidence Registered",
    "HASH_GENERATED": "Hash Generated",
    "BLOCKCHAIN_ANCHORED": "Blockchain Anchored",
    "INTEGRITY_VERIFIED": "Integrity Verified",
    "Integrity Verification Completed": "Integrity Verified",
    "REPORT_GENERATED": "Report Generated",
    "CUSTODY_TRANSFER_REQUESTED": "Custody Transfer Requested",
    "CUSTODY_ACCEPTED": "Evidence Received",
    "SIGNATURE_VERIFIED": "Digital Signature Verified",
    "REVIEW_SUBMITTED": "Review Submitted",
    "Investigation Submitted": "Review Submitted",
    "CORRECTION_REQUESTED": "Correction Requested",
    "CORRECTION_RESOLVED": "Correction Resolved",
    "REVIEW_APPROVED": "Case Review Approved",
    "Review Approved": "Case Review Approved",
    "CASE_CLOSED": "Case Closed",
    "Case Closed": "Case Closed",
}


def _human_event_label(raw: str) -> str:
    if not raw:
        return "Workflow Event"
    if raw in HUMAN_EVENT_LABELS:
        return HUMAN_EVENT_LABELS[raw]
    return raw.replace("_", " ").title()


def get_admin_reports_kpis() -> Dict[str, int]:
    """Return dynamic system-wide KPIs across all cases, evidence, reports, and reviews."""
    db = get_db()
    total_cases = db.execute("SELECT COUNT(*) AS c FROM cases").fetchone()["c"] or 0
    active_investigations = db.execute(
        "SELECT COUNT(*) AS c FROM cases WHERE status NOT IN ('Closed', 'Archived', 'Draft')"
    ).fetchone()["c"] or 0
    registered_evidence = db.execute("SELECT COUNT(*) AS c FROM evidence_items").fetchone()["c"] or 0
    generated_reports = db.execute("SELECT COUNT(*) AS c FROM investigation_reports").fetchone()["c"] or 0
    blockchain_confirmed = db.execute(
        "SELECT COUNT(DISTINCT evidence_db_id) AS c FROM blockchain_proofs WHERE verification_status = 'Confirmed'"
    ).fetchone()["c"] or 0
    integrity_exceptions = db.execute(
        """
        SELECT COUNT(*) AS c FROM evidence_items
        WHERE integrity_status = 'Mismatch'
           OR id IN (SELECT evidence_db_id FROM three_way_verifications WHERE overall_result IN ('INTEGRITY_MISMATCH', 'TAMPER_DETECTED', 'BLOCKCHAIN_VERIFICATION_FAILED'))
        """
    ).fetchone()["c"] or 0
    pending_reviews = db.execute(
        "SELECT COUNT(*) AS c FROM cases WHERE status IN ('Submitted for Review', 'Under Review', 'Awaiting Final Approval')"
    ).fetchone()["c"] or 0
    closed_cases = db.execute("SELECT COUNT(*) AS c FROM cases WHERE status IN ('Closed', 'Archived')").fetchone()["c"] or 0
    return {
        "total_cases": total_cases,
        "active_investigations": active_investigations,
        "registered_evidence": registered_evidence,
        "generated_reports": generated_reports,
        "blockchain_confirmed": blockchain_confirmed,
        "integrity_exceptions": integrity_exceptions,
        "pending_reviews": pending_reviews,
        "closed_cases": closed_cases,
    }


def _find_matching_case_ids(q: str) -> Optional[List[int]]:
    """Search across cases, evidence, hashes, blockchain proofs, verifications, custody, and reports."""
    term = (q or "").strip()
    if not term:
        return None
    like = f"%{term}%"
    db = get_db()
    rows = db.execute(
        """
        SELECT DISTINCT c.id
        FROM cases c
        LEFT JOIN users u_inv ON c.investigator_id = u_inv.id
        LEFT JOIN users u_ex ON c.examiner_id = u_ex.id
        LEFT JOIN users u_rev ON c.reviewer_id = u_rev.id
        LEFT JOIN evidence_items ev ON ev.case_db_id = c.id
        LEFT JOIN blockchain_proofs bp ON bp.case_db_id = c.id
        LEFT JOIN three_way_verifications tv ON tv.case_db_id = c.id
        LEFT JOIN custody_transfers ct ON ct.case_db_id = c.id
        LEFT JOIN handover_requests hr ON hr.case_db_id = c.id
        LEFT JOIN investigation_reports ir ON ir.case_db_id = c.id
        LEFT JOIN report_versions rv ON rv.report_db_id = ir.id
        LEFT JOIN examination_requests er ON er.case_db_id = c.id
        WHERE c.case_id LIKE ?
           OR c.title LIKE ?
           OR c.department LIKE ?
           OR c.category LIKE ?
           OR c.description LIKE ?
           OR u_inv.full_name LIKE ?
           OR u_ex.full_name LIKE ?
           OR u_rev.full_name LIKE ?
           OR ev.evidence_id LIKE ?
           OR ev.filename LIKE ?
           OR ev.sha256_hash LIKE ?
           OR ev.sha512_hash LIKE ?
           OR bp.proof_ref LIKE ?
           OR bp.tx_hash LIKE ?
           OR CAST(bp.block_number AS TEXT) LIKE ?
           OR bp.commitment_hex LIKE ?
           OR tv.verification_ref LIKE ?
           OR ct.transfer_ref LIKE ?
           OR hr.handover_ref LIKE ?
           OR ir.report_id LIKE ?
           OR ir.title LIKE ?
           OR rv.verification_ref LIKE ?
           OR rv.public_token LIKE ?
           OR er.request_ref LIKE ?
        """,
        (like,) * 24,
    ).fetchall()
    return [r["id"] for r in rows]


def _get_category_source_records(cat_id: str, case_ids: Optional[List[int]], q: str) -> List[Dict[str, Any]]:
    """Retrieve underlying operational source records eligible for inspection or PDF generation."""
    db = get_db()
    cat = CATEGORY_MAP.get(cat_id, CATEGORY_MAP["all"])
    src = cat["source_table"]
    if case_ids is not None and len(case_ids) == 0:
        return []

    case_filter_sql = ""
    params: List[Any] = []
    if case_ids is not None:
        placeholders = ",".join("?" for _ in case_ids)
        case_filter_sql = f" AND c.id IN ({placeholders})"
        params.extend(case_ids)

    items: List[Dict[str, Any]] = []
    if src in ("cases", "all"):
        rows = db.execute(
            f"""
            SELECT c.id, c.case_id, c.title, c.status, c.priority, c.department, c.created_at,
                   u_inv.full_name AS investigator_name, u_ex.full_name AS examiner_name
            FROM cases c
            LEFT JOIN users u_inv ON c.investigator_id = u_inv.id
            LEFT JOIN users u_ex ON c.examiner_id = u_ex.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY c.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Case Record",
                "record_ref": r["case_id"],
                "case_id": r["case_id"],
                "title": r["title"],
                "status": r["status"],
                "actor": r["investigator_name"] or r["examiner_name"] or "Administrator",
                "timestamp": r["created_at"],
                "suggested_report_type": "Complete Forensic Case Dossier" if cat_id == "complete_dossier" else "Complete Case Summary Report",
            })
    elif src == "evidence_items":
        rows = db.execute(
            f"""
            SELECT ev.evidence_id, ev.filename, ev.evidence_format, ev.integrity_status, ev.blockchain_status, ev.registered_at,
                   c.case_id, u.full_name AS actor
            FROM evidence_items ev
            JOIN cases c ON ev.case_db_id = c.id
            LEFT JOIN users u ON ev.registered_by = u.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY ev.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": f"Evidence ({r['evidence_format']})",
                "record_ref": r["evidence_id"],
                "case_id": r["case_id"],
                "title": f"{r['filename']} — Integrity: {r['integrity_status']} / Chain: {r['blockchain_status']}",
                "status": r["integrity_status"],
                "actor": r["actor"] or "Examiner",
                "timestamp": r["registered_at"],
                "suggested_report_type": "Evidence Summary Report",
            })
    elif src == "hash_records":
        rows = db.execute(
            f"""
            SELECT hr.record_ref, hr.sha256_hash, hr.verification_result, hr.created_at,
                   hr.calculated_by_name, ev.evidence_id, ev.filename, c.case_id
            FROM hash_records hr
            JOIN evidence_items ev ON hr.evidence_db_id = ev.id
            JOIN cases c ON ev.case_db_id = c.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY hr.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Hash Calculation",
                "record_ref": r["record_ref"] or r["evidence_id"],
                "case_id": r["case_id"],
                "title": f"{r['filename']} — SHA-256: {(r['sha256_hash'] or '')[:24]}...",
                "status": r["verification_result"] or "Recorded",
                "actor": r["calculated_by_name"] or "Examiner",
                "timestamp": r["created_at"],
                "suggested_report_type": "Cryptographic Hash Verification Certificate",
            })
    elif src == "blockchain_proofs":
        rows = db.execute(
            f"""
            SELECT bp.proof_ref, bp.network_name, bp.block_number, bp.verification_status, bp.created_at,
                   ev.evidence_id, c.case_id
            FROM blockchain_proofs bp
            JOIN cases c ON bp.case_db_id = c.id
            LEFT JOIN evidence_items ev ON bp.evidence_db_id = ev.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY bp.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Blockchain Proof",
                "record_ref": r["proof_ref"],
                "case_id": r["case_id"],
                "title": f"{r['evidence_id'] or ''} on {r['network_name']} (Block #{r['block_number']})",
                "status": r["verification_status"],
                "actor": "Blockchain Registry",
                "timestamp": r["created_at"],
                "suggested_report_type": "Blockchain Evidence Anchoring Certificate",
            })
    elif src == "three_way_verifications":
        rows = db.execute(
            f"""
            SELECT tv.verification_ref, tv.overall_result, tv.created_at, ev.evidence_id, c.case_id, u.full_name AS actor
            FROM three_way_verifications tv
            JOIN cases c ON tv.case_db_id = c.id
            LEFT JOIN evidence_items ev ON tv.evidence_db_id = ev.id
            LEFT JOIN users u ON tv.verified_by = u.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY tv.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Three-Way Verification",
                "record_ref": r["verification_ref"],
                "case_id": r["case_id"],
                "title": f"{r['evidence_id'] or ''} — {r['overall_result']}",
                "status": r["overall_result"],
                "actor": r["actor"] or "Examiner",
                "timestamp": r["created_at"],
                "suggested_report_type": "Three-Way Integrity Verification Report",
            })
    elif src == "examination_requests":
        rows = db.execute(
            f"""
            SELECT er.request_ref, er.examination_type, er.status, er.updated_at, er.created_at, c.case_id, u.full_name AS actor
            FROM examination_requests er
            JOIN cases c ON er.case_db_id = c.id
            LEFT JOIN users u ON er.examiner_id = u.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY er.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Examination Request",
                "record_ref": r["request_ref"],
                "case_id": r["case_id"],
                "title": r["examination_type"] or "Forensic Disk Examination",
                "status": r["status"],
                "actor": r["actor"] or "Examiner",
                "timestamp": r["updated_at"] or r["created_at"],
                "suggested_report_type": "Forensic Examination Report",
            })
    elif src in ("custody_events", "handover_requests", "handover_signatures"):
        rows = db.execute(
            f"""
            SELECT ce.event_id, ce.event_type, ce.actor_name, ce.timestamp, ce.blockchain_status, c.case_id, ev.evidence_id
            FROM custody_events ce
            JOIN cases c ON ce.case_db_id = c.id
            LEFT JOIN evidence_items ev ON ce.evidence_db_id = ev.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY ce.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Custody Event",
                "record_ref": r["event_id"],
                "case_id": r["case_id"],
                "title": f"{r['event_type']} ({r['evidence_id'] or 'Evidence'})",
                "status": r["blockchain_status"] or "Recorded",
                "actor": r["actor_name"],
                "timestamp": r["timestamp"],
                "suggested_report_type": "Forensic Chain of Custody Certificate",
            })
    elif src == "investigation_findings":
        rows = db.execute(
            f"""
            SELECT f.id, f.status, f.updated_at, c.case_id, c.title, u.full_name AS actor
            FROM investigation_findings f
            JOIN cases c ON f.case_db_id = c.id
            LEFT JOIN users u ON f.author_id = u.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY f.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Investigation Findings",
                "record_ref": f"FND-{r['id']:05d}",
                "case_id": r["case_id"],
                "title": r["title"],
                "status": r["status"],
                "actor": r["actor"] or "Investigator",
                "timestamp": r["updated_at"],
                "suggested_report_type": "Final Investigation Report",
            })
    elif src == "review_decisions_log":
        rows = db.execute(
            f"""
            SELECT rd.decision_ref, rd.decision, rd.created_at, c.case_id, u.full_name AS actor
            FROM review_decisions_log rd
            JOIN cases c ON rd.case_db_id = c.id
            LEFT JOIN users u ON rd.reviewer_id = u.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY rd.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Review Decision",
                "record_ref": r["decision_ref"],
                "case_id": r["case_id"],
                "title": f"Independent Review: {r['decision']}",
                "status": r["decision"],
                "actor": r["actor"] or "Reviewer",
                "timestamp": r["created_at"],
                "suggested_report_type": "Independent Review Report",
            })
    elif src == "correction_requests":
        rows = db.execute(
            """
            SELECT cr.public_id, cr.record_ref, cr.field_name, cr.status, cr.requested_at, u.full_name AS actor
            FROM correction_requests cr
            LEFT JOIN users u ON cr.requested_by = u.id
            ORDER BY cr.id DESC LIMIT 50
            """
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Correction Request",
                "record_ref": r["public_id"],
                "case_id": r["record_ref"] if (r["record_ref"] or "").startswith("CASE-") else "",
                "title": f"Field correction: {r['field_name']}",
                "status": r["status"],
                "actor": r["actor"] or "User",
                "timestamp": r["requested_at"],
                "suggested_report_type": "Correction Request Report",
            })
    elif src == "audit_logs":
        rows = db.execute(
            """
            SELECT id, actor_name, actor_role, action, record_ref, result, timestamp_utc
            FROM audit_logs
            ORDER BY id DESC LIMIT 40
            """
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Security Audit",
                "record_ref": r["record_ref"] or f"AUD-{r['id']:05d}",
                "case_id": r["record_ref"] if (r["record_ref"] or "").startswith("CASE-") else "",
                "title": f"{_human_event_label(r['action'])} ({r['result']})",
                "status": r["result"],
                "actor": f"{r['actor_name']} ({r['actor_role']})",
                "timestamp": r["timestamp_utc"],
                "suggested_report_type": "System Security & Administrative Audit Report",
            })
    elif src == "case_closure_records":
        rows = db.execute(
            f"""
            SELECT cc.closure_ref, cc.action, cc.created_at, c.case_id, c.title, u.full_name AS actor
            FROM case_closure_records cc
            JOIN cases c ON cc.case_db_id = c.id
            LEFT JOIN users u ON cc.actor_id = u.id
            WHERE 1=1 {case_filter_sql}
            ORDER BY cc.id DESC LIMIT 50
            """,
            params,
        ).fetchall()
        for r in rows:
            items.append({
                "source_type": "Case Closure",
                "record_ref": r["closure_ref"] or r["case_id"],
                "case_id": r["case_id"],
                "title": r["title"],
                "status": r["action"],
                "actor": r["actor"] or "Administrator",
                "timestamp": r["created_at"],
                "suggested_report_type": "Final Case Closure & Archive Certificate",
            })
    return items


def get_admin_reports_center_data(filters: Dict[str, Any] = None) -> Dict[str, Any]:
    """Build complete Admin Reports Center payload with global search, filters, categories, and pagination."""
    db = get_db()
    filters = filters or {}
    q = (filters.get("q") or "").strip()
    cat_id = (filters.get("category") or "all").strip()
    kpi = (filters.get("kpi") or "").strip()
    case_status = (filters.get("case_status") or "").strip()
    case_priority = (filters.get("case_priority") or "").strip()
    report_type = (filters.get("report_type") or "").strip()
    officer_id = (filters.get("officer_id") or "").strip()
    evidence_format = (filters.get("evidence_format") or "").strip()
    integrity_status = (filters.get("integrity_status") or "").strip()
    blockchain_status = (filters.get("blockchain_status") or "").strip()
    review_status = (filters.get("review_status") or "").strip()
    date_from = (filters.get("date_from") or "").strip()
    date_to = (filters.get("date_to") or "").strip()
    sort_by = (filters.get("sort") or "newest").strip()
    page = max(1, int(filters.get("page") or 1))
    per_page = 15

    kpis = get_admin_reports_kpis()
    matching_case_ids = _find_matching_case_ids(q) if q else None

    # Build filtered cases query (for Case Monitoring & Search Results)
    case_clauses = ["1=1"]
    case_params: List[Any] = []
    if matching_case_ids is not None:
        if not matching_case_ids:
            case_clauses.append("1=0")
        else:
            ph = ",".join("?" for _ in matching_case_ids)
            case_clauses.append(f"c.id IN ({ph})")
            case_params.extend(matching_case_ids)

    if kpi == "active_investigations":
        case_clauses.append("c.status NOT IN ('Closed', 'Archived', 'Draft')")
    elif kpi == "registered_evidence":
        case_clauses.append("EXISTS (SELECT 1 FROM evidence_items evf WHERE evf.case_db_id = c.id)")
    elif kpi == "blockchain_confirmed":
        case_clauses.append("EXISTS (SELECT 1 FROM blockchain_proofs bpf WHERE bpf.case_db_id = c.id AND bpf.verification_status = 'Confirmed')")
    elif kpi == "integrity_exceptions":
        case_clauses.append("EXISTS (SELECT 1 FROM evidence_items evi WHERE evi.case_db_id = c.id AND evi.integrity_status = 'Mismatch')")
    elif kpi == "pending_reviews":
        case_clauses.append("c.status IN ('Submitted for Review', 'Under Review', 'Awaiting Final Approval')")
    elif kpi == "closed_cases":
        case_clauses.append("c.status IN ('Closed', 'Archived')")

    if case_status:
        case_clauses.append("c.status = ?")
        case_params.append(case_status)
    if case_priority:
        case_clauses.append("c.priority = ?")
        case_params.append(case_priority)
    if officer_id and officer_id.isdigit():
        oid = int(officer_id)
        case_clauses.append("(c.investigator_id = ? OR c.examiner_id = ? OR c.reviewer_id = ?)")
        case_params.extend([oid, oid, oid])
    if evidence_format:
        case_clauses.append("EXISTS (SELECT 1 FROM evidence_items evm WHERE evm.case_db_id = c.id AND evm.evidence_format = ?)")
        case_params.append(evidence_format)
    if integrity_status:
        case_clauses.append("EXISTS (SELECT 1 FROM evidence_items evs WHERE evs.case_db_id = c.id AND evs.integrity_status = ?)")
        case_params.append(integrity_status)
    if blockchain_status:
        case_clauses.append("EXISTS (SELECT 1 FROM evidence_items evb WHERE evb.case_db_id = c.id AND evb.blockchain_status = ?)")
        case_params.append(blockchain_status)
    if review_status:
        case_clauses.append("EXISTS (SELECT 1 FROM review_submissions rvs WHERE rvs.case_db_id = c.id AND rvs.status = ?)")
        case_params.append(review_status)
    if date_from:
        case_clauses.append("substr(c.created_at, 1, 10) >= ?")
        case_params.append(date_from)
    if date_to:
        case_clauses.append("substr(c.created_at, 1, 10) <= ?")
        case_params.append(date_to)

    order_sql = {
        "oldest": "c.id ASC",
        "case_id": "c.case_id ASC",
        "priority": "CASE c.priority WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, c.id DESC",
    }.get(sort_by, "c.id DESC")

    where_cases = " AND ".join(case_clauses)
    total_cases_matched = db.execute(f"SELECT COUNT(*) AS cnt FROM cases c WHERE {where_cases}", case_params).fetchone()["cnt"] or 0

    case_rows = db.execute(
        f"""
        SELECT c.*,
               u_inv.full_name AS investigator_name,
               u_ex.full_name AS examiner_name,
               u_rev.full_name AS reviewer_name,
               (SELECT COUNT(*) FROM evidence_items e WHERE e.case_db_id = c.id) AS evidence_count,
               (SELECT COUNT(*) FROM investigation_reports r WHERE r.case_db_id = c.id) AS report_count,
               (SELECT COUNT(*) FROM blockchain_proofs bp WHERE bp.case_db_id = c.id AND bp.verification_status = 'Confirmed') AS proof_count
        FROM cases c
        LEFT JOIN users u_inv ON c.investigator_id = u_inv.id
        LEFT JOIN users u_ex ON c.examiner_id = u_ex.id
        LEFT JOIN users u_rev ON c.reviewer_id = u_rev.id
        WHERE {where_cases}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        case_params + [per_page, (page - 1) * per_page],
    ).fetchall()

    cases_list = []
    for cr in case_rows:
        d = dict(cr)
        prog = compute_admin_16_stage_progress(cr)
        d["progress_pct"] = prog["progress_pct"]
        d["next_action"] = prog["next_action"]
        d["responsible_officer"] = prog["responsible_officer"]
        cases_list.append(d)

    # Reports query (ALL roles visible to Admin!)
    rep_clauses = ["1=1"]
    rep_params: List[Any] = []
    if matching_case_ids is not None:
        if not matching_case_ids:
            rep_clauses.append("1=0")
        else:
            ph = ",".join("?" for _ in matching_case_ids)
            rep_clauses.append(f"ir.case_db_id IN ({ph})")
            rep_params.extend(matching_case_ids)
    if report_type:
        rep_clauses.append("ir.report_type = ?")
        rep_params.append(report_type)
    elif cat_id in CATEGORY_MAP and CATEGORY_MAP[cat_id]["report_types"]:
        rts = CATEGORY_MAP[cat_id]["report_types"]
        ph = ",".join("?" for _ in rts)
        rep_clauses.append(f"ir.report_type IN ({ph})")
        rep_params.extend(rts)
    if officer_id and officer_id.isdigit():
        rep_clauses.append("ir.author_id = ?")
        rep_params.append(int(officer_id))
    if date_from:
        rep_clauses.append("substr(ir.created_at, 1, 10) >= ?")
        rep_params.append(date_from)
    if date_to:
        rep_clauses.append("substr(ir.created_at, 1, 10) <= ?")
        rep_params.append(date_to)

    where_reps = " AND ".join(rep_clauses)
    rep_order = "ir.id ASC" if sort_by == "oldest" else "ir.id DESC"
    total_reports_matched = db.execute(f"SELECT COUNT(*) AS cnt FROM investigation_reports ir WHERE {where_reps}", rep_params).fetchone()["cnt"] or 0

    rep_rows = db.execute(
        f"""
        SELECT ir.*, c.case_id, c.title AS case_title, c.status AS case_status,
               u.full_name AS author_name, u.assigned_role AS author_role,
               rv.id AS version_id, rv.version_label, rv.verification_ref, rv.public_token,
               rv.sha256_digest, rv.blockchain_status, rv.tx_hash, rv.block_number, rv.is_certificate,
               rv.revoked_at
        FROM investigation_reports ir
        JOIN cases c ON ir.case_db_id = c.id
        LEFT JOIN users u ON ir.author_id = u.id
        LEFT JOIN report_versions rv ON rv.report_db_id = ir.id
            AND rv.id = (SELECT MAX(rv2.id) FROM report_versions rv2 WHERE rv2.report_db_id = ir.id)
        WHERE {where_reps}
        ORDER BY {rep_order}
        LIMIT ? OFFSET ?
        """,
        rep_params + [per_page, (page - 1) * per_page],
    ).fetchall()

    source_records = _get_category_source_records(cat_id, matching_case_ids, q)

    officers = db.execute(
        "SELECT id, full_name, assigned_role, requested_role FROM users WHERE account_status = 'Active' ORDER BY full_name ASC"
    ).fetchall()

    return {
        "kpis": kpis,
        "categories": ADMIN_REPORT_CATEGORIES,
        "active_category": cat_id,
        "cases": cases_list,
        "total_cases_matched": total_cases_matched,
        "reports": [dict(r) for r in rep_rows],
        "total_reports_matched": total_reports_matched,
        "source_records": source_records,
        "officers": [dict(o) for o in officers],
        "page": page,
        "per_page": per_page,
        "total_pages": max(1, (max(total_cases_matched, total_reports_matched) + per_page - 1) // per_page),
        "filters": filters,
        "q": q,
        "kpi": kpi,
    }


def compute_admin_16_stage_progress(case_row) -> Dict[str, Any]:
    """Compute the 16-stage dynamic progress tracker across all mandatory case items."""
    db = get_db()
    cid = case_row["id"]
    status = case_row["status"]

    exams = db.execute("SELECT * FROM examination_requests WHERE case_db_id = ?", (cid,)).fetchall()
    ev_items = db.execute("SELECT * FROM evidence_items WHERE case_db_id = ?", (cid,)).fetchall()
    proofs = db.execute("SELECT * FROM blockchain_proofs WHERE case_db_id = ?", (cid,)).fetchall()
    verifs = db.execute("SELECT * FROM three_way_verifications WHERE case_db_id = ? ORDER BY id DESC", (cid,)).fetchall()
    handovers = db.execute("SELECT * FROM handover_requests WHERE case_db_id = ?", (cid,)).fetchall()
    transfers = db.execute("SELECT * FROM custody_transfers WHERE case_db_id = ?", (cid,)).fetchall()
    review_subs = db.execute("SELECT * FROM review_submissions WHERE case_db_id = ? ORDER BY id DESC", (cid,)).fetchall()
    review_decs = db.execute("SELECT * FROM review_decisions_log WHERE case_db_id = ? ORDER BY id DESC", (cid,)).fetchall()
    corrections = db.execute(
        "SELECT * FROM correction_requests WHERE record_ref = ? OR (record_type = 'case' AND record_id = ?)",
        (case_row["case_id"], cid),
    ).fetchall()
    closures = db.execute("SELECT * FROM case_closure_records WHERE case_db_id = ?", (cid,)).fetchall()

    has_team = bool(case_row["investigator_id"] and case_row["examiner_id"] and case_row["reviewer_id"])
    has_accepted = bool(case_row["accepted_at"]) or status not in ("Created", "Unassigned", "Team Assigned", "Awaiting Acceptance", "Draft")
    exam_requested = len(exams) > 0
    exam_accepted = exam_requested and all(e["status"] in ("Accepted", "In Progress", "Completed") for e in exams)
    exam_any_accepted = exam_requested and any(e["status"] in ("Accepted", "In Progress", "Completed") for e in exams)
    ev_registered = len(ev_items) > 0
    all_hashed = ev_registered and all(bool(e["sha256_hash"]) and bool(e["sha512_hash"]) for e in ev_items)

    anchored_ev_ids = {p["evidence_db_id"] for p in proofs if p["verification_status"] == "Confirmed"}
    all_anchored = ev_registered and all((e["blockchain_status"] == "Anchored" or e["id"] in anchored_ev_ids) for e in ev_items)
    any_anchored = ev_registered and (any(e["blockchain_status"] == "Anchored" for e in ev_items) or len(anchored_ev_ids) > 0)

    has_mismatch = any(e["integrity_status"] == "Mismatch" for e in ev_items) or (
        verifs and verifs[0]["overall_result"] in ("INTEGRITY_MISMATCH", "TAMPER_DETECTED", "BLOCKCHAIN_VERIFICATION_FAILED")
    )
    all_verified = ev_registered and not has_mismatch and all(e["integrity_status"] == "Verified" for e in ev_items)
    exam_completed = exam_requested and all(e["status"] == "Completed" for e in exams)

    handover_done = ev_registered and any(
        (h["status"] == "Completed" for h in handovers)
    ) or any(t["status"] == "Accepted" for t in transfers) or (ev_registered and all(e["current_custodian_id"] != case_row["examiner_id"] for e in ev_items))
    handover_in_prog = any(h["status"] in ("Pending Sender Signature", "Pending Receiver Signature", "Awaiting Blockchain") for h in handovers) or any(t["status"] == "Pending" for t in transfers)

    submitted_review = status in ("Submitted for Review", "Under Review", "Awaiting Final Approval", "Closed", "Archived") or (
        len(review_subs) > 0 and review_subs[0]["status"] not in ("Returned", "Rejected")
    )
    latest_dec = review_decs[0]["decision"] if review_decs else ""
    review_approved = status in ("Awaiting Final Approval", "Closed", "Archived") or latest_dec == "Approved"
    review_failed = latest_dec in ("Rejected", "Returned for Correction") or status == "Re-examination Required"

    pending_corr = any(c["status"] == "Pending" for c in corrections)
    all_corr_resolved = len(corrections) > 0 and not pending_corr

    final_approved = status in ("Closed", "Archived") or len(closures) > 0
    case_closed = status in ("Closed", "Archived")

    stages = [
        (1, "Case Created", "completed"),
        (2, "Team Assigned", "completed" if has_team else "pending"),
        (3, "Investigation Started", "completed" if has_accepted else ("pending" if has_team else "upcoming")),
        (4, "Examination Requested", "completed" if exam_requested else ("pending" if has_accepted else "upcoming")),
        (5, "Examination Accepted", "completed" if exam_accepted else ("active" if exam_any_accepted else ("pending" if exam_requested else "upcoming"))),
        (6, "Evidence Registered", "completed" if ev_registered else ("pending" if exam_any_accepted else "upcoming")),
        (7, "Hash Generated", "completed" if all_hashed else ("active" if ev_registered else "upcoming")),
        (8, "Blockchain Anchored", "completed" if all_anchored else ("active" if any_anchored else ("pending" if all_hashed else "upcoming"))),
        (9, "Integrity Verified", "failed" if has_mismatch else ("completed" if all_verified else ("pending" if all_anchored else "upcoming"))),
        (10, "Examination Completed", "completed" if exam_completed else ("active" if exam_any_accepted else "upcoming")),
        (11, "Evidence Handover", "completed" if handover_done else ("active" if handover_in_prog else ("pending" if exam_completed else "upcoming"))),
        (12, "Investigation Submitted", "completed" if submitted_review else ("pending" if exam_completed else "upcoming")),
        (13, "Independent Review", "failed" if review_failed else ("completed" if review_approved else ("active" if submitted_review else "upcoming"))),
        (14, "Corrections Resolved", "pending" if pending_corr else ("completed" if all_corr_resolved else "upcoming")),
        (15, "Final Approval", "completed" if final_approved else ("pending" if review_approved else "upcoming")),
        (16, "Case Closed", "completed" if case_closed else "upcoming"),
    ]

    completed_cnt = sum(1 for _, _, st in stages if st == "completed")
    pending_cnt = sum(1 for _, _, st in stages if st in ("pending", "active"))
    failed_cnt = sum(1 for _, _, st in stages if st == "failed")
    pct = round((completed_cnt / len(stages)) * 100)

    next_info = compute_next_action(case_row)
    blockers = [label for _, label, st in stages if st == "failed"]
    if pending_corr:
        blockers.append("Pending metadata correction approval")

    return {
        "stages": [{"step": n, "label": lbl, "state": st} for n, lbl, st in stages],
        "progress_pct": pct,
        "completed_count": completed_cnt,
        "pending_count": pending_cnt,
        "failed_count": failed_cnt,
        "responsible_officer": f"{next_info['responsible_name']} ({next_info['responsible_role']})",
        "next_action": next_info["next_action"],
        "blockers": blockers,
    }


def get_case_360_details(case_id_str: str) -> Optional[Dict[str, Any]]:
    """Build the complete 360-degree monitoring & timeline dataset for a single case."""
    db = get_db()
    case_row = db.execute(
        """
        SELECT c.*,
               u_cre.full_name AS created_by_name,
               u_inv.full_name AS investigator_name,
               u_ex.full_name AS examiner_name,
               u_rev.full_name AS reviewer_name
        FROM cases c
        LEFT JOIN users u_cre ON c.created_by = u_cre.id
        LEFT JOIN users u_inv ON c.investigator_id = u_inv.id
        LEFT JOIN users u_ex ON c.examiner_id = u_ex.id
        LEFT JOIN users u_rev ON c.reviewer_id = u_rev.id
        WHERE c.case_id = ?
        """,
        (case_id_str,),
    ).fetchone()
    if not case_row:
        return None
    cid = case_row["id"]

    assignments = db.execute(
        """
        SELECT ca.*, u.full_name AS user_name
        FROM case_assignments ca
        LEFT JOIN users u ON ca.user_id = u.id
        WHERE ca.case_db_id = ?
        ORDER BY ca.id DESC
        """,
        (cid,),
    ).fetchall()

    notes = db.execute(
        "SELECT n.*, u.full_name AS author_name FROM investigation_notes n LEFT JOIN users u ON n.author_id = u.id WHERE n.case_db_id = ? ORDER BY n.id DESC",
        (cid,),
    ).fetchall()

    inv_findings = db.execute(
        "SELECT f.*, u.full_name AS investigator_name FROM investigation_findings f LEFT JOIN users u ON f.author_id = u.id WHERE f.case_db_id = ? ORDER BY f.id DESC",
        (cid,),
    ).fetchall()

    exams = db.execute(
        """
        SELECT er.*, u_req.full_name AS requester_name, u_ex.full_name AS examiner_name
        FROM examination_requests er
        LEFT JOIN users u_req ON er.requested_by = u_req.id
        LEFT JOIN users u_ex ON er.examiner_id = u_ex.id
        WHERE er.case_db_id = ? ORDER BY er.id DESC
        """,
        (cid,),
    ).fetchall()

    tech_findings = db.execute(
        "SELECT tf.*, u.full_name AS examiner_name FROM technical_findings tf LEFT JOIN users u ON tf.examiner_id = u.id WHERE tf.case_db_id = ? ORDER BY tf.version_number DESC",
        (cid,),
    ).fetchall()

    ev_items = db.execute(
        """
        SELECT ev.*, u_reg.full_name AS registered_by_name, u_cust.full_name AS custodian_name
        FROM evidence_items ev
        LEFT JOIN users u_reg ON ev.registered_by = u_reg.id
        LEFT JOIN users u_cust ON ev.current_custodian_id = u_cust.id
        WHERE ev.case_db_id = ? ORDER BY ev.id DESC
        """,
        (cid,),
    ).fetchall()

    hash_records = db.execute(
        """
        SELECT hr.*, ev.evidence_id, ev.filename
        FROM hash_records hr
        JOIN evidence_items ev ON hr.evidence_db_id = ev.id
        WHERE ev.case_db_id = ? ORDER BY hr.id DESC
        """,
        (cid,),
    ).fetchall()

    proofs = db.execute(
        "SELECT bp.*, ev.evidence_id, ev.filename FROM blockchain_proofs bp LEFT JOIN evidence_items ev ON bp.evidence_db_id = ev.id WHERE bp.case_db_id = ? ORDER BY bp.id DESC",
        (cid,),
    ).fetchall()

    verifs = db.execute(
        "SELECT tv.*, ev.evidence_id, ev.filename, u.full_name AS verifier_name FROM three_way_verifications tv LEFT JOIN evidence_items ev ON tv.evidence_db_id = ev.id LEFT JOIN users u ON tv.verified_by = u.id WHERE tv.case_db_id = ? ORDER BY tv.id DESC",
        (cid,),
    ).fetchall()

    custody_events = db.execute(
        "SELECT ce.*, ev.evidence_id, ev.filename FROM custody_events ce LEFT JOIN evidence_items ev ON ce.evidence_db_id = ev.id WHERE ce.case_db_id = ? ORDER BY ce.id DESC",
        (cid,),
    ).fetchall()

    custody_periods = db.execute(
        "SELECT cp.*, ev.evidence_id, u.full_name AS custodian_name FROM custody_possession_periods cp LEFT JOIN evidence_items ev ON cp.evidence_db_id = ev.id LEFT JOIN users u ON cp.custodian_id = u.id WHERE cp.case_db_id = ? ORDER BY cp.id ASC",
        (cid,),
    ).fetchall()

    transfers = db.execute(
        "SELECT ct.*, ev.evidence_id, u_f.full_name AS from_name, u_t.full_name AS to_name FROM custody_transfers ct LEFT JOIN evidence_items ev ON ct.evidence_db_id = ev.id LEFT JOIN users u_f ON ct.from_user_id = u_f.id LEFT JOIN users u_t ON ct.to_user_id = u_t.id WHERE ct.case_db_id = ? ORDER BY ct.id DESC",
        (cid,),
    ).fetchall()

    handovers = db.execute(
        "SELECT hr.*, ev.evidence_id, u_s.full_name AS sender_name, u_r.full_name AS receiver_name FROM handover_requests hr LEFT JOIN evidence_items ev ON hr.evidence_db_id = ev.id LEFT JOIN users u_s ON hr.sender_user_id = u_s.id LEFT JOIN users u_r ON hr.receiver_user_id = u_r.id WHERE hr.case_db_id = ? ORDER BY hr.id DESC",
        (cid,),
    ).fetchall()

    review_subs = db.execute(
        "SELECT rs.*, u_s.full_name AS submitted_by_name, u_r.full_name AS reviewer_name FROM review_submissions rs LEFT JOIN users u_s ON rs.submitted_by = u_s.id LEFT JOIN users u_r ON rs.reviewer_id = u_r.id WHERE rs.case_db_id = ? ORDER BY rs.id DESC",
        (cid,),
    ).fetchall()

    review_decs = db.execute(
        "SELECT rd.*, u.full_name AS reviewer_name FROM review_decisions_log rd LEFT JOIN users u ON rd.reviewer_id = u.id WHERE rd.case_db_id = ? ORDER BY rd.id DESC",
        (cid,),
    ).fetchall()

    review_findings = db.execute(
        "SELECT rf.*, u.full_name AS reviewer_name FROM review_findings rf LEFT JOIN users u ON rf.reviewer_id = u.id WHERE rf.case_db_id = ? ORDER BY rf.id DESC",
        (cid,),
    ).fetchall()

    corrections = db.execute(
        "SELECT cr.*, u_req.full_name AS requester_name, u_rev.full_name AS reviewer_name FROM correction_requests cr LEFT JOIN users u_req ON cr.requested_by = u_req.id LEFT JOIN users u_rev ON cr.reviewed_by = u_rev.id WHERE cr.record_ref = ? OR (cr.record_type = 'case' AND cr.record_id = ?) ORDER BY cr.id DESC",
        (case_id_str, cid),
    ).fetchall()

    closures = db.execute(
        "SELECT cc.*, u.full_name AS closed_by_name FROM case_closure_records cc LEFT JOIN users u ON cc.actor_id = u.id WHERE cc.case_db_id = ? ORDER BY cc.id DESC",
        (cid,),
    ).fetchall()

    reports = db.execute(
        """
        SELECT ir.*, u.full_name AS author_name, u.assigned_role AS author_role,
               rv.id AS version_id, rv.version_label, rv.verification_ref, rv.public_token,
               rv.sha256_digest, rv.blockchain_status, rv.tx_hash, rv.block_number
        FROM investigation_reports ir
        LEFT JOIN users u ON ir.author_id = u.id
        LEFT JOIN report_versions rv ON rv.report_db_id = ir.id
            AND rv.id = (SELECT MAX(rv2.id) FROM report_versions rv2 WHERE rv2.report_db_id = ir.id)
        WHERE ir.case_db_id = ? ORDER BY ir.id DESC
        """,
        (cid,),
    ).fetchall()

    # Unified Chronological Activity Timeline (human-readable)
    timeline: List[Dict[str, Any]] = []
    hist_rows = db.execute("SELECT * FROM case_history WHERE case_db_id = ? ORDER BY timestamp ASC, id ASC", (cid,)).fetchall()
    for h in hist_rows:
        timeline.append({
            "timestamp": h["timestamp"],
            "timestamp_pkt": format_karachi_time(h["timestamp"]),
            "actor_name": h["actor_name"],
            "actor_role": h["actor_role"],
            "action": _human_event_label(h["event_type"]),
            "reference": h["event_id"],
            "result": h["new_value"] or h["reason"] or "Recorded",
            "section_anchor": "#sec-history",
        })
    for bp in proofs:
        timeline.append({
            "timestamp": bp["created_at"],
            "timestamp_pkt": format_karachi_time(bp["created_at"]),
            "actor_name": case_row["examiner_name"] or "Forensic Examiner",
            "actor_role": "Forensic Examiner",
            "action": "Blockchain Anchored",
            "reference": bp["proof_ref"],
            "result": f"{bp['verification_status']} (Block #{bp['block_number']})",
            "section_anchor": "#sec-blockchain",
        })
    for v in verifs:
        timeline.append({
            "timestamp": v["created_at"],
            "timestamp_pkt": format_karachi_time(v["created_at"]),
            "actor_name": v["verifier_name"] or "Forensic Examiner",
            "actor_role": (v["verified_by_role"] or "examiner").title(),
            "action": "Integrity Verified" if "VERIFIED" in (v["overall_result"] or "") else "Integrity Check Executed",
            "reference": v["verification_ref"],
            "result": v["overall_result"],
            "section_anchor": "#sec-integrity",
        })
    for rpt in reports:
        timeline.append({
            "timestamp": rpt["created_at"],
            "timestamp_pkt": format_karachi_time(rpt["created_at"]),
            "actor_name": rpt["author_name"] or "Authorized Officer",
            "actor_role": (rpt["author_role"] or "Officer").title(),
            "action": "Report Generated",
            "reference": rpt["report_id"],
            "result": f"{rpt['report_type']} ({rpt['status']})",
            "section_anchor": "#sec-reports",
        })
    timeline.sort(key=lambda x: x["timestamp"] or "")

    return {
        "case": dict(case_row),
        "progress": compute_admin_16_stage_progress(case_row),
        "closure_prereqs": check_case_closure_prerequisites(case_row),
        "assignments": [dict(a) for a in assignments],
        "notes": [dict(n) for n in notes],
        "inv_findings": [dict(f) for f in inv_findings],
        "exams": [dict(e) for e in exams],
        "tech_findings": [dict(t) for t in tech_findings],
        "evidence": [dict(e) for e in ev_items],
        "hash_records": [dict(h) for h in hash_records],
        "proofs": [dict(p) for p in proofs],
        "verifications": [dict(v) for v in verifs],
        "custody_events": [dict(c) for c in custody_events],
        "custody_periods": [dict(p) for p in custody_periods],
        "transfers": [dict(t) for t in transfers],
        "handovers": [dict(h) for h in handovers],
        "review_subs": [dict(s) for s in review_subs],
        "review_decs": [dict(d) for d in review_decs],
        "review_findings": [dict(f) for f in review_findings],
        "corrections": [dict(c) for c in corrections],
        "closures": [dict(c) for c in closures],
        "reports": [dict(r) for r in reports],
        "timeline": timeline,
    }
