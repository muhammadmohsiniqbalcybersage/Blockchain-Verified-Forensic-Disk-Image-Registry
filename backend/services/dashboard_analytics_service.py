"""Role-Scoped Live SQLite Analytics Service for All 4 Dashboards."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from backend.models.database import get_db


def _cutoff_iso(days: int) -> str:
    d = max(1, min(int(days or 30), 365))
    return (datetime.now(timezone.utc) - timedelta(days=d)).replace(microsecond=0).isoformat()


def get_admin_analytics(days: int = 30, network: str = "all") -> Dict[str, Any]:
    db = get_db()
    cutoff = _cutoff_iso(days)
    net = (network or "all").strip().lower()

    # 1. Case Status Distribution (Doughnut)
    case_rows = db.execute(
        "SELECT COALESCE(status, 'Unknown') AS label, COUNT(*) AS cnt FROM cases GROUP BY status ORDER BY cnt DESC"
    ).fetchall()
    case_dist = [{"label": r["label"], "count": int(r["cnt"])} for r in case_rows]

    # 2. Blockchain Activity over time (Area/Line)
    tx_sql = """
        SELECT substr(submitted_at, 1, 10) AS day, status, COUNT(*) AS cnt
        FROM blockchain_transactions
        WHERE submitted_at >= ?
    """
    tx_params: List[Any] = [cutoff]
    if net == "ganache":
        tx_sql += " AND LOWER(network_name) LIKE '%ganache%'"
    elif net == "sepolia":
        tx_sql += " AND LOWER(network_name) LIKE '%sepolia%'"
    tx_sql += " GROUP BY day, status ORDER BY day ASC"
    tx_rows = db.execute(tx_sql, tx_params).fetchall()

    days_map: Dict[str, Dict[str, int]] = {}
    for r in tx_rows:
        d = r["day"] or "Unknown"
        bucket = days_map.setdefault(d, {"confirmed": 0, "pending": 0, "failed": 0, "total": 0})
        st = (r["status"] or "").lower()
        c = int(r["cnt"])
        bucket["total"] += c
        if "confirm" in st or st == "success":
            bucket["confirmed"] += c
        elif "fail" in st or "revert" in st or "error" in st:
            bucket["failed"] += c
        else:
            bucket["pending"] += c

    sorted_days = sorted(days_map.keys())
    bc_activity = {
        "labels": sorted_days,
        "total": [days_map[d]["total"] for d in sorted_days],
        "confirmed": [days_map[d]["confirmed"] for d in sorted_days],
        "pending": [days_map[d]["pending"] for d in sorted_days],
        "failed": [days_map[d]["failed"] for d in sorted_days],
    }

    # 3. Evidence Integrity Overview (Horizontal Bar)
    ev_rows = db.execute("SELECT integrity_status FROM evidence_items").fetchall()
    integ_counts = {
        "Verified": 0,
        "Integrity Mismatch": 0,
        "Pending Verification": 0,
        "Verification Unavailable": 0,
    }
    for r in ev_rows:
        st = (r["integrity_status"] or "").strip()
        if st == "Verified":
            integ_counts["Verified"] += 1
        elif st == "Mismatch":
            integ_counts["Integrity Mismatch"] += 1
        elif "Unavailable" in st or "Offline" in st:
            integ_counts["Verification Unavailable"] += 1
        else:
            integ_counts["Pending Verification"] += 1

    return {
        "ok": True,
        "days": int(days),
        "network": net,
        "case_status_distribution": case_dist,
        "blockchain_activity": bc_activity,
        "evidence_integrity_overview": [{"label": k, "count": v} for k, v in integ_counts.items()],
    }


def get_investigator_analytics(user_id: int, days: int = 30) -> Dict[str, Any]:
    db = get_db()
    cutoff = _cutoff_iso(days)

    # 1. Investigation Status (Doughnut) - strictly assigned to this investigator
    st_rows = db.execute(
        "SELECT COALESCE(status, 'Unknown') AS label, COUNT(*) AS cnt FROM cases WHERE investigator_id = ? GROUP BY status ORDER BY cnt DESC",
        (user_id,),
    ).fetchall()
    inv_status = [{"label": r["label"], "count": int(r["cnt"])} for r in st_rows]

    # 2. Investigation Activity over time (Bar/Line)
    act_rows = db.execute(
        """
        SELECT substr(ch.timestamp, 1, 10) AS day, COUNT(*) AS cnt
        FROM case_history ch
        JOIN cases c ON ch.case_db_id = c.id
        WHERE c.investigator_id = ? AND ch.timestamp >= ?
        GROUP BY day
        ORDER BY day ASC
        """,
        (user_id, cutoff),
    ).fetchall()
    activity = {
        "labels": [r["day"] for r in act_rows],
        "counts": [int(r["cnt"]) for r in act_rows],
    }

    # 3. Case Priority Distribution
    pri_rows = db.execute(
        "SELECT COALESCE(priority, 'Medium') AS label, COUNT(*) AS cnt FROM cases WHERE investigator_id = ? GROUP BY priority ORDER BY cnt DESC",
        (user_id,),
    ).fetchall()
    priorities = [{"label": r["label"], "count": int(r["cnt"])} for r in pri_rows]

    return {
        "ok": True,
        "days": int(days),
        "investigation_status": inv_status,
        "investigation_activity": activity,
        "case_priority_distribution": priorities,
    }


def get_examiner_analytics(user_id: int, days: int = 30) -> Dict[str, Any]:
    db = get_db()
    cutoff = _cutoff_iso(days)

    # 1. Evidence Processing Status (mutually exclusive)
    ev_rows = db.execute(
        """
        SELECT e.id, e.sha256_hash, e.integrity_status,
               (SELECT COUNT(*) FROM blockchain_proofs bp WHERE bp.evidence_db_id = e.id) AS proof_cnt,
               (SELECT COUNT(*) FROM hash_jobs hj WHERE hj.evidence_db_id = e.id AND hj.status = 'Running') AS running_cnt
        FROM evidence_items e
        JOIN cases c ON e.case_db_id = c.id
        WHERE c.examiner_id = ?
        """,
        (user_id,),
    ).fetchall()
    proc_counts = {"Registered": 0, "Processing": 0, "Hashed": 0, "Anchored": 0, "Failed": 0}
    for r in ev_rows:
        if r["integrity_status"] == "Mismatch":
            proc_counts["Failed"] += 1
        elif int(r["proof_cnt"] or 0) > 0:
            proc_counts["Anchored"] += 1
        elif int(r["running_cnt"] or 0) > 0:
            proc_counts["Processing"] += 1
        elif r["sha256_hash"]:
            proc_counts["Hashed"] += 1
        else:
            proc_counts["Registered"] += 1

    # 2. Daily Evidence Registration Activity
    reg_rows = db.execute(
        """
        SELECT substr(e.registered_at, 1, 10) AS day, COUNT(*) AS cnt
        FROM evidence_items e
        JOIN cases c ON e.case_db_id = c.id
        WHERE c.examiner_id = ? AND e.registered_at >= ?
        GROUP BY day
        ORDER BY day ASC
        """,
        (user_id, cutoff),
    ).fetchall()
    reg_activity = {
        "labels": [r["day"] for r in reg_rows],
        "counts": [int(r["cnt"]) for r in reg_rows],
    }

    # 3. Blockchain Anchoring Status
    tx_rows = db.execute(
        """
        SELECT bt.status, COUNT(*) AS cnt
        FROM blockchain_transactions bt
        JOIN cases c ON bt.case_db_id = c.id
        WHERE c.examiner_id = ?
        GROUP BY bt.status
        """,
        (user_id,),
    ).fetchall()
    anchoring = {"Successfully Anchored": 0, "Pending Anchoring": 0, "Failed Anchoring": 0}
    for r in tx_rows:
        st = (r["status"] or "").lower()
        cnt = int(r["cnt"])
        if "confirm" in st or st == "success":
            anchoring["Successfully Anchored"] += cnt
        elif "fail" in st or "revert" in st or "error" in st:
            anchoring["Failed Anchoring"] += cnt
        else:
            anchoring["Pending Anchoring"] += cnt

    return {
        "ok": True,
        "days": int(days),
        "processing_status": [{"label": k, "count": v} for k, v in proc_counts.items()],
        "registration_activity": reg_activity,
        "anchoring_status": [{"label": k, "count": v} for k, v in anchoring.items()],
    }


def get_reviewer_analytics(user_id: int, days: int = 30) -> Dict[str, Any]:
    db = get_db()
    cutoff = _cutoff_iso(days)

    # 1. Integrity Verification Results (Doughnut)
    ver_rows = db.execute(
        """
        SELECT twv.overall_result, COUNT(*) AS cnt
        FROM three_way_verifications twv
        JOIN cases c ON twv.case_db_id = c.id
        WHERE c.reviewer_id = ?
        GROUP BY twv.overall_result
        """,
        (user_id,),
    ).fetchall()
    ver_counts = {
        "Verified": 0,
        "Integrity Mismatch": 0,
        "Verification Incomplete": 0,
        "Blockchain Unavailable": 0,
    }
    for r in ver_rows:
        res = (r["overall_result"] or "").upper()
        cnt = int(r["cnt"])
        if res == "INTEGRITY_VERIFIED":
            ver_counts["Verified"] += cnt
        elif "MISMATCH" in res or "TAMPER" in res or "FAILED" in res:
            ver_counts["Integrity Mismatch"] += cnt
        elif "UNAVAILABLE" in res or "OFFLINE" in res:
            ver_counts["Blockchain Unavailable"] += cnt
        else:
            ver_counts["Verification Incomplete"] += cnt

    # 2. Review Decisions (Bar)
    dec_rows = db.execute(
        """
        SELECT rdl.decision, COUNT(*) AS cnt
        FROM review_decisions_log rdl
        JOIN cases c ON rdl.case_db_id = c.id
        WHERE c.reviewer_id = ?
        GROUP BY rdl.decision
        """,
        (user_id,),
    ).fetchall()
    pend_cnt = db.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM review_submissions rs
        JOIN cases c ON rs.case_db_id = c.id
        WHERE c.reviewer_id = ? AND rs.status IN ('Submitted', 'Under Review')
        """,
        (user_id,),
    ).fetchone()["cnt"] or 0
    dec_counts = {
        "Approved": 0,
        "Returned for Correction": 0,
        "Rejected": 0,
        "Pending Review": int(pend_cnt),
    }
    for r in dec_rows:
        d = (r["decision"] or "").strip()
        cnt = int(r["cnt"])
        if d == "Approved":
            dec_counts["Approved"] += cnt
        elif "Return" in d:
            dec_counts["Returned for Correction"] += cnt
        elif d == "Rejected":
            dec_counts["Rejected"] += cnt

    # 3. Completed Review Activity over time (Line)
    act_rows = db.execute(
        """
        SELECT substr(rdl.created_at, 1, 10) AS day, COUNT(*) AS cnt
        FROM review_decisions_log rdl
        JOIN cases c ON rdl.case_db_id = c.id
        WHERE c.reviewer_id = ? AND rdl.created_at >= ?
        GROUP BY day
        ORDER BY day ASC
        """,
        (user_id, cutoff),
    ).fetchall()
    rev_activity = {
        "labels": [r["day"] for r in act_rows],
        "counts": [int(r["cnt"]) for r in act_rows],
    }

    return {
        "ok": True,
        "days": int(days),
        "integrity_results": [{"label": k, "count": v} for k, v in ver_counts.items()],
        "review_decisions": [{"label": k, "count": v} for k, v in dec_counts.items()],
        "review_activity": rev_activity,
    }
