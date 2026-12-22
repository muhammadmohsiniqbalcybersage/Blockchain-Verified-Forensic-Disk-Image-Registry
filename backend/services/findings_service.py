"""Structured 5-Section Investigation Findings & Revision History Service."""

import json
from typing import Any, Dict, List
from backend.models.database import get_db, utc_now_iso
from backend.services.audit_service import record_audit_event


SECTIONS = (
    ("section_1_objective", "Investigation Objective"),
    ("section_2_methodology", "Methodology"),
    ("section_3_observations", "Evidence & Observations"),
    ("section_4_limitations", "Limitations"),
    ("section_5_conclusion", "Conclusion & Recommendations"),
)


def get_findings_for_case(case_db_id: int) -> Dict[str, Any]:
    db = get_db()
    row = db.execute("SELECT * FROM investigation_findings WHERE case_db_id = ?", (case_db_id,)).fetchone()
    if not row:
        return {
            "exists": False,
            "section_1_objective": "",
            "section_2_methodology": "",
            "section_3_observations": "",
            "section_4_limitations": "",
            "section_5_conclusion": "",
            "completed_sections": [],
            "remaining_labels": [label for _, label in SECTIONS],
            "status": "Draft",
            "version_number": 1,
            "updated_at": None,
        }
    completed = json.loads(row["completed_sections_json"])
    remaining = [label for key, label in SECTIONS if key not in completed]
    return {
        "exists": True,
        "id": row["id"],
        "section_1_objective": row["section_1_objective"] or "",
        "section_2_methodology": row["section_2_methodology"] or "",
        "section_3_observations": row["section_3_observations"] or "",
        "section_4_limitations": row["section_4_limitations"] or "",
        "section_5_conclusion": row["section_5_conclusion"] or "",
        "completed_sections": completed,
        "remaining_labels": remaining,
        "status": row["status"],
        "version_number": row["version_number"],
        "updated_at": row["updated_at"],
    }


def save_findings(
    investigator_user,
    case_db_id: int,
    payload: Dict[str, str],
    amendment_note: str = "",
    session_token: str = None,
) -> Dict[str, Any]:
    db = get_db()
    now_iso = utc_now_iso()
    s1 = (payload.get("section_1_objective") or "").strip()
    s2 = (payload.get("section_2_methodology") or "").strip()
    s3 = (payload.get("section_3_observations") or "").strip()
    s4 = (payload.get("section_4_limitations") or "").strip()
    s5 = (payload.get("section_5_conclusion") or "").strip()

    completed = []
    for key, val in [
        ("section_1_objective", s1),
        ("section_2_methodology", s2),
        ("section_3_observations", s3),
        ("section_4_limitations", s4),
        ("section_5_conclusion", s5),
    ]:
        if len(val) >= 5:
            completed.append(key)

    status = "Completed" if len(completed) == 5 else "Draft"
    existing = db.execute("SELECT * FROM investigation_findings WHERE case_db_id = ?", (case_db_id,)).fetchone()
    if existing:
        new_ver = int(existing["version_number"]) + 1
        db.execute(
            """
            UPDATE investigation_findings
            SET section_1_objective = ?, section_2_methodology = ?, section_3_observations = ?,
                section_4_limitations = ?, section_5_conclusion = ?, completed_sections_json = ?,
                status = ?, version_number = ?, updated_at = ?
            WHERE id = ?
            """,
            (s1, s2, s3, s4, s5, json.dumps(completed), status, new_ver, now_iso, existing["id"]),
        )
        fid = existing["id"]
    else:
        new_ver = 1
        cur = db.execute(
            """
            INSERT INTO investigation_findings (
                case_db_id, author_id, section_1_objective, section_2_methodology,
                section_3_observations, section_4_limitations, section_5_conclusion,
                completed_sections_json, status, version_number, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (case_db_id, investigator_user["id"], s1, s2, s3, s4, s5, json.dumps(completed), status, now_iso),
        )
        fid = cur.lastrowid

    snap = {"s1": s1, "s2": s2, "s3": s3, "s4": s4, "s5": s5, "completed": completed, "status": status}
    db.execute(
        "INSERT INTO findings_revisions (findings_id, version_number, amendment_note, snapshot_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (fid, new_ver, (amendment_note or "Saved findings").strip(), json.dumps(snap), investigator_user["id"], now_iso),
    )
    record_audit_event(investigator_user["id"], investigator_user["full_name"], "Investigator", "Investigation", "Findings updated", "Investigation Findings", f"CASE#{case_db_id}", new_value=f"{len(completed)}/5 sections", result="Success", session_token=session_token)
    db.commit()
    return get_findings_for_case(case_db_id)
