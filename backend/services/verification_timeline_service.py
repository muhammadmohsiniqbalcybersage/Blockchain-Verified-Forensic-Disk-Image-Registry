"""Professional Verification Timeline Service: querying, 3-way comparison formatting, and A4 PDF export."""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.case_workflow_service import format_karachi_time


STATUS_META: Dict[str, Tuple[str, str, str]] = {
    "INTEGRITY_VERIFIED": (
        "verified",
        "Integrity Verified",
        "The recalculated evidence hash matches the registered baseline and required blockchain proof.",
    ),
    "FILE_INTEGRITY_MISMATCH": (
        "file_mismatch",
        "File Integrity Mismatch",
        "The recalculated file hash differs from the registered baseline.",
    ),
    "BASELINE_COMMITMENT_MISMATCH": (
        "commitment_mismatch",
        "Commitment Mismatch",
        "The reconstructed commitment differs from the expected commitment.",
    ),
    "BLOCKCHAIN_PROOF_INVALID": (
        "blockchain_mismatch",
        "Blockchain Proof Mismatch",
        "The on-chain commitment does not match the registered forensic evidence commitment.",
    ),
    "BLOCKCHAIN_PROOF_NOT_FOUND": (
        "blockchain_mismatch",
        "Blockchain Proof Mismatch",
        "No matching proof was found on the target smart contract for this evidence.",
    ),
    "VERIFICATION_INCOMPLETE": (
        "incomplete",
        "Verification Incomplete",
        "Additional verification information is required.",
    ),
    "FILE_UNAVAILABLE": (
        "incomplete",
        "Verification Incomplete",
        "The local forensic disk image file could not be accessed for recalculation.",
    ),
    "NETWORK_UNAVAILABLE": (
        "unavailable",
        "Blockchain Unavailable",
        "The original blockchain network could not be reached.",
    ),
    "IN_PROGRESS": (
        "in_progress",
        "Verification In Progress",
        "Streaming hash recalculation and blockchain verification are currently running.",
    ),
}

MODE_LABELS = {
    "MODE_01_FILE_ONLY": "File Hash Recalculation Only",
    "MODE_02_LOCAL_BASELINE": "Local Baseline Comparison",
    "MODE_03_BLOCKCHAIN_ONLY": "Blockchain Proof Check",
    "MODE_04_THREE_WAY": "Three-Way Integrity Verification",
    "MODE_05_COPY_VERIFY": "Independent Copy Verification",
}


def _split_pkt(utc_iso: str) -> Tuple[str, str, str]:
    if not utc_iso:
        return "—", "—", "PKT (UTC+5)"
    try:
        dt = datetime.fromisoformat(utc_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        pkt = dt.astimezone(timezone(timedelta(hours=5)))
        return pkt.strftime("%Y-%m-%d"), pkt.strftime("%H:%M:%S"), "PKT (UTC+5)"
    except Exception:
        return utc_iso[:10], utc_iso[11:19] or "—", "PKT"


def _avatar_url(pic: Optional[str]) -> str:
    if not pic:
        return ""
    s = str(pic)
    return s if s.startswith(("/", "http")) else f"/static/{s}"


def _compare_pair(orig: Optional[str], recalc: Optional[str], optional_missing_is_not_selected: bool = True) -> str:
    o = (orig or "").strip()
    r = (recalc or "").strip()
    if not o and optional_missing_is_not_selected:
        return "NOT SELECTED"
    if not o:
        return "NOT AVAILABLE"
    if not r:
        return "NOT AVAILABLE"
    return "MATCHED" if o.lower() == r.lower() else "MISMATCHED"


def _build_record(row) -> Dict[str, Any]:
    d = dict(row)
    raw_res = (d.get("overall_result") or "VERIFICATION_INCOMPLETE").strip().upper()
    skey, slabel, default_expl = STATUS_META.get(
        raw_res,
        ("incomplete", raw_res.replace("_", " ").title(), "Verification completed with recorded status."),
    )
    date_pkt, time_pkt, tz_label = _split_pkt(d.get("created_at") or "")
    orig_256 = (d.get("original_sha256") or "").strip()
    recalc_256 = (d.get("recalculated_sha256") or "").strip()
    orig_512 = (d.get("original_sha512") or "").strip()
    recalc_512 = (d.get("recalculated_sha512") or "").strip()
    orig_comm = (d.get("original_commitment") or "").strip()
    recalc_comm = (d.get("recalculated_commitment") or "").strip()
    chain_comm = (d.get("on_chain_commitment") or "").strip()

    try:
        sz_orig = int(d.get("original_size") or 0)
        sz_recalc = int(d.get("recalculated_size") or 0)
        size_status = "MATCHED" if (sz_orig > 0 and sz_orig == sz_recalc) else ("NOT AVAILABLE" if not sz_recalc else "MISMATCHED")
    except Exception:
        sz_orig, sz_recalc, size_status = 0, 0, "NOT AVAILABLE"

    comm_status = _compare_pair(orig_comm, recalc_comm, optional_missing_is_not_selected=False)
    if not chain_comm:
        chain_status = "NOT VERIFIED" if raw_res in ("NETWORK_UNAVAILABLE", "VERIFICATION_INCOMPLETE") else "NOT AVAILABLE"
    elif orig_comm and chain_comm.lower() == orig_comm.lower():
        chain_status = "MATCHED"
    else:
        chain_status = "MISMATCHED"

    net = (d.get("network") or "ganache").strip().lower()
    net_label = "Ethereum Sepolia" if "sepolia" in net else "Ganache Local"

    try:
        stages = json.loads(d.get("timeline_json") or "[]")
    except Exception:
        stages = []

    return {
        "id": d["id"],
        "verification_ref": d["verification_ref"],
        "evidence_db_id": d["evidence_db_id"],
        "ev_code": d.get("ev_code") or "",
        "case_db_id": d["case_db_id"],
        "case_id": d.get("case_id") or "",
        "filename": d.get("filename") or "",
        "mode": d.get("mode") or "",
        "mode_label": MODE_LABELS.get(d.get("mode") or "", d.get("mode") or "Verification"),
        "overall_result": raw_res,
        "status_key": skey,
        "status_label": slabel,
        "explanation": default_expl,
        "result_summary": d.get("result_summary") or default_expl,
        "purpose": d.get("purpose") or "Integrity Verification",
        "date_pkt": date_pkt,
        "time_pkt": time_pkt,
        "tz_label": tz_label,
        "pkt_full": format_karachi_time(d.get("created_at") or ""),
        "created_at": d.get("created_at") or "",
        "verifier_id": d.get("verified_by"),
        "verifier_name": d.get("verifier_name") or "Forensic Officer",
        "verifier_role": d.get("verified_by_role") or "Officer",
        "verifier_avatar_url": _avatar_url(d.get("verifier_pic")),
        "network": net,
        "network_label": net_label,
        "chain_id": d.get("chain_id"),
        "contract_address": d.get("contract_address") or "",
        "tx_hash": d.get("tx_hash") or "",
        "block_number": d.get("block_number"),
        "explorer_url": d.get("explorer_url") or "",
        "duration_ms": d.get("duration_ms") or 0,
        "stages": stages,
        "comparison": {
            "sha256_orig": orig_256,
            "sha256_recalc": recalc_256,
            "sha256_status": _compare_pair(orig_256, recalc_256),
            "sha512_orig": orig_512,
            "sha512_recalc": recalc_512,
            "sha512_status": _compare_pair(orig_512, recalc_512),
            "size_orig": sz_orig,
            "size_recalc": sz_recalc,
            "size_status": size_status,
            "scope_orig": d.get("original_scope") or "RAW_FILE_BYTES",
            "scope_recalc": d.get("recalculated_scope") or "RAW_FILE_BYTES",
            "comm_orig": orig_comm,
            "comm_recalc": recalc_comm,
            "comm_chain": chain_comm,
            "comm_status": comm_status,
            "chain_status": chain_status,
        },
    }


def query_verification_timeline(user, filters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Query authorized verification timeline records with live stats and filter options."""
    db = get_db()
    f = filters or {}
    role = resolve_role_id(user["assigned_role"] or user["requested_role"])
    uid = int(user["id"])

    where = ["1=1"]
    params: List[Any] = []
    if role != "admin":
        where.append("(c.investigator_id = ? OR c.examiner_id = ? OR c.reviewer_id = ? OR c.created_by = ?)")
        params.extend([uid, uid, uid, uid])

    base_sql = f"""
        SELECT v.*, e.evidence_id AS ev_code, e.filename, c.case_id,
               u.full_name AS verifier_name, u.profile_picture_path AS verifier_pic
        FROM three_way_verifications v
        JOIN evidence_items e ON v.evidence_db_id = e.id
        JOIN cases c ON v.case_db_id = c.id
        JOIN users u ON v.verified_by = u.id
        WHERE {' AND '.join(where)}
    """

    # Unfiltered authorized rows for summary cards & dropdown options
    all_rows = db.execute(base_sql + " ORDER BY v.created_at DESC, v.id DESC LIMIT 500", tuple(params)).fetchall()

    # Check active verification jobs for Pending / In Progress count
    job_where = ["status IN ('Queued', 'Running', 'Pending')"]
    job_params: List[Any] = []
    if role != "admin":
        job_where.append("requested_by = ?")
        job_params.append(uid)
    active_jobs = db.execute(
        f"SELECT COUNT(*) AS c FROM verification_jobs WHERE {' AND '.join(job_where)}",
        tuple(job_params),
    ).fetchone()["c"]

    all_records = [_build_record(r) for r in all_rows]
    summary = {
        "total": len(all_records),
        "verified": sum(1 for r in all_records if r["status_key"] == "verified"),
        "mismatches": sum(
            1 for r in all_records if r["status_key"] in ("file_mismatch", "commitment_mismatch", "blockchain_mismatch")
        ),
        "incomplete": sum(1 for r in all_records if r["status_key"] in ("incomplete", "unavailable", "in_progress"))
        + int(active_jobs),
    }

    # Apply interactive filters
    filtered = all_records
    status_f = (f.get("status") or "all").strip().lower()
    if status_f and status_f != "all":
        if status_f == "pending":
            filtered = [r for r in filtered if r["status_key"] in ("in_progress", "incomplete")]
        else:
            filtered = [r for r in filtered if r["status_key"] == status_f]

    if f.get("case_id"):
        cid_q = str(f["case_id"]).strip().lower()
        filtered = [r for r in filtered if r["case_id"].lower() == cid_q or str(r["case_db_id"]) == cid_q]

    if f.get("evidence_id"):
        ev_q = str(f["evidence_id"]).strip().lower()
        filtered = [r for r in filtered if r["ev_code"].lower() == ev_q or str(r["evidence_db_id"]) == ev_q]

    if f.get("officer"):
        off_q = str(f["officer"]).strip().lower()
        filtered = [r for r in filtered if off_q in r["verifier_name"].lower() or str(r["verifier_id"]) == off_q]

    if f.get("network"):
        net_q = str(f["network"]).strip().lower()
        filtered = [r for r in filtered if net_q in r["network"]]

    if f.get("mode"):
        mode_q = str(f["mode"]).strip().upper()
        filtered = [r for r in filtered if r["mode"].upper() == mode_q]

    if f.get("algorithm"):
        alg = str(f["algorithm"]).strip().upper()
        if alg == "SHA256":
            filtered = [r for r in filtered if r["comparison"]["sha256_orig"]]
        elif alg == "SHA512":
            filtered = [r for r in filtered if r["comparison"]["sha512_orig"]]
        elif alg == "BOTH":
            filtered = [r for r in filtered if r["comparison"]["sha256_orig"] and r["comparison"]["sha512_orig"]]

    if f.get("date_from"):
        df = str(f["date_from"]).strip()
        filtered = [r for r in filtered if r["date_pkt"] >= df]

    if f.get("date_to"):
        dt = str(f["date_to"]).strip()
        filtered = [r for r in filtered if r["date_pkt"] <= dt]

    if f.get("search"):
        sq = str(f["search"]).strip().lower()
        filtered = [
            r
            for r in filtered
            if sq in r["verification_ref"].lower()
            or sq in r["ev_code"].lower()
            or sq in r["case_id"].lower()
            or sq in r["filename"].lower()
            or sq in r["verifier_name"].lower()
            or sq in r["comparison"]["sha256_orig"].lower()
            or sq in r["tx_hash"].lower()
        ]

    sort_dir = (f.get("sort") or "desc").strip().lower()
    if sort_dir == "asc":
        filtered = list(reversed(filtered))

    options = {
        "cases": sorted({(r["case_db_id"], r["case_id"]) for r in all_records}, key=lambda x: x[1]),
        "evidence": sorted({(r["evidence_db_id"], r["ev_code"]) for r in all_records}, key=lambda x: x[1]),
        "officers": sorted({(r["verifier_id"], r["verifier_name"]) for r in all_records if r["verifier_id"]}, key=lambda x: x[1]),
    }

    return {
        "summary": summary,
        "records": filtered,
        "total": len(filtered),
        "sort": sort_dir,
        "options": options,
        "can_reverify": role in ("admin", "examiner", "reviewer"),
    }


def _pdf_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748B"))
    canvas.drawString(15 * mm, 10 * mm, "Blockchain-Verified Forensic Disk Image Registry • Verification Timeline Report")
    canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_verification_timeline_pdf(user, filters: Optional[Dict[str, Any]] = None) -> bytes:
    """Export filtered Verification Timeline as a clean A4 PDF report."""
    res = query_verification_timeline(user, filters)
    records = res["records"]
    summary = res["summary"]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=15 * mm, bottomMargin=18 * mm)
    styles = getSampleStyleSheet()
    title_st = ParagraphStyle("VTTitle", parent=styles["Heading1"], fontSize=15, textColor=colors.HexColor("#0F172A"))
    cell_st = ParagraphStyle("VTCell", parent=styles["Normal"], fontSize=7.6, leading=10, wordWrap="CJK")

    story = [
        Paragraph("Forensic Verification Timeline Report", title_st),
        Paragraph(
            f"<b>Generated:</b> {format_karachi_time(utc_now_iso())} &nbsp;|&nbsp; "
            f"<b>Total:</b> {summary['total']} &nbsp;|&nbsp; <b>Verified:</b> {summary['verified']} &nbsp;|&nbsp; "
            f"<b>Mismatches:</b> {summary['mismatches']} &nbsp;|&nbsp; <b>Incomplete/Pending:</b> {summary['incomplete']}",
            styles["Normal"],
        ),
        Spacer(1, 5 * mm),
    ]

    data = [[
        Paragraph("<b>Timestamp (PKT)</b>", cell_st),
        Paragraph("<b>Verification &amp; Evidence</b>", cell_st),
        Paragraph("<b>Result</b>", cell_st),
        Paragraph("<b>Officer &amp; Mode</b>", cell_st),
        Paragraph("<b>Hashes &amp; Blockchain Proof</b>", cell_st),
    ]]

    for r in records[:150]:
        c = r["comparison"]
        proof_txt = (
            f"SHA-256 (Orig): {c['sha256_orig'] or 'Not Selected'}<br/>"
            f"SHA-256 (Recalc): {c['sha256_recalc'] or '—'} [{c['sha256_status']}]<br/>"
            f"Network: {r['network_label']} | Block: {r['block_number'] or '—'}<br/>"
            f"Tx: {r['tx_hash'] or '—'}"
        )
        data.append([
            Paragraph(f"{r['date_pkt']}<br/>{r['time_pkt']} PKT", cell_st),
            Paragraph(f"<b>{r['verification_ref']}</b><br/>{r['ev_code']} ({r['case_id']})<br/>{r['filename']}", cell_st),
            Paragraph(f"<b>{r['status_label']}</b><br/><font size='6.8'>{r['overall_result']}</font>", cell_st),
            Paragraph(f"{r['verifier_name']}<br/>({r['verifier_role']})<br/>{r['mode_label']}", cell_st),
            Paragraph(proof_txt, cell_st),
        ])

    tbl = Table(data, colWidths=[26 * mm, 34 * mm, 28 * mm, 32 * mm, 62 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.append(tbl)
    doc.build(story, onFirstPage=_pdf_footer, onLaterPages=_pdf_footer)
    return buf.getvalue()
