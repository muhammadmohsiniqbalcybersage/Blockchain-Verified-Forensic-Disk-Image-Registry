"""Centralized ReportLab A4 PDF Generation Engine, Version Control, Revocation & Reports Center."""

import hashlib
import io
import json
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import qrcode
from flask import current_app
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.models.database import get_db, utc_now_iso
from backend.security.roles import resolve_role_id
from backend.services.audit_service import record_audit_event
from backend.services.findings_service import get_findings_for_case
from backend.services.notification_service import create_notification
from backend.services.report_blockchain_service import (
    anchor_document_on_chain,
    build_document_commitment,
    revoke_document_on_chain,
)


PROMPT19_TEMPLATES = [
    {
        "template_code": "TPL-01",
        "report_type": "Complete Case Report",
        "category": "Case & Investigation",
        "is_certificate": 0,
        "allowed_roles": ["admin", "investigator", "examiner", "reviewer"],
        "default_sections": ["case_info", "objective", "evidence", "custody", "notes", "findings", "timeline"],
        "description": "Comprehensive end-to-end forensic case report covering case metadata, evidence, custody, findings, and lifecycle.",
    },
    {
        "template_code": "TPL-02",
        "report_type": "Investigation Findings Report",
        "category": "Case & Investigation",
        "is_certificate": 0,
        "allowed_roles": ["admin", "investigator", "reviewer"],
        "default_sections": ["case_info", "objective", "notes", "findings"],
        "description": "Structured investigation findings report detailing objective, methodology, observations, limitations, and conclusions.",
    },
    {
        "template_code": "TPL-03",
        "report_type": "Evidence Registration Certificate",
        "category": "Digital Certificates",
        "is_certificate": 1,
        "allowed_roles": ["admin", "examiner", "investigator"],
        "default_sections": ["case_info", "evidence"],
        "description": "Official certificate attesting local E01/DD forensic image intake, acquisition metadata, and custodian registration.",
    },
    {
        "template_code": "TPL-04",
        "report_type": "Forensic Hash Certificate",
        "category": "Digital Certificates",
        "is_certificate": 1,
        "allowed_roles": ["admin", "examiner", "reviewer"],
        "default_sections": ["case_info", "evidence"],
        "description": "Cryptographic certificate recording full SHA-256 and SHA-512 digests and exact E01/DD hashing scope.",
    },
    {
        "template_code": "TPL-05",
        "report_type": "Blockchain Anchoring Certificate",
        "category": "Digital Certificates",
        "is_certificate": 1,
        "allowed_roles": ["admin", "examiner", "reviewer"],
        "default_sections": ["case_info", "evidence", "blockchain"],
        "description": "Blockchain proof certificate with full commitment, smart contract address, transaction hash, and block number.",
    },
    {
        "template_code": "TPL-06",
        "report_type": "Evidence Integrity Report",
        "category": "Verification & Integrity",
        "is_certificate": 0,
        "allowed_roles": ["admin", "examiner", "investigator", "reviewer"],
        "default_sections": ["case_info", "evidence", "integrity", "blockchain"],
        "description": "Three-way forensic integrity verification report comparing baseline, live recalculated, and on-chain hashes.",
    },
    {
        "template_code": "TPL-07",
        "report_type": "Chain of Custody Report",
        "category": "Custody & Handover",
        "is_certificate": 0,
        "allowed_roles": ["admin", "investigator", "examiner", "reviewer"],
        "default_sections": ["case_info", "evidence", "custody"],
        "description": "Chronological chain of custody ledger detailing every possession transfer, acceptance, and dispute.",
    },
    {
        "template_code": "TPL-08",
        "report_type": "Digital Handover Certificate",
        "category": "Digital Certificates",
        "is_certificate": 1,
        "allowed_roles": ["admin", "investigator", "examiner"],
        "default_sections": ["case_info", "evidence", "custody", "signatures"],
        "description": "Dual-signed EIP-712 MetaMask handover certificate proving sender release and receiver acceptance.",
    },
    {
        "template_code": "TPL-09",
        "report_type": "Digital Signature Verification Report",
        "category": "Verification & Integrity",
        "is_certificate": 0,
        "allowed_roles": ["admin", "examiner", "reviewer"],
        "default_sections": ["case_info", "custody", "signatures"],
        "description": "Cryptographic verification report for EIP-712 wallet signatures, nonces, and recovered signer addresses.",
    },
    {
        "template_code": "TPL-10",
        "report_type": "Independent Forensic Review Report",
        "category": "Review & Governance",
        "is_certificate": 0,
        "allowed_roles": ["admin", "reviewer", "investigator"],
        "default_sections": ["case_info", "evidence", "custody", "findings", "review"],
        "description": "Independent reviewer QA assessment, checklist verification, observations, and formal review decision.",
    },
    {
        "template_code": "TPL-11",
        "report_type": "Correction and Resolution Report",
        "category": "Review & Governance",
        "is_certificate": 0,
        "allowed_roles": ["admin", "investigator", "examiner", "reviewer"],
        "default_sections": ["case_info", "review", "timeline"],
        "description": "Summary of raised review corrections, responsible remediation actions, and reviewer re-verification outcomes.",
    },
    {
        "template_code": "TPL-12",
        "report_type": "Final Case Closure Certificate",
        "category": "Digital Certificates",
        "is_certificate": 1,
        "allowed_roles": ["admin", "investigator", "reviewer"],
        "default_sections": ["case_info", "evidence", "findings", "review", "timeline"],
        "description": "Official administrative case closure certificate recording final disposition, retention, and archival commitment.",
    },
    {
        "template_code": "TPL-13",
        "report_type": "System Audit Report",
        "category": "Review & Governance",
        "is_certificate": 0,
        "allowed_roles": ["admin", "reviewer"],
        "default_sections": ["case_info", "audit", "timeline"],
        "description": "Security and administrative audit log report documenting user actions, approvals, and system events.",
    },
    {
        "template_code": "TPL-14",
        "report_type": "Blockchain Transaction Report",
        "category": "Blockchain & Proofs",
        "is_certificate": 0,
        "allowed_roles": ["admin", "examiner", "reviewer"],
        "default_sections": ["case_info", "evidence", "blockchain"],
        "description": "Detailed ledger of Ganache/Sepolia smart contract transactions, gas usage, block numbers, and confirmations.",
    },
    {
        "template_code": "TPL-15",
        "report_type": "Complete Forensic Case Dossier",
        "category": "Case & Investigation",
        "is_certificate": 0,
        "allowed_roles": ["admin", "investigator", "examiner", "reviewer"],
        "default_sections": ["case_info", "objective", "evidence", "custody", "notes", "findings", "integrity", "blockchain", "signatures", "review", "audit", "timeline"],
        "description": "Master court-ready forensic dossier combining all case, evidence, hashing, custody, blockchain, and review records.",
    },
]

LEGACY_REPORT_TYPES = (
    "Investigation Progress Report",
    "Final Investigation Report",
    "Evidence Summary Report",
    "Integrity Verification Report",
    "Blockchain Proof Summary",
    "Investigation Notes Report",
    "Integrity Incident Report",
    "Case Timeline Report",
    "Forensic Examination Report",
    "SHA-256 and SHA-512 Hash Certificate",
    "Integrity Mismatch Incident Report",
    "Re-examination Report",
    "Examination Progress Report",
    "Technical Findings Report",
    "Independent Review Report",
    "Blockchain Proof Review Report",
    "Chain of Custody Review Report",
    "Quality Assurance Findings Report",
    "Correction Request Report",
    "Re-examination Request Report",
    "Final Review Decision Report",
    "Review Progress Report",
    "Evidence Registration Summary",
    "Sepolia Public Testnet Certificate",
    "Three-Way Integrity Verification Report",
    "Forensic Evidence Integrity Incident Report",
    "Forensic Chain of Custody Certificate",
    "DIGITALLY SIGNED FORENSIC EVIDENCE HANDOVER CERTIFICATE",
    "Review Decision Certificate",
    "Complete Case Summary Report",
)

REPORT_TYPES = tuple(
    [t["report_type"] for t in PROMPT19_TEMPLATES]
    + [rt for rt in LEGACY_REPORT_TYPES if rt not in {t["report_type"] for t in PROMPT19_TEMPLATES}]
)

CERTIFICATE_TYPES = {
    t["report_type"] for t in PROMPT19_TEMPLATES if t["is_certificate"]
} | {
    "SHA-256 and SHA-512 Hash Certificate",
    "Sepolia Public Testnet Certificate",
    "Forensic Chain of Custody Certificate",
    "DIGITALLY SIGNED FORENSIC EVIDENCE HANDOVER CERTIFICATE",
    "Review Decision Certificate",
}

REPORT_SECTIONS = (
    ("case_info", "Case Information & Team"),
    ("objective", "Investigation Objective & Incident Summary"),
    ("evidence", "Evidence Inventory & Cryptographic Hashes"),
    ("custody", "Chain of Custody Timeline"),
    ("notes", "Investigation Notes"),
    ("findings", "Investigation Findings & Conclusion"),
    ("integrity", "Three-Way Integrity Verification"),
    ("blockchain", "Blockchain Anchoring & Smart Contract Proofs"),
    ("signatures", "EIP-712 Digital Signatures & Handovers"),
    ("review", "Independent Review & Corrections"),
    ("audit", "Security & Audit Log Excerpt"),
    ("timeline", "Case Lifecycle Timeline"),
)


class ReportServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class NumberedCanvas(rl_canvas.Canvas):
    """Canvas subclass that renders accurate 'Page X of Y' footers on A4 PDFs."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states: List[Dict[str, Any]] = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_number(num_pages)
            super().showPage()
        super().save()

    def draw_page_number(self, page_count: int):
        self.saveState()
        self.setFillColor(colors.HexColor("#475569"))
        self.setFont("Helvetica", 7.5)
        self.drawRightString(A4[0] - 18 * mm, 11.5 * mm, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


def seed_report_templates() -> None:
    """Seed all 15 Prompt 19 templates non-destructively into report_templates."""
    db = get_db()
    now = utc_now_iso()
    for tpl in PROMPT19_TEMPLATES:
        db.execute(
            """
            INSERT OR IGNORE INTO report_templates (
                template_code, report_type, category, is_certificate,
                allowed_roles_json, default_sections_json, description, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tpl["template_code"],
                tpl["report_type"],
                tpl["category"],
                tpl["is_certificate"],
                json.dumps(tpl["allowed_roles"]),
                json.dumps(tpl["default_sections"]),
                tpl["description"],
                now,
            ),
        )
    db.commit()


def _next_report_id(db) -> str:
    year = datetime.now(timezone.utc).year
    cnt = db.execute("SELECT COUNT(*) AS c FROM investigation_reports").fetchone()["c"] or 0
    return f"RPT-{year}-{cnt + 1:05d}"


def _build_qr_image_buffer(verification_url: str) -> io.BytesIO:
    qr = qrcode.QRCode(version=2, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=5, border=2)
    qr.add_data(verification_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0A1428", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf


def _safe_text(val: Any, fallback: str = "—") -> str:
    if val is None or val == "":
        return fallback
    return str(val).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def generate_pdf_report(
    author_user,
    case_row,
    report_type: str,
    title: str,
    included_sections: List[str],
    confidentiality: str = "Restricted",
    remarks: str = "",
    draft_watermark: bool = True,
    previous_report_db_id: Optional[int] = None,
    session_token: str = None,
    anchor_to_blockchain: bool = False,
    network: str = "ganache",
) -> Dict[str, Any]:
    """Render an A4 PDF artifact via ReportLab, hash exact bytes, commit, and persist version record."""
    if report_type not in REPORT_TYPES:
        raise ReportServiceError("Unsupported report type.")
    seed_report_templates()
    title_c = (title or f"{report_type} — {case_row['case_id']}").strip()

    db = get_db()
    now_iso = utc_now_iso()
    verification_ref = f"VRF-{uuid.uuid4().hex[:12].upper()}"
    public_token = secrets.token_urlsafe(24)
    is_cert = 1 if report_type in CERTIFICATE_TYPES else 0
    origin = current_app.config.get("APP_ORIGIN", "http://127.0.0.1:5000").rstrip("/")
    verification_url = f"{origin}/verify/document/{public_token}"

    if previous_report_db_id:
        rep = db.execute("SELECT * FROM investigation_reports WHERE id = ?", (previous_report_db_id,)).fetchone()
        if not rep:
            raise ReportServiceError("Parent report not found.", 404)
        report_db_id = rep["id"]
        report_id_str = rep["report_id"]
        prev_ver = db.execute("SELECT * FROM report_versions WHERE report_db_id = ? ORDER BY id DESC LIMIT 1", (report_db_id,)).fetchone()
        next_major = int(float(rep["current_version"])) + 1
        version_label = f"{next_major}.0"
        prev_ver_id = prev_ver["id"] if prev_ver else None
        db.execute("UPDATE investigation_reports SET current_version = ?, updated_at = ? WHERE id = ?", (version_label, now_iso, report_db_id))
    else:
        report_id_str = _next_report_id(db)
        version_label = "1.0"
        prev_ver_id = None
        cur = db.execute(
            """
            INSERT INTO investigation_reports (
                report_id, case_db_id, report_type, title, author_id,
                current_version, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (report_id_str, case_row["id"], report_type, title_c, author_user["id"], version_label, "Draft" if draft_watermark else "Issued", now_iso, now_iso),
        )
        report_db_id = cur.lastrowid

    from backend.services.activity_timeline_service import record_lifecycle_event
    record_lifecycle_event(
        case_db_id=case_row["id"],
        case_id_str=case_row["case_id"],
        category="FORENSIC_ACTIVITY",
        event_type="Report Generated",
        title=f"{report_type or 'Forensic'} Report Generated ({report_id_str})",
        description=title_c,
        stage_name="Investigation Submitted",
        actor_user=author_user,
        reference_id=report_id_str,
        blockchain_status="Database Recorded",
        source_table="investigation_reports",
        source_record_id=str(report_db_id),
        occurred_at=now_iso,
        commit=False,
    )

    # Gather frozen snapshot of authorized database records
    ev_items = db.execute("SELECT * FROM evidence_items WHERE case_db_id = ? ORDER BY id ASC", (case_row["id"],)).fetchall()
    custody_rows = db.execute("SELECT * FROM custody_events WHERE case_db_id = ? ORDER BY id ASC", (case_row["id"],)).fetchall()
    notes_rows = db.execute("SELECT * FROM investigation_notes WHERE case_db_id = ? ORDER BY id ASC", (case_row["id"],)).fetchall()
    history_rows = db.execute("SELECT * FROM case_history WHERE case_db_id = ? ORDER BY id ASC", (case_row["id"],)).fetchall()
    findings = get_findings_for_case(case_row["id"])
    verif_rows = db.execute(
        "SELECT * FROM three_way_verifications WHERE case_db_id = ? ORDER BY id DESC LIMIT 25",
        (case_row["id"],),
    ).fetchall()
    bc_rows = db.execute(
        """
        SELECT bp.*, ei.evidence_id AS ev_code
        FROM blockchain_proofs bp
        JOIN evidence_items ei ON bp.evidence_db_id = ei.id
        WHERE ei.case_db_id = ?
        ORDER BY bp.id DESC LIMIT 25
        """,
        (case_row["id"],),
    ).fetchall()
    handover_rows = db.execute(
        "SELECT * FROM handover_requests WHERE case_db_id = ? ORDER BY id DESC LIMIT 25",
        (case_row["id"],),
    ).fetchall()
    review_rows = db.execute(
        "SELECT * FROM review_decisions_log WHERE case_db_id = ? ORDER BY id DESC LIMIT 15",
        (case_row["id"],),
    ).fetchall()
    audit_rows = db.execute(
        "SELECT * FROM audit_logs WHERE record_ref LIKE ? ORDER BY id DESC LIMIT 25",
        (f"%{case_row['case_id']}%",),
    ).fetchall()

    snapshot_payload = {
        "report_id": report_id_str,
        "version_label": version_label,
        "case_id": case_row["case_id"],
        "report_type": report_type,
        "evidence_ids": [e["evidence_id"] for e in ev_items],
        "evidence_hashes": [{"id": e["evidence_id"], "sha256": e["sha256_hash"], "sha512": e["sha512_hash"]} for e in ev_items],
        "custody_count": len(custody_rows),
        "findings_updated": findings.get("updated_at") if findings else None,
        "frozen_at": now_iso,
    }
    snapshot_json = json.dumps(snapshot_payload, sort_keys=True)
    metadata_commitment = "0x" + hashlib.sha256(snapshot_json.encode("utf-8")).hexdigest()

    pdf_buf = io.BytesIO()
    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0A1428")
    blue = colors.HexColor("#2563EB")
    cyan = colors.HexColor("#0891B2")
    slate = colors.HexColor("#475569")

    h1_style = ParagraphStyle("FR_H1", parent=styles["Heading1"], textColor=navy, fontSize=17, leading=21, spaceAfter=4)
    h2_style = ParagraphStyle("FR_H2", parent=styles["Heading2"], textColor=blue if not is_cert else cyan, fontSize=11.5, spaceBefore=12, spaceAfter=5)
    body_style = ParagraphStyle("FR_Body", parent=styles["Normal"], textColor=colors.HexColor("#1E293B"), fontSize=9, leading=13)
    small_style = ParagraphStyle("FR_Small", parent=styles["Normal"], textColor=slate, fontSize=8, leading=11)
    mono_style = ParagraphStyle("FR_Mono", parent=styles["Normal"], fontName="Courier", fontSize=7.2, leading=9.5, textColor=navy, wordWrap="CJK")

    def _draw_chrome(canvas_obj, doc_obj):
        canvas_obj.saveState()
        # Top header bar (18mm margins, A4 width=210mm -> content=174mm)
        canvas_obj.setFillColor(navy)
        canvas_obj.rect(18 * mm, A4[1] - 18 * mm, A4[0] - 36 * mm, 9 * mm, fill=1, stroke=0)
        canvas_obj.setFillColor(colors.white)
        canvas_obj.setFont("Helvetica-Bold", 8.5)
        canvas_obj.drawString(21 * mm, A4[1] - 14.5 * mm, f"FORENSIC REGISTRY  |  {report_type.upper()}")
        canvas_obj.setFont("Helvetica", 7.8)
        canvas_obj.drawRightString(A4[0] - 21 * mm, A4[1] - 14.5 * mm, f"{confidentiality.upper()}  |  {report_id_str} v{version_label}")

        # Optional Draft watermark
        if draft_watermark:
            canvas_obj.setFillColor(colors.Color(0.6, 0.65, 0.75, alpha=0.16))
            canvas_obj.setFont("Helvetica-Bold", 54)
            canvas_obj.translate(A4[0] / 2, A4[1] / 2)
            canvas_obj.rotate(38)
            canvas_obj.drawCentredString(0, 0, "DRAFT")
            canvas_obj.rotate(-38)
            canvas_obj.translate(-A4[0] / 2, -A4[1] / 2)

        # Bottom divider + left metadata (Page X of Y is drawn by NumberedCanvas)
        canvas_obj.setStrokeColor(colors.HexColor("#CBD5E1"))
        canvas_obj.line(18 * mm, 16 * mm, A4[0] - 18 * mm, 16 * mm)
        canvas_obj.setFillColor(slate)
        canvas_obj.setFont("Helvetica", 7.2)
        canvas_obj.drawString(18 * mm, 11.5 * mm, f"Report: {report_id_str} v{version_label}  |  Case: {case_row['case_id']}  |  Ref: {verification_ref}  |  UTC: {now_iso}")
        canvas_obj.restoreState()

    doc = SimpleDocTemplate(
        pdf_buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=24 * mm,
        bottomMargin=22 * mm,
        title=title_c,
        author=author_user["full_name"],
    )

    story: List[Any] = []
    badge_label = "OFFICIAL DIGITAL FORENSIC CERTIFICATE" if is_cert else "BLOCKCHAIN-VERIFIED FORENSIC REPORT"
    story.append(Paragraph(f"<font color='#0891B2'><b>{badge_label}</b></font>", small_style))
    story.append(Paragraph(_safe_text(title_c), h1_style))
    story.append(Paragraph(f"Verification Ref: <b>{verification_ref}</b> &bull; Confidentiality: <b>{_safe_text(confidentiality)}</b>", body_style))
    story.append(Spacer(1, 6))

    qr_img = Image(_build_qr_image_buffer(verification_url), width=27 * mm, height=27 * mm)
    meta_table = Table(
        [
            [Paragraph(f"<b>Report ID:</b> {report_id_str} (Version {version_label})", body_style), qr_img],
            [Paragraph(f"<b>Case ID:</b> {_safe_text(case_row['case_id'])} — {_safe_text(case_row['title'])}", body_style), ""],
            [Paragraph(f"<b>Prepared By:</b> {_safe_text(author_user['full_name'])} ({_safe_text(case_row['department'])})", body_style), ""],
            [Paragraph(f"<b>Issued UTC:</b> {now_iso} &bull; <b>Status:</b> {'Draft' if draft_watermark else 'Issued'}", body_style), ""],
            [Paragraph(f"<b>Verify URL:</b> <font face='Courier' size='7'>{verification_url}</font>", small_style), ""],
        ],
        colWidths=[136 * mm, 38 * mm],
    )
    meta_table.setStyle(TableStyle([
        ("SPAN", (1, 0), (1, 4)),
        ("ALIGN", (1, 0), (1, 4), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#94A3B8")),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 8))

    sec_set = set(included_sections or [k for k, _ in REPORT_SECTIONS])

    if "case_info" in sec_set:
        story.append(Paragraph("1. Case Information & Classification", h2_style))
        story.append(Paragraph(
            f"<b>Category:</b> {_safe_text(case_row['category'])} &bull; "
            f"<b>Priority:</b> {_safe_text(case_row['priority'])} &bull; "
            f"<b>Current Stage:</b> {_safe_text(case_row['status'])}",
            body_style,
        ))
        story.append(Paragraph(f"<b>Description:</b> {_safe_text(case_row['description'])}", body_style))

    if "objective" in sec_set:
        story.append(Paragraph("2. Investigation Objective", h2_style))
        story.append(Paragraph(_safe_text(case_row["investigation_objective"] or case_row["description"]), body_style))

    if "evidence" in sec_set:
        story.append(Paragraph("3. Evidence Inventory & Full Cryptographic Hashes", h2_style))
        if ev_items:
            rows = [[
                Paragraph("<b>Evidence ID &amp; File</b>", body_style),
                Paragraph("<b>Full SHA-256 &amp; SHA-512 Digests</b>", body_style),
                Paragraph("<b>Status</b>", body_style),
            ]]
            for ev in ev_items:
                digest_html = (
                    f"<b>SHA-256:</b> {_safe_text(ev['sha256_hash'], 'Pending')}<br/>"
                    f"<b>SHA-512:</b> {_safe_text(ev['sha512_hash'], 'Pending')}"
                )
                rows.append([
                    Paragraph(f"<b>{_safe_text(ev['evidence_id'])}</b><br/>{_safe_text(ev['filename'])} ({_safe_text(dict(ev).get('evidence_format') or dict(ev).get('file_format'))})", body_style),
                    Paragraph(digest_html, mono_style),
                    Paragraph(f"Integrity: {_safe_text(ev['integrity_status'])}<br/>Chain: {_safe_text(ev['blockchain_status'])}", small_style),
                ])
            t = Table(rows, colWidths=[42 * mm, 96 * mm, 36 * mm], repeatRows=1)
            t.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFF6FF")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]))
            story.append(t)
        else:
            story.append(Paragraph("No forensic disk images have been registered for this case yet.", body_style))

    if "custody" in sec_set:
        story.append(Paragraph("4. Chain of Custody Timeline", h2_style))
        if custody_rows:
            c_rows = [[Paragraph("<b>Timestamp (UTC)</b>", body_style), Paragraph("<b>Event &amp; Actor</b>", body_style), Paragraph("<b>Remarks</b>", body_style)]]
            for ce in custody_rows:
                c_rows.append([
                    Paragraph(_safe_text(ce["timestamp"]), small_style),
                    Paragraph(f"<b>{_safe_text(ce['event_type'])}</b><br/>{_safe_text(ce['actor_name'])}", body_style),
                    Paragraph(_safe_text(ce["remarks"]), small_style),
                ])
            ct = Table(c_rows, colWidths=[38 * mm, 52 * mm, 84 * mm], repeatRows=1)
            ct.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(ct)
        else:
            story.append(Paragraph("No custody handover events recorded yet.", body_style))

    if "notes" in sec_set:
        story.append(Paragraph("5. Investigation Notes", h2_style))
        if notes_rows:
            for n in notes_rows:
                story.append(Paragraph(f"&bull; <b>{_safe_text(n['title'])}</b> ({_safe_text(n['created_at'])}): {_safe_text(n['content'])}", body_style))
        else:
            story.append(Paragraph("No investigation notes recorded.", body_style))

    if "findings" in sec_set:
        story.append(Paragraph("6. Structured Investigation Findings", h2_style))
        story.append(Paragraph(f"<b>Objective:</b> {_safe_text(findings.get('section_1_objective'), 'Not yet completed.')}", body_style))
        story.append(Paragraph(f"<b>Methodology:</b> {_safe_text(findings.get('section_2_methodology'), 'Not yet completed.')}", body_style))
        story.append(Paragraph(f"<b>Observations:</b> {_safe_text(findings.get('section_3_observations'), 'Not yet completed.')}", body_style))
        story.append(Paragraph(f"<b>Limitations:</b> {_safe_text(findings.get('section_4_limitations'), 'Not yet completed.')}", body_style))
        story.append(Paragraph(f"<b>Conclusion:</b> {_safe_text(findings.get('section_5_conclusion'), 'Not yet completed.')}", body_style))

    if "integrity" in sec_set:
        story.append(Paragraph("7. Three-Way Integrity Verification Records", h2_style))
        if verif_rows:
            v_rows = [[Paragraph("<b>Verification Ref</b>", body_style), Paragraph("<b>Mode &amp; Result</b>", body_style), Paragraph("<b>Network / Block</b>", body_style)]]
            for vr in verif_rows[:12]:
                v_rows.append([
                    Paragraph(_safe_text(vr["verification_ref"]), mono_style),
                    Paragraph(f"{_safe_text(vr['mode'])} &mdash; <b>{_safe_text(vr['overall_result'])}</b>", body_style),
                    Paragraph(f"{_safe_text(vr['network'])} #{_safe_text(vr['block_number'], '—')}", small_style),
                ])
            vt = Table(v_rows, colWidths=[44 * mm, 88 * mm, 42 * mm], repeatRows=1)
            vt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ECFEFF")), ("PADDING", (0, 0), (-1, -1), 4)]))
            story.append(vt)
        else:
            story.append(Paragraph("No three-way integrity verification runs recorded for this case.", body_style))

    if "blockchain" in sec_set:
        story.append(Paragraph("8. Blockchain Anchoring & Smart Contract Proofs", h2_style))
        if bc_rows:
            b_rows = [[Paragraph("<b>Evidence</b>", body_style), Paragraph("<b>Full Transaction Hash &amp; Commitment</b>", body_style), Paragraph("<b>Block / Net</b>", body_style)]]
            for bp_raw in bc_rows[:12]:
                bp = dict(bp_raw)
                b_rows.append([
                    Paragraph(_safe_text(bp.get("ev_code")), body_style),
                    Paragraph(f"<b>Tx:</b> {_safe_text(bp.get('tx_hash'), 'Pending')}<br/><b>Commitment:</b> {_safe_text(bp.get('commitment_hex') or bp.get('commitment_hash'), '—')}", mono_style),
                    Paragraph(f"#{_safe_text(bp.get('block_number'), '—')}<br/>{_safe_text(bp.get('network_name') or bp.get('network'))}<br/>{_safe_text(bp.get('verification_status') or bp.get('status'))}", small_style),
                ])
            bt = Table(b_rows, colWidths=[30 * mm, 112 * mm, 32 * mm], repeatRows=1)
            bt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFF6FF")), ("PADDING", (0, 0), (-1, -1), 4)]))
            story.append(bt)
        else:
            story.append(Paragraph("No evidence blockchain proofs recorded for this case yet.", body_style))

    if "signatures" in sec_set:
        story.append(Paragraph("9. EIP-712 Digital Handover Signatures", h2_style))
        if handover_rows:
            for hr in handover_rows[:10]:
                story.append(Paragraph(
                    f"&bull; <b>{_safe_text(hr['handover_ref'])}</b> ({_safe_text(hr['status'])}) &mdash; "
                    f"Sender: <font face='Courier' size='7'>{_safe_text(hr['sender_wallet'])}</font> | "
                    f"Receiver: <font face='Courier' size='7'>{_safe_text(hr['receiver_wallet'])}</font>",
                    body_style,
                ))
        else:
            story.append(Paragraph("No dual-signed EIP-712 handovers recorded for this case.", body_style))

    if "review" in sec_set:
        story.append(Paragraph("10. Independent Review Decisions", h2_style))
        if review_rows:
            for rr in review_rows:
                story.append(Paragraph(f"&bull; <b>{_safe_text(rr['decision'])}</b> ({_safe_text(rr['created_at'])}): {_safe_text(rr['remarks'])}", body_style))
        else:
            story.append(Paragraph("No independent review decisions recorded yet.", body_style))

    if "audit" in sec_set and audit_rows:
        story.append(Paragraph("11. Security & Audit Log Excerpt", h2_style))
        for ar in audit_rows[:12]:
            story.append(Paragraph(f"&bull; [{_safe_text(ar['timestamp_utc'])}] <b>{_safe_text(ar['action'])}</b> by {_safe_text(ar['actor_name'])} ({_safe_text(ar['result'])})", small_style))

    if "timeline" in sec_set and history_rows:
        story.append(Paragraph("12. Case Lifecycle Timeline", h2_style))
        for h in history_rows[-12:]:
            story.append(Paragraph(f"&bull; [{_safe_text(h['timestamp'])}] <b>{_safe_text(h['event_type'])}</b> by {_safe_text(h['actor_name'])} ({_safe_text(h['actor_role'])})", body_style))

    if remarks:
        story.append(Paragraph("Author Remarks & Attestation", h2_style))
        story.append(Paragraph(_safe_text(remarks), body_style))

    # Build PDF with NumberedCanvas for accurate "Page X of Y"
    doc.build(story, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome, canvasmaker=NumberedCanvas)
    pdf_bytes = pdf_buf.getvalue()
    sha256_digest = hashlib.sha256(pdf_bytes).hexdigest()
    file_size_bytes = len(pdf_bytes)
    page_count = pdf_bytes.count(b"/Type /Page") or 1

    document_salt = secrets.token_hex(16)
    document_commitment = build_document_commitment(
        pdf_sha256=sha256_digest,
        metadata_commitment=metadata_commitment,
        salt_hex=document_salt,
        report_id=report_id_str,
        version_label=version_label,
    )

    reports_dir = Path(current_app.root_path).parent / "storage" / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    file_name = f"{report_id_str}_v{version_label}_{verification_ref}.pdf"
    file_path = reports_dir / file_name
    file_path.write_bytes(pdf_bytes)

    snap_cur = db.execute(
        """
        INSERT INTO report_source_snapshots (report_db_id, snapshot_hash, snapshot_json, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (report_db_id, metadata_commitment, snapshot_json, now_iso),
    )
    snapshot_id = snap_cur.lastrowid

    ver_status = "Draft" if draft_watermark else "Issued"
    cur_v = db.execute(
        """
        INSERT INTO report_versions (
            report_db_id, version_label, status, verification_ref, public_token,
            file_path, sha256_digest, document_commitment, document_salt,
            is_certificate, confidentiality, included_sections_json, remarks,
            previous_version_id, file_size_bytes, page_count, snapshot_id,
            created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report_db_id, version_label, ver_status, verification_ref, public_token,
            str(file_path), sha256_digest, document_commitment, document_salt,
            is_cert, confidentiality, json.dumps(list(sec_set)), remarks,
            prev_ver_id, file_size_bytes, page_count, snapshot_id,
            author_user["id"], now_iso,
        ),
    )
    version_db_id = cur_v.lastrowid
    db.execute("UPDATE report_source_snapshots SET version_db_id = ? WHERE id = ?", (version_db_id, snapshot_id))

    if prev_ver_id:
        db.execute(
            """
            UPDATE report_versions
            SET status = CASE WHEN status = 'Revoked' THEN 'Revoked' ELSE 'Superseded' END,
                superseded_by_version_id = ?
            WHERE id = ?
            """,
            (version_db_id, prev_ver_id),
        )

    record_audit_event(
        author_user["id"],
        author_user["full_name"],
        author_user["assigned_role"] or author_user["requested_role"],
        "Reporting",
        "PDF report generated",
        "Reports",
        f"{report_id_str} v{version_label}",
        new_value=f"{verification_ref} | sha256:{sha256_digest[:16]}",
        result="Success",
        session_token=session_token,
    )
    db.commit()

    anchor_res = None
    if anchor_to_blockchain:
        anchor_res = anchor_document_on_chain(
            version_db_id=version_db_id,
            report_id=report_id_str,
            version_label=version_label,
            pdf_sha256=sha256_digest,
            metadata_commitment=metadata_commitment,
            document_commitment=document_commitment,
            actor_user_id=author_user["id"],
            network=network,
        )

    return {
        "report_db_id": report_db_id,
        "version_db_id": version_db_id,
        "report_id": report_id_str,
        "version_label": version_label,
        "verification_ref": verification_ref,
        "public_token": public_token,
        "verification_url": verification_url,
        "sha256_digest": sha256_digest,
        "document_commitment": document_commitment,
        "metadata_commitment": metadata_commitment,
        "file_path": str(file_path),
        "file_size_bytes": file_size_bytes,
        "page_count": page_count,
        "is_certificate": bool(is_cert),
        "blockchain_anchor": anchor_res,
    }


def revoke_certificate(
    version_db_id: int,
    actor_user,
    reason: str,
    replacement_version_id: Optional[int] = None,
    anchor_on_chain: bool = True,
    session_token: str = None,
) -> Dict[str, Any]:
    """Revoke an issued report/certificate version without deleting its PDF artifact."""
    reason_c = (reason or "").strip()
    if len(reason_c) < 5:
        raise ReportServiceError("Revocation reason must be at least 5 characters.")

    db = get_db()
    rv = db.execute(
        """
        SELECT rv.*, ir.report_id, ir.author_id, c.case_id
        FROM report_versions rv
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        JOIN cases c ON ir.case_db_id = c.id
        WHERE rv.id = ?
        """,
        (version_db_id,),
    ).fetchone()
    if not rv:
        raise ReportServiceError("Report version not found.", 404)
    if rv["status"] == "Revoked":
        raise ReportServiceError("This document version is already revoked.", 409)

    role_id = resolve_role_id(actor_user["assigned_role"] or actor_user["requested_role"])
    if role_id not in ("admin", "reviewer") and rv["created_by"] != actor_user["id"]:
        raise ReportServiceError("Insufficient permissions to revoke this document.", 403)

    now_iso = utc_now_iso()
    chain_res = {"revoked_on_chain": False, "tx_hash": ""}
    if anchor_on_chain and rv["blockchain_status"] == "Confirmed" and rv["document_commitment"]:
        chain_res = revoke_document_on_chain(rv["document_commitment"], reason_c, rv["network"] or "ganache")

    db.execute(
        """
        UPDATE report_versions
        SET status = 'Revoked', revoked_at = ?, revoked_by = ?, revocation_reason = ?
        WHERE id = ?
        """,
        (now_iso, actor_user["id"], reason_c, version_db_id),
    )
    db.execute(
        """
        INSERT OR REPLACE INTO certificate_revocations (
            report_version_id, revoked_by, reason, replacement_version_id,
            tx_hash, network, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (version_db_id, actor_user["id"], reason_c, replacement_version_id, chain_res.get("tx_hash", ""), rv["network"] or "ganache", now_iso),
    )

    if rv["author_id"] and rv["author_id"] != actor_user["id"]:
        create_notification(
            rv["author_id"],
            "Document Revoked",
            f"{rv['report_id']} v{rv['version_label']} ({rv['case_id']}) was revoked: {reason_c}",
            category="Reporting",
            severity="Warning",
            target_url=f"/reports/preview/{version_db_id}",
        )

    record_audit_event(
        actor_user["id"],
        actor_user["full_name"],
        actor_user["assigned_role"] or actor_user["requested_role"],
        "Reporting",
        "Document certificate revoked",
        "Reports",
        f"{rv['report_id']} v{rv['version_label']}",
        new_value=reason_c,
        result="Success",
        session_token=session_token,
    )
    db.commit()
    return {
        "version_db_id": version_db_id,
        "report_id": rv["report_id"],
        "version_label": rv["version_label"],
        "status": "Revoked",
        "revoked_at": now_iso,
        "revocation_reason": reason_c,
        "on_chain": chain_res,
    }


def get_reports_center_data(user, filters: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Return role-authorized reports, 6 KPI metrics, templates, proofs, and verification logs."""
    seed_report_templates()
    db = get_db()
    role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])
    filters = filters or {}

    where_clauses = ["1=1"]
    params: List[Any] = []
    if role_id != "admin":
        where_clauses.append("(c.investigator_id = ? OR c.examiner_id = ? OR c.reviewer_id = ? OR rv.created_by = ?)")
        params.extend([user["id"], user["id"], user["id"], user["id"]])

    kpi_filter = filters.get("kpi", "")
    if kpi_filter == "blockchain_verified":
        where_clauses.append("rv.blockchain_status = 'Confirmed'")
    elif kpi_filter == "certificates":
        where_clauses.append("rv.is_certificate = 1")
    elif kpi_filter == "pending_verification":
        where_clauses.append("rv.blockchain_status IN ('Not Submitted', 'Pending') AND rv.status != 'Revoked'")
    elif kpi_filter == "exceptions":
        where_clauses.append("(rv.blockchain_status = 'Failed' OR rv.status = 'Tampered')")
    elif kpi_filter == "revoked":
        where_clauses.append("rv.status = 'Revoked'")

    if filters.get("report_type"):
        where_clauses.append("ir.report_type = ?")
        params.append(filters["report_type"])
    if filters.get("search"):
        q = f"%{filters['search'].strip()}%"
        where_clauses.append("(ir.report_id LIKE ? OR ir.title LIKE ? OR c.case_id LIKE ? OR rv.verification_ref LIKE ?)")
        params.extend([q, q, q, q])

    # Unfiltered base scope for KPI counters
    base_scope = "1=1"
    base_params: List[Any] = []
    if role_id != "admin":
        base_scope = "(c.investigator_id = ? OR c.examiner_id = ? OR c.reviewer_id = ? OR rv.created_by = ?)"
        base_params = [user["id"], user["id"], user["id"], user["id"]]

    kpi_row = db.execute(
        f"""
        SELECT
            COUNT(*) AS total_reports,
            SUM(CASE WHEN rv.blockchain_status = 'Confirmed' THEN 1 ELSE 0 END) AS blockchain_verified,
            SUM(CASE WHEN rv.is_certificate = 1 THEN 1 ELSE 0 END) AS digital_certificates,
            SUM(CASE WHEN rv.blockchain_status IN ('Not Submitted', 'Pending') AND rv.status != 'Revoked' THEN 1 ELSE 0 END) AS pending_verification,
            SUM(CASE WHEN rv.blockchain_status = 'Failed' OR rv.status = 'Tampered' THEN 1 ELSE 0 END) AS document_exceptions,
            SUM(CASE WHEN rv.status = 'Revoked' THEN 1 ELSE 0 END) AS revoked_documents
        FROM report_versions rv
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        JOIN cases c ON ir.case_db_id = c.id
        WHERE {base_scope}
        """,
        base_params,
    ).fetchone()

    reports_list = db.execute(
        f"""
        SELECT rv.*, rv.id AS version_id, ir.report_id, ir.title, ir.report_type, ir.case_db_id,
               c.case_id, c.title AS case_title, u.full_name AS author_name
        FROM report_versions rv
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        JOIN cases c ON ir.case_db_id = c.id
        JOIN users u ON rv.created_by = u.id
        WHERE {' AND '.join(where_clauses)}
        ORDER BY rv.id DESC
        LIMIT 120
        """,
        params,
    ).fetchall()

    templates_rows = db.execute("SELECT * FROM report_templates ORDER BY template_code ASC").fetchall()
    templates = []
    for t in templates_rows:
        roles = json.loads(t["allowed_roles_json"] or "[]")
        if role_id in roles or role_id == "admin":
            templates.append({
                "template_code": t["template_code"],
                "report_type": t["report_type"],
                "category": t["category"],
                "is_certificate": bool(t["is_certificate"]),
                "default_sections": json.loads(t["default_sections_json"] or "[]"),
                "description": t["description"],
            })

    verifications = db.execute(
        """
        SELECT dvh.*, rv.version_label, ir.report_id
        FROM document_verification_history dvh
        LEFT JOIN report_versions rv ON dvh.report_version_id = rv.id
        LEFT JOIN investigation_reports ir ON rv.report_db_id = ir.id
        ORDER BY dvh.id DESC
        LIMIT 40
        """
    ).fetchall()

    proofs = db.execute(
        f"""
        SELECT rbp.*, rv.version_label, rv.verification_ref, ir.report_id, ir.report_type, c.case_id
        FROM report_blockchain_proofs rbp
        JOIN report_versions rv ON rbp.report_version_id = rv.id
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        JOIN cases c ON ir.case_db_id = c.id
        WHERE {base_scope}
        ORDER BY rbp.id DESC
        LIMIT 40
        """,
        base_params,
    ).fetchall()

    return {
        "kpis": {
            "total_reports": kpi_row["total_reports"] or 0,
            "blockchain_verified": kpi_row["blockchain_verified"] or 0,
            "digital_certificates": kpi_row["digital_certificates"] or 0,
            "pending_verification": kpi_row["pending_verification"] or 0,
            "document_exceptions": kpi_row["document_exceptions"] or 0,
            "revoked_documents": kpi_row["revoked_documents"] or 0,
        },
        "reports": [dict(r) for r in reports_list],
        "templates": templates,
        "verifications": [dict(v) for v in verifications],
        "blockchain_proofs": [dict(p) for p in proofs],
    }
