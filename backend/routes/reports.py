"""Centralized PDF Reporting, Reports Center, Blockchain Anchoring, Revocation & Public QR Verification Routes."""

import csv
import io
import json
import secrets
from pathlib import Path
from flask import Blueprint, Response, g, jsonify, redirect, render_template, request, send_file, url_for

from backend.models.database import get_db, utc_now_iso
from backend.security.decorators import permission_required, role_required
from backend.security.roles import resolve_role_id
from backend.services.admin_reports_service import (
    get_admin_reports_center_data,
    get_case_360_details,
)
from backend.services.case_service import list_cases_paginated
from backend.services.case_workflow_service import PRIORITY_LEVELS, format_karachi_time
from backend.services.navigation_service import build_workspace_context
from backend.services.notification_service import get_user_notifications
from backend.services.report_blockchain_service import (
    anchor_document_on_chain,
    build_document_eip712_typed_data,
    verify_document_eip712_signature,
)
from backend.services.report_service import (
    REPORT_SECTIONS,
    REPORT_TYPES,
    ReportServiceError,
    generate_pdf_report,
    get_reports_center_data,
    revoke_certificate,
)
from backend.services.report_verification_service import track_case_public, verify_document_by_token, verify_report_by_ref
from backend.services.task_service import get_pending_tasks_for_user

reports_bp = Blueprint("reports", __name__)


def _render_rep_ws(template: str, module_title: str, **extra):
    user = g.current_user
    role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])
    root_bc = (
        "Administration Center"
        if role_id == "admin"
        else ("Forensic Laboratory" if role_id == "examiner" else ("Independent Review" if role_id == "reviewer" else "Investigation Center"))
    )
    ctx = build_workspace_context(user, g.tab_token, module_title, [root_bc, module_title])
    ctx["notif_data"] = get_user_notifications(user["id"])
    ctx["pending_tasks"] = get_pending_tasks_for_user(user)
    ctx.update(extra)
    return render_template(template, **ctx)


def _user_can_access_case(user, case_row) -> bool:
    role_id = resolve_role_id(user["assigned_role"] or user["requested_role"])
    if role_id == "admin":
        return True
    return user["id"] in (case_row["investigator_id"], case_row["examiner_id"], case_row["reviewer_id"])


@reports_bp.route("/investigator/reports/generate", methods=["GET", "POST"])
@reports_bp.route("/examiner/reports/generate", methods=["GET", "POST"], endpoint="examiner_generate_report_wizard")
@reports_bp.route("/reviewer/reports/generate", methods=["GET", "POST"], endpoint="reviewer_generate_report_wizard")
@reports_bp.route("/admin/reports/generate", methods=["GET", "POST"], endpoint="admin_generate_report_wizard")
@permission_required("reports.generate")
def generate_report_wizard():
    cases_list, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    req_case_id = request.args.get("case_id", "")
    parent_report_id = request.args.get("parent_report_id", type=int)
    selected_case = next((c for c in cases_list if c["case_id"] == req_case_id), cases_list[0] if cases_list else None)

    if request.method == "POST":
        case_db_id = request.form.get("case_db_id", type=int)
        case_row = get_db().execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
        if not case_row or not _user_can_access_case(g.current_user, case_row):
            return render_template("errors/403.html"), 403
        try:
            res = generate_pdf_report(
                author_user=g.current_user,
                case_row=case_row,
                report_type=request.form.get("report_type", REPORT_TYPES[0]),
                title=request.form.get("title", ""),
                included_sections=request.form.getlist("sections"),
                confidentiality=request.form.get("confidentiality", "Restricted"),
                remarks=request.form.get("remarks", ""),
                draft_watermark=request.form.get("draft_watermark") == "1",
                previous_report_db_id=request.form.get("previous_report_db_id", type=int),
                session_token=g.tab_token,
                anchor_to_blockchain=request.form.get("anchor_to_blockchain") == "1",
                network=request.form.get("network", "ganache"),
            )
            return redirect(url_for("reports.preview_report", version_id=res["version_db_id"], tab=g.tab_token))
        except ReportServiceError as exc:
            return _render_rep_ws(
                "reports/generate_wizard.html",
                "Generate Report",
                assigned_cases=cases_list,
                selected_case=selected_case,
                report_types=REPORT_TYPES,
                report_sections=REPORT_SECTIONS,
                parent_report_id=parent_report_id,
                error=exc.message,
            )

    return _render_rep_ws(
        "reports/generate_wizard.html",
        "Generate Report",
        assigned_cases=cases_list,
        selected_case=selected_case,
        report_types=REPORT_TYPES,
        selected_report_type=request.args.get("report_type", ""),
        report_sections=REPORT_SECTIONS,
        parent_report_id=parent_report_id,
    )


@reports_bp.route("/investigator/reports")
@reports_bp.route("/examiner/reports", endpoint="examiner_reports")
@reports_bp.route("/reviewer/reports", endpoint="reviewer_reports")
@reports_bp.route("/admin/reports-center", endpoint="admin_reports_center")
@permission_required("reports.download")
def my_reports():
    role_id = resolve_role_id(g.current_user["assigned_role"] or g.current_user["requested_role"])
    if role_id == "admin" and request.endpoint == "reports.admin_reports_center":
        tab_view = request.args.get("tab_view", "")
        default_cat = {
            "evidence": "evidence_reports",
            "blockchain": "blockchain_reports",
            "custody": "custody_reports",
            "security": "audit_reports",
            "certificates": "evidence_reports",
        }.get(tab_view, "all")
        filters = {
            "q": request.args.get("q", ""),
            "category": request.args.get("category") or default_cat,
            "kpi": request.args.get("kpi", ""),
            "case_status": request.args.get("case_status", ""),
            "case_priority": request.args.get("case_priority", ""),
            "report_type": request.args.get("report_type", ""),
            "officer_id": request.args.get("officer_id", ""),
            "evidence_format": request.args.get("evidence_format", ""),
            "integrity_status": request.args.get("integrity_status", ""),
            "blockchain_status": request.args.get("blockchain_status", ""),
            "review_status": request.args.get("review_status", ""),
            "date_from": request.args.get("date_from", ""),
            "date_to": request.args.get("date_to", ""),
            "sort": request.args.get("sort", "newest"),
            "page": request.args.get("page", 1, type=int),
        }
        admin_data = get_admin_reports_center_data(filters)
        return _render_rep_ws(
            "admin/reports_center.html",
            "Admin Reports Center",
            admin_data=admin_data,
            report_types=REPORT_TYPES,
            priority_levels=PRIORITY_LEVELS,
            format_karachi=format_karachi_time,
        )

    cases_list, _ = list_cases_paginated(g.current_user, page=1, per_page=50)
    filters = {
        "kpi": request.args.get("kpi", ""),
        "report_type": request.args.get("report_type", ""),
        "search": request.args.get("search", ""),
    }
    center_data = get_reports_center_data(g.current_user, filters=filters)
    active_tab = request.args.get("tab_view", "overview")
    return _render_rep_ws(
        "shared/reports_center.html",
        "Reports & Digital Certificates",
        center_data=center_data,
        assigned_cases=cases_list,
        report_types=REPORT_TYPES,
        report_sections=REPORT_SECTIONS,
        active_tab=active_tab,
        active_kpi=filters["kpi"],
    )


@reports_bp.route("/admin/reports-center/case/<case_id>", endpoint="admin_case_360")
@role_required(["admin"])
def admin_case_360(case_id: str):
    data = get_case_360_details(case_id)
    if not data:
        return render_template("errors/404.html"), 404
    return _render_rep_ws(
        "admin/case_360.html",
        f"Case 360° — {case_id}",
        d=data,
        format_karachi=format_karachi_time,
    )


@reports_bp.route("/api/admin/reports-center/search")
@role_required(["admin"])
def api_admin_reports_search():
    q = (request.args.get("q") or "").strip()
    data = get_admin_reports_center_data({"q": q, "page": 1})
    return jsonify({
        "ok": True,
        "q": q,
        "total_cases_matched": data["total_cases_matched"],
        "total_reports_matched": data["total_reports_matched"],
        "cases": [
            {
                "case_id": c["case_id"],
                "title": c["title"],
                "status": c["status"],
                "priority": c["priority"],
                "progress_pct": c["progress_pct"],
            }
            for c in data["cases"][:6]
        ],
        "reports": [
            {
                "report_id": r["report_id"],
                "title": r["title"],
                "report_type": r["report_type"],
                "case_id": r["case_id"],
                "version_id": r["version_id"],
            }
            for r in data["reports"][:6]
        ],
    })


@reports_bp.route("/admin/reports-center/export.csv")
@role_required(["admin"])
def admin_reports_export_csv():
    filters = {
        "q": request.args.get("q", ""),
        "category": request.args.get("category", "all"),
        "kpi": request.args.get("kpi", ""),
        "case_status": request.args.get("case_status", ""),
        "case_priority": request.args.get("case_priority", ""),
        "report_type": request.args.get("report_type", ""),
        "officer_id": request.args.get("officer_id", ""),
        "sort": request.args.get("sort", "newest"),
        "page": 1,
    }
    data = get_admin_reports_center_data(filters)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Record Kind", "ID", "Case ID", "Title / Type", "Status", "Officer / Author", "Progress %", "Verification / Proof Ref"])
    for c in data["cases"]:
        w.writerow(["Case", c["case_id"], c["case_id"], c["title"], c["status"], c["investigator_name"] or "Unassigned", f"{c['progress_pct']}%", c["next_action"]])
    for r in data["reports"]:
        w.writerow(["Report", r["report_id"], r["case_id"], f"{r['title']} ({r['report_type']})", r["status"], r["author_name"] or "—", "—", r["verification_ref"] or "—"])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=admin_reports_center_export.csv"},
    )


@reports_bp.route("/api/reports/center-data")
@permission_required("reports.download")
def api_reports_center_data():
    filters = {
        "kpi": request.args.get("kpi", ""),
        "report_type": request.args.get("report_type", ""),
        "search": request.args.get("search", ""),
    }
    return jsonify({"ok": True, "data": get_reports_center_data(g.current_user, filters=filters)})


@reports_bp.route("/api/reports/generate", methods=["POST"])
@permission_required("reports.generate")
def api_generate_report():
    data = request.get_json(silent=True) or {}
    case_db_id = data.get("case_db_id")
    case_row = get_db().execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone()
    if not case_row or not _user_can_access_case(g.current_user, case_row):
        return jsonify({"ok": False, "error": "Unauthorized or case not found."}), 403
    try:
        res = generate_pdf_report(
            author_user=g.current_user,
            case_row=case_row,
            report_type=data.get("report_type", REPORT_TYPES[0]),
            title=data.get("title", ""),
            included_sections=data.get("sections") or [k for k, _ in REPORT_SECTIONS],
            confidentiality=data.get("confidentiality", "Restricted"),
            remarks=data.get("remarks", ""),
            draft_watermark=bool(data.get("draft_watermark", False)),
            previous_report_db_id=data.get("previous_report_db_id"),
            session_token=g.tab_token,
            anchor_to_blockchain=bool(data.get("anchor_to_blockchain", False)),
            network=data.get("network", "ganache"),
        )
        return jsonify({"ok": True, "report": res})
    except ReportServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@reports_bp.route("/api/reports/<int:version_id>/anchor", methods=["POST"])
@permission_required("reports.generate")
def api_anchor_report(version_id: int):
    rv, code = _get_authorized_report_version(version_id)
    if code != 200:
        return jsonify({"ok": False, "error": "Forbidden or not found."}), code
    data = request.get_json(silent=True) or {}
    network = data.get("network", "ganache")
    db = get_db()
    snap = db.execute("SELECT snapshot_hash FROM report_source_snapshots WHERE version_db_id = ? ORDER BY id DESC LIMIT 1", (version_id,)).fetchone()
    metadata_commitment = snap["snapshot_hash"] if snap else ("0x" + rv["sha256_digest"])
    res = anchor_document_on_chain(
        version_db_id=version_id,
        report_id=rv["report_id"],
        version_label=rv["version_label"],
        pdf_sha256=rv["sha256_digest"],
        metadata_commitment=metadata_commitment,
        document_commitment=rv["document_commitment"] or ("0x" + rv["sha256_digest"]),
        actor_user_id=g.current_user["id"],
        network=network,
    )
    return jsonify({"ok": res.get("status") == "Confirmed", "result": res})


@reports_bp.route("/api/reports/<int:version_id>/revoke", methods=["POST"])
@permission_required("reports.generate")
def api_revoke_report(version_id: int):
    data = request.get_json(silent=True) or {}
    try:
        res = revoke_certificate(
            version_db_id=version_id,
            actor_user=g.current_user,
            reason=data.get("reason", ""),
            replacement_version_id=data.get("replacement_version_id"),
            anchor_on_chain=bool(data.get("anchor_on_chain", True)),
            session_token=g.tab_token,
        )
        return jsonify({"ok": True, "result": res})
    except ReportServiceError as exc:
        return jsonify({"ok": False, "error": exc.message}), exc.status_code


@reports_bp.route("/api/reports/<int:version_id>/eip712-payload")
@permission_required("reports.generate")
def api_report_eip712_payload(version_id: int):
    rv, code = _get_authorized_report_version(version_id)
    if code != 200:
        return jsonify({"ok": False, "error": "Forbidden or not found."}), code
    wallet = request.args.get("wallet") or g.current_user.get("wallet_address") or ""
    if not wallet:
        return jsonify({"ok": False, "error": "No wallet address provided."}), 400
    nonce = secrets.token_hex(8)
    chain_id = request.args.get("chain_id", default=1337, type=int)
    typed_data = build_document_eip712_typed_data(
        report_id=rv["report_id"],
        version_label=rv["version_label"],
        case_id=rv["case_id"],
        pdf_sha256=rv["sha256_digest"],
        document_commitment=rv["document_commitment"] or "",
        signer_wallet=wallet,
        nonce=nonce,
        chain_id=chain_id,
    )
    return jsonify({"ok": True, "typed_data": typed_data, "nonce": nonce})


@reports_bp.route("/api/reports/<int:version_id>/sign", methods=["POST"])
@permission_required("reports.generate")
def api_sign_report(version_id: int):
    rv, code = _get_authorized_report_version(version_id)
    if code != 200:
        return jsonify({"ok": False, "error": "Forbidden or not found."}), code
    data = request.get_json(silent=True) or {}
    typed_data = data.get("typed_data")
    signature_hex = data.get("signature")
    wallet = data.get("wallet")
    if not typed_data or not signature_hex or not wallet:
        return jsonify({"ok": False, "error": "typed_data, signature, and wallet are required."}), 400
    try:
        check = verify_document_eip712_signature(typed_data, signature_hex, wallet)
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Signature verification failed: {exc}"}), 400
    if not check["verified"]:
        return jsonify({"ok": False, "error": "Recovered signer does not match wallet address."}), 400

    db = get_db()
    now_iso = utc_now_iso()
    db.execute(
        """
        INSERT INTO report_signatures (
            report_version_id, signer_user_id, signer_role, wallet_address,
            signature_hex, typed_data_json, message_digest, nonce, verified, signed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            version_id,
            g.current_user["id"],
            resolve_role_id(g.current_user["assigned_role"] or g.current_user["requested_role"]),
            check["recovered_wallet"],
            signature_hex,
            json.dumps(typed_data),
            check["message_digest"],
            typed_data.get("message", {}).get("nonce", ""),
            now_iso,
        ),
    )
    db.commit()
    return jsonify({"ok": True, "wallet": check["recovered_wallet"], "message_digest": check["message_digest"], "signed_at": now_iso})


def _get_authorized_report_version(version_id: int):
    db = get_db()
    rv = db.execute(
        """
        SELECT rv.*, ir.report_id, ir.title, ir.report_type, c.case_id,
               c.investigator_id, c.examiner_id, c.reviewer_id
        FROM report_versions rv
        JOIN investigation_reports ir ON rv.report_db_id = ir.id
        JOIN cases c ON ir.case_db_id = c.id
        WHERE rv.id = ?
        """,
        (version_id,),
    ).fetchone()
    if not rv:
        return None, 404
    role_str = (g.current_user["assigned_role"] or g.current_user["requested_role"]).lower()
    if "admin" in role_str or g.current_user["id"] in (rv["investigator_id"], rv["examiner_id"], rv["reviewer_id"]):
        return rv, 200
    return None, 403


@reports_bp.route("/reports/preview/<int:version_id>")
@permission_required("reports.download")
def preview_report(version_id: int):
    rv, code = _get_authorized_report_version(version_id)
    if code != 200:
        return render_template(f"errors/{code}.html"), code
    return _render_rep_ws("reports/preview.html", f"Preview {rv['report_id']}", rv=rv)


@reports_bp.route("/reports/inline/<int:version_id>")
@permission_required("reports.download")
def stream_report_inline(version_id: int):
    rv, code = _get_authorized_report_version(version_id)
    if code != 200:
        return render_template(f"errors/{code}.html"), code
    return send_file(Path(rv["file_path"]), mimetype="application/pdf", as_attachment=False)


@reports_bp.route("/reports/download/<int:version_id>")
@permission_required("reports.download")
def download_report(version_id: int):
    rv, code = _get_authorized_report_version(version_id)
    if code != 200:
        return render_template(f"errors/{code}.html"), code
    db = get_db()
    db.execute(
        """
        INSERT INTO report_download_history (report_version_id, downloaded_by, action_type, ip_address, downloaded_at)
        VALUES (?, ?, 'download', ?, ?)
        """,
        (version_id, g.current_user["id"], request.remote_addr or "", utc_now_iso()),
    )
    db.commit()
    return send_file(
        Path(rv["file_path"]),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{rv['report_id']}_v{rv['version_label']}.pdf",
    )


@reports_bp.route("/verify/report/<verification_ref>", methods=["GET", "POST"])
def verify_report_page(verification_ref: str):
    supplied_bytes = None
    if request.method == "POST" and "pdf_file" in request.files:
        f = request.files["pdf_file"]
        if f and f.filename:
            supplied_bytes = f.read()
    res = verify_report_by_ref(verification_ref, supplied_bytes)
    return render_template("reports/verify.html", result=res)


@reports_bp.route("/verify/document", methods=["GET"])
@reports_bp.route("/verify/document/<token>", methods=["GET"])
def verify_document_portal(token: str = ""):
    res = None
    if token:
        if token.strip().upper().startswith("CASE-"):
            res = track_case_public(token)
        else:
            res = verify_document_by_token(
                lookup_token=token,
                verifier_ip=request.remote_addr or "",
                channel="qr_portal",
            )
    return render_template("public/verify_document.html", token=token, result=res)


@reports_bp.route("/api/public/verify-document", methods=["POST"])
def api_public_verify_document():
    if request.content_type and "multipart/form-data" in request.content_type:
        token = request.form.get("lookup_token", "")
        supplied_sha256 = request.form.get("supplied_sha256", "")
        f = request.files.get("pdf_file")
        supplied_bytes = f.read() if (f and f.filename) else None
    else:
        data = request.get_json(silent=True) or {}
        token = data.get("lookup_token", "")
        supplied_sha256 = data.get("supplied_sha256", "")
        supplied_bytes = None

    if not token:
        return jsonify({"ok": False, "error": "Verification token or reference is required."}), 400

    if token.strip().upper().startswith("CASE-"):
        res = track_case_public(token)
        return jsonify({"ok": True, "result": res})

    res = verify_document_by_token(
        lookup_token=token,
        supplied_pdf_bytes=supplied_bytes,
        supplied_sha256=supplied_sha256 or None,
        verifier_ip=request.remote_addr or "",
        channel="public_api",
    )
    return jsonify({"ok": True, "result": res})
