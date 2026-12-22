"""Authentication and 3-step MetaMask registration routes."""

import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from backend.models.database import get_db, utc_now_iso
from backend.security.auth_middleware import (
    ALLOWED_PUBLIC_ROLES,
    ROLE_DASHBOARDS,
    create_tab_session,
    get_tab_token,
    revoke_tab_session,
)
from backend.security.roles import get_role_meta
from backend.services.audit_service import record_audit_event
from backend.services.notification_service import notify_active_admins
from backend.services.session_history_service import mark_login_logout, parse_user_agent, record_login_event
from backend.services.task_service import create_pending_task
from backend.services.user_management_service import UserManagementError, _hash_token, complete_password_reset
from backend.services.wallet_service import (
    WalletVerificationError,
    create_registration_challenge,
    log_wallet_audit,
    mask_email,
    shorten_wallet,
    verify_registration_signature,
)

auth_bp = Blueprint("auth", __name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Normal email & password login (no MetaMask required)."""
    error = None
    email_value = ""

    if request.method == "POST":
        email_value = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not email_value or not password:
            error = "Please enter both your official email address and password."
        else:
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email = ?", (email_value,)).fetchone()
            browser_info, device_type = parse_user_agent(request.headers.get("User-Agent", ""))
            if not user or check_password_hash(user["password_hash"], password) is False:
                if user:
                    db.execute("UPDATE users SET failed_login_count = failed_login_count + 1 WHERE id = ?", (user["id"],))
                record_login_event(
                    user_id=user["id"] if user else None,
                    user_name=user["full_name"] if user else email_value,
                    user_role=(user["assigned_role"] or user["requested_role"]) if user else "Unknown",
                    email=email_value,
                    event_type="Failed Login",
                    result="Failed",
                    details="Invalid credentials",
                    browser_info=browser_info,
                    device_type=device_type,
                )
                record_audit_event(
                    actor_user_id=user["id"] if user else None,
                    actor_name=user["full_name"] if user else email_value,
                    actor_role=(user["assigned_role"] or user["requested_role"]) if user else "Unknown",
                    event_category="Authentication",
                    action="Login failed",
                    module="Authentication",
                    record_ref=email_value,
                    reason="Invalid credentials",
                    result="Failed",
                    commit=True,
                )
                error = "Invalid email address or password."
            elif user["account_status"] == "Pending":
                record_login_event(user["id"], user["full_name"], user["requested_role"], email_value, "Pending Approval Attempt", "Blocked", "Account pending approval", browser_info=browser_info, device_type=device_type, commit=True)
                error = "Your account is awaiting administrator approval. Please check back once approved."
            elif user["account_status"] == "Rejected":
                reason = user["rejection_reason"] or "No reason specified."
                error = f"Your registration request was rejected. Reason: {reason}"
            elif user["account_status"] == "Suspended":
                record_login_event(user["id"], user["full_name"], user["assigned_role"] or user["requested_role"], email_value, "Suspended Account Attempt", "Blocked", "Account suspended", browser_info=browser_info, device_type=device_type, commit=True)
                error = "Your account has been suspended by an administrator. Contact governance support."
            elif user["account_status"] == "Archived":
                error = "Your account has been archived. Contact an administrator for restoration."
            elif user["account_status"] != "Active":
                error = "Your account is not active. Please contact an administrator."
            else:
                role = user["assigned_role"] or user["requested_role"]
                tab_token = create_tab_session(user["id"], role)
                db.execute("UPDATE users SET last_login_at = ?, failed_login_count = 0 WHERE id = ?", (utc_now_iso(), user["id"]))
                record_login_event(
                    user_id=user["id"],
                    user_name=user["full_name"],
                    user_role=role,
                    email=email_value,
                    event_type="Successful Login",
                    result="Success",
                    session_token=tab_token,
                    browser_info=browser_info,
                    device_type=device_type,
                )
                record_audit_event(
                    actor_user_id=user["id"],
                    actor_name=user["full_name"],
                    actor_role=role,
                    event_category="Authentication",
                    action="Login successful",
                    module="Authentication",
                    record_ref=user["user_reference"],
                    result="Success",
                    session_token=tab_token,
                    commit=True,
                )
                role_meta = get_role_meta(role)
                endpoint = role_meta.get("dashboard_endpoint") or ROLE_DASHBOARDS.get(role, "public.landing")
                return redirect(url_for(endpoint, tab=tab_token, welcome=1))

    return render_template("auth/login.html", error=error, email_value=email_value)


@auth_bp.route("/logout", methods=["GET", "POST"])
def logout():
    """Revoke only the current tab's session token."""
    token = get_tab_token()
    mark_login_logout(token, "Manual Logout")
    revoke_tab_session(token)
    return redirect(url_for("auth.login"))


@auth_bp.route("/invite/<raw_token>", methods=["GET", "POST"])
def accept_invitation(raw_token: str):
    """Invited user confirms details, sets password, and proceeds to MetaMask verification."""
    db = get_db()
    inv = db.execute(
        """
        SELECT ui.*, u.full_name, u.email, u.department, u.assigned_role, u.account_status
        FROM user_invitations ui
        JOIN users u ON ui.user_id = u.id
        WHERE ui.token_hash = ? AND ui.status = 'Pending'
        """,
        (_hash_token(raw_token),),
    ).fetchone()

    if not inv or datetime.fromisoformat(inv["expires_at"]) < datetime.now(timezone.utc):
        return render_template("auth/invite_accept.html", inv=None, error="This invitation link is invalid, expired, or has been revoked.")

    error = None
    if request.method == "POST":
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        if len(password) < 8:
            error = "Password must be at least 8 characters."
        elif password != confirm_password:
            error = "Passwords do not match."
        else:
            now_dt = datetime.now(timezone.utc).replace(microsecond=0)
            exp_dt = now_dt + timedelta(minutes=int(current_app.config.get("DRAFT_EXPIRY_MINUTES", 30)))
            tab_id = secrets.token_urlsafe(16)
            reg_ref = f"REG-{uuid.uuid4().hex[:10].upper()}"
            pw_hash = generate_password_hash(password)

            # Remove the Invited placeholder row safely before Step 02/03 creates the verified Pending account
            db.execute("UPDATE user_invitations SET status = 'Accepted', accepted_at = ? WHERE id = ?", (now_dt.isoformat(), inv["id"]))
            db.execute("DELETE FROM users WHERE id = ? AND account_status = 'Invited'", (inv["user_id"],))
            db.execute(
                """
                INSERT INTO registration_drafts (
                    registration_reference, tab_binding_id, full_name, email,
                    department, requested_role, password_hash, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (reg_ref, tab_id, inv["full_name"], inv["email"], inv["department"], inv["assigned_role"], pw_hash, now_dt.isoformat(), exp_dt.isoformat()),
            )
            db.commit()
            return redirect(url_for("auth.register_step2_wallet", draft=reg_ref, tab_id=tab_id))

    return render_template("auth/invite_accept.html", inv=inv, error=error, raw_token=raw_token)


@auth_bp.route("/reset-password/<raw_token>", methods=["GET", "POST"])
def reset_password_token(raw_token: str):
    """Complete a single-use password reset token."""
    error = None
    success = None
    if request.method == "POST":
        pw = request.form.get("password") or ""
        cpw = request.form.get("confirm_password") or ""
        if pw != cpw:
            error = "Passwords do not match."
        else:
            try:
                complete_password_reset(raw_token, pw)
                success = "Your password has been updated and all previous sessions have been revoked."
            except UserManagementError as exc:
                error = exc.message
    return render_template("auth/reset_password.html", raw_token=raw_token, error=error, success=success)


@auth_bp.route("/register", methods=["GET", "POST"])
def register_step1():
    """Step 01 — Personal Information & Registration Draft creation."""
    db = get_db()
    tab_id = (request.args.get("tab_id") or request.form.get("tab_binding_id") or "").strip()
    if not tab_id:
        tab_id = secrets.token_urlsafe(16)

    draft_ref = (request.args.get("draft") or request.form.get("registration_reference") or "").strip()
    form_data = {
        "full_name": "",
        "email": "",
        "department": "",
        "requested_role": "",
    }
    error = None

    # Restore non-sensitive fields if returning from Step 02
    if request.method == "GET" and draft_ref:
        existing_draft = db.execute(
            "SELECT * FROM registration_drafts WHERE registration_reference = ? AND tab_binding_id = ? AND consumed_at IS NULL",
            (draft_ref, tab_id),
        ).fetchone()
        if existing_draft:
            form_data = {
                "full_name": existing_draft["full_name"],
                "email": existing_draft["email"],
                "department": existing_draft["department"],
                "requested_role": existing_draft["requested_role"],
            }

    if request.method == "POST":
        full_name = (request.form.get("full_name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        department = (request.form.get("department") or "").strip()
        requested_role = (request.form.get("requested_role") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        accept_policy = request.form.get("accept_policy") == "on"

        form_data = {
            "full_name": full_name,
            "email": email,
            "department": department,
            "requested_role": requested_role,
        }

        if not full_name or len(full_name) < 2:
            error = "Please enter your full name."
        elif not email or not EMAIL_RE.match(email):
            error = "Please enter a valid official email address."
        elif not department or len(department) < 2:
            error = "Please enter your department or unit."
        elif requested_role not in ALLOWED_PUBLIC_ROLES:
            error = "Please select a valid requested role (Forensic Examiner, Investigator, or Reviewer)."
        elif len(password) < 8:
            error = "Password must be at least 8 characters long."
        elif password != confirm_password:
            error = "Passwords do not match."
        elif not accept_policy:
            error = "You must accept the Acceptable Use Policy to continue."
        else:
            existing_user = db.execute(
                "SELECT id, account_status FROM users WHERE email = ? AND account_status IN ('Active', 'Pending')",
                (email,),
            ).fetchone()
            if existing_user:
                error = "An account with this email address is already registered or pending approval."

        if not error:
            now_dt = datetime.now(timezone.utc).replace(microsecond=0)
            exp_dt = now_dt + timedelta(minutes=int(current_app.config.get("DRAFT_EXPIRY_MINUTES", 30)))
            pw_hash = generate_password_hash(password)

            existing_draft = None
            if draft_ref:
                existing_draft = db.execute(
                    "SELECT * FROM registration_drafts WHERE registration_reference = ? AND tab_binding_id = ? AND consumed_at IS NULL",
                    (draft_ref, tab_id),
                ).fetchone()

            if existing_draft:
                # Invalidate prior wallet verification & challenges when registration details change
                db.execute(
                    "UPDATE wallet_challenges SET consumed_at = ? WHERE registration_draft_id = ? AND consumed_at IS NULL",
                    (now_dt.isoformat(), existing_draft["id"]),
                )
                db.execute(
                    """
                    UPDATE registration_drafts
                    SET full_name = ?, email = ?, department = ?, requested_role = ?,
                        password_hash = ?, wallet_address = NULL, normalized_wallet_address = NULL,
                        wallet_verified_at = NULL, expires_at = ?
                    WHERE id = ?
                    """,
                    (full_name, email, department, requested_role, pw_hash, exp_dt.isoformat(), existing_draft["id"]),
                )
                db.commit()
                reg_ref = existing_draft["registration_reference"]
            else:
                reg_ref = f"REG-{uuid.uuid4().hex[:10].upper()}"
                db.execute(
                    """
                    INSERT INTO registration_drafts (
                        registration_reference, tab_binding_id, full_name, email,
                        department, requested_role, password_hash, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (reg_ref, tab_id, full_name, email, department, requested_role, pw_hash, now_dt.isoformat(), exp_dt.isoformat()),
                )
                db.commit()

            return redirect(url_for("auth.register_step2_wallet", draft=reg_ref, tab_id=tab_id))

    return render_template(
        "auth/register_step1.html",
        form_data=form_data,
        roles=ALLOWED_PUBLIC_ROLES,
        error=error,
        tab_id=tab_id,
        draft_ref=draft_ref,
    )


@auth_bp.route("/register/wallet", methods=["GET"])
def register_step2_wallet():
    """Step 02 — MetaMask Wallet Connection & EIP-4361 Digital Signature Verification."""
    draft_ref = (request.args.get("draft") or "").strip()
    tab_id = (request.args.get("tab_id") or "").strip()
    if not draft_ref or not tab_id:
        return redirect(url_for("auth.register_step1"))

    db = get_db()
    draft = db.execute(
        "SELECT * FROM registration_drafts WHERE registration_reference = ? AND tab_binding_id = ?",
        (draft_ref, tab_id),
    ).fetchone()

    if not draft or draft["consumed_at"] is not None:
        return redirect(url_for("auth.register_step1"))

    if datetime.fromisoformat(draft["expires_at"]) < datetime.now(timezone.utc):
        return redirect(url_for("auth.register_step1"))

    return render_template(
        "auth/register_step2_wallet.html",
        draft=draft,
        tab_id=tab_id,
    )


@auth_bp.route("/api/register/wallet/challenge", methods=["POST"])
def api_wallet_challenge():
    """Generate a single-use EIP-4361 challenge for Step 02 wallet verification."""
    payload = request.get_json(silent=True) or {}
    draft_ref = (payload.get("registration_reference") or "").strip()
    tab_id = (payload.get("tab_binding_id") or "").strip()
    wallet_address = (payload.get("wallet_address") or "").strip()
    chain_id = payload.get("chain_id", 1)

    if not draft_ref or not tab_id:
        return jsonify({"error": "INVALID_REQUEST", "message": "Missing registration draft or tab binding."}), 400

    db = get_db()
    draft = db.execute(
        "SELECT id FROM registration_drafts WHERE registration_reference = ? AND tab_binding_id = ?",
        (draft_ref, tab_id),
    ).fetchone()
    if not draft:
        return jsonify({"error": "DRAFT_NOT_FOUND", "message": "Registration draft not found for this tab."}), 404

    try:
        result = create_registration_challenge(
            draft_id=draft["id"],
            tab_binding_id=tab_id,
            wallet_address=wallet_address,
            chain_id=int(chain_id),
        )
        return jsonify(result), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code
    except Exception:
        return jsonify({"error": "CHALLENGE_ERROR", "message": "Could not generate verification challenge."}), 500


@auth_bp.route("/api/register/wallet/verify", methods=["POST"])
def api_wallet_verify():
    """Verify the signed EIP-4361 message on the backend and bind wallet to draft."""
    payload = request.get_json(silent=True) or {}
    draft_ref = (payload.get("registration_reference") or "").strip()
    tab_id = (payload.get("tab_binding_id") or "").strip()
    challenge_ref = (payload.get("challenge_reference") or "").strip()
    wallet_address = (payload.get("wallet_address") or "").strip()
    signature = (payload.get("signature") or "").strip()

    if not draft_ref or not tab_id or not challenge_ref:
        return jsonify({"error": "INVALID_REQUEST", "message": "Incomplete verification payload."}), 400

    db = get_db()
    draft = db.execute(
        "SELECT id FROM registration_drafts WHERE registration_reference = ? AND tab_binding_id = ?",
        (draft_ref, tab_id),
    ).fetchone()
    if not draft:
        return jsonify({"error": "DRAFT_NOT_FOUND", "message": "Registration draft not found."}), 404

    try:
        result = verify_registration_signature(
            draft_id=draft["id"],
            tab_binding_id=tab_id,
            challenge_reference=challenge_ref,
            wallet_address=wallet_address,
            signature=signature,
        )
        return jsonify(result), 200
    except WalletVerificationError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code
    except Exception:
        return jsonify({"error": "VERIFICATION_ERROR", "message": "Unexpected error verifying wallet signature."}), 500


@auth_bp.route("/register/submit", methods=["POST"])
def register_submit():
    """Step 03 Submission — Atomically create pending account, link wallet, and notify Admin."""
    draft_ref = (request.form.get("registration_reference") or "").strip()
    tab_id = (request.form.get("tab_binding_id") or "").strip()
    if not draft_ref or not tab_id:
        return redirect(url_for("auth.register_step1"))

    db = get_db()
    draft = db.execute(
        "SELECT * FROM registration_drafts WHERE registration_reference = ? AND tab_binding_id = ?",
        (draft_ref, tab_id),
    ).fetchone()

    if not draft or draft["consumed_at"] is not None:
        return redirect(url_for("auth.register_step1"))
    if datetime.fromisoformat(draft["expires_at"]) < datetime.now(timezone.utc):
        return redirect(url_for("auth.register_step1"))
    if not draft["wallet_verified_at"] or not draft["normalized_wallet_address"]:
        return redirect(url_for("auth.register_step2_wallet", draft=draft_ref, tab_id=tab_id))

    now_iso = utc_now_iso()
    user_ref = f"USR-{uuid.uuid4().hex[:8].upper()}"

    try:
        db.execute("BEGIN IMMEDIATE")
        existing_email = db.execute(
            "SELECT id FROM users WHERE email = ? AND account_status IN ('Active', 'Pending')",
            (draft["email"],),
        ).fetchone()
        if existing_email:
            db.rollback()
            return render_template(
                "auth/register_step2_wallet.html",
                draft=draft,
                tab_id=tab_id,
                server_error="This email address is already registered.",
            ), 409

        existing_wallet = db.execute(
            """
            SELECT uw.id FROM user_wallets uw
            JOIN users u ON uw.user_id = u.id
            WHERE uw.normalized_wallet_address = ?
              AND uw.wallet_status = 'Active'
              AND u.account_status IN ('Active', 'Pending')
            """,
            (draft["normalized_wallet_address"],),
        ).fetchone()
        if existing_wallet:
            db.rollback()
            return render_template(
                "auth/register_step2_wallet.html",
                draft=draft,
                tab_id=tab_id,
                server_error="This wallet address is already registered with another account.",
            ), 409

        cur = db.execute(
            """
            INSERT INTO users (
                user_reference, full_name, email, department,
                requested_role, assigned_role, password_hash,
                account_status, registration_reference, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, NULL, ?, 'Pending', ?, ?, ?)
            """,
            (
                user_ref,
                draft["full_name"],
                draft["email"],
                draft["department"],
                draft["requested_role"],
                draft["password_hash"],
                draft["registration_reference"],
                now_iso,
                now_iso,
            ),
        )
        new_user_id = cur.lastrowid

        db.execute(
            """
            INSERT INTO user_wallets (
                user_id, normalized_wallet_address, display_wallet_address,
                wallet_provider, verification_method, verified_at, created_at, wallet_status
            ) VALUES (?, ?, ?, 'MetaMask', 'EIP-4361', ?, ?, 'Active')
            """,
            (
                new_user_id,
                draft["normalized_wallet_address"],
                draft["wallet_address"],
                draft["wallet_verified_at"],
                now_iso,
            ),
        )

        db.execute(
            """
            INSERT INTO admin_notifications (title, message, related_user_id, is_read, created_at)
            VALUES (?, ?, ?, 0, ?)
            """,
            (
                "New Account Approval Request",
                f"{draft['full_name']} ({draft['requested_role']}) submitted a wallet-verified registration ({draft['registration_reference']}).",
                new_user_id,
                now_iso,
            ),
        )

        review_url = url_for("dashboard.admin_review_request", target_user_id=new_user_id)
        notify_active_admins(
            title="New Registration Awaiting Approval",
            description=f"{draft['full_name']} ({draft['requested_role']}) verified wallet {shorten_wallet(draft['wallet_address'])}.",
            related_module="Registration Approvals",
            related_record_ref=draft["registration_reference"],
            destination_url=review_url,
        )
        create_pending_task(
            task_type="NEW_REGISTRATION_APPROVAL",
            assigned_role="admin",
            current_stage="Pending Approval",
            required_action=f"Review & approve registration for {draft['full_name']} ({draft['requested_role']})",
            action_url=review_url,
            related_record_ref=draft["registration_reference"],
            priority="High",
        )
        record_audit_event(
            actor_user_id=new_user_id,
            actor_name=draft["full_name"],
            actor_role=draft["requested_role"],
            event_category="Registration",
            action="Registration submitted",
            module="Registration Approvals",
            record_ref=draft["registration_reference"],
            new_value=draft["wallet_address"],
            result="Success",
        )

        log_wallet_audit(
            user_ref,
            "REGISTRATION_SUBMITTED",
            draft["wallet_address"],
            "PENDING_APPROVAL",
            f"Submitted via draft {draft['registration_reference']}.",
        )

        db.execute(
            "UPDATE registration_drafts SET consumed_at = ? WHERE id = ?",
            (now_iso, draft["id"]),
        )
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        return render_template(
            "auth/register_step2_wallet.html",
            draft=draft,
            tab_id=tab_id,
            server_error="Email or wallet address is already registered.",
        ), 409

    return redirect(url_for("auth.register_submitted", ref=draft["registration_reference"]))


@auth_bp.route("/register/submitted", methods=["GET"])
def register_submitted():
    """Step 03 — Registration Submitted / Admin Approval Pending confirmation page."""
    reg_ref = (request.args.get("ref") or "").strip()
    if not reg_ref:
        return redirect(url_for("auth.register_step1"))

    db = get_db()
    record = db.execute(
        """
        SELECT u.*, uw.display_wallet_address, uw.verified_at AS wallet_verified_at
        FROM users u
        LEFT JOIN user_wallets uw ON u.id = uw.user_id AND uw.wallet_status = 'Active'
        WHERE u.registration_reference = ?
        """,
        (reg_ref,),
    ).fetchone()

    if not record:
        return redirect(url_for("auth.register_step1"))

    return render_template(
        "auth/register_step3_pending.html",
        record=record,
        masked_email=mask_email(record["email"]),
        short_wallet=shorten_wallet(record["display_wallet_address"] or ""),
    )
