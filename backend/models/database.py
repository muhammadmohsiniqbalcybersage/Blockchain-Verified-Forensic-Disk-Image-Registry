"""SQLite database connection, non-destructive migrations, and demo seeding."""

import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from flask import current_app, g
from werkzeug.security import generate_password_hash


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_db() -> sqlite3.Connection:
    """Return a per-request SQLite connection with row factory and foreign keys enabled."""
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), detect_types=sqlite3.PARSE_DECLTYPES, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        g.db = conn
    return g.db


def close_db(e=None) -> None:
    """Close the per-request SQLite connection if open."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_reference TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    department TEXT NOT NULL,
    requested_role TEXT NOT NULL,
    assigned_role TEXT,
    password_hash TEXT NOT NULL,
    account_status TEXT NOT NULL DEFAULT 'Pending',
    registration_reference TEXT,
    approved_by INTEGER REFERENCES users(id),
    approved_at TEXT,
    rejected_by INTEGER REFERENCES users(id),
    rejected_at TEXT,
    rejection_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_wallets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    normalized_wallet_address TEXT UNIQUE NOT NULL,
    display_wallet_address TEXT NOT NULL,
    wallet_provider TEXT NOT NULL DEFAULT 'MetaMask',
    verification_method TEXT NOT NULL DEFAULT 'EIP-4361',
    verified_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    wallet_status TEXT NOT NULL DEFAULT 'Active'
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_wallets_one_active ON user_wallets(user_id) WHERE wallet_status = 'Active';

CREATE TABLE IF NOT EXISTS demo_wallets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    normalized_wallet_address TEXT NOT NULL,
    display_wallet_address TEXT NOT NULL,
    wallet_type TEXT NOT NULL DEFAULT 'GANACHE_DEMO',
    verification_type TEXT NOT NULL DEFAULT 'LOCAL_TEST_ACCOUNT',
    network_key TEXT NOT NULL DEFAULT 'ganache',
    chain_id INTEGER NOT NULL DEFAULT 1337,
    ganache_account_index INTEGER,
    is_active INTEGER NOT NULL DEFAULT 1,
    assigned_by INTEGER REFERENCES users(id),
    assigned_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_demo_wallets_one_active_user ON demo_wallets(user_id) WHERE is_active = 1;
CREATE UNIQUE INDEX IF NOT EXISTS idx_demo_wallets_one_active_addr ON demo_wallets(normalized_wallet_address) WHERE is_active = 1;

CREATE TABLE IF NOT EXISTS registration_drafts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    registration_reference TEXT UNIQUE NOT NULL,
    tab_binding_id TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    department TEXT NOT NULL,
    requested_role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    wallet_address TEXT,
    normalized_wallet_address TEXT,
    wallet_verified_at TEXT,
    consumed_at TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wallet_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    registration_draft_id INTEGER REFERENCES registration_drafts(id) ON DELETE CASCADE,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    tab_binding_id TEXT NOT NULL,
    wallet_address TEXT NOT NULL,
    challenge_reference TEXT UNIQUE NOT NULL,
    nonce TEXT NOT NULL,
    expected_message TEXT NOT NULL,
    chain_id INTEGER NOT NULL DEFAULT 1,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS wallet_audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_reference TEXT NOT NULL,
    event_type TEXT NOT NULL,
    wallet_reference TEXT,
    verification_result TEXT NOT NULL,
    details TEXT,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tab_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_token TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS admin_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    related_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    related_module TEXT NOT NULL,
    related_record_ref TEXT,
    destination_url TEXT,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT UNIQUE NOT NULL,
    case_id TEXT,
    case_title TEXT,
    task_type TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'Normal',
    assigned_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    assigned_role TEXT NOT NULL,
    current_stage TEXT NOT NULL,
    required_action TEXT NOT NULL,
    action_url TEXT NOT NULL,
    related_record_ref TEXT,
    status TEXT NOT NULL DEFAULT 'Pending',
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    department TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Created',
    investigator_id INTEGER REFERENCES users(id),
    examiner_id INTEGER REFERENCES users(id),
    reviewer_id INTEGER REFERENCES users(id),
    version_number INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_by INTEGER REFERENCES users(id),
    closed_at TEXT,
    closure_reason TEXT
);

CREATE TABLE IF NOT EXISTS evidence_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    evidence_format TEXT NOT NULL,
    description TEXT NOT NULL,
    manufacturer TEXT,
    model TEXT,
    serial_number TEXT,
    sha256_hash TEXT NOT NULL,
    sha512_hash TEXT NOT NULL,
    integrity_status TEXT NOT NULL DEFAULT 'Pending',
    blockchain_status TEXT NOT NULL DEFAULT 'Unanchored',
    tx_hash TEXT,
    version_number INTEGER NOT NULL DEFAULT 1,
    registered_by INTEGER REFERENCES users(id),
    registered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correction_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    public_id TEXT UNIQUE NOT NULL,
    record_type TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    record_ref TEXT NOT NULL,
    source_version INTEGER NOT NULL,
    field_name TEXT NOT NULL,
    original_value TEXT NOT NULL,
    proposed_value TEXT NOT NULL,
    request_reason TEXT NOT NULL,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    requested_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending',
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    decision_reason TEXT
);

CREATE TABLE IF NOT EXISTS record_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_type TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    version_number INTEGER NOT NULL,
    previous_version_id INTEGER REFERENCES record_versions(id),
    metadata_snapshot TEXT NOT NULL,
    correction_request_id INTEGER REFERENCES correction_requests(id),
    requires_reanchor INTEGER NOT NULL DEFAULT 0,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp_utc TEXT NOT NULL,
    actor_user_id INTEGER,
    actor_name TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    event_category TEXT NOT NULL,
    action TEXT NOT NULL,
    module TEXT NOT NULL,
    record_ref TEXT,
    previous_value TEXT,
    new_value TEXT,
    reason TEXT,
    result TEXT NOT NULL,
    session_ref TEXT
);

CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are append-only and cannot be modified.');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are append-only and cannot be deleted.');
END;

CREATE TABLE IF NOT EXISTS blockchain_network_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_key TEXT UNIQUE NOT NULL,
    network_name TEXT NOT NULL,
    rpc_url TEXT NOT NULL DEFAULT '',
    expected_chain_id INTEGER NOT NULL,
    contract_address TEXT NOT NULL DEFAULT '',
    explorer_base_url TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blockchain_monitor_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_key TEXT NOT NULL,
    status TEXT NOT NULL,
    chain_id INTEGER,
    block_number INTEGER,
    rpc_latency_ms INTEGER,
    sampled_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by INTEGER REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS user_invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    invitation_ref TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    invited_by INTEGER NOT NULL REFERENCES users(id),
    assigned_role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending',
    expires_at TEXT NOT NULL,
    accepted_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_assignment_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    previous_role TEXT NOT NULL,
    new_role TEXT NOT NULL,
    reason TEXT NOT NULL,
    changed_by INTEGER NOT NULL REFERENCES users(id),
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wallet_change_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ref TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    existing_wallet_address TEXT,
    proposed_wallet_address TEXT NOT NULL,
    normalized_proposed_wallet TEXT NOT NULL,
    signature_verified_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    recovery_notes TEXT,
    status TEXT NOT NULL DEFAULT 'Pending',
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    decision_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_reset_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reset_ref TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    initiated_by INTEGER REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'Pending',
    expires_at TEXT NOT NULL,
    completed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS account_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    category TEXT,
    reason TEXT NOT NULL,
    changed_by INTEGER NOT NULL REFERENCES users(id),
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    user_id INTEGER,
    user_name TEXT NOT NULL,
    user_role TEXT NOT NULL,
    email TEXT NOT NULL,
    event_type TEXT NOT NULL,
    browser_info TEXT DEFAULT 'Browser',
    device_type TEXT DEFAULT 'Desktop',
    login_at TEXT NOT NULL,
    logout_at TEXT,
    duration_seconds INTEGER,
    result TEXT NOT NULL,
    details TEXT,
    session_ref TEXT
);

CREATE INDEX IF NOT EXISTS idx_login_history_ts ON login_history(login_at DESC);
CREATE INDEX IF NOT EXISTS idx_invitations_user ON user_invitations(user_id, status);
CREATE INDEX IF NOT EXISTS idx_wallet_chg_status ON wallet_change_requests(status);

CREATE TABLE IF NOT EXISTS case_sequences (
    seq_year INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS case_drafts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    draft_ref TEXT UNIQUE NOT NULL,
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    current_step INTEGER NOT NULL DEFAULT 1,
    step_data_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id),
    assigned_role TEXT NOT NULL,
    assigned_by INTEGER NOT NULL REFERENCES users(id),
    assigned_at TEXT NOT NULL,
    accepted_at TEXT,
    ended_at TEXT,
    status TEXT NOT NULL DEFAULT 'Active',
    assignment_reason TEXT
);

CREATE TABLE IF NOT EXISTS case_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_id_str TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_id INTEGER,
    actor_name TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    previous_value TEXT,
    new_value TEXT,
    reason TEXT,
    related_ref TEXT,
    result TEXT NOT NULL DEFAULT 'Success',
    timestamp TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_case_history_update
BEFORE UPDATE ON case_history
BEGIN
    SELECT RAISE(ABORT, 'Case history is append-only.');
END;

CREATE TRIGGER IF NOT EXISTS prevent_case_history_delete
BEFORE DELETE ON case_history
BEGIN
    SELECT RAISE(ABORT, 'Case history is append-only.');
END;

CREATE TABLE IF NOT EXISTS case_priority_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    previous_priority TEXT NOT NULL,
    new_priority TEXT NOT NULL,
    changed_by INTEGER NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL,
    remarks TEXT,
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_deadline_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    previous_deadline TEXT,
    new_deadline TEXT,
    changed_by INTEGER NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL,
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_closure_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    actor_id INTEGER NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL,
    stage_at_action TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS priority_change_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    current_priority TEXT NOT NULL,
    proposed_priority TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending',
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_case_history_case ON case_history(case_db_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_case_assign_case ON case_assignments(case_db_id, status);

CREATE TABLE IF NOT EXISTS examination_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    examiner_id INTEGER REFERENCES users(id),
    examination_scope TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'Medium',
    status TEXT NOT NULL DEFAULT 'Pending',
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    note_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custody_transfers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    from_user_id INTEGER NOT NULL REFERENCES users(id),
    to_user_id INTEGER NOT NULL REFERENCES users(id),
    purpose TEXT NOT NULL,
    location TEXT NOT NULL,
    method TEXT NOT NULL,
    condition_at_send TEXT NOT NULL,
    seal_ref TEXT,
    remarks TEXT,
    status TEXT NOT NULL DEFAULT 'Pending',
    acceptance_condition TEXT,
    acceptance_remarks TEXT,
    rejection_reason TEXT,
    requested_at TEXT NOT NULL,
    responded_at TEXT
);

CREATE TABLE IF NOT EXISTS custody_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    transfer_id INTEGER REFERENCES custody_transfers(id),
    event_type TEXT NOT NULL,
    actor_id INTEGER NOT NULL REFERENCES users(id),
    actor_name TEXT NOT NULL,
    from_user_id INTEGER,
    to_user_id INTEGER,
    remarks TEXT,
    timestamp TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_custody_events_update
BEFORE UPDATE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'Custody events are append-only.');
END;

CREATE TRIGGER IF NOT EXISTS prevent_custody_events_delete
BEFORE DELETE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'Custody events are append-only.');
END;

CREATE TABLE IF NOT EXISTS custody_acknowledgements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_id INTEGER NOT NULL REFERENCES custody_transfers(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id),
    wallet_address TEXT NOT NULL,
    challenge_nonce TEXT NOT NULL,
    signed_message TEXT NOT NULL,
    signature TEXT NOT NULL,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER UNIQUE NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id),
    section_1_objective TEXT DEFAULT '',
    section_2_methodology TEXT DEFAULT '',
    section_3_observations TEXT DEFAULT '',
    section_4_limitations TEXT DEFAULT '',
    section_5_conclusion TEXT DEFAULT '',
    completed_sections_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'Draft',
    version_number INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    findings_id INTEGER NOT NULL REFERENCES investigation_findings(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    amendment_note TEXT,
    snapshot_json TEXT NOT NULL,
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    report_type TEXT NOT NULL,
    title TEXT NOT NULL,
    author_id INTEGER NOT NULL REFERENCES users(id),
    current_version TEXT NOT NULL DEFAULT '1.0',
    status TEXT NOT NULL DEFAULT 'Draft',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_db_id INTEGER NOT NULL REFERENCES investigation_reports(id) ON DELETE CASCADE,
    version_label TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Draft',
    verification_ref TEXT UNIQUE NOT NULL,
    file_path TEXT NOT NULL,
    sha256_digest TEXT NOT NULL,
    confidentiality TEXT NOT NULL DEFAULT 'Restricted',
    included_sections_json TEXT NOT NULL DEFAULT '[]',
    remarks TEXT,
    previous_version_id INTEGER REFERENCES report_versions(id),
    reviewer_comments TEXT,
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS review_submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    report_version_id INTEGER NOT NULL REFERENCES report_versions(id),
    submitted_by INTEGER NOT NULL REFERENCES users(id),
    reviewer_id INTEGER NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'Pending',
    reviewer_comments TEXT,
    required_corrections TEXT,
    submitted_at TEXT NOT NULL,
    reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS deadline_extension_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    requested_deadline TEXT NOT NULL,
    justification TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending',
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS examination_clarifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_db_id INTEGER NOT NULL REFERENCES examination_requests(id) ON DELETE CASCADE,
    sender_id INTEGER NOT NULL REFERENCES users(id),
    sender_role TEXT NOT NULL,
    reason_category TEXT,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS processing_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER REFERENCES evidence_items(id) ON DELETE CASCADE,
    operation_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Queued',
    progress_percent REAL NOT NULL DEFAULT 0.0,
    bytes_processed INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    speed_mbps REAL NOT NULL DEFAULT 0.0,
    eta_seconds INTEGER,
    error_details TEXT,
    initiated_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS technical_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER REFERENCES evidence_items(id) ON DELETE SET NULL,
    examiner_id INTEGER NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'Draft',
    examination_objective TEXT DEFAULT '',
    evidence_identification TEXT DEFAULT '',
    examination_environment TEXT DEFAULT '',
    technical_methodology TEXT DEFAULT '',
    technical_results TEXT DEFAULT '',
    limitations_discrepancies TEXT DEFAULT '',
    technical_conclusion TEXT DEFAULT '',
    sections_completed INTEGER NOT NULL DEFAULT 0,
    version_number INTEGER NOT NULL DEFAULT 1,
    published_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS technical_findings_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    findings_id INTEGER NOT NULL REFERENCES technical_findings(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    edited_by INTEGER NOT NULL REFERENCES users(id),
    snapshot_json TEXT NOT NULL,
    amendment_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integrity_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    severity TEXT NOT NULL DEFAULT 'High',
    finding_summary TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    responsible_user_id INTEGER REFERENCES users(id),
    technical_explanation TEXT,
    resolved_by INTEGER REFERENCES users(id),
    resolved_at TEXT,
    detected_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exam_clarifications_req ON examination_clarifications(request_db_id);
CREATE INDEX IF NOT EXISTS idx_processing_jobs_status ON processing_jobs(status);
CREATE INDEX IF NOT EXISTS idx_integrity_incidents_status ON integrity_incidents(status);

CREATE TABLE IF NOT EXISTS review_checklists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id INTEGER UNIQUE NOT NULL REFERENCES review_submissions(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    reviewer_id INTEGER NOT NULL REFERENCES users(id),
    evidence_check_status TEXT NOT NULL DEFAULT 'Pending',
    blockchain_check_status TEXT NOT NULL DEFAULT 'Pending',
    custody_check_status TEXT NOT NULL DEFAULT 'Pending',
    custody_remarks TEXT,
    custody_reviewed_at TEXT,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS independent_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verification_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    reviewer_id INTEGER NOT NULL REFERENCES users(id),
    recalculated_sha256 TEXT,
    recalculated_sha512 TEXT,
    hashing_scope TEXT,
    verification_result TEXT NOT NULL DEFAULT 'Verification Pending',
    remarks TEXT,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS review_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_ref TEXT UNIQUE NOT NULL,
    submission_id INTEGER REFERENCES review_submissions(id) ON DELETE SET NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER REFERENCES evidence_items(id) ON DELETE SET NULL,
    reviewer_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Medium',
    description TEXT NOT NULL,
    supporting_ref TEXT,
    corrective_action TEXT NOT NULL,
    responsible_role TEXT NOT NULL DEFAULT 'Investigator',
    resolution_deadline TEXT,
    status TEXT NOT NULL DEFAULT 'Open',
    resolution_remarks TEXT,
    resolved_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS review_decisions_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_ref TEXT UNIQUE NOT NULL,
    submission_id INTEGER NOT NULL REFERENCES review_submissions(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    report_version_id INTEGER NOT NULL REFERENCES report_versions(id),
    report_digest TEXT NOT NULL,
    reviewer_id INTEGER NOT NULL REFERENCES users(id),
    decision TEXT NOT NULL,
    remarks TEXT NOT NULL,
    wallet_address TEXT,
    signature TEXT,
    signed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_review_findings_case ON review_findings(case_db_id, status);
CREATE INDEX IF NOT EXISTS idx_review_decisions_sub ON review_decisions_log(submission_id);

CREATE TABLE IF NOT EXISTS evidence_device_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_db_id INTEGER UNIQUE NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    device_type TEXT,
    manufacturer TEXT,
    model TEXT,
    serial_number TEXT,
    storage_capacity TEXT,
    asset_tag TEXT,
    device_condition TEXT,
    device_interface TEXT
);

CREATE TABLE IF NOT EXISTS evidence_acquisition_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_db_id INTEGER UNIQUE NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    acquired_by TEXT,
    acquisition_date TEXT,
    acquisition_time TEXT,
    acquisition_timezone TEXT,
    acquisition_location TEXT,
    acquisition_tool TEXT,
    acquisition_tool_version TEXT,
    acquisition_method TEXT,
    write_blocker_used TEXT,
    write_blocker_details TEXT,
    source_media_description TEXT,
    acquisition_notes TEXT,
    evidence_source TEXT,
    received_from TEXT,
    date_received TEXT,
    packaging_reference TEXT,
    seal_number TEXT,
    storage_location_ref TEXT,
    authorization_ref TEXT,
    custody_remarks TEXT
);

CREATE TABLE IF NOT EXISTS evidence_segments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    segment_index INTEGER NOT NULL,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    validation_status TEXT NOT NULL DEFAULT 'Validated'
);

CREATE TABLE IF NOT EXISTS evidence_import_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_ref TEXT UNIQUE NOT NULL,
    examiner_id INTEGER NOT NULL REFERENCES users(id),
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    examination_request_id INTEGER REFERENCES examination_requests(id),
    storage_mode TEXT NOT NULL DEFAULT 'MANAGED_LOCAL_IMPORT',
    original_filename TEXT NOT NULL,
    file_format TEXT NOT NULL,
    segment_count INTEGER NOT NULL DEFAULT 1,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    processed_bytes INTEGER NOT NULL DEFAULT 0,
    current_stage TEXT NOT NULL DEFAULT 'Preparing Import',
    current_segment INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'Queued',
    staging_dir TEXT,
    metadata_json TEXT,
    error_message TEXT,
    evidence_db_id INTEGER REFERENCES evidence_items(id),
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_registration_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor_id INTEGER REFERENCES users(id),
    actor_name TEXT NOT NULL,
    details TEXT,
    timestamp_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_import_jobs_examiner ON evidence_import_jobs(examiner_id, status);
CREATE INDEX IF NOT EXISTS idx_ev_segments_ev ON evidence_segments(evidence_db_id, segment_index);

CREATE TABLE IF NOT EXISTS evidence_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER UNIQUE NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    sha256_hash TEXT,
    sha512_hash TEXT,
    hashing_scope TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    commitment_digest TEXT,
    calculated_by INTEGER NOT NULL REFERENCES users(id),
    tool_version TEXT NOT NULL DEFAULT 'Python hashlib (sha256/sha512)',
    processing_duration_sec REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hash_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    algorithm TEXT NOT NULL DEFAULT 'BOTH',
    operation_mode TEXT NOT NULL DEFAULT 'Initial Evidence Hashing',
    chunk_size_bytes INTEGER NOT NULL DEFAULT 4194304,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    processed_bytes INTEGER NOT NULL DEFAULT 0,
    speed_mbps REAL NOT NULL DEFAULT 0.0,
    eta_seconds INTEGER,
    status TEXT NOT NULL DEFAULT 'Queued',
    sha256_result TEXT,
    sha512_result TEXT,
    duration_sec REAL,
    error_message TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hash_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    job_id INTEGER REFERENCES hash_jobs(id),
    algorithm TEXT NOT NULL,
    sha256_hash TEXT,
    sha512_hash TEXT,
    hashing_scope TEXT NOT NULL,
    operation_type TEXT NOT NULL,
    verification_result TEXT NOT NULL DEFAULT 'Baseline Recorded',
    segment_hashes_json TEXT,
    calculated_by INTEGER NOT NULL REFERENCES users(id),
    calculated_by_name TEXT NOT NULL,
    duration_sec REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hash_jobs_ev ON hash_jobs(evidence_db_id, status);
CREATE INDEX IF NOT EXISTS idx_hash_records_ev ON hash_records(evidence_db_id, created_at DESC);

CREATE TABLE IF NOT EXISTS contract_deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_name TEXT NOT NULL,
    rpc_url TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    contract_name TEXT NOT NULL,
    contract_address TEXT NOT NULL,
    deployment_tx_hash TEXT NOT NULL,
    deployment_block_number INTEGER NOT NULL,
    deployer_address TEXT NOT NULL,
    compiler_version TEXT NOT NULL,
    contract_version TEXT NOT NULL,
    gas_used INTEGER NOT NULL DEFAULT 0,
    deployed_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS blockchain_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER REFERENCES cases(id) ON DELETE CASCADE,
    evidence_ref_hex TEXT,
    commitment_hex TEXT,
    network_name TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    contract_address TEXT NOT NULL,
    tx_hash TEXT UNIQUE,
    block_number INTEGER,
    block_hash TEXT,
    tx_index INTEGER,
    tx_type TEXT NOT NULL DEFAULT 'Evidence Registration',
    sender_address TEXT NOT NULL,
    nonce INTEGER,
    gas_limit INTEGER,
    gas_used INTEGER,
    effective_gas_price INTEGER,
    status TEXT NOT NULL DEFAULT 'Submitted',
    error_message TEXT,
    submitted_by INTEGER REFERENCES users(id),
    submitted_at TEXT NOT NULL,
    confirmed_at TEXT
);

CREATE TABLE IF NOT EXISTS blockchain_proofs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proof_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER UNIQUE NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    baseline_id INTEGER REFERENCES evidence_baselines(id),
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_ref_hex TEXT NOT NULL,
    commitment_hex TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    network_name TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    contract_address TEXT NOT NULL,
    tx_hash TEXT NOT NULL,
    block_number INTEGER NOT NULL,
    block_hash TEXT NOT NULL,
    registrar_address TEXT NOT NULL,
    on_chain_timestamp INTEGER NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'Confirmed',
    last_verified_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blockchain_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verification_ref TEXT UNIQUE NOT NULL,
    proof_id INTEGER NOT NULL REFERENCES blockchain_proofs(id) ON DELETE CASCADE,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    verified_by INTEGER REFERENCES users(id),
    local_commitment TEXT NOT NULL,
    on_chain_commitment TEXT,
    result TEXT NOT NULL,
    details TEXT,
    verified_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bc_tx_ev ON blockchain_transactions(evidence_db_id, status);
CREATE INDEX IF NOT EXISTS idx_bc_proof_ev ON blockchain_proofs(evidence_db_id);

CREATE TABLE IF NOT EXISTS multi_network_proofs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proof_ref TEXT UNIQUE NOT NULL,
    verification_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    baseline_id INTEGER REFERENCES evidence_baselines(id),
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_ref_hex TEXT NOT NULL,
    commitment_hex TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    network_key TEXT NOT NULL,
    network_name TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    contract_address TEXT NOT NULL,
    tx_hash TEXT NOT NULL,
    block_number INTEGER NOT NULL,
    block_hash TEXT NOT NULL,
    registrar_address TEXT NOT NULL,
    on_chain_timestamp INTEGER NOT NULL,
    confirmation_count INTEGER NOT NULL DEFAULT 1,
    explorer_url TEXT,
    verification_status TEXT NOT NULL DEFAULT 'Confirmed',
    last_verified_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(evidence_db_id, chain_id)
);

CREATE INDEX IF NOT EXISTS idx_mnp_vref ON multi_network_proofs(verification_ref);

CREATE TABLE IF NOT EXISTS verification_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    baseline_id INTEGER REFERENCES evidence_baselines(id),
    mode TEXT NOT NULL,
    network TEXT NOT NULL DEFAULT 'ganache',
    total_bytes INTEGER NOT NULL DEFAULT 0,
    processed_bytes INTEGER NOT NULL DEFAULT 0,
    speed_mb_s REAL DEFAULT 0.0,
    stage TEXT NOT NULL DEFAULT 'Queued',
    status TEXT NOT NULL DEFAULT 'Queued',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    verification_ref TEXT,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS three_way_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verification_ref TEXT UNIQUE NOT NULL,
    job_ref TEXT,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    baseline_id INTEGER REFERENCES evidence_baselines(id),
    mode TEXT NOT NULL,
    purpose TEXT DEFAULT 'Routine Integrity Verification',
    network TEXT NOT NULL DEFAULT 'ganache',
    chain_id INTEGER,
    contract_address TEXT,
    tx_hash TEXT,
    block_number INTEGER,
    block_hash TEXT,
    confirmation_count INTEGER DEFAULT 0,
    explorer_url TEXT,
    original_sha256 TEXT,
    original_sha512 TEXT,
    original_size INTEGER,
    original_scope TEXT,
    recalculated_sha256 TEXT,
    recalculated_sha512 TEXT,
    recalculated_size INTEGER,
    recalculated_scope TEXT,
    original_commitment TEXT,
    recalculated_commitment TEXT,
    on_chain_commitment TEXT,
    checks_json TEXT NOT NULL,
    timeline_json TEXT NOT NULL,
    overall_result TEXT NOT NULL,
    result_summary TEXT,
    is_copy_verification INTEGER NOT NULL DEFAULT 0,
    copy_filename TEXT,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    verified_by INTEGER NOT NULL REFERENCES users(id),
    verified_by_role TEXT NOT NULL,
    engine_version TEXT NOT NULL DEFAULT '14.0.0',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verification_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_ref TEXT UNIQUE NOT NULL,
    verification_ref TEXT NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    severity TEXT NOT NULL DEFAULT 'Medium',
    summary TEXT NOT NULL,
    details TEXT,
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_twv_ev ON three_way_verifications(evidence_db_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_twv_case ON three_way_verifications(case_db_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vj_status ON verification_jobs(status);

CREATE TABLE IF NOT EXISTS monitoring_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_ref TEXT UNIQUE NOT NULL,
    scope_type TEXT NOT NULL DEFAULT 'GLOBAL',
    scope_value TEXT DEFAULT 'ALL',
    metadata_interval_mins INTEGER NOT NULL DEFAULT 15,
    crypto_interval_mins INTEGER NOT NULL DEFAULT 360,
    network TEXT NOT NULL DEFAULT 'ganache',
    enabled INTEGER NOT NULL DEFAULT 1,
    paused INTEGER NOT NULL DEFAULT 0,
    pause_reason TEXT,
    last_metadata_check TEXT,
    last_crypto_check TEXT,
    next_scheduled_check TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_ref TEXT UNIQUE NOT NULL,
    policy_id INTEGER REFERENCES monitoring_policies(id) ON DELETE SET NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    job_type TEXT NOT NULL DEFAULT 'METADATA_CHECK',
    status TEXT NOT NULL DEFAULT 'Queued',
    trigger_source TEXT NOT NULL DEFAULT 'SCHEDULED',
    signal_detected TEXT,
    verification_ref TEXT,
    error_message TEXT,
    started_at TEXT,
    completed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_db_id INTEGER UNIQUE NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    last_file_size INTEGER,
    last_mtime_ns INTEGER,
    file_available INTEGER NOT NULL DEFAULT 1,
    health_status TEXT NOT NULL DEFAULT 'Verification Due',
    health_score INTEGER NOT NULL DEFAULT 50,
    last_checked_at TEXT,
    last_verified_at TEXT
);

CREATE TABLE IF NOT EXISTS incident_occurrences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES integrity_incidents(id) ON DELETE CASCADE,
    detection_source TEXT NOT NULL,
    signal_detail TEXT NOT NULL,
    verification_ref TEXT,
    detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES integrity_incidents(id) ON DELETE CASCADE,
    previous_status TEXT,
    new_status TEXT NOT NULL,
    actor_id INTEGER REFERENCES users(id),
    actor_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    verification_ref TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_protection_holds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hold_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    incident_id INTEGER REFERENCES integrity_incidents(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'Active',
    reason TEXT NOT NULL,
    applied_by INTEGER REFERENCES users(id),
    applied_at TEXT NOT NULL,
    released_by INTEGER REFERENCES users(id),
    released_at TEXT,
    release_reason TEXT
);

CREATE TABLE IF NOT EXISTS incident_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_ref TEXT UNIQUE NOT NULL,
    incident_id INTEGER NOT NULL REFERENCES integrity_incidents(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id),
    author_role TEXT NOT NULL,
    finding_type TEXT NOT NULL DEFAULT 'Technical Note',
    summary TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mon_jobs_ev ON monitoring_jobs(evidence_db_id, status);
CREATE INDEX IF NOT EXISTS idx_holds_ev_status ON evidence_protection_holds(evidence_db_id, status);
CREATE INDEX IF NOT EXISTS idx_inc_occ_inc ON incident_occurrences(incident_id);

CREATE TABLE IF NOT EXISTS custody_possession_periods (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    custodian_id INTEGER NOT NULL REFERENCES users(id),
    transfer_id INTEGER REFERENCES custody_transfers(id),
    started_at TEXT NOT NULL,
    ended_at TEXT,
    duration_seconds INTEGER DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS custody_blockchain_proofs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proof_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    custody_event_id INTEGER NOT NULL REFERENCES custody_events(id) ON DELETE CASCADE,
    event_id_str TEXT NOT NULL,
    seq_no INTEGER NOT NULL DEFAULT 1,
    previous_commitment TEXT NOT NULL,
    event_commitment TEXT NOT NULL,
    network_key TEXT NOT NULL DEFAULT 'ganache',
    chain_id INTEGER,
    contract_address TEXT,
    tx_hash TEXT,
    block_number INTEGER,
    block_hash TEXT,
    gas_used INTEGER,
    confirmation_count INTEGER DEFAULT 0,
    explorer_url TEXT,
    status TEXT NOT NULL DEFAULT 'Queued',
    submitted_at TEXT,
    confirmed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custody_disputes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dispute_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    related_event_id TEXT,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    supporting_doc TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open',
    submitted_by INTEGER NOT NULL REFERENCES users(id),
    assigned_reviewer_id INTEGER REFERENCES users(id),
    resolution_remarks TEXT,
    resolved_by INTEGER REFERENCES users(id),
    resolved_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custody_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    severity TEXT NOT NULL DEFAULT 'Medium',
    alert_type TEXT NOT NULL,
    description TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    resolved_by INTEGER REFERENCES users(id),
    resolved_at TEXT,
    detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blockchain_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    outbox_ref TEXT UNIQUE NOT NULL,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    custody_event_id INTEGER NOT NULL REFERENCES custody_events(id) ON DELETE CASCADE,
    network_key TEXT NOT NULL DEFAULT 'ganache',
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    tx_hash TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cpp_ev_active ON custody_possession_periods(evidence_db_id, is_active);
CREATE INDEX IF NOT EXISTS idx_cbp_ev ON custody_blockchain_proofs(evidence_db_id, seq_no);
CREATE INDEX IF NOT EXISTS idx_cd_ev ON custody_disputes(evidence_db_id, status);
CREATE INDEX IF NOT EXISTS idx_ca_ev ON custody_alerts(evidence_db_id, status);
CREATE INDEX IF NOT EXISTS idx_outbox_status ON blockchain_outbox(status, network_key);

CREATE INDEX IF NOT EXISTS idx_custody_transfers_to ON custody_transfers(to_user_id, status);
CREATE INDEX IF NOT EXISTS idx_report_versions_vref ON report_versions(verification_ref);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_module ON audit_logs(module);
CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
CREATE INDEX IF NOT EXISTS idx_corrections_status ON correction_requests(status);
CREATE INDEX IF NOT EXISTS idx_notifications_recipient ON notifications(recipient_user_id, is_read);
CREATE INDEX IF NOT EXISTS idx_tasks_status_role ON pending_tasks(status, assigned_role);

CREATE TABLE IF NOT EXISTS handover_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    handover_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_db_id INTEGER NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
    sender_user_id INTEGER NOT NULL REFERENCES users(id),
    receiver_user_id INTEGER NOT NULL REFERENCES users(id),
    sender_wallet TEXT NOT NULL,
    receiver_wallet TEXT NOT NULL,
    purpose TEXT NOT NULL,
    transfer_type TEXT NOT NULL DEFAULT 'Digital Evidence Handover',
    condition_at_send TEXT NOT NULL DEFAULT 'Intact',
    source_location TEXT DEFAULT '',
    destination_location TEXT DEFAULT '',
    expected_return_date TEXT DEFAULT '',
    remarks TEXT DEFAULT '',
    terms_commitment TEXT NOT NULL,
    terms_version INTEGER NOT NULL DEFAULT 1,
    integrity_verification_ref TEXT DEFAULT '',
    integrity_status TEXT DEFAULT 'Pending',
    custody_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'Awaiting Sender Signature',
    sender_sig_status TEXT NOT NULL DEFAULT 'Pending',
    receiver_sig_status TEXT NOT NULL DEFAULT 'Pending',
    blockchain_status TEXT NOT NULL DEFAULT 'Not Submitted',
    network_key TEXT NOT NULL DEFAULT 'ganache',
    chain_id INTEGER,
    contract_address TEXT,
    handover_commitment TEXT,
    tx_hash TEXT,
    block_number INTEGER,
    rejection_reason TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS signing_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_ref TEXT UNIQUE NOT NULL,
    handover_id INTEGER NOT NULL REFERENCES handover_requests(id) ON DELETE CASCADE,
    signer_user_id INTEGER NOT NULL REFERENCES users(id),
    expected_wallet TEXT NOT NULL,
    action_type TEXT NOT NULL,
    primary_type TEXT NOT NULL,
    nonce TEXT UNIQUE NOT NULL,
    typed_data_json TEXT NOT NULL,
    message_digest TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    contract_address TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    invalidated_at TEXT
);

CREATE TABLE IF NOT EXISTS handover_signatures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    signature_ref TEXT UNIQUE NOT NULL,
    handover_id INTEGER NOT NULL REFERENCES handover_requests(id) ON DELETE CASCADE,
    challenge_id INTEGER NOT NULL REFERENCES signing_challenges(id),
    signer_user_id INTEGER NOT NULL REFERENCES users(id),
    signer_role TEXT NOT NULL,
    expected_signer_address TEXT NOT NULL,
    recovered_signer_address TEXT NOT NULL,
    signature_type TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    typed_message_json TEXT NOT NULL,
    message_digest TEXT NOT NULL,
    domain_json TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    contract_address TEXT NOT NULL,
    nonce TEXT NOT NULL,
    terms_commitment TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'Valid',
    schema_version INTEGER NOT NULL DEFAULT 1,
    UNIQUE(handover_id, signature_type, terms_commitment)
);

CREATE TABLE IF NOT EXISTS signature_verification_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verification_ref TEXT UNIQUE NOT NULL,
    handover_id INTEGER NOT NULL REFERENCES handover_requests(id) ON DELETE CASCADE,
    signature_id INTEGER REFERENCES handover_signatures(id),
    verifier_user_id INTEGER NOT NULL REFERENCES users(id),
    result TEXT NOT NULL,
    details TEXT,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS handover_discrepancies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    discrepancy_ref TEXT UNIQUE NOT NULL,
    handover_id INTEGER NOT NULL REFERENCES handover_requests(id) ON DELETE CASCADE,
    reported_by INTEGER NOT NULL REFERENCES users(id),
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hr_ev ON handover_requests(evidence_db_id, status);
CREATE INDEX IF NOT EXISTS idx_hr_users ON handover_requests(sender_user_id, receiver_user_id);
CREATE INDEX IF NOT EXISTS idx_sc_ho ON signing_challenges(handover_id, signer_user_id);
CREATE INDEX IF NOT EXISTS idx_hs_ho ON handover_signatures(handover_id);

CREATE TABLE IF NOT EXISTS review_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assignment_ref TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    reviewer_id INTEGER NOT NULL REFERENCES users(id),
    assigned_by INTEGER NOT NULL REFERENCES users(id),
    priority TEXT NOT NULL DEFAULT 'Normal',
    deadline TEXT,
    reason TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Active',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS review_corrections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    correction_ref TEXT UNIQUE NOT NULL,
    submission_id INTEGER NOT NULL REFERENCES review_submissions(id) ON DELETE CASCADE,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    finding_id INTEGER REFERENCES review_findings(id) ON DELETE SET NULL,
    evidence_db_id INTEGER REFERENCES evidence_items(id) ON DELETE SET NULL,
    responsible_role TEXT NOT NULL,
    responsible_user_id INTEGER NOT NULL REFERENCES users(id),
    category TEXT NOT NULL,
    instructions TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'High',
    deadline TEXT,
    status TEXT NOT NULL DEFAULT 'Requested',
    response_text TEXT DEFAULT '',
    response_submitted_by INTEGER REFERENCES users(id),
    response_submitted_at TEXT,
    reassessment_remarks TEXT DEFAULT '',
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS review_checklist_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id INTEGER NOT NULL REFERENCES review_submissions(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    item_key TEXT NOT NULL,
    item_label TEXT NOT NULL,
    is_auto INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'Pending',
    reason TEXT DEFAULT '',
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL,
    UNIQUE(submission_id, item_key)
);

CREATE INDEX IF NOT EXISTS idx_rc_sub ON review_corrections(submission_id, status);
CREATE INDEX IF NOT EXISTS idx_rc_user ON review_corrections(responsible_user_id, status);
CREATE INDEX IF NOT EXISTS idx_ra_case ON review_assignments(case_db_id, status);

CREATE TABLE IF NOT EXISTS report_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template_code TEXT UNIQUE NOT NULL,
    report_type TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    is_certificate INTEGER NOT NULL DEFAULT 0,
    allowed_roles_json TEXT NOT NULL DEFAULT '["admin","investigator","examiner","reviewer"]',
    default_sections_json TEXT NOT NULL DEFAULT '[]',
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_source_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_db_id INTEGER NOT NULL REFERENCES investigation_reports(id) ON DELETE CASCADE,
    version_db_id INTEGER REFERENCES report_versions(id) ON DELETE CASCADE,
    snapshot_hash TEXT NOT NULL,
    snapshot_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_signatures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_version_id INTEGER NOT NULL REFERENCES report_versions(id) ON DELETE CASCADE,
    signer_user_id INTEGER NOT NULL REFERENCES users(id),
    signer_role TEXT NOT NULL,
    wallet_address TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    typed_data_json TEXT NOT NULL,
    message_digest TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 1,
    signed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_blockchain_proofs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_version_id INTEGER NOT NULL REFERENCES report_versions(id) ON DELETE CASCADE,
    network TEXT NOT NULL DEFAULT 'ganache',
    contract_address TEXT NOT NULL DEFAULT '',
    document_commitment TEXT NOT NULL,
    pdf_sha256_bytes32 TEXT NOT NULL,
    metadata_commitment TEXT NOT NULL,
    tx_hash TEXT NOT NULL DEFAULT '',
    block_number INTEGER,
    gas_used INTEGER,
    status TEXT NOT NULL DEFAULT 'Pending',
    error_message TEXT DEFAULT '',
    anchored_by INTEGER REFERENCES users(id),
    anchored_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS document_verification_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_version_id INTEGER REFERENCES report_versions(id) ON DELETE SET NULL,
    lookup_ref TEXT NOT NULL,
    verification_channel TEXT NOT NULL DEFAULT 'web_portal',
    supplied_sha256 TEXT,
    match_status TEXT NOT NULL,
    blockchain_verified INTEGER NOT NULL DEFAULT 0,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    verifier_user_id INTEGER REFERENCES users(id),
    verifier_ip TEXT DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificate_revocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_version_id INTEGER NOT NULL UNIQUE REFERENCES report_versions(id) ON DELETE CASCADE,
    revoked_by INTEGER NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL,
    replacement_version_id INTEGER REFERENCES report_versions(id),
    tx_hash TEXT DEFAULT '',
    network TEXT DEFAULT 'ganache',
    revoked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_download_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_version_id INTEGER NOT NULL REFERENCES report_versions(id) ON DELETE CASCADE,
    downloaded_by INTEGER NOT NULL REFERENCES users(id),
    action_type TEXT NOT NULL DEFAULT 'download',
    ip_address TEXT DEFAULT '',
    downloaded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rbp_ver ON report_blockchain_proofs(report_version_id, network);
CREATE INDEX IF NOT EXISTS idx_dvh_ver ON document_verification_history(report_version_id, verified_at);

CREATE TABLE IF NOT EXISTS settings_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    version_number INTEGER NOT NULL DEFAULT 1,
    snapshot_json TEXT NOT NULL,
    changed_by INTEGER REFERENCES users(id),
    change_reason TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_locations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    location_key TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    directory_path TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    read_only_original INTEGER NOT NULL DEFAULT 0,
    last_verified_at TEXT,
    status TEXT NOT NULL DEFAULT 'Operational',
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_migrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    migration_ref TEXT UNIQUE NOT NULL,
    source_path TEXT NOT NULL,
    target_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Previewed',
    total_files INTEGER NOT NULL DEFAULT 0,
    files_completed INTEGER NOT NULL DEFAULT 0,
    files_failed INTEGER NOT NULL DEFAULT 0,
    bytes_copied INTEGER NOT NULL DEFAULT 0,
    verification_json TEXT NOT NULL DEFAULT '{}',
    rollback_json TEXT NOT NULL DEFAULT '{}',
    initiated_by INTEGER REFERENCES users(id),
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS backup_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_id TEXT UNIQUE NOT NULL,
    backup_type TEXT NOT NULL,
    file_path TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    archive_sha256 TEXT NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    record_counts_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'Validated',
    is_scheduled INTEGER NOT NULL DEFAULT 0,
    protected INTEGER NOT NULL DEFAULT 0,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_key TEXT UNIQUE NOT NULL DEFAULT 'default',
    enabled INTEGER NOT NULL DEFAULT 0,
    frequency TEXT NOT NULL DEFAULT 'daily',
    execution_time TEXT NOT NULL DEFAULT '02:00',
    backup_type TEXT NOT NULL DEFAULT 'DATABASE',
    backup_location TEXT NOT NULL DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 0,
    notify_on_failure INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_success_at TEXT,
    next_run_at TEXT,
    last_duration_ms INTEGER DEFAULT 0,
    last_size_bytes INTEGER DEFAULT 0,
    last_status TEXT DEFAULT 'Idle',
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_validation_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_id TEXT NOT NULL,
    validation_result TEXT NOT NULL,
    integrity_ok INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    validated_by INTEGER REFERENCES users(id),
    validated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS restore_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    restore_ref TEXT UNIQUE NOT NULL,
    backup_id TEXT NOT NULL,
    safety_backup_id TEXT DEFAULT '',
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    staged_checks_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}',
    restored_by INTEGER REFERENCES users(id),
    restored_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_preferences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    in_app_enabled INTEGER NOT NULL DEFAULT 1,
    browser_enabled INTEGER NOT NULL DEFAULT 0,
    email_enabled INTEGER NOT NULL DEFAULT 0,
    sound_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, category)
);

CREATE TABLE IF NOT EXISTS user_preferences (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    timezone TEXT NOT NULL DEFAULT 'Asia/Karachi',
    date_format TEXT NOT NULL DEFAULT 'YYYY-MM-DD',
    time_format TEXT NOT NULL DEFAULT '24h',
    records_per_page INTEGER NOT NULL DEFAULT 25,
    profile_picture_path TEXT DEFAULT '',
    processing_chunk_mb INTEGER NOT NULL DEFAULT 4,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_health_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_ref TEXT UNIQUE NOT NULL,
    overall_status TEXT NOT NULL,
    cpu_percent REAL DEFAULT 0,
    ram_percent REAL DEFAULT 0,
    disk_percent REAL DEFAULT 0,
    db_status TEXT NOT NULL,
    rpc_status TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS configuration_audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    setting_name TEXT NOT NULL,
    previous_value TEXT DEFAULT '',
    new_value TEXT DEFAULT '',
    changed_by INTEGER REFERENCES users(id),
    actor_name TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    change_reason TEXT DEFAULT '',
    result TEXT NOT NULL DEFAULT 'Success',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cfg_audit_cat ON configuration_audit_events(category, created_at);
CREATE INDEX IF NOT EXISTS idx_backup_rec_at ON backup_records(created_at);

CREATE TABLE IF NOT EXISTS case_responsibility_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    resp_uid TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_id TEXT NOT NULL,
    previous_officer_id INTEGER REFERENCES users(id),
    previous_officer_name TEXT DEFAULT '',
    previous_role TEXT DEFAULT '',
    new_officer_id INTEGER REFERENCES users(id),
    new_officer_name TEXT DEFAULT '',
    new_role TEXT DEFAULT '',
    forwarded_by_id INTEGER REFERENCES users(id),
    forwarded_by_name TEXT DEFAULT '',
    stage_name TEXT NOT NULL,
    action_type TEXT NOT NULL,
    remarks TEXT DEFAULT '',
    source_table TEXT DEFAULT '',
    source_record_id TEXT DEFAULT '',
    occurred_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_case_resp_source
    ON case_responsibility_history(source_table, source_record_id, action_type)
    WHERE source_table != '' AND source_record_id != '';

CREATE TABLE IF NOT EXISTS forensic_activity_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT UNIQUE NOT NULL,
    case_db_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    case_id TEXT NOT NULL,
    evidence_db_id INTEGER REFERENCES evidence_items(id) ON DELETE SET NULL,
    evidence_id TEXT DEFAULT '',
    category TEXT NOT NULL, -- CASE_RESPONSIBILITY | EVIDENCE_CUSTODY | FORENSIC_ACTIVITY
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    stage_name TEXT DEFAULT '',
    actor_id INTEGER REFERENCES users(id),
    actor_name TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    actor_department TEXT DEFAULT '',
    previous_actor_id INTEGER REFERENCES users(id),
    previous_actor_name TEXT DEFAULT '',
    target_actor_id INTEGER REFERENCES users(id),
    target_actor_name TEXT DEFAULT '',
    reference_id TEXT DEFAULT '',
    sha256_hash TEXT DEFAULT '',
    sha512_hash TEXT DEFAULT '',
    blockchain_status TEXT NOT NULL DEFAULT 'Database Recorded',
    network_name TEXT DEFAULT '',
    tx_hash TEXT DEFAULT '',
    block_number INTEGER,
    signature_status TEXT DEFAULT 'Not Required',
    verification_status TEXT DEFAULT '',
    custody_status TEXT DEFAULT '',
    is_historical INTEGER NOT NULL DEFAULT 0,
    source_table TEXT DEFAULT '',
    source_record_id TEXT DEFAULT '',
    metadata_json TEXT DEFAULT '{}',
    occurred_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fae_source
    ON forensic_activity_events(source_table, source_record_id, event_type)
    WHERE source_table != '' AND source_record_id != '';
CREATE INDEX IF NOT EXISTS idx_fae_case_time ON forensic_activity_events(case_db_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_fae_ev_time ON forensic_activity_events(evidence_db_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_fae_cat ON forensic_activity_events(category, event_type);

CREATE TABLE IF NOT EXISTS contract_registry_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_key TEXT NOT NULL,
    contract_name TEXT NOT NULL,
    contract_address TEXT DEFAULT '',
    deployment_tx_hash TEXT DEFAULT '',
    deployment_block INTEGER,
    deployer_address TEXT DEFAULT '',
    deployment_fee_eth TEXT DEFAULT '',
    compiler_version TEXT DEFAULT '0.8.20',
    verification_status TEXT DEFAULT 'Not Verified',
    deployed_at TEXT DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(network_key, contract_name)
);

CREATE TABLE IF NOT EXISTS registrar_authorization_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_ref TEXT UNIQUE NOT NULL,
    admin_user_id INTEGER REFERENCES users(id),
    admin_name TEXT NOT NULL,
    admin_wallet TEXT DEFAULT '',
    target_user_id INTEGER REFERENCES users(id),
    target_name TEXT NOT NULL,
    target_wallet TEXT NOT NULL,
    contract_name TEXT NOT NULL,
    network_key TEXT NOT NULL,
    action_label TEXT DEFAULT '',
    previous_permission INTEGER NOT NULL DEFAULT 0,
    new_permission INTEGER NOT NULL DEFAULT 0,
    tx_hash TEXT DEFAULT '',
    block_number INTEGER,
    gas_fee_eth TEXT DEFAULT '',
    confirmation_status TEXT NOT NULL DEFAULT 'Confirmed',
    reason TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS registrar_permission_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ref TEXT UNIQUE NOT NULL,
    requester_id INTEGER NOT NULL REFERENCES users(id),
    requester_name TEXT NOT NULL,
    requester_role TEXT NOT NULL,
    wallet_address TEXT NOT NULL,
    contract_name TEXT NOT NULL,
    network_key TEXT NOT NULL,
    reason TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Pending',
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT DEFAULT '',
    decision_notes TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
"""


# No hardcoded user accounts or default passwords are seeded in public releases.
# Use `python scripts/init_db.py` and `python scripts/create_admin.py` to
# initialize a fresh database and create your own Administrator account securely.
DEMO_USERS = []


def seed_demo_users(conn: sqlite3.Connection) -> None:
    """Optional seed hook; intentionally empty in public release (no default passwords)."""
    return None


def seed_network_configs(conn: sqlite3.Connection, app) -> None:
    """Seed default blockchain network entries non-destructively and repair invalid defaults."""
    now = utc_now_iso()
    active_key = (app.config.get("BLOCKCHAIN_NETWORK") or "ganache").lower()
    default_sepolia = app.config.get("SEPOLIA_RPC_URL") or "https://ethereum-sepolia-rpc.publicnode.com"
    default_ganache = app.config.get("GANACHE_RPC_URL") or "http://127.0.0.1:7545"

    # Auto-load contract address from blockchain/deployments/<key>.json if available
    dep_dir = Path(app.root_path).parent / "blockchain" / "deployments"
    ganache_addr = app.config.get("REGISTRY_CONTRACT_ADDRESS", "")
    sepolia_addr = ""
    for key, target in (("ganache", "ganache"), ("sepolia", "sepolia")):
        p = dep_dir / f"{key}.json"
        if p.exists():
            try:
                import json as _json
                d = _json.loads(p.read_text(encoding="utf-8"))
                addr = (d.get("contractAddress") or "").strip()
                if addr and key == "ganache" and not ganache_addr:
                    ganache_addr = addr
                elif addr and key == "sepolia":
                    sepolia_addr = addr
            except Exception:
                pass

    defaults = [
        ("ganache", "Local Ganache", default_ganache, 1337, ganache_addr, ""),
        ("sepolia", "Ethereum Sepolia Testnet", default_sepolia, 11155111, sepolia_addr, "https://sepolia.etherscan.io"),
    ]
    for key, name, rpc, chain_id, contract, explorer in defaults:
        conn.execute(
            """
            INSERT OR IGNORE INTO blockchain_network_config (
                network_key, network_name, rpc_url, expected_chain_id,
                contract_address, explorer_base_url, is_active, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (key, name, rpc, chain_id, contract, explorer, 1 if key == active_key else 0, now),
        )

    # Non-destructive repair: if Sepolia row has non-HTTPS or loopback URL, restore default HTTPS URL
    sep_row = conn.execute("SELECT rpc_url, contract_address FROM blockchain_network_config WHERE network_key = 'sepolia'").fetchone()
    if sep_row:
        sep_rpc = (sep_row["rpc_url"] or "").strip()
        if not sep_rpc.startswith("https://") or "127.0.0.1" in sep_rpc or "localhost" in sep_rpc:
            conn.execute(
                "UPDATE blockchain_network_config SET rpc_url = ?, updated_at = ? WHERE network_key = 'sepolia'",
                (default_sepolia, now),
            )
        if not (sep_row["contract_address"] or "").strip() and sepolia_addr:
            conn.execute(
                "UPDATE blockchain_network_config SET contract_address = ?, updated_at = ? WHERE network_key = 'sepolia'",
                (sepolia_addr, now),
            )

    gan_row = conn.execute("SELECT contract_address FROM blockchain_network_config WHERE network_key = 'ganache'").fetchone()
    if gan_row and not (gan_row["contract_address"] or "").strip() and ganache_addr:
        conn.execute(
            "UPDATE blockchain_network_config SET contract_address = ?, updated_at = ? WHERE network_key = 'ganache'",
            (ganache_addr, now),
        )
    conn.commit()


def _apply_column_migrations(conn: sqlite3.Connection) -> None:
    """Safely add new columns to existing users and tab_sessions tables if missing."""
    user_cols = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    user_additions = [
        ("employee_id", "TEXT"),
        ("phone", "TEXT"),
        ("designation", "TEXT"),
        ("last_login_at", "TEXT"),
        ("password_changed_at", "TEXT"),
        ("failed_login_count", "INTEGER NOT NULL DEFAULT 0"),
        ("suspension_reason", "TEXT"),
        ("suspension_category", "TEXT"),
        ("suspended_by", "INTEGER REFERENCES users(id)"),
        ("suspended_at", "TEXT"),
        ("suspension_until", "TEXT"),
        ("archived_at", "TEXT"),
        ("archived_by", "INTEGER REFERENCES users(id)"),
        ("archive_reason", "TEXT"),
        ("pre_archive_status", "TEXT"),
    ]
    for col, col_type in user_additions:
        if col not in user_cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {col_type}")

    sess_cols = {row[1] for row in conn.execute("PRAGMA table_info(tab_sessions)").fetchall()}
    sess_additions = [
        ("browser_info", "TEXT DEFAULT 'Browser'"),
        ("device_type", "TEXT DEFAULT 'Desktop'"),
        ("last_activity_at", "TEXT"),
        ("logout_at", "TEXT"),
    ]
    for col, col_type in sess_additions:
        if col not in sess_cols:
            conn.execute(f"ALTER TABLE tab_sessions ADD COLUMN {col} {col_type}")

    case_cols = {row[1] for row in conn.execute("PRAGMA table_info(cases)").fetchall()}
    case_additions = [
        ("category", "TEXT DEFAULT 'Other'"),
        ("priority", "TEXT DEFAULT 'Medium'"),
        ("external_reference", "TEXT"),
        ("reporting_date", "TEXT"),
        ("reporting_officer", "TEXT"),
        ("investigation_objective", "TEXT"),
        ("investigation_location", "TEXT"),
        ("confidentiality", "TEXT DEFAULT 'Restricted'"),
        ("additional_notes", "TEXT"),
        ("incident_datetime", "TEXT"),
        ("incident_location", "TEXT"),
        ("incident_summary", "TEXT"),
        ("suspected_device_type", "TEXT"),
        ("expected_evidence_format", "TEXT"),
        ("expected_evidence_qty", "INTEGER DEFAULT 1"),
        ("acquisition_status", "TEXT DEFAULT 'Not Yet Acquired'"),
        ("evidence_source", "TEXT"),
        ("authorization_ref", "TEXT"),
        ("examination_requirements", "TEXT"),
        ("deadline", "TEXT"),
        ("accepted_at", "TEXT"),
        ("archived_at", "TEXT"),
        ("archived_by", "INTEGER REFERENCES users(id)"),
        ("archive_reason", "TEXT"),
        ("pre_archive_status", "TEXT"),
    ]
    for col, col_type in case_additions:
        if col not in case_cols:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {col} {col_type}")

    ev_cols = {row[1] for row in conn.execute("PRAGMA table_info(evidence_items)").fetchall()}
    ev_additions = [
        ("current_custodian_id", "INTEGER REFERENCES users(id)"),
        ("file_size_bytes", "INTEGER DEFAULT 0"),
        ("device_type", "TEXT"),
        ("acquisition_date", "TEXT"),
        ("acquisition_tool", "TEXT"),
        ("acquisition_examiner", "TEXT"),
        ("acquisition_notes", "TEXT"),
        ("hashing_scope", "TEXT DEFAULT 'Full Container / Raw Image'"),
        ("last_verified_at", "TEXT"),
        ("evidence_uid", "TEXT"),
        ("examination_request_id", "INTEGER REFERENCES examination_requests(id)"),
        ("evidence_label", "TEXT"),
        ("category", "TEXT"),
        ("segment_count", "INTEGER DEFAULT 1"),
        ("storage_mode", "TEXT DEFAULT 'MANAGED_LOCAL_IMPORT'"),
        ("protected_storage_reference", "TEXT"),
        ("validation_status", "TEXT DEFAULT 'Validated'"),
        ("registration_status", "TEXT DEFAULT 'Completed'"),
        ("hash_status", "TEXT DEFAULT 'Pending'"),
        ("updated_at", "TEXT"),
    ]
    for col, col_type in ev_additions:
        if col not in ev_cols:
            conn.execute(f"ALTER TABLE evidence_items ADD COLUMN {col} {col_type}")

    ex_cols = {row[1] for row in conn.execute("PRAGMA table_info(examination_requests)").fetchall()}
    ex_additions = [
        ("examination_title", "TEXT"),
        ("examination_type", "TEXT DEFAULT 'Forensic Disk Examination'"),
        ("device_type", "TEXT"),
        ("expected_evidence", "TEXT"),
        ("specific_questions", "TEXT"),
        ("additional_instructions", "TEXT"),
        ("deadline", "TEXT"),
        ("accepted_at", "TEXT"),
        ("returned_reason", "TEXT"),
        ("updated_at", "TEXT"),
    ]
    for col, col_type in ex_additions:
        if col not in ex_cols:
            conn.execute(f"ALTER TABLE examination_requests ADD COLUMN {col} {col_type}")

    rs_cols = {row[1] for row in conn.execute("PRAGMA table_info(review_submissions)").fetchall()}
    rs_additions = [
        ("review_ref", "TEXT"),
        ("started_at", "TEXT"),
        ("review_deadline", "TEXT"),
    ]
    for col, col_type in rs_additions:
        if col not in rs_cols:
            conn.execute(f"ALTER TABLE review_submissions ADD COLUMN {col} {col_type}")

    btx_cols = {row[1] for row in conn.execute("PRAGMA table_info(blockchain_transactions)").fetchall()}
    for col, col_type in [
        ("max_fee_per_gas", "INTEGER"),
        ("max_priority_fee_per_gas", "INTEGER"),
        ("confirmation_count", "INTEGER DEFAULT 0"),
        ("signing_mode", "TEXT DEFAULT 'BACKEND_REGISTRAR'"),
    ]:
        if col not in btx_cols:
            conn.execute(f"ALTER TABLE blockchain_transactions ADD COLUMN {col} {col_type}")

    bp_cols = {row[1] for row in conn.execute("PRAGMA table_info(blockchain_proofs)").fetchall()}
    for col, col_type in [
        ("verification_ref", "TEXT"),
        ("confirmation_count", "INTEGER DEFAULT 1"),
        ("explorer_url", "TEXT"),
    ]:
        if col not in bp_cols:
            conn.execute(f"ALTER TABLE blockchain_proofs ADD COLUMN {col} {col_type}")

    inc_cols = {row[1] for row in conn.execute("PRAGMA table_info(integrity_incidents)").fetchall()}
    for col, col_type in [
        ("category", "TEXT DEFAULT 'FILE_INTEGRITY_MISMATCH'"),
        ("fingerprint", "TEXT"),
        ("occurrence_count", "INTEGER NOT NULL DEFAULT 1"),
        ("detection_source", "TEXT DEFAULT 'Three-Way Verification'"),
        ("severity_rule", "TEXT DEFAULT 'RULE_HASH_MISMATCH'"),
        ("verification_ref", "TEXT"),
        ("original_sha256", "TEXT"),
        ("recalculated_sha256", "TEXT"),
        ("original_sha512", "TEXT"),
        ("recalculated_sha512", "TEXT"),
        ("original_commitment", "TEXT"),
        ("recalculated_commitment", "TEXT"),
        ("on_chain_commitment", "TEXT"),
        ("network", "TEXT DEFAULT 'ganache'"),
        ("tx_hash", "TEXT"),
        ("assigned_investigator_id", "INTEGER REFERENCES users(id)"),
        ("assigned_examiner_id", "INTEGER REFERENCES users(id)"),
        ("assigned_reviewer_id", "INTEGER REFERENCES users(id)"),
        ("priority", "TEXT DEFAULT 'High'"),
        ("review_deadline", "TEXT"),
        ("resolution_classification", "TEXT"),
        ("resolution_explanation", "TEXT"),
        ("last_seen_at", "TEXT"),
        ("acknowledged_by", "INTEGER REFERENCES users(id)"),
        ("acknowledged_at", "TEXT"),
    ]:
        if col not in inc_cols:
            conn.execute(f"ALTER TABLE integrity_incidents ADD COLUMN {col} {col_type}")

    ct_cols = {row[1] for row in conn.execute("PRAGMA table_info(custody_transfers)").fetchall()}
    for col, col_type in [
        ("transfer_type", "TEXT DEFAULT 'Digital Evidence Handover'"),
        ("source_location", "TEXT DEFAULT ''"),
        ("destination_location", "TEXT DEFAULT ''"),
        ("expected_return_date", "TEXT DEFAULT ''"),
        ("expires_at", "TEXT"),
        ("pre_verification_ref", "TEXT"),
        ("pre_verification_status", "TEXT DEFAULT 'Pending'"),
        ("receipt_location", "TEXT DEFAULT ''"),
        ("cancelled_at", "TEXT"),
        ("cancel_reason", "TEXT"),
    ]:
        if col not in ct_cols:
            conn.execute(f"ALTER TABLE custody_transfers ADD COLUMN {col} {col_type}")

    ce_cols = {row[1] for row in conn.execute("PRAGMA table_info(custody_events)").fetchall()}
    for col, col_type in [
        ("seq_no", "INTEGER DEFAULT 1"),
        ("actor_role", "TEXT DEFAULT 'Examiner'"),
        ("previous_commitment", "TEXT DEFAULT '0x0000000000000000000000000000000000000000000000000000000000000000'"),
        ("event_commitment", "TEXT"),
        ("commitment_salt", "TEXT"),
        ("blockchain_status", "TEXT DEFAULT 'Not Submitted'"),
        ("tx_hash", "TEXT"),
        ("block_number", "INTEGER"),
        ("network", "TEXT DEFAULT 'ganache'"),
    ]:
        if col not in ce_cols:
            conn.execute(f"ALTER TABLE custody_events ADD COLUMN {col} {col_type}")

    rs_p18_cols = {row[1] for row in conn.execute("PRAGMA table_info(review_submissions)").fetchall()}
    for col, col_type in [
        ("submission_ref", "TEXT"),
        ("revision_number", "INTEGER DEFAULT 1"),
        ("manifest_commitment", "TEXT"),
        ("snapshot_json", "TEXT"),
        ("readiness_score", "REAL DEFAULT 0.0"),
        ("conflict_declared", "INTEGER DEFAULT 0"),
        ("conflict_reason", "TEXT"),
        ("accepted_at", "TEXT"),
    ]:
        if col not in rs_p18_cols:
            conn.execute(f"ALTER TABLE review_submissions ADD COLUMN {col} {col_type}")

    rd_cols = {row[1] for row in conn.execute("PRAGMA table_info(review_decisions_log)").fetchall()}
    for col, col_type in [
        ("checklist_commitment", "TEXT"),
        ("findings_commitment", "TEXT"),
        ("decision_commitment", "TEXT"),
        ("typed_data_json", "TEXT"),
        ("message_digest", "TEXT"),
        ("nonce", "TEXT"),
        ("blockchain_status", "TEXT DEFAULT 'Not Submitted'"),
        ("tx_hash", "TEXT"),
        ("block_number", "INTEGER"),
        ("network", "TEXT DEFAULT 'ganache'"),
    ]:
        if col not in rd_cols:
            conn.execute(f"ALTER TABLE review_decisions_log ADD COLUMN {col} {col_type}")

    ccr_cols = {row[1] for row in conn.execute("PRAGMA table_info(case_closure_records)").fetchall()}
    for col, col_type in [
        ("closure_ref", "TEXT"),
        ("disposition_custodian", "TEXT"),
        ("disposition_location", "TEXT"),
        ("retention_status", "TEXT DEFAULT 'Retained Active'"),
        ("retention_instructions", "TEXT"),
        ("admin_wallet", "TEXT"),
        ("admin_signature", "TEXT"),
        ("typed_data_json", "TEXT"),
        ("message_digest", "TEXT"),
        ("closure_commitment", "TEXT"),
        ("blockchain_status", "TEXT DEFAULT 'Not Submitted'"),
        ("tx_hash", "TEXT"),
        ("block_number", "INTEGER"),
    ]:
        if col not in ccr_cols:
            conn.execute(f"ALTER TABLE case_closure_records ADD COLUMN {col} {col_type}")

    ra_cols = {row[1] for row in conn.execute("PRAGMA table_info(registrar_authorization_audit)").fetchall()}
    if ra_cols:
        for col, col_type in [
            ("admin_wallet", "TEXT DEFAULT ''"),
            ("action_label", "TEXT DEFAULT ''"),
            ("block_number", "INTEGER"),
            ("gas_fee_eth", "TEXT DEFAULT ''"),
        ]:
            if col not in ra_cols:
                conn.execute(f"ALTER TABLE registrar_authorization_audit ADD COLUMN {col} {col_type}")

    rv_cols = {row[1] for row in conn.execute("PRAGMA table_info(report_versions)").fetchall()}
    for col, col_type in [
        ("public_token", "TEXT"),
        ("document_commitment", "TEXT"),
        ("document_salt", "TEXT"),
        ("is_certificate", "INTEGER NOT NULL DEFAULT 0"),
        ("blockchain_status", "TEXT NOT NULL DEFAULT 'Not Submitted'"),
        ("tx_hash", "TEXT"),
        ("block_number", "INTEGER"),
        ("network", "TEXT DEFAULT 'ganache'"),
        ("contract_address", "TEXT"),
        ("revoked_at", "TEXT"),
        ("revoked_by", "INTEGER REFERENCES users(id)"),
        ("revocation_reason", "TEXT"),
        ("superseded_by_version_id", "INTEGER REFERENCES report_versions(id)"),
        ("file_size_bytes", "INTEGER DEFAULT 0"),
        ("page_count", "INTEGER DEFAULT 1"),
        ("snapshot_id", "INTEGER"),
    ]:
        if col not in rv_cols:
            conn.execute(f"ALTER TABLE report_versions ADD COLUMN {col} {col_type}")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_rv_public_token ON report_versions(public_token)")

    user_cols2 = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "profile_picture_path" not in user_cols2:
        conn.execute("ALTER TABLE users ADD COLUMN profile_picture_path TEXT DEFAULT ''")
    conn.commit()


def init_db(app) -> None:
    """Initialize SQLite schema and optionally seed demonstration accounts."""
    app.teardown_appcontext(close_db)
    db_path = Path(app.config["DATABASE_PATH"])
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
        _apply_column_migrations(conn)
        conn.execute(
            "UPDATE evidence_import_jobs SET status = 'Interrupted', error_message = 'Application restarted during import' WHERE status IN ('Processing', 'Validating')"
        )
        conn.execute(
            "UPDATE hash_jobs SET status = 'Interrupted', error_message = 'Application restarted during hashing' WHERE status IN ('Queued', 'Processing')"
        )
        conn.execute(
            "UPDATE verification_jobs SET status = 'Interrupted', error_message = 'Application restarted during verification' WHERE status IN ('Queued', 'Processing')"
        )
        conn.execute(
            "UPDATE monitoring_jobs SET status = 'Interrupted', error_message = 'Application restarted during monitoring' WHERE status IN ('Queued', 'Running')"
        )
        conn.commit()
        seed_network_configs(conn, app)
        if app.config.get("SEED_DEMO_USERS", False):
            seed_demo_users(conn)
    finally:
        conn.close()
