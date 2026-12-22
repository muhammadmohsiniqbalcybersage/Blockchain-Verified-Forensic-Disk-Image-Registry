"""Phase 14 Automated Tests: Comprehensive Three-Way Forensic Integrity Verification Engine."""

import hashlib
import io
import uuid

import pytest

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.integrity_verification_service import (
    IntegrityVerificationError,
    cancel_verification_job,
    execute_three_way_verification,
    start_verification_job,
)


def _tab(resp):
    import re
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def test_phase14_three_way_integrity_verification(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p14.db"
    ev_dir = tmp_path / "evidence"
    st_dir = tmp_path / "staging"
    rep_dir = tmp_path / "reports"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.delenv("SEPOLIA_RPC_URL", raising=False)

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(ev_dir)
    app.config["EVIDENCE_STAGING_DIR"] = str(st_dir)
    app.config["REPORTS_STORAGE_DIR"] = str(rep_dir)
    init_db(app)
    client = app.test_client()

    adm_tab = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    inv_tab = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    suffix = uuid.uuid4().hex[:6].upper()
    from werkzeug.security import generate_password_hash
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        rev_email = f"reviewer.{suffix.lower()}@forensicregistry.edu"
        rev_uid = db.execute(
            """INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, created_at, updated_at, approved_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (f"USR-REV-{suffix}", "Sara Khan", rev_email, "Quality Assurance", "Reviewer", "Reviewer", generate_password_hash("ReviewerDemo!2026"), "Active", now, now, now),
        ).lastrowid
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, reviewer_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Phase 14 Three-Way Case", "Integrity test", "Digital Forensics", "Examination", 3, 2, rev_uid, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Verify three-way", "High", "Accepted", now, now),
        ).lastrowid
        db.commit()
    rev_tab = _tab(client.post("/login", data={"email": rev_email, "password": "ReviewerDemo!2026"}, follow_redirects=False))

    # Register + hash + anchor a synthetic DD image
    dd_bytes = b"PHASE_14_THREE_WAY_SYNTHETIC_DISK_" * 256
    exp_256 = hashlib.sha256(dd_bytes).hexdigest()
    exp_512 = hashlib.sha512(dd_bytes).hexdigest()
    fname = f"synth_{suffix}.dd"

    j_dd = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": [fname], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "Synth DD", "description": "Phase 14"}},
    ).get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(dd_bytes), fname)}, content_type="multipart/form-data")
    ev_db_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]
    assert client.post(f"/api/examiner/hash/start?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "algorithm": "BOTH", "synchronous": True}).status_code == 200
    assert client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "network": "ganache"}).status_code == 200

    # TEST: MODE_04_THREE_WAY -> INTEGRITY_VERIFIED
    r_ok = client.post(
        f"/api/integrity/verify?tab={exa_tab}",
        json={"evidence_db_id": ev_db_id, "mode": "MODE_04_THREE_WAY", "network": "ganache", "synchronous": True},
    )
    assert r_ok.status_code == 200
    d_ok = r_ok.get_json()
    assert d_ok["overall_result"] == "INTEGRITY_VERIFIED", f"{d_ok['result_summary']} | {d_ok['checks']}"
    assert d_ok["original_sha256"] == exp_256
    assert d_ok["recalculated_sha256"] == exp_256
    assert d_ok["recalculated_sha512"] == exp_512
    assert d_ok["original_commitment"] == d_ok["recalculated_commitment"] == d_ok["on_chain_commitment"]
    for ck in ("check_a_sha256", "check_b_sha512", "check_c_baseline_commitment", "check_d_recalc_commitment", "check_e_file_size", "check_f_hashing_scope", "check_g_tx_receipt", "check_h_network_contract", "check_j_block_inclusion"):
        assert d_ok["checks"][ck]["status"] == "PASSED"

    # TEST: MODE_01_REGISTERED (Local only) & MODE_03_BLOCKCHAIN_ONLY
    r_loc = client.post(f"/api/integrity/verify?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "mode": "MODE_01_REGISTERED", "network": "ganache"}).get_json()
    assert r_loc["overall_result"] == "LOCAL_INTEGRITY_VERIFIED"
    r_bc = client.post(f"/api/integrity/verify?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "mode": "MODE_03_BLOCKCHAIN_ONLY", "network": "ganache"}).get_json()
    assert r_bc["overall_result"] == "LOCAL_INTEGRITY_VERIFIED"

    # TEST: MODE_02_COPY identical copy vs 1-byte modified copy
    r_copy_ok = client.post(
        f"/api/integrity/verify?tab={exa_tab}",
        data={"evidence_db_id": str(ev_db_id), "mode": "MODE_02_COPY", "copy_file": (io.BytesIO(dd_bytes), f"copy_ok_{suffix}.dd")},
        content_type="multipart/form-data",
    ).get_json()
    assert r_copy_ok["overall_result"] == "LOCAL_INTEGRITY_VERIFIED"

    bad_bytes = bytearray(dd_bytes)
    bad_bytes[42] = (bad_bytes[42] + 1) % 256
    r_copy_bad = client.post(
        f"/api/integrity/verify?tab={exa_tab}",
        data={"evidence_db_id": str(ev_db_id), "mode": "MODE_02_COPY", "copy_file": (io.BytesIO(bytes(bad_bytes)), f"copy_bad_{suffix}.dd")},
        content_type="multipart/form-data",
    ).get_json()
    assert r_copy_bad["overall_result"] == "FILE_INTEGRITY_MISMATCH"
    assert r_copy_bad["incident_ref"] and r_copy_bad["incident_ref"].startswith("INC-")
    assert r_copy_bad["checks"]["check_a_sha256"]["status"] == "FAILED"
    assert r_copy_bad["checks"]["check_b_sha512"]["status"] == "FAILED"

    # TEST: Incompatible Hashing Scope -> INCOMPATIBLE_SCOPE
    with app.app_context():
        examiner_row = dict(get_db().execute("SELECT * FROM users WHERE id = 2").fetchone())
        res_scope = execute_three_way_verification(examiner_row, ev_db_id, mode="MODE_04_THREE_WAY", override_scope="Reconstructed media")
        assert res_scope["overall_result"] == "INCOMPATIBLE_SCOPE"

        # Missing / invalid tx receipt -> BLOCKCHAIN_PROOF_INVALID
        res_bad_tx = execute_three_way_verification(examiner_row, ev_db_id, mode="MODE_04_THREE_WAY", override_tx_hash="0x" + ("00" * 32))
        assert res_bad_tx["overall_result"] == "BLOCKCHAIN_PROOF_INVALID"

        # Sepolia unconfigured -> VERIFICATION_INCOMPLETE (never tampering!)
        res_unavail = execute_three_way_verification(examiner_row, ev_db_id, mode="MODE_04_THREE_WAY", network="sepolia")
        assert res_unavail["overall_result"] == "VERIFICATION_INCOMPLETE"
        assert res_unavail["checks"]["check_a_sha256"]["status"] == "PASSED"

    # TEST: Investigator cannot execute verification (403)
    r_inv_block = client.post(f"/api/integrity/verify?tab={inv_tab}", json={"evidence_db_id": ev_db_id, "mode": "MODE_04_THREE_WAY"})
    assert r_inv_block.status_code == 403

    # TEST: Independent Reviewer executes Three-Way Verification
    r_rev = client.post(
        f"/api/integrity/verify?tab={rev_tab}",
        json={"evidence_db_id": ev_db_id, "mode": "MODE_04_THREE_WAY", "network": "ganache"},
    )
    assert r_rev.status_code == 200
    assert r_rev.get_json()["overall_result"] == "INTEGRITY_VERIFIED"

    # TEST: Verification PDF Report with QR ref
    r_pdf = client.post(f"/api/integrity/report?tab={exa_tab}", json={"verification_ref": d_ok["verification_ref"]})
    assert r_pdf.status_code == 200
    assert r_pdf.get_json()["report_id"].startswith("RPT-")

    # TEST: Demo Scenarios A/B/C
    assert client.post(f"/api/integrity/demo/valid?tab={exa_tab}").get_json()["overall_result"] == "INTEGRITY_VERIFIED"
    assert client.post(f"/api/integrity/demo/mismatch?tab={exa_tab}").get_json()["overall_result"] == "FILE_INTEGRITY_MISMATCH"
    assert client.post(f"/api/integrity/demo/unavailable?tab={exa_tab}").get_json()["overall_result"] == "VERIFICATION_INCOMPLETE"

    # TEST: Single Sidebar across all 4 role views
    for url in [
        f"/examiner/integrity-verification?tab={exa_tab}",
        f"/reviewer/evidence-verification?tab={rev_tab}&vtab=overview",
        f"/investigator/integrity?tab={inv_tab}",
        f"/admin/evidence/verifications?tab={adm_tab}",
        f"/admin/alerts?tab={adm_tab}",
    ]:
        r_ui = client.get(url)
        assert r_ui.status_code == 200
        html = r_ui.get_data(as_text=True)
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1
