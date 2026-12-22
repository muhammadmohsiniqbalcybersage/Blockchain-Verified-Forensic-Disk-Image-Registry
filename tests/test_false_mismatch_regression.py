"""Regression Tests for Algorithm-Aware Commitment Reconstruction & Three-Way Verification."""

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db, init_db
from backend.services import integrity_verification_service as ivs
from backend.services.blockchain_service import build_evidence_commitment


def _setup_case_evidence(app, tmp_path, sha256_only=False, sha512_only=False, missing_baseline=False):
    img = tmp_path / "disk.dd"
    raw = b"FORENSIC_IMAGE_BLOCK_" * 256
    img.write_bytes(raw)
    h256 = hashlib.sha256(raw).hexdigest()
    h512 = hashlib.sha512(raw).hexdigest()

    stored_256 = "" if sha512_only else h256
    stored_512 = "" if sha256_only else h512
    if missing_baseline:
        stored_256, stored_512 = "", ""

    with app.app_context():
        db = get_db()
        from werkzeug.security import generate_password_hash
        for ref, name, email, role in [
            ("USR-T-ADM", "Test Admin", "admin.test@example.invalid", "Administrator"),
            ("USR-T-EXM", "Test Examiner", "examiner.test@example.invalid", "Forensic Examiner"),
        ]:
            if not db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
                db.execute(
                    "INSERT INTO users (user_reference, full_name, email, department, requested_role, assigned_role, password_hash, account_status, registration_reference, created_at, updated_at) VALUES (?, ?, ?, 'Lab', ?, ?, ?, 'Active', ?, '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00')",
                    (ref, name, email, role, role, generate_password_hash("SyntheticTest!2026"), f"REG-{ref}"),
                )
        db.commit()
        adm = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        exa = db.execute("SELECT * FROM users WHERE email = 'examiner.test@example.invalid'").fetchone()
        cid = db.execute(
            """
            INSERT INTO cases (case_id, title, category, description, department, priority, status, created_by, examiner_id, created_at, updated_at)
            VALUES ('CASE-REG-01', 'Regression Case', 'Disk Forensics', 'Test', 'Lab', 'High', 'Examination In Progress', ?, ?, '2026-12-22T00:00:00+00:00', '2026-12-22T00:00:00+00:00')
            """,
            (adm["id"], exa["id"]),
        ).lastrowid
        eid = db.execute(
            """
            INSERT INTO evidence_items (
                evidence_id, case_db_id, filename, evidence_format, description,
                sha256_hash, sha512_hash, integrity_status, blockchain_status,
                registered_by, registered_at, current_custodian_id, file_size_bytes,
                hashing_scope, evidence_uid, storage_mode, protected_storage_reference,
                registration_status, hash_status, updated_at
            ) VALUES (
                'EVD-REG-01', ?, 'disk.dd', 'DD', 'Test',
                ?, ?, 'Pending Verification', 'Anchored',
                ?, '2026-12-22T00:00:00+00:00', ?, ?,
                'RAW_FILE_BYTES', 'uid-reg-01', 'MANAGED_LOCAL_IMPORT', ?,
                'Completed', 'Completed', '2026-12-22T00:00:00+00:00'
            )
            """,
            (cid, stored_256, stored_512, exa["id"], exa["id"], len(raw), str(img)),
        ).lastrowid
        if not missing_baseline:
            db.execute(
                """
                INSERT INTO evidence_baselines (baseline_ref, evidence_db_id, case_db_id, sha256_hash, sha512_hash, hashing_scope, file_size_bytes, calculated_by, created_at)
                VALUES ('BSL-REG-01', ?, ?, ?, ?, 'RAW_FILE_BYTES', ?, ?, '2026-12-22T00:00:00+00:00')
                """,
                (eid, cid, stored_256, stored_512 or None, len(raw), exa["id"]),
            )
        db.commit()
        ev = db.execute("SELECT * FROM evidence_items WHERE id = ?", (eid,)).fetchone()
        bsl = db.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (eid,)).fetchone()
        comm = build_evidence_commitment(ev, bsl)["commitment_hex"] if not missing_baseline else ""
        return exa, eid, img, comm


def test_all_11_isolated_regression_scenarios(tmp_path, monkeypatch):
    def _run_case(sub_name, sha256_only=False, sha512_only=False, missing_baseline=False, modify_file=False, bad_chain_comm=False, chain_down=False):
        sub = tmp_path / sub_name
        sub.mkdir()
        db_file = sub / "reg.db"
        monkeypatch.setenv("DATABASE_PATH", str(db_file))
        monkeypatch.setenv("SEED_DEMO_USERS", "true")
        app = create_app("testing")
        app.config["DATABASE_PATH"] = str(db_file)
        app.config["SEED_DEMO_USERS"] = True
        init_db(app)

        exa, eid, img, comm = _setup_case_evidence(app, sub, sha256_only=sha256_only, sha512_only=sha512_only, missing_baseline=missing_baseline)
        if modify_file:
            img.write_bytes(b"TAMPERED_" + img.read_bytes()[9:])

        def fake_retrieve(net, ref_hex, tx_hash):
            if chain_down:
                return {"reachable": False, "error": "RPC offline"}
            return {
                "reachable": True,
                "chain_valid": True,
                "found": True,
                "actual_chain_id": 1337,
                "network_name": "Ganache Local",
                "contract_address": "0xce9C9cddb415A3e99c80B0d46C42F1574800D8e1",
                "tx_hash": "0x" + "ab" * 32,
                "block_number": 12,
                "block_hash": "0x" + "cd" * 32,
                "confirmation_count": 1,
                "confirmation_threshold": 1,
                "receipt_valid": True,
                "event_valid": True,
                "block_valid": True,
                "on_chain_commitment": ("0x" + "ff" * 32) if bad_chain_comm else comm,
            }

        monkeypatch.setattr(ivs, "_retrieve_on_chain_proof", fake_retrieve)
        with app.app_context():
            return ivs.execute_three_way_verification(exa, eid, mode="MODE_04_THREE_WAY", network="ganache")

    # 01 & 07: Original file with SHA-256 only (missing optional SHA-512)
    r1 = _run_case("s01", sha256_only=True)
    assert r1["overall_result"] == "INTEGRITY_VERIFIED"
    assert r1["checks"]["check_a_sha256"]["status"] == "PASSED"
    assert r1["checks"]["check_b_sha512"]["status"] == "ALGORITHM_NOT_SELECTED"
    assert r1["original_commitment"] == r1["recalculated_commitment"] == r1["on_chain_commitment"]

    # 02: Modified file with SHA-256 only
    r2 = _run_case("s02", sha256_only=True, modify_file=True)
    assert r2["overall_result"] == "FILE_INTEGRITY_MISMATCH"
    assert r2["checks"]["check_a_sha256"]["status"] == "FAILED"

    # 03: Original file with SHA-512 only
    r3 = _run_case("s03", sha512_only=True)
    assert r3["overall_result"] == "INTEGRITY_VERIFIED"
    assert r3["checks"]["check_a_sha256"]["status"] == "ALGORITHM_NOT_SELECTED"
    assert r3["checks"]["check_b_sha512"]["status"] == "PASSED"

    # 04: Modified file with SHA-512 only
    r4 = _run_case("s04", sha512_only=True, modify_file=True)
    assert r4["overall_result"] == "FILE_INTEGRITY_MISMATCH"
    assert r4["checks"]["check_b_sha512"]["status"] == "FAILED"

    # 05 & 09: Original file with both algorithms + historical proof
    r5 = _run_case("s05")
    assert r5["overall_result"] == "INTEGRITY_VERIFIED"
    assert r5["checks"]["check_a_sha256"]["status"] == "PASSED"
    assert r5["checks"]["check_b_sha512"]["status"] == "PASSED"

    # 06: Modified file with both algorithms
    r6 = _run_case("s06", modify_file=True)
    assert r6["overall_result"] == "FILE_INTEGRITY_MISMATCH"

    # 08: Missing required baseline
    r8 = _run_case("s08", missing_baseline=True)
    assert r8["overall_result"] == "VERIFICATION_INCOMPLETE"

    # 10: Incorrect blockchain commitment
    r10 = _run_case("s10", sha256_only=True, bad_chain_comm=True)
    assert r10["overall_result"] in ("COMMITMENT_MISMATCH", "BLOCKCHAIN_PROOF_MISMATCH")

    # 11: Unavailable blockchain
    r11 = _run_case("s11", sha256_only=True, chain_down=True)
    assert r11["overall_result"] == "VERIFICATION_INCOMPLETE"
