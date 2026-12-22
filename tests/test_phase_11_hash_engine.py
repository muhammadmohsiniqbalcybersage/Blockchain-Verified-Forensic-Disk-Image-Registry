"""Phase 11 Automated Tests: Python hashlib Streaming Engine, Baseline Protection, Comparison, Tamper Detection, & Certificates."""

import hashlib
import io
import re
import struct
import tracemalloc
import uuid
from pathlib import Path

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def _make_ewf(payload: bytes) -> bytes:
    hdr = b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<H", 1) + b"\x00\x00"
    sec = b"sectors".ljust(16, b"\x00") + b"\x00" * 60
    return hdr + sec + payload


def test_phase11_streaming_hash_engine_comparison_tamper_and_cert(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p11.db"
    ev_dir = tmp_path / "evidence"
    st_dir = tmp_path / "staging"
    rep_dir = tmp_path / "reports"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(ev_dir)
    app.config["EVIDENCE_STAGING_DIR"] = str(st_dir)
    app.config["REPORTS_STORAGE_DIR"] = str(rep_dir)
    init_db(app)
    client = app.test_client()

    inv_tab = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    suffix = uuid.uuid4().hex[:6].upper()
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Phase 11 Hash Case", "Hash engine test", "Digital Forensics", "Examination", 3, 2, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Hash DD and E01", "High", "Accepted", now, now),
        ).lastrowid
        db.commit()

    # Register 12 MiB DD image & valid E01 image via Phase 10 pipeline
    dd_bytes = (b"FORENSIC_12MB_STREAM_" * 610000)[: 12 * 1024 * 1024]
    ref_256 = hashlib.sha256(dd_bytes).hexdigest()
    ref_512 = hashlib.sha512(dd_bytes).hexdigest()

    j_dd = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["large_12mb.dd"], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "12MB DD", "description": "12MB test"}},
    ).get_json()["job_ref"]
    for off in range(0, len(dd_bytes), 4 * 1024 * 1024):
        client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": str(off), "chunk": (io.BytesIO(dd_bytes[off : off + 4 * 1024 * 1024]), "large_12mb.dd")}, content_type="multipart/form-data")
    dd_ev_db_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]

    e01_bytes = _make_ewf(b"E01_PAYLOAD_DATA" * 512)
    e01_ref_256 = hashlib.sha256(e01_bytes).hexdigest()
    j_e01 = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["disk11.E01"], "total_bytes": len(e01_bytes), "metadata": {"evidence_label": "E01 Test", "description": "E01 hash test"}},
    ).get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{j_e01}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(e01_bytes), "disk11.E01")}, content_type="multipart/form-data")
    e01_ev_db_id = client.post(f"/api/examiner/evidence/import/{j_e01}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]

    # Check all 5 Hash Engine tabs render with 1 sidebar & 1 topbar
    for htab in ["calculate", "compare", "queue", "history", "certificates"]:
        r = client.get(f"/examiner/hash-engine?tab={exa_tab}&htab={htab}")
        assert r.status_code == 200
        html = r.data.decode("utf-8")
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1

    # Unauthorized Investigator cannot start hashing (403)
    assert client.post(f"/api/examiner/hash/start?tab={inv_tab}", json={"evidence_db_id": dd_ev_db_id}).status_code == 403

    # Test single-pass BOTH hashing on 12 MiB DD with tracemalloc memory bound check
    tracemalloc.start()
    r_h = client.post(
        f"/api/examiner/hash/start?tab={exa_tab}",
        json={"evidence_db_id": dd_ev_db_id, "algorithm": "BOTH", "operation_mode": "Initial Evidence Hashing", "chunk_size_bytes": 2 * 1024 * 1024, "synchronous": True},
    )
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert r_h.status_code == 200
    job_ref = r_h.get_json()["job_ref"]
    assert peak_bytes < 10 * 1024 * 1024  # Bounded memory (< 10 MiB for 12 MiB file)

    st = client.get(f"/api/examiner/hash/jobs/{job_ref}/status?tab={exa_tab}").get_json()
    assert st["status"] == "Completed", st.get("error_message")
    assert st["sha256_result"] == ref_256
    assert st["sha512_result"] == ref_512

    # Hash E01 container & verify exact E01_CONTAINER_BYTES digest
    r_he = client.post(
        f"/api/examiner/hash/start?tab={exa_tab}",
        json={"evidence_db_id": e01_ev_db_id, "algorithm": "SHA256", "operation_mode": "Initial Evidence Hashing", "synchronous": True},
    )
    assert r_he.status_code == 200
    st_e01 = client.get(f"/api/examiner/hash/jobs/{r_he.get_json()['job_ref']}/status?tab={exa_tab}").get_json()
    assert st_e01["sha256_result"] == e01_ref_256

    # Verify baseline protection & commitment digest created
    with app.app_context():
        bsl = get_db().execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (dd_ev_db_id,)).fetchone()
        assert bsl is not None
        assert bsl["sha256_hash"] == ref_256
        assert len(bsl["commitment_digest"]) == 64

    # Comparison tests: MATCH, INVALID HASH, INCOMPATIBLE SCOPE, and 1-char MISMATCH -> integrity incident
    c_match = client.post(f"/api/examiner/hash/compare?tab={exa_tab}", json={"evidence_db_id": dd_ev_db_id, "expected_sha256": ref_256.upper(), "expected_sha512": ref_512}).get_json()
    assert c_match["result"] == "MATCH"

    c_inv = client.post(f"/api/examiner/hash/compare?tab={exa_tab}", json={"evidence_db_id": dd_ev_db_id, "expected_sha256": "not_hex"}).get_json()
    assert c_inv["result"] == "INVALID HASH"

    c_scope = client.post(f"/api/examiner/hash/compare?tab={exa_tab}", json={"evidence_db_id": dd_ev_db_id, "expected_sha256": ref_256, "expected_scope": "RECONSTRUCTED_MEDIA_BYTES"}).get_json()
    assert c_scope["result"] == "INCOMPATIBLE SCOPE"

    bad_256 = ("0" if ref_256[0] != "0" else "1") + ref_256[1:]
    c_mis = client.post(f"/api/examiner/hash/compare?tab={exa_tab}", json={"evidence_db_id": dd_ev_db_id, "expected_sha256": bad_256}).get_json()
    assert c_mis["result"] == "MISMATCH"
    with app.app_context():
        inc = get_db().execute("SELECT * FROM integrity_incidents WHERE evidence_db_id = ?", (dd_ev_db_id,)).fetchone()
        assert inc is not None and inc["status"] == "Open"

    # Generate PDF Hash Certificate
    r_cert = client.post(
        f"/examiner/reports/generate?tab={exa_tab}",
        data={"tab_token": exa_tab, "case_db_id": case_db_id, "report_type": "SHA-256 and SHA-512 Hash Certificate", "title": "Hash Cert 11", "sections": ["case_info", "evidence"]},
        follow_redirects=True,
    )
    assert r_cert.status_code == 200
    assert b"RPT-" in r_cert.data
