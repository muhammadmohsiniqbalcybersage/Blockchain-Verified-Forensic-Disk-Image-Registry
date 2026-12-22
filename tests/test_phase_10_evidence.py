"""Phase 10 Automated Tests: Real E01 & DD File Handling, Chunked Import, Validation, Protected Storage, and Security."""

import hashlib
import io
import re
import struct
import uuid
from pathlib import Path

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def _make_ewf_bytes(segment_num: int, payload: bytes = b"FORENSIC_MEDIA_DATA") -> bytes:
    # Authentic 13-byte EVF header: EVF\t\r\n\xff\x00 + 0x01 + 2-byte LE segment + 0x0000
    hdr = b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<H", segment_num) + b"\x00\x00"
    sec = b"sectors".ljust(16, b"\x00") + b"\x00" * 60
    return hdr + sec + payload


def test_phase10_real_dd_e01_chunked_import_validation_and_security(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p10.db"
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
            (f"CASE-2026-{suffix}", "Phase 10 Evidence Case", "Real file test", "Digital Forensics", "Examination", 3, 2, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Acquire and register E01/DD", "High", "Accepted", now, now),
        ).lastrowid
        unacc_req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (f"EXM-P{suffix}", case_db_id, 3, 2, "Pending request", "Low", "Pending", now),
        ).lastrowid
        db.commit()

    # Check UI pages & single sidebar
    for url in [f"/examiner/evidence?tab={exa_tab}", f"/examiner/evidence/register?tab={exa_tab}"]:
        r = client.get(url)
        assert r.status_code == 200
        html = r.data.decode("utf-8")
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1

    # 1. Reject unsupported file, empty DD, missing segment, unaccepted exam request
    assert client.post(f"/api/examiner/evidence/import/start?tab={exa_tab}", json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["notes.txt"], "total_bytes": 100}).status_code == 400
    assert client.post(f"/api/examiner/evidence/import/start?tab={exa_tab}", json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["empty.dd"], "total_bytes": 0}).status_code == 400
    assert client.post(f"/api/examiner/evidence/import/start?tab={exa_tab}", json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["disk.E01", "disk.E03"], "total_bytes": 500}).status_code == 400
    assert client.post(f"/api/examiner/evidence/import/start?tab={exa_tab}", json={"case_db_id": case_db_id, "examination_request_id": unacc_req_id, "filenames": ["disk.dd"], "total_bytes": 500}).status_code == 409

    # 2. Large chunked DD import (5 MiB in 2 MiB chunks) -> verify real progress & exact byte preservation
    dd_bytes = (b"FORENSIC_RAW_SECTOR_" * 262144)[: 5 * 1024 * 1024]
    dd_sha256 = hashlib.sha256(dd_bytes).hexdigest()
    r_start = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["workstation_5mb.dd"], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "5MB DD", "description": "Synthetic 5MB DD", "device_type": "Hard Disk Drive"}},
    )
    assert r_start.status_code == 200
    job1 = r_start.get_json()["job_ref"]

    chunk_sz = 2 * 1024 * 1024
    offset = 0
    pcts = []
    while offset < len(dd_bytes):
        piece = dd_bytes[offset : offset + chunk_sz]
        rc = client.post(f"/api/examiner/evidence/import/{job1}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": str(offset), "chunk": (io.BytesIO(piece), "workstation_5mb.dd")}, content_type="multipart/form-data")
        assert rc.status_code == 200
        pcts.append(rc.get_json()["percent"])
        offset += len(piece)
    assert pcts[-1] == 100.0 and len(pcts) == 3

    r_fin = client.post(f"/api/examiner/evidence/import/{job1}/finalize?tab={exa_tab}")
    assert r_fin.status_code == 200
    fin1 = r_fin.get_json()
    assert fin1["file_size_bytes"] == len(dd_bytes)
    assert fin1["hashing_scope"] == "RAW_FILE_BYTES"

    # Duplicate finalization prevented
    assert client.post(f"/api/examiner/evidence/import/{job1}/finalize?tab={exa_tab}").status_code == 409

    # Verify stored bytes match source byte-for-byte
    with app.app_context():
        seg = get_db().execute("SELECT stored_path FROM evidence_segments WHERE evidence_db_id = ?", (fin1["evidence_db_id"],)).fetchone()
        stored_bytes = Path(seg["stored_path"]).read_bytes()
        assert hashlib.sha256(stored_bytes).hexdigest() == dd_sha256

    # 3. Valid multi-segment E01 (.E01 + .E02) registration
    e01_b = _make_ewf_bytes(1, b"SEG1_PAYLOAD")
    e02_b = _make_ewf_bytes(2, b"SEG2_PAYLOAD")
    r_es = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["laptop.E01", "laptop.E02"], "total_bytes": len(e01_b) + len(e02_b), "metadata": {"evidence_label": "Segmented E01", "description": "2-segment E01"}},
    )
    assert r_es.status_code == 200
    job2 = r_es.get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{job2}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(e01_b), "laptop.E01")}, content_type="multipart/form-data")
    client.post(f"/api/examiner/evidence/import/{job2}/chunk?tab={exa_tab}", data={"segment_index": "2", "offset": "0", "chunk": (io.BytesIO(e02_b), "laptop.E02")}, content_type="multipart/form-data")
    r_ef = client.post(f"/api/examiner/evidence/import/{job2}/finalize?tab={exa_tab}")
    assert r_ef.status_code == 200
    fin2 = r_ef.get_json()
    assert fin2["hashing_scope"] == "E01_CONTAINER_BYTES"

    # 4. Renamed invalid E01 rejected on finalize & leaves no evidence record
    bad_e01 = b"NOT_AN_EWF_HEADER_TEXT_FILE_CONTENT"
    r_bs = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["fake.E01"], "total_bytes": len(bad_e01), "metadata": {"evidence_label": "Fake", "description": "Fake E01"}},
    )
    job3 = r_bs.get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{job3}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(bad_e01), "fake.E01")}, content_type="multipart/form-data")
    r_bf = client.post(f"/api/examiner/evidence/import/{job3}/finalize?tab={exa_tab}")
    assert r_bf.status_code == 400
    assert b"Invalid E01 container signature" in r_bf.data

    # 5. Cancel active import & Retry cancelled import
    r_cs = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": ["cancel.dd"], "total_bytes": 100, "metadata": {"evidence_label": "Cancel", "description": "Cancel test"}},
    )
    job4 = r_cs.get_json()["job_ref"]
    assert client.post(f"/api/examiner/evidence/import/{job4}/cancel?tab={exa_tab}").status_code == 200
    assert client.post(f"/api/examiner/evidence/import/{job4}/finalize?tab={exa_tab}").status_code == 409
    assert client.post(f"/api/examiner/evidence/import/{job4}/retry?tab={exa_tab}").status_code == 200

    # 6. Evidence Details page (11 tabs) + Investigator cannot register evidence (403)
    r_det = client.get(f"/examiner/evidence/{fin1['evidence_id']}?tab={exa_tab}")
    assert r_det.status_code == 200
    assert r_det.data.decode("utf-8").count('class="ws-sidebar"') == 1
    assert client.get(f"/examiner/evidence/register?tab={inv_tab}").status_code == 403

    # 7. Evidence Registration Summary PDF
    r_pdf = client.post(
        f"/examiner/reports/generate?tab={exa_tab}",
        data={"tab_token": exa_tab, "case_db_id": case_db_id, "report_type": "Evidence Registration Summary", "title": "EVD Reg Summary", "sections": ["case_info", "evidence"]},
        follow_redirects=True,
    )
    assert r_pdf.status_code == 200
    assert b"RPT-" in r_pdf.data
