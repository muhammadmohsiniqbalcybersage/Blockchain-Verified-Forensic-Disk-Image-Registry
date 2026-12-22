"""Phase 12 Automated Tests: Solidity EvidenceRegistry.sol, Live Ganache Web3.py Anchoring, Block/Tx Explorer, & Verification."""

import io
import re
import uuid

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.blockchain_service import build_evidence_commitment, get_blockchain_runtime_status


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def test_phase12_ganache_anchoring_explorer_and_verification(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p12.db"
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

    # Verify Ganache + deployed EvidenceRegistry contract are live
    rt = get_blockchain_runtime_status()
    assert rt["connected"] is True
    assert rt["actual_chain_id"] == 1337
    assert rt["contract_deployed"] is True

    adm_tab = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    inv_tab = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    suffix = uuid.uuid4().hex[:6].upper()
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Phase 12 Ganache Case", "Blockchain anchoring test", "Digital Forensics", "Examination", 3, 2, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Anchor DD proof", "High", "Accepted", now, now),
        ).lastrowid
        db.commit()

    # Register + Hash a synthetic DD image
    dd_bytes = b"PHASE_12_GANACHE_EVIDENCE_STREAM_" * 256
    j_dd = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": [f"ganache_{suffix}.dd"], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "Ganache DD", "description": "Phase 12 test"}},
    ).get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(dd_bytes), f"ganache_{suffix}.dd")}, content_type="multipart/form-data")
    ev_db_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]

    r_hash = client.post(f"/api/examiner/hash/start?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "algorithm": "BOTH", "synchronous": True})
    assert r_hash.status_code == 200

    # Deterministic commitment reproducibility
    with app.app_context():
        ev_row = get_db().execute("SELECT * FROM evidence_items WHERE id = ?", (ev_db_id,)).fetchone()
        bsl_row = get_db().execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (ev_db_id,)).fetchone()
        c1 = build_evidence_commitment(ev_row, bsl_row)
        c2 = build_evidence_commitment(ev_row, bsl_row)
        assert c1["commitment_hex"] == c2["commitment_hex"]

    # Unauthorized Investigator cannot anchor (403)
    assert client.post(f"/api/blockchain/anchor?tab={inv_tab}", json={"evidence_db_id": ev_db_id}).status_code == 403

    # Real Ganache anchoring transaction
    r_anc = client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_db_id})
    assert r_anc.status_code == 200, r_anc.get_json()
    anc = r_anc.get_json()
    assert anc["block_number"] >= 1
    assert anc["gas_used"] > 0
    assert anc["tx_hash"].startswith("0x")

    # Duplicate registration rejected (409)
    assert client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_db_id}).status_code == 409

    # Verify On-Chain Commitment -> Commitment Match
    r_ver = client.post(f"/api/blockchain/verify?tab={exa_tab}", json={"evidence_db_id": ev_db_id})
    assert r_ver.status_code == 200
    assert r_ver.get_json()["result"] == "Commitment Match"

    # Block Explorer & Transaction Explorer APIs
    r_blks = client.get(f"/api/blockchain/blocks?tab={exa_tab}&limit=10")
    assert r_blks.status_code == 200
    blks = r_blks.get_json()
    assert blks["connected"] is True
    assert any(b["number"] == anc["block_number"] and b["link_status"] in ("Matched", "Genesis") for b in blks["blocks"])

    r_gen = client.get(f"/api/blockchain/block/0?tab={exa_tab}")
    assert r_gen.status_code == 200
    assert r_gen.get_json()["number"] == 0

    r_tx = client.get(f"/api/blockchain/tx/{anc['tx_hash']}?tab={exa_tab}")
    assert r_tx.status_code == 200
    tx_d = r_tx.get_json()
    assert tx_d["status"] == "Confirmed"
    assert len(tx_d["decoded_events"]) == 1
    assert tx_d["decoded_events"][0]["event"] == "EvidenceRegistered"

    # All 10 Blockchain Registry tabs render cleanly with 1 sidebar & 1 topbar
    for btab in ["overview", "anchor", "pending", "confirmed", "visualizer", "blocks", "transactions", "contract", "analytics", "failed"]:
        r = client.get(f"/examiner/blockchain?tab={exa_tab}&btab={btab}")
        assert r.status_code == 200
        html = r.data.decode("utf-8")
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1

    # Admin Registrar Role Management (grant -> revoke)
    r_gr = client.post(f"/api/blockchain/registrar?tab={adm_tab}", json={"address": "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0", "action": "grant"})
    assert r_gr.status_code == 200
    r_rv = client.post(f"/api/blockchain/registrar?tab={adm_tab}", json={"address": "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0", "action": "revoke"})
    assert r_rv.status_code == 200

    # Generate Blockchain Anchoring Certificate PDF
    r_cert = client.post(
        f"/examiner/reports/generate?tab={exa_tab}",
        data={"tab_token": exa_tab, "case_db_id": case_db_id, "report_type": "Blockchain Anchoring Certificate", "title": "Blockchain Cert 12", "sections": ["case_info", "evidence"]},
        follow_redirects=True,
    )
    assert r_cert.status_code == 200
    assert b"RPT-" in r_cert.data
