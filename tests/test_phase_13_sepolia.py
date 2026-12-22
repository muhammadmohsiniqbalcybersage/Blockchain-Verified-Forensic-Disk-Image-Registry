"""Phase 13 Automated Tests: Ethereum Sepolia Integration, Multi-Network Architecture, EIP-1559, MetaMask Tx Flow, Dual-Network Comparison, & Public Proof Verification."""

import io
import re
import uuid

import pytest

from backend import create_app
from backend.models.database import get_db, init_db, utc_now_iso
from backend.services.blockchain_service import (
    BlockchainServiceError,
    build_etherscan_url,
    build_evidence_commitment,
    compare_dual_network_proofs,
    estimate_eip1559_fees,
    get_blockchain_runtime_status,
    get_public_proof_by_ref,
    prepare_metamask_tx,
)
from backend.services.report_service import generate_pdf_report


def _tab(resp):
    loc = resp.headers.get("Location", "")
    m = re.search(r"tab=([A-Za-z0-9_-]+)", loc)
    assert m, f"Missing tab token in redirect: {loc}"
    return m.group(1)


def test_phase13_sepolia_and_multinetwork(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p13.db"
    ev_dir = tmp_path / "evidence"
    st_dir = tmp_path / "staging"
    rep_dir = tmp_path / "reports"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")
    monkeypatch.delenv("SEPOLIA_RPC_URL", raising=False)
    monkeypatch.delenv("SEPOLIA_CONTRACT_ADDRESS", raising=False)

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(ev_dir)
    app.config["EVIDENCE_STAGING_DIR"] = str(st_dir)
    app.config["REPORTS_STORAGE_DIR"] = str(rep_dir)
    init_db(app)
    client = app.test_client()

    # 1. Ganache live & Sepolia honestly Not Configured
    rt_gan = get_blockchain_runtime_status("ganache")
    assert rt_gan["connected"] is True
    assert rt_gan["actual_chain_id"] == 1337

    rt_sep = get_blockchain_runtime_status("sepolia")
    assert rt_sep["connected"] is False
    assert rt_sep["configured"] is False
    assert rt_sep["sepolia_status"] == "Not Configured"
    assert rt_sep["expected_chain_id"] == 11155111

    # 2. Mainnet is strictly rejected
    with pytest.raises(BlockchainServiceError):
        get_blockchain_runtime_status("mainnet")

    # 3. Etherscan URL builder
    assert build_etherscan_url("tx", "0xabc123", "sepolia") == "https://sepolia.etherscan.io/tx/0xabc123"
    assert build_etherscan_url("block", 555, "sepolia") == "https://sepolia.etherscan.io/block/555"
    assert build_etherscan_url("address", "0x1111", "sepolia") == "https://sepolia.etherscan.io/address/0x1111"
    assert build_etherscan_url("tx", "0xabc123", "ganache") is None

    exa_tab = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    # Mainnet API rejection (403)
    r_main = client.get(f"/api/blockchain/blocks?tab={exa_tab}&net=mainnet")
    assert r_main.status_code == 403

    # 4. Create case + examination + register + hash synthetic DD
    suffix = uuid.uuid4().hex[:6].upper()
    with app.app_context():
        db = get_db()
        now = utc_now_iso()
        case_db_id = db.execute(
            "INSERT INTO cases (case_id, title, description, department, status, investigator_id, examiner_id, created_by, created_at, updated_at, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"CASE-2026-{suffix}", "Confidential Secret Case Title", "Sepolia phase 13 test", "Digital Forensics", "Examination", 3, 2, 1, now, now, "High"),
        ).lastrowid
        req_id = db.execute(
            "INSERT INTO examination_requests (request_ref, case_db_id, requested_by, examiner_id, examination_scope, priority, status, created_at, accepted_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"EXM-{suffix}", case_db_id, 3, 2, "Anchor dual proof", "High", "Accepted", now, now),
        ).lastrowid
        db.commit()

    dd_bytes = b"PHASE_13_SEPOLIA_MULTINETWORK_DATA_" * 128
    fname = f"secret_disk_{suffix}.dd"
    j_dd = client.post(
        f"/api/examiner/evidence/import/start?tab={exa_tab}",
        json={"case_db_id": case_db_id, "examination_request_id": req_id, "filenames": [fname], "total_bytes": len(dd_bytes), "metadata": {"evidence_label": "Secret DD", "description": "Phase 13 test"}},
    ).get_json()["job_ref"]
    client.post(f"/api/examiner/evidence/import/{j_dd}/chunk?tab={exa_tab}", data={"segment_index": "1", "offset": "0", "chunk": (io.BytesIO(dd_bytes), fname)}, content_type="multipart/form-data")
    ev_db_id = client.post(f"/api/examiner/evidence/import/{j_dd}/finalize?tab={exa_tab}").get_json()["evidence_db_id"]
    assert client.post(f"/api/examiner/hash/start?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "algorithm": "BOTH", "synchronous": True}).status_code == 200

    # 5. EIP-1559 Fee Estimation & MetaMask tx preparation on Ganache (before anchoring)
    with app.app_context():
        fees = estimate_eip1559_fees("ganache", ev_db_id)
        assert fees["gas_limit"] > 0
        assert "max_fee_gwei" in fees

        examiner_row = get_db().execute("SELECT * FROM users WHERE id = 2").fetchone()
        prep = prepare_metamask_tx(dict(examiner_row), ev_db_id, "ganache", rt_gan["registrar_address"])
        assert prep["tx"]["to"].lower() == rt_gan["contract_address"].lower()
        assert prep["tx"]["data"].startswith("0x")
        assert int(prep["tx"]["chainId"], 16) == 1337

    # 6. Anchor on live Ganache
    r_anc = client.post(f"/api/blockchain/anchor?tab={exa_tab}", json={"evidence_db_id": ev_db_id, "network": "ganache"})
    assert r_anc.status_code == 200
    anc_data = r_anc.get_json()
    assert anc_data["block_number"] >= 1

    # 7. Dual-Network Comparison: Ganache Proof Only -> Both Proofs Match
    with app.app_context():
        cmp1 = compare_dual_network_proofs(ev_db_id)
        assert cmp1["status"] == "Ganache Proof Only"

        db = get_db()
        ev_row = db.execute("SELECT * FROM evidence_items WHERE id = ?", (ev_db_id,)).fetchone()
        bsl_row = db.execute("SELECT * FROM evidence_baselines WHERE evidence_db_id = ?", (ev_db_id,)).fetchone()
        comm = build_evidence_commitment(ev_row, bsl_row)
        sep_tx = "0x" + ("ab" * 32)
        vref = f"VRF-{suffix}-SEP"
        now = utc_now_iso()
        db.execute(
            """INSERT INTO multi_network_proofs
               (proof_ref, verification_ref, evidence_db_id, baseline_id, case_db_id,
                evidence_ref_hex, commitment_hex, schema_version, network_key, network_name,
                chain_id, contract_address, tx_hash, block_number, block_hash, registrar_address,
                on_chain_timestamp, confirmation_count, explorer_url, verification_status, last_verified_at, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (f"PRF-SEP-{suffix}", vref, ev_db_id, bsl_row["id"] if bsl_row else None, case_db_id,
             comm["evidence_ref_hex"], comm["commitment_hex"], 1, "sepolia", "Ethereum Sepolia",
             11155111, "0x" + ("12" * 20), sep_tx, 7123456, "0x" + ("cd" * 32), "0x" + ("34" * 20),
             1700000000, 3, build_etherscan_url("tx", sep_tx, "sepolia"), "Confirmed", now, now),
        )
        db.commit()

        cmp2 = compare_dual_network_proofs(ev_db_id)
        assert cmp2["status"] == "Both Proofs Match"

        pub = get_public_proof_by_ref(vref)
        assert pub is not None
        assert pub["commitment_hex"] == comm["commitment_hex"]

    # 8. Public Proof Verification Page (/verify/proof/<ref>) — privacy-safe!
    r_pub = client.get(f"/verify/proof/{vref}")
    assert r_pub.status_code == 200
    pub_html = r_pub.get_data(as_text=True)
    assert comm["commitment_hex"] in pub_html
    assert sep_tx in pub_html
    assert fname not in pub_html
    assert "Confidential Secret Case Title" not in pub_html
    assert "examiner.test@example.invalid" not in pub_html

    # 9. Sepolia Public Testnet Certificate PDF
    with app.app_context():
        db = get_db()
        examiner_row = dict(db.execute("SELECT * FROM users WHERE id = 2").fetchone())
        case_row = dict(db.execute("SELECT * FROM cases WHERE id = ?", (case_db_id,)).fetchone())
        pdf_res = generate_pdf_report(
            author_user=examiner_row,
            case_row=case_row,
            report_type="Sepolia Public Testnet Certificate",
            title=f"Sepolia Certificate {suffix}",
            included_sections=["case_info", "evidence"],
            confidentiality="Restricted",
            draft_watermark=False,
        )
        assert pdf_res["report_id"].startswith("RPT-")
        assert pdf_res["sha256_digest"] and len(pdf_res["sha256_digest"]) == 64

    # 10. UI Pages: Network Switcher + Single Sidebar
    for url in [
        f"/examiner/blockchain?tab={exa_tab}&net=ganache",
        f"/examiner/blockchain?tab={exa_tab}&net=sepolia",
        f"/examiner/blockchain?tab={exa_tab}&btab=dual&net=ganache",
    ]:
        r_ui = client.get(url)
        assert r_ui.status_code == 200
        html = r_ui.get_data(as_text=True)
        assert html.count('class="ws-sidebar"') == 1
        assert html.count('class="ws-topbar"') == 1
