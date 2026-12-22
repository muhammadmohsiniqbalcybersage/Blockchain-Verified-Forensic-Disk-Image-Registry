"""Phase 19 Tests: A4 PDF Generation (15 Templates), DocumentRegistry Anchoring, Versioning, Revocation & Public QR Verification."""

import hashlib
import os
import re
import sys
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db
from backend.services.report_blockchain_service import (
    build_document_eip712_typed_data,
    query_document_proof_on_chain,
)
from backend.services.report_service import (
    PROMPT19_TEMPLATES,
    REPORT_SECTIONS,
    generate_pdf_report,
    revoke_certificate,
)


def _login_tab(client, email: str, password: str) -> str:
    resp = client.post("/login", data={"email": email, "password": password}, follow_redirects=False)
    assert resp.status_code in (302, 303), f"Login failed for {email}: {resp.status_code}"
    loc = resp.headers["Location"]
    assert "tab=" in loc
    return loc.split("tab=")[1].split("&")[0]


def test_phase19_reports_end_to_end():
    os.environ["SEED_DEMO_USERS"] = "true"
    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()

    admin_tab = _login_tab(client, "admin.test@example.invalid", "TestAdmin!Pass#01")
    inv_tab = _login_tab(client, "investigator.test@example.invalid", "TestInvestigator!Pass#01")
    exam_tab = _login_tab(client, "examiner.test@example.invalid", "TestExaminer!Pass#01")

    # 1. Verify single sidebar across Reports Center routes
    for path, tab in [
        ("/admin/reports-center", admin_tab),
        ("/investigator/reports", inv_tab),
        ("/examiner/reports", exam_tab),
    ]:
        r = client.get(f"{path}?tab={tab}")
        assert r.status_code == 200, f"Failed {path}: {r.status_code}"
        html = r.get_data(as_text=True)
        assert "Reports &amp; Digital Certificates" in html
        assert html.count('<aside class="ws-sidebar"') == 1, f"Expected exactly 1 sidebar on {path}"

    # 2. Generate all 15 Prompt 19 templates & verify A4 dimensions + exact PDF SHA-256
    with app.app_context():
        db = get_db()
        admin_user = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        case_row = db.execute("SELECT * FROM cases ORDER BY id ASC LIMIT 1").fetchone()
        assert case_row is not None, "Expected at least one case in DB"

        sample_dir = ROOT / "storage" / "sample_reports"
        sample_dir.mkdir(parents=True, exist_ok=True)

        generated = []
        for idx, tpl in enumerate(PROMPT19_TEMPLATES):
            anchor_flag = idx == 0  # Anchor TPL-01 live on Ganache here
            res = generate_pdf_report(
                author_user=admin_user,
                case_row=case_row,
                report_type=tpl["report_type"],
                title=f"Phase 19 Test — {tpl['report_type']}",
                included_sections=tpl["default_sections"],
                confidentiality="Restricted",
                remarks="Automated Phase 19 verification test.",
                draft_watermark=False,
                anchor_to_blockchain=anchor_flag,
                network="ganache",
            )
            pdf_path = Path(res["file_path"])
            assert pdf_path.exists()
            raw_bytes = pdf_path.read_bytes()
            assert hashlib.sha256(raw_bytes).hexdigest() == res["sha256_digest"]

            # Verify true A4 dimensions (595.28 x 841.89 pts)
            assert raw_bytes.startswith(b"%PDF-")
            mb = re.search(rb"/MediaBox\s*\[\s*0\s+0\s+([0-9.]+)\s+([0-9.]+)\s*\]", raw_bytes)
            assert mb is not None, "Missing A4 MediaBox"
            assert abs(float(mb.group(1)) - 595.2756) < 2.0
            assert abs(float(mb.group(2)) - 841.8898) < 2.0

            if idx < 3:
                (sample_dir / f"sample_{tpl['template_code']}.pdf").write_bytes(raw_bytes)
            generated.append(res)

        anchored_doc = generated[0]
        assert anchored_doc["blockchain_anchor"]["status"] == "Confirmed"
        assert anchored_doc["blockchain_anchor"]["tx_hash"].startswith("0x")
        on_chain = query_document_proof_on_chain(anchored_doc["document_commitment"], "ganache")
        assert on_chain["reachable"] and on_chain["exists"]
        assert on_chain["pdf_sha256_on_chain"].lower().removeprefix("0x") == anchored_doc["sha256_digest"]

    # 3. Verify downloaded PDF bytes match exact recorded SHA-256
    dl = client.get(f"/reports/download/{anchored_doc['version_db_id']}?tab={admin_tab}")
    assert dl.status_code == 200
    assert hashlib.sha256(dl.data).hexdigest() == anchored_doc["sha256_digest"]

    # 4. Verify public QR verification portal (no sidebar, AUTHENTIC verdict, tamper detection)
    pub_page = client.get(f"/verify/document/{anchored_doc['public_token']}")
    assert pub_page.status_code == 200
    pub_html = pub_page.get_data(as_text=True)
    assert "ws-sidebar" not in pub_html
    assert "AUTHENTIC" in pub_html
    assert "admin.test@example.invalid" not in pub_html

    api_ok = client.post(
        "/api/public/verify-document",
        json={"lookup_token": anchored_doc["public_token"], "supplied_sha256": anchored_doc["sha256_digest"]},
    ).get_json()
    assert api_ok["ok"] and api_ok["result"]["overall_status"] == "AUTHENTIC"
    assert api_ok["result"]["supplied_pdf_verified"] is True

    tampered_sha = hashlib.sha256(dl.data + b"TAMPER").hexdigest()
    api_bad = client.post(
        "/api/public/verify-document",
        json={"lookup_token": anchored_doc["public_token"], "supplied_sha256": tampered_sha},
    ).get_json()
    assert api_bad["ok"] and api_bad["result"]["overall_status"] == "TAMPERED_OR_MODIFIED"
    assert api_bad["result"]["supplied_pdf_verified"] is False

    # 5. Version control: issue v2.0 -> v1.0 becomes Superseded
    with app.app_context():
        db = get_db()
        admin_user = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        case_row = db.execute("SELECT * FROM cases ORDER BY id ASC LIMIT 1").fetchone()
        v2 = generate_pdf_report(
            author_user=admin_user,
            case_row=case_row,
            report_type=PROMPT19_TEMPLATES[0]["report_type"],
            title="Phase 19 Test — v2.0",
            included_sections=[k for k, _ in REPORT_SECTIONS],
            draft_watermark=False,
            previous_report_db_id=anchored_doc["report_db_id"],
            anchor_to_blockchain=True,
            network="ganache",
        )
        assert v2["version_label"] == "2.0"
        v1_row = db.execute("SELECT status, superseded_by_version_id FROM report_versions WHERE id = ?", (anchored_doc["version_db_id"],)).fetchone()
        assert v1_row["status"] == "Superseded"
        assert v1_row["superseded_by_version_id"] == v2["version_db_id"]

        # 6. EIP-712 ForensicDocumentAuthorization signature test
        acct = Account.create()
        typed = build_document_eip712_typed_data(
            report_id=v2["report_id"],
            version_label=v2["version_label"],
            case_id=case_row["case_id"],
            pdf_sha256=v2["sha256_digest"],
            document_commitment=v2["document_commitment"],
            signer_wallet=acct.address,
            nonce="testnonce01",
            chain_id=1337,
        )
        signed_msg = Account.sign_message(encode_typed_data(full_message=typed), acct.key)
        sig_resp = client.post(
            f"/api/reports/{v2['version_db_id']}/sign?tab={admin_tab}",
            json={"wallet": acct.address, "signature": signed_msg.signature.hex(), "typed_data": typed},
        ).get_json()
        assert sig_resp["ok"] and sig_resp["wallet"].lower() == acct.address.lower()

        # 7. Certificate revocation test (on-chain + DB + public portal)
        rev_res = revoke_certificate(
            version_db_id=v2["version_db_id"],
            actor_user=admin_user,
            reason="Superseded by corrected forensic exhibit",
            anchor_on_chain=True,
        )
        assert rev_res["status"] == "Revoked"
        assert rev_res["on_chain"]["revoked_on_chain"] is True

    rev_pub = client.post(
        "/api/public/verify-document",
        json={"lookup_token": v2["public_token"]},
    ).get_json()
    assert rev_pub["result"]["overall_status"] == "REVOKED"
    assert rev_pub["result"]["is_revoked"] is True
