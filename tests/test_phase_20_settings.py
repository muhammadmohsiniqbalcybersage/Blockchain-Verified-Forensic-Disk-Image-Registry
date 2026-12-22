"""Phase 20 Tests: System Settings, Blockchain Config, Storage Migration, Online Backup & Staged Restore, Health & Profile."""

import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from backend.models.database import get_db, init_db
from backend.services.backup_restore_service import (
    create_consistent_backup,
    execute_staged_restore,
    validate_backup_record,
)
from backend.services.storage_management_service import execute_storage_migration


def _tab(resp) -> str:
    assert resp.status_code in (302, 303), f"Expected redirect, got {resp.status_code}"
    return resp.headers["Location"].split("tab=")[1].split("&")[0]


def test_phase20_settings_backup_restore_storage_and_rbac(tmp_path, monkeypatch):
    db_file = tmp_path / "test_p20.db"
    ev_dir = tmp_path / "evidence"
    rep_dir = tmp_path / "reports"
    ev_dir.mkdir()
    rep_dir.mkdir()
    sample_dd = ev_dir / "sample_p20.dd"
    sample_dd.write_bytes(b"FORENSIC_DD_IMAGE_BYTES_" * 64)

    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SEED_DEMO_USERS", "true")

    app = create_app("testing")
    app.config["DATABASE_PATH"] = str(db_file)
    app.config["SEED_DEMO_USERS"] = True
    app.config["EVIDENCE_STORAGE_DIR"] = str(ev_dir)
    app.config["REPORTS_STORAGE_DIR"] = str(rep_dir)
    init_db(app)
    client = app.test_client()

    t_adm = _tab(client.post("/login", data={"email": "admin.test@example.invalid", "password": "TestAdmin!Pass#01"}, follow_redirects=False))
    t_inv = _tab(client.post("/login", data={"email": "investigator.test@example.invalid", "password": "TestInvestigator!Pass#01"}, follow_redirects=False))
    t_exa = _tab(client.post("/login", data={"email": "examiner.test@example.invalid", "password": "TestExaminer!Pass#01"}, follow_redirects=False))

    # TEST 10: Non-admin denied on Admin System Settings
    assert client.get(f"/admin/system-settings?tab={t_inv}").status_code == 403
    assert client.post(f"/api/admin/settings/category/general?tab={t_exa}", json={"app_display_name": "HACK"}).status_code == 403

    # Single sidebar check on Admin System Settings & Shared Profile
    r_ss = client.get(f"/admin/system-settings?tab={t_adm}")
    assert r_ss.status_code == 200
    assert r_ss.get_data(as_text=True).count('<aside class="ws-sidebar"') == 1

    r_prof = client.get(f"/workspace/profile?tab={t_inv}")
    assert r_prof.status_code == 200
    assert r_prof.get_data(as_text=True).count('<aside class="ws-sidebar"') == 1

    # TEST 01 & 15: Settings Persistence across app restart
    save_gen = client.post(
        f"/api/admin/settings/category/general?tab={t_adm}",
        json={"app_display_name": "FORENSIC REGISTRY LAB", "default_timezone": "Asia/Karachi", "records_per_page": 50},
    ).get_json()
    assert save_gen["ok"] and save_gen["settings"]["app_display_name"] == "FORENSIC REGISTRY LAB"

    # Mandatory SHA-256 cannot be disabled
    bad_hash = client.post(f"/api/admin/settings/category/hash_engine?tab={t_adm}", json={"mandatory_sha256": False})
    assert bad_hash.status_code == 400

    # Restart simulation
    app2 = create_app("testing")
    app2.config["DATABASE_PATH"] = str(db_file)
    app2.config["EVIDENCE_STORAGE_DIR"] = str(ev_dir)
    app2.config["REPORTS_STORAGE_DIR"] = str(rep_dir)
    client2 = app2.test_client()
    r_ss2 = client2.get(f"/admin/system-settings?tab={t_adm}")
    assert "FORENSIC REGISTRY LAB" in r_ss2.get_data(as_text=True)

    # TEST 02 & 03: Ganache connection & Mainnet/invalid config blocked
    bc_ok = client2.post(
        f"/api/admin/settings/blockchain/test?tab={t_adm}",
        json={"network_key": "ganache", "rpc_url": "http://127.0.0.1:8545", "expected_chain_id": 1337},
    ).get_json()
    assert bc_ok["ok"] and bc_ok["actual_chain_id"] == 1337 and bc_ok["latest_block"] >= 0

    bc_mainnet = client2.post(
        f"/api/admin/settings/blockchain/activate?tab={t_adm}",
        json={"network_key": "sepolia", "rpc_url": "https://mainnet.infura.io/v3/fake", "expected_chain_id": 1},
    )
    assert bc_mainnet.status_code == 400

    # TEST 06, 07, 08, 13: Encrypted Backup, Isolated Staged Restore, Corrupted Backup Rejection & Scheduled Backup
    with app2.app_context():
        db = get_db()
        admin_user = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()

        bkp = create_consistent_backup("DATABASE", admin_user, encrypt=True)
        assert bkp["encrypted"] and bkp["recovery_key"]
        val = validate_backup_record(bkp["backup_id"], actor_user=admin_user, decrypt_key=bkp["recovery_key"])
        assert val["valid"] is True

        # Isolated disposable restore target
        isolated_restore_db = tmp_path / "restored_isolated.db"
        rst = execute_staged_restore(
            backup_id=bkp["backup_id"],
            actor_user=admin_user,
            reason="Isolated Phase 20 recovery verification",
            current_password="TestAdmin!Pass#01",
            target_db_path=isolated_restore_db,
            decrypt_key=bkp["recovery_key"],
        )
        assert rst["ok"] and isolated_restore_db.exists()
        rconn = sqlite3.connect(str(isolated_restore_db))
        assert rconn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        rconn.close()

        # TEST 08: Corrupted backup blocked
        corrupt_bkp = create_consistent_backup("DATABASE", admin_user, encrypt=False)
        Path(corrupt_bkp["file_path"]).write_bytes(b"CORRUPTED_BYTES")
        cval = validate_backup_record(corrupt_bkp["backup_id"], actor_user=admin_user)
        assert cval["valid"] is False

    # Scheduled backup endpoint
    sched_res = client2.post(f"/api/admin/settings/backups/run-scheduled?tab={t_adm}").get_json()
    assert sched_res["ok"] and sched_res["result"]["skipped"] is False

    # TEST 14: Simulated Storage Migration Failure preserves originals
    with app2.app_context():
        db = get_db()
        admin_user = db.execute("SELECT * FROM users WHERE email = 'admin.test@example.invalid'").fetchone()
        mig_fail = execute_storage_migration(str(ROOT / "storage" / "working"), admin_user, simulate_failure=True)
        assert mig_fail["ok"] is False and mig_fail["originals_preserved"] is True
        assert sample_dd.exists()

    # TEST 09 & 11: Multi-tab Profile, Preferences & Notifications
    p_upd = client2.post(
        f"/api/workspace/profile/update?tab={t_inv}",
        json={"full_name": "Ali Hassan Lead", "department": "Cyber Crime", "designation": "Senior Investigator"},
    ).get_json()
    assert p_upd["ok"]
    t_res = client2.post(f"/api/workspace/notifications/test?tab={t_inv}").get_json()
    assert t_res["ok"]
    h_res = client2.get(f"/api/admin/settings/health?tab={t_adm}").get_json()
    assert h_res["ok"] and h_res["health"]["database_health"]["integrity_ok"] is True
