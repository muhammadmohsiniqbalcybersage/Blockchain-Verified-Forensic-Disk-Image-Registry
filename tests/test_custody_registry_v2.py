"""Mandatory 18 Smart Contract Tests for CustodyRegistry.sol v2.0.0."""

import json
from pathlib import Path

import pytest
from web3 import Web3
from web3.exceptions import ContractCustomError

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = json.loads((ROOT / "blockchain" / "artifacts" / "CustodyRegistry.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def custody_ctx():
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:7545", request_kwargs={"timeout": 5}))
    assert w3.is_connected(), "Local Ganache at http://127.0.0.1:7545 is required for smart contract tests."
    accounts = w3.eth.accounts
    assert len(accounts) >= 4
    admin, reg1, outsider = accounts[0], accounts[1], accounts[2]
    Factory = w3.eth.contract(abi=ARTIFACT["abi"], bytecode=ARTIFACT["bytecode"])
    tx_hash = Factory.constructor().transact({"from": admin})
    rcpt = w3.eth.wait_for_transaction_receipt(tx_hash)
    contract = w3.eth.contract(address=rcpt.contractAddress, abi=ARTIFACT["abi"])
    return w3, contract, admin, reg1, outsider


def _b32(label: str) -> bytes:
    return Web3.keccak(text=label)


def test_01_admin_is_authorized_after_deployment(custody_ctx):
    _, c, admin, _, _ = custody_ctx
    assert c.functions.admin().call() == admin
    assert c.functions.authorizedRegistrars(admin).call() is True


def test_02_admin_grants_registrar_permission(custody_ctx):
    w3, c, admin, reg1, _ = custody_ctx
    tx = c.functions.grantRegistrarRole(reg1).transact({"from": admin})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    assert rcpt.status == 1
    assert c.functions.authorizedRegistrars(reg1).call() is True


def test_03_authorized_registrar_records_custody_event(custody_ctx):
    w3, c, _, reg1, _ = custody_ctx
    ev_ref = _b32("EV-T03")
    cev_ref = _b32("CEV-T03-1")
    zero = b"\x00" * 32
    comm1 = _b32("COMM-T03-1")
    tx = c.functions.recordCustodyEvent(ev_ref, cev_ref, zero, comm1, 7, 1).transact({"from": reg1})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    assert rcpt.status == 1
    assert c.functions.getEvidenceEventCount(ev_ref).call() == 1
    assert c.functions.getLatestCustodyCommitment(ev_ref).call() == comm1


def test_04_admin_revokes_registrar_permission(custody_ctx):
    w3, c, admin, reg1, _ = custody_ctx
    tx = c.functions.revokeRegistrarRole(reg1).transact({"from": admin})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    assert rcpt.status == 1
    assert c.functions.authorizedRegistrars(reg1).call() is False


def test_05_revoked_registrar_cannot_record_new_custody_events(custody_ctx):
    _, c, _, reg1, _ = custody_ctx
    ev_ref = _b32("EV-T03")
    cev_ref2 = _b32("CEV-T05-2")
    comm1 = _b32("COMM-T03-1")
    comm2 = _b32("COMM-T05-2")
    with pytest.raises(Exception):
        c.functions.recordCustodyEvent(ev_ref, cev_ref2, comm1, comm2, 8, 2).transact({"from": reg1})


def test_06_historical_custody_events_remain_readable(custody_ctx):
    _, c, _, reg1, _ = custody_ctx
    cev_ref = _b32("CEV-T03-1")
    res = c.functions.getCustodyEvent(cev_ref).call()
    assert res[0] == _b32("EV-T03")
    assert res[2] == _b32("COMM-T03-1")
    assert res[4] == 1
    assert res[5] == reg1
    assert res[7] is True


def test_07_admin_reauthorizes_revoked_registrar(custody_ctx):
    w3, c, admin, reg1, _ = custody_ctx
    tx = c.functions.grantRegistrarRole(reg1).transact({"from": admin})
    w3.eth.wait_for_transaction_receipt(tx)
    assert c.functions.authorizedRegistrars(reg1).call() is True


def test_08_reauthorized_registrar_resumes_custody_sequence(custody_ctx):
    w3, c, _, reg1, _ = custody_ctx
    ev_ref = _b32("EV-T03")
    cev_ref2 = _b32("CEV-T08-2")
    comm1 = _b32("COMM-T03-1")
    comm2 = _b32("COMM-T08-2")
    tx = c.functions.recordCustodyEvent(ev_ref, cev_ref2, comm1, comm2, 8, 2).transact({"from": reg1})
    rcpt = w3.eth.wait_for_transaction_receipt(tx)
    assert rcpt.status == 1
    assert c.functions.getEvidenceEventCount(ev_ref).call() == 2


def test_09_unauthorized_user_cannot_grant_permission(custody_ctx):
    _, c, _, _, outsider = custody_ctx
    with pytest.raises(Exception):
        c.functions.grantRegistrarRole(outsider).transact({"from": outsider})


def test_10_unauthorized_user_cannot_revoke_permission(custody_ctx):
    _, c, _, reg1, outsider = custody_ctx
    with pytest.raises(Exception):
        c.functions.revokeRegistrarRole(reg1).transact({"from": outsider})


def test_11_zero_address_authorization_rejected(custody_ctx):
    _, c, admin, _, _ = custody_ctx
    zero_addr = "0x0000000000000000000000000000000000000000"
    with pytest.raises(Exception):
        c.functions.grantRegistrarRole(zero_addr).transact({"from": admin})


def test_12_duplicate_authorization_rejected(custody_ctx):
    _, c, admin, reg1, _ = custody_ctx
    with pytest.raises(Exception):
        c.functions.grantRegistrarRole(reg1).transact({"from": admin})


def test_13_duplicate_revocation_rejected(custody_ctx):
    _, c, admin, _, outsider = custody_ctx
    with pytest.raises(Exception):
        c.functions.revokeRegistrarRole(outsider).transact({"from": admin})


def test_14_admin_cannot_revoke_own_registration(custody_ctx):
    _, c, admin, _, _ = custody_ctx
    with pytest.raises(Exception):
        c.functions.revokeRegistrarRole(admin).transact({"from": admin})


def test_15_invalid_custody_sequence_rejected(custody_ctx):
    _, c, _, reg1, _ = custody_ctx
    ev_ref = _b32("EV-T03")
    with pytest.raises(Exception):
        c.functions.recordCustodyEvent(ev_ref, _b32("CEV-BAD-SEQ"), _b32("COMM-T08-2"), _b32("COMM-BAD"), 8, 99).transact({"from": reg1})


def test_16_incorrect_previous_commitment_rejected(custody_ctx):
    _, c, _, reg1, _ = custody_ctx
    ev_ref = _b32("EV-T03")
    with pytest.raises(Exception):
        c.functions.recordCustodyEvent(ev_ref, _b32("CEV-BAD-PREV"), _b32("WRONG-PREV"), _b32("COMM-BAD2"), 8, 3).transact({"from": reg1})


def test_17_duplicate_custody_event_rejected(custody_ctx):
    _, c, _, reg1, _ = custody_ctx
    ev_ref = _b32("EV-T03")
    with pytest.raises(Exception):
        c.functions.recordCustodyEvent(ev_ref, _b32("CEV-T08-2"), _b32("COMM-T08-2"), _b32("COMM-DUP"), 8, 3).transact({"from": reg1})


def test_18_registrar_authorized_and_revoked_events_emit_correct_data(custody_ctx):
    w3, c, admin, _, outsider = custody_ctx
    tx1 = c.functions.grantRegistrarRole(outsider).transact({"from": admin})
    rcpt1 = w3.eth.wait_for_transaction_receipt(tx1)
    ev_auth = c.events.RegistrarAuthorized().process_receipt(rcpt1)
    assert len(ev_auth) == 1
    assert ev_auth[0]["args"]["registrar"] == outsider
    assert ev_auth[0]["args"]["authorizedBy"] == admin
    assert ev_auth[0]["args"]["timestamp"] > 0

    tx2 = c.functions.revokeRegistrarRole(outsider).transact({"from": admin})
    rcpt2 = w3.eth.wait_for_transaction_receipt(tx2)
    ev_rev = c.events.RegistrarRevoked().process_receipt(rcpt2)
    assert len(ev_rev) == 1
    assert ev_rev[0]["args"]["registrar"] == outsider
    assert ev_rev[0]["args"]["revokedBy"] == admin
    assert ev_rev[0]["args"]["timestamp"] > 0
