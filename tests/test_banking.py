import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

import pytest

from vio.banking import RESERVE, BankingNetwork, Payment, Phase, SettlementError
from vio.banking_demo import demo_bank
from vio.ledger import Ledger, Outcome, RejectedTransaction, Transfer
from vio.migration import Mode
from vio.signatures import Algorithm, SignatureMode


@pytest.fixture
def sandbox(tmp_path):
    modes = (SignatureMode.CLASSICAL, SignatureMode.HYBRID, SignatureMode.POST_QUANTUM)
    pairs = [demo_bank(tmp_path, name, mode, {"customer": 100, "neighbor": 25, RESERVE: 100})
             for name, mode in zip(("c", "h", "p"), modes, strict=True)]
    banks = tuple(bank for bank, _ in pairs)
    signers = {bank.name: signer for bank, signer in pairs}
    path = tmp_path / "coordinator.sqlite3"
    return BankingNetwork(path, banks), path, banks, signers


def signed_payment(sandbox, payment):
    network, _, banks, signers = sandbox
    by_name = {bank.name: bank for bank in banks}
    debit, credit = network.legs(payment)
    return {
        "source_approvals": signers[payment.source].approve(by_name[payment.source], debit),
        "destination_approvals": signers[payment.destination].approve(by_name[payment.destination], credit),
    }


def test_network_posts_only_approved_legs_and_conserves_funds(sandbox):
    network, _, banks, signers = sandbox
    local = Transfer("local", "customer", "neighbor", 10)
    with pytest.raises(RejectedTransaction, match="Two independent"):
        network.submit_intrabank("c", Mode.CLASSICAL, local, approvals=())
    signed = signers["c"].approve(banks[0], local)
    assert network.submit_intrabank("c", Mode.CLASSICAL, local, approvals=signed) == Outcome.POSTED
    assert network.submit_intrabank("c", Mode.CLASSICAL, local, approvals=signed) == Outcome.DUPLICATE
    with pytest.raises(SettlementError, match="reserved settlement account"):
        network.submit_intrabank("c", Mode.CLASSICAL, replace(local, recipient=RESERVE), approvals=signed)

    for source, destination in (("c", "h"), ("h", "p")):
        payment = Payment(source, source, "customer", destination, "neighbor", 15)
        approvals = signed_payment(sandbox, payment)
        wrong = {**approvals, "destination_approvals": approvals["source_approvals"]}
        with pytest.raises(RejectedTransaction):
            network.prepare(payment, **wrong)
        assert payment.settlement_id not in network.reconcile().phases
        assert network.prepare(payment, **approvals) == Phase.PREPARED
        assert network.recover(payment.settlement_id) == Phase.SETTLED
        assert network.prepare(payment, **approvals) == Phase.SETTLED
    report = network.reconcile()
    assert report.balances == {
        "c": {"customer": 75, "neighbor": 35, RESERVE: 115},
        "h": {"customer": 85, "neighbor": 40, RESERVE: 100},
        "p": {"customer": 100, "neighbor": 40, RESERVE: 85},
    }
    assert (report.customer_funds, report.available_reserves, report.funds_in_transit, report.total_funds) == (
        375, 300, 0, 675,
    )


@pytest.mark.parametrize("committed_bank, observed", [("c", Phase.IN_TRANSIT), ("h", Phase.SETTLED)])
def test_recovery_after_either_ledger_commits_before_coordinator_update(sandbox, monkeypatch,
                                                                       committed_bank, observed):
    network, path, banks, _ = sandbox
    payment = Payment("partial", "c", "customer", "h", "neighbor", 20)
    assert network.prepare(payment, **signed_payment(sandbox, payment)) == Phase.PREPARED
    if committed_bank == "h":
        assert network.advance(payment.settlement_id) == Phase.IN_TRANSIT
    submit = network._ledgers[committed_bank].submit

    def commit_then_interrupt(*args, **kwargs):
        assert submit(*args, **kwargs) == Outcome.POSTED
        raise RuntimeError("interrupted after ledger commit")

    monkeypatch.setattr(network._ledgers[committed_bank], "submit", commit_then_interrupt)
    with pytest.raises(RuntimeError, match="interrupted"):
        network.advance(payment.settlement_id)
    reopened = BankingNetwork(path, banks)
    before = reopened.reconcile()
    assert before.phases[payment.settlement_id] == observed
    assert before.funds_in_transit == (20 if observed == Phase.IN_TRANSIT else 0)
    assert before.total_funds == 675
    assert reopened.recover(payment.settlement_id) == Phase.SETTLED
    assert reopened.recover(payment.settlement_id) == Phase.SETTLED
    after = reopened.reconcile()
    assert after.balances["c"]["customer"] == 80
    assert after.balances["h"]["neighbor"] == 45
    assert after.funds_in_transit == 0 and after.total_funds == 675


def test_concurrent_recovery_does_not_double_post(sandbox):
    network, path, banks, _ = sandbox
    payment = Payment("concurrent", "h", "customer", "p", "neighbor", 20)
    approvals = signed_payment(sandbox, payment)
    network.prepare(payment, **approvals)
    with pytest.raises(SettlementError, match="different payment"):
        network.prepare(replace(payment, amount=21), **approvals)
    with pytest.raises(SettlementError, match="outstanding settlement"):
        network.prepare(replace(payment, settlement_id="racing-payment"), **approvals)
    other = BankingNetwork(path, banks)
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(lambda worker: worker.recover(payment.settlement_id), [network, other] * 3))
    assert outcomes == [Phase.SETTLED] * 6
    report = network.reconcile()
    assert report.balances["h"]["customer"] == 80
    assert report.balances["p"]["neighbor"] == 45
    for bank, sequence in zip(banks, (0, 1, 1), strict=True):
        assert Ledger(bank.path, authorization=bank.authorization, checkpoint=bank.checkpoint).verify_audit().sequence == sequence


def test_compatibility_and_scheduler_gate_admission_but_allow_recovery(sandbox):
    network, _, banks, _ = sandbox
    incompat = Payment("incompatible", "c", "customer", "p", "neighbor", 10)
    with pytest.raises(SettlementError, match="Incompatible bank signature policies"):
        network.prepare(incompat, source_approvals=(), destination_approvals=())
    accepted = Payment("already-approved", "c", "customer", "h", "neighbor", 20)
    network.prepare(accepted, **signed_payment(sandbox, accepted))
    assert network.advance(accepted.settlement_id) == Phase.IN_TRANSIT
    migration = banks[1].migration
    for step in migration.plan(dict.fromkeys(migration.modes, Mode.POST_QUANTUM)):
        migration.apply(step)
    assert banks[1].mode == Mode.HYBRID
    assert network.recover(accepted.settlement_id) == Phase.SETTLED
    with pytest.raises(SettlementError, match="Simulated gateways"):
        network.prepare(replace(accepted, settlement_id="new-intent"), source_approvals=(), destination_approvals=())


def test_insufficient_destination_reserve_rejects_before_debit(sandbox):
    network, _, _, _ = sandbox
    first = Payment("drain-reserve", "c", "customer", "h", "neighbor", 100)
    network.prepare(first, **signed_payment(sandbox, first))
    assert network.recover(first.settlement_id) == Phase.SETTLED
    second = Payment("empty-reserve", "c", "neighbor", "h", "neighbor", 1)
    with pytest.raises(SettlementError, match="liquidity"):
        network.prepare(second, **signed_payment(sandbox, second))
    assert network.reconcile().balances["c"]["neighbor"] == 25


def test_tampered_saved_approval_never_debits_the_source(sandbox):
    network, path, _, _ = sandbox
    payment = Payment("bad-evidence", "c", "customer", "h", "neighbor", 20)
    network.prepare(payment, **signed_payment(sandbox, payment))
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE settlements SET credit_evidence = X'7B7D' WHERE id = ?", (payment.settlement_id,))
    with pytest.raises(SettlementError, match="Malformed saved settlement approvals"):
        network.recover(payment.settlement_id)
    report = network.reconcile()
    assert report.phases == {payment.settlement_id: Phase.PREPARED}
    assert report.balances["c"]["customer"] == 100


def test_reconciliation_fails_closed_on_untracked_or_credit_only_posting(sandbox):
    network, path, banks, signers = sandbox
    payment = Payment("external-credit", "c", "customer", "h", "neighbor", 20)
    network.prepare(payment, **signed_payment(sandbox, payment))
    _, credit = network.legs(payment)
    bank = banks[1]
    ledger = Ledger(bank.path, authorization=bank.authorization, checkpoint=bank.checkpoint)
    ledger.submit(credit, approvals=signers[bank.name].approve(bank, credit))
    with pytest.raises(SettlementError, match="credit exists without"):
        network.recover(payment.settlement_id)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM settlements WHERE id = ?", (payment.settlement_id,))
    with pytest.raises(SettlementError, match="Untracked settlement posting"):
        network.reconcile()


def test_requires_independent_ledger_files(sandbox):
    _, path, banks, _ = sandbox
    with pytest.raises(ValueError, match="separate database files"):
        BankingNetwork(path, (banks[0], banks[1], replace(banks[2], path=banks[0].path)))


def test_requires_independent_bank_signing_keys(sandbox):
    _, path, (classical, hybrid, pq), _ = sandbox
    approvers = dict(hybrid.authorization.active.approvers)
    risk = approvers["risk"]
    shared = classical.authorization.active.approvers["risk"].keys[Algorithm.ED25519]
    approvers["risk"] = replace(risk, keys={**risk.keys, Algorithm.ED25519: shared})
    bad_policy = replace(hybrid.authorization.active, approvers=approvers)
    bad_hybrid = replace(hybrid, authorization=replace(hybrid.authorization, policies=(bad_policy,)))
    with pytest.raises(ValueError, match="independent signing keys"):
        BankingNetwork(path, (classical, bad_hybrid, pq))


def test_coordinator_cannot_claim_completion_before_both_postings(sandbox):
    network, path, _, _ = sandbox
    payment = Payment("early-completion", "c", "customer", "h", "neighbor", 20)
    network.prepare(payment, **signed_payment(sandbox, payment))
    assert network.advance(payment.settlement_id) == Phase.IN_TRANSIT
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE settlements SET phase = 'settled' WHERE id = ?", (payment.settlement_id,))
    with pytest.raises(SettlementError, match="moved backwards"):
        network.reconcile()


def test_source_approval_binds_the_destination_customer(sandbox):
    network, _, _, _ = sandbox
    original = Payment("complete-route", "c", "customer", "h", "neighbor", 20)
    changed = replace(original, recipient="customer")
    old_approvals = signed_payment(sandbox, original)
    new_approvals = signed_payment(sandbox, changed)
    new_approvals["source_approvals"] = old_approvals["source_approvals"]
    with pytest.raises(RejectedTransaction, match="Invalid approval signature"):
        network.prepare(changed, **new_approvals)
    assert network.reconcile().phases == {}
