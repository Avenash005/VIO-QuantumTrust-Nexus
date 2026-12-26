import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vio.audit import AuditVerificationError, TrustedCheckpoint, record_digest, sign_checkpoint
from vio.authorization import Approval, ApprovalPolicy, Authorization, sign_approval, verify_approvals
from vio.ledger import Ledger, Outcome, RejectedTransaction, Transfer
from vio.migration import Migration, Mode
from vio.simulator import DEPENDENCIES, submit_payment


@pytest.fixture
def protected(tmp_path):
    keys = {name: Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32)
            for i, name in enumerate(("risk", "operations", "treasury"), 1)}
    policy = ApprovalPolicy(1, {name: key.public_key() for name, key in keys.items()})
    auth = Authorization("test-ledger", {"a": 100, "b": 25}, (policy,))
    path = tmp_path / "protected.sqlite3"
    return Ledger(path, authorization=auth), path, auth, keys


def approvals(auth, keys, transfer, names=("operations", "risk")):
    return tuple(sign_approval(auth.ledger_id, auth.active.version, transfer, name, keys[name]) for name in names)


def checkpoint(auth, head):
    key = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)
    return TrustedCheckpoint(sign_checkpoint(head, auth.ledger_id, key), auth.ledger_id, key.public_key())


def test_protected_payment_and_replay(protected):
    ledger, path, auth, keys = protected
    transfer = Transfer("t1", "a", "b", 10)
    signed = approvals(auth, keys, transfer, ("risk", "treasury"))
    assert submit_payment(Migration(DEPENDENCIES), ledger, Mode.CLASSICAL, transfer,
                          approvals=signed) == Outcome.POSTED
    head = ledger.verify_audit()
    reopened = Ledger(path, authorization=auth, checkpoint=checkpoint(auth, head))
    assert reopened.balances() == {"a": 90, "b": 35}
    assert reopened.replay("t1") == Outcome.DUPLICATE
    assert reopened.submit(transfer, approvals=tuple(reversed(signed))) == Outcome.DUPLICATE
    assert reopened.verify_audit() == head
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT COUNT(*) FROM approval_evidence").fetchone() == (1,)


def test_legacy_entry_points_cannot_post_in_protected_mode(protected):
    ledger, path, _, _ = protected
    transfer = Transfer("t1", "a", "b", 10)
    with pytest.raises(RejectedTransaction, match="Two independent"):
        ledger.submit(transfer)
    with pytest.raises(RejectedTransaction, match="Two independent"):
        submit_payment(Migration(DEPENDENCIES), ledger, Mode.CLASSICAL, transfer)
    with pytest.raises(RejectedTransaction, match="Unknown transaction"):
        ledger.replay(transfer.transaction_id)
    with pytest.raises(AuditVerificationError, match="ledger mode"):
        Ledger(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA user_version = 2")
    with pytest.raises(AuditVerificationError, match="ledger mode"):
        Ledger(path)


@pytest.mark.parametrize("change", ["ledger_id", "transaction_id", "sender", "recipient", "amount", "policy"])
def test_approvals_bind_all_context(protected, change):
    ledger, _, auth, keys = protected
    transfer = Transfer("t1", "a", "b", 10)
    signed_auth, signed_transfer = auth, transfer
    if change == "ledger_id":
        signed_auth = replace(auth, ledger_id="different-ledger")
    elif change == "policy":
        signed_auth = replace(auth, policies=(replace(auth.active, version=2),))
    else:
        replacements = {"transaction_id": "t2", "sender": "other", "recipient": "other", "amount": 11}
        signed_transfer = replace(transfer, **{change: replacements[change]})
    with pytest.raises(RejectedTransaction, match="Invalid approval signature"):
        ledger.submit(transfer, approvals=approvals(signed_auth, keys, signed_transfer))
    assert ledger.verify_audit().sequence == 0


def test_rejects_invalid_duplicate_insufficient_and_revoked_approvals(protected):
    ledger, path, auth, keys = protected
    transfer = Transfer("t1", "a", "b", 10)
    first, second = approvals(auth, keys, transfer)
    for submitted, message in (
        ((first,), "Two independent"),
        ((first, second, first), "Duplicate approver"),
        ((first, second, Approval("treasury", bytes(64))), "Invalid approval signature"),
        ((first, Approval("treasury", second.signature)), "Invalid approval signature"),
        ((first, second, Approval("unknown", bytes(64))), "Revoked or unknown approver"),
    ):
        with pytest.raises(RejectedTransaction, match=message):
            ledger.submit(transfer, approvals=submitted)
    revoked = replace(auth, policies=(replace(auth.active, version=2, revoked=frozenset({"treasury"})),))
    ledger = Ledger(path, authorization=revoked)
    with pytest.raises(RejectedTransaction, match="Revoked or unknown"):
        ledger.submit(transfer, approvals=approvals(revoked, keys, transfer, ("operations", "risk", "treasury")))
    assert ledger.submit(transfer, approvals=approvals(revoked, keys, transfer)) == Outcome.POSTED
    with pytest.raises(ValueError, match="distinct"):
        ApprovalPolicy(1, dict.fromkeys(keys, keys["risk"].public_key()))


def test_policy_rotation_requires_checkpointed_old_history(protected):
    ledger, path, auth, keys = protected
    first = Transfer("t1", "a", "b", 10)
    second = Transfer("t2", "a", "b", 10)
    ledger.submit(first, approvals=approvals(auth, keys, first, ("risk", "treasury")))
    retained = checkpoint(auth, ledger.verify_audit())
    rotated = replace(auth, policies=(*auth.policies, replace(auth.active, version=2, revoked={"treasury"})))
    with pytest.raises(AuditVerificationError, match="Superseded"):
        Ledger(path, authorization=rotated)
    reopened = Ledger(path, authorization=rotated, checkpoint=retained)
    with pytest.raises(RejectedTransaction, match="Invalid approval signature"):
        reopened.submit(second, approvals=approvals(auth, keys, second))
    assert reopened.submit(second, approvals=approvals(rotated, keys, second)) == Outcome.POSTED
    assert reopened.verify_audit().sequence == 2


def test_cannot_append_old_policy_evidence_past_checkpoint(protected):
    ledger, path, auth, keys = protected
    first = Transfer("t1", "a", "b", 10)
    second = Transfer("t2", "a", "b", 10)
    ledger.submit(first, approvals=approvals(auth, keys, first))
    retained = checkpoint(auth, ledger.verify_audit())
    rotated = replace(auth, policies=(*auth.policies, replace(auth.active, version=2, revoked={"risk"})))
    reopened = Ledger(path, authorization=rotated, checkpoint=retained)
    ledger.submit(second, approvals=approvals(auth, keys, second))
    with pytest.raises(AuditVerificationError, match="Superseded"):
        reopened.verify_audit()


@pytest.mark.parametrize("mutation", [
    "DELETE FROM approval_evidence",
    "UPDATE approval_evidence SET evidence = X'7B7D'",
    "UPDATE accounts SET balance = balance + 1 WHERE id = 'a'",
    "INSERT INTO accounts VALUES ('untrusted', 0)",
])
def test_evidence_and_balance_tampering_fails_closed(protected, mutation):
    ledger, path, auth, keys = protected
    transfer = Transfer("t1", "a", "b", 10)
    ledger.submit(transfer, approvals=approvals(auth, keys, transfer))
    retained = checkpoint(auth, ledger.verify_audit())
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(mutation)
    with pytest.raises(AuditVerificationError):
        Ledger(path, authorization=auth, checkpoint=retained)
    with pytest.raises(AuditVerificationError):
        ledger.balances()


def test_checkpoint_authenticates_opening_balances_and_prefix_balances(protected):
    ledger, path, auth, keys = protected
    opening_checkpoint = checkpoint(auth, ledger.verify_audit())
    assert opening_checkpoint.verify().balance_digest is not None
    changed_opening = replace(auth, opening_balances={"a": 101, "b": 25})
    with pytest.raises(AuditVerificationError, match="Opening balances"):
        Ledger(path, authorization=changed_opening, checkpoint=opening_checkpoint)
    with pytest.raises(AuditVerificationError, match="balance history"):
        Ledger(path, authorization=changed_opening)
    transfer = Transfer("t1", "a", "b", 10)
    ledger.submit(transfer, approvals=approvals(auth, keys, transfer))
    head = ledger.verify_audit()
    wrong_balance = checkpoint(auth, replace(head, balance_digest="1" * 64))
    with pytest.raises(AuditVerificationError, match="balances differ"):
        Ledger(path, authorization=auth, checkpoint=wrong_balance)
    assert Ledger(path, authorization=auth, checkpoint=opening_checkpoint).verify_audit() == head


def test_checkpoint_detects_consistently_rewritten_authorized_suffix(protected):
    ledger, path, auth, keys = protected
    genesis = ledger.verify_audit()
    old = Transfer("t1", "a", "b", 10)
    ledger.submit(old, approvals=approvals(auth, keys, old))
    retained = checkpoint(auth, ledger.verify_audit())
    replacement = replace(old, amount=15)
    evidence = verify_approvals(auth.ledger_id, auth.active, replacement, approvals(auth, keys, replacement))
    digest = record_digest(1, "t1", "a", "b", 15, genesis.digest, evidence)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE transfers SET amount = 15")
        db.execute("UPDATE audit_records SET amount = 15, digest = ?", (digest,))
        db.execute("UPDATE approval_evidence SET evidence = ?", (evidence,))
        db.execute("UPDATE accounts SET balance = CASE id WHEN 'a' THEN 85 ELSE 40 END")
    assert ledger.verify_audit().digest == digest
    with pytest.raises(AuditVerificationError, match="trusted checkpoint"):
        Ledger(path, authorization=auth, checkpoint=retained)


def test_evidence_write_failure_rolls_back_and_concurrent_retry_posts_once(protected):
    ledger, path, auth, keys = protected
    transfer = Transfer("t1", "a", "b", 10)
    signed = approvals(auth, keys, transfer)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""CREATE TRIGGER fail_evidence BEFORE INSERT ON approval_evidence
            BEGIN SELECT RAISE(IGNORE); END;""")
    with pytest.raises(AuditVerificationError, match="Missing or invalid approval evidence"):
        ledger.submit(transfer, approvals=signed)
    assert ledger.balances() == {"a": 100, "b": 25}
    assert ledger.verify_audit().sequence == 0
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TRIGGER fail_evidence")
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(lambda _: ledger.submit(transfer, approvals=signed), range(6)))
    assert outcomes.count(Outcome.POSTED) == 1
    assert outcomes.count(Outcome.DUPLICATE) == 5
    assert ledger.verify_audit().sequence == 1


def test_legacy_database_cannot_be_silently_adopted(protected, tmp_path):
    _, _, auth, _ = protected
    path = tmp_path / "legacy.sqlite3"
    legacy = Ledger(path, {"a": 100, "b": 25})
    with pytest.raises(AuditVerificationError, match="ledger mode"):
        Ledger(path, authorization=auth)
    assert legacy.balances() == {"a": 100, "b": 25}
