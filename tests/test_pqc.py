import json
from dataclasses import replace

import pytest

from vio.audit import AuditVerificationError, CheckpointPolicy, TrustedCheckpoint, sign_checkpoint
from vio.authorization import ApprovalPolicy, Authorization, sign_approval
from vio.ledger import Ledger, Outcome, RejectedTransaction, Transfer
from vio.pqc_demo import key_establishment_demo
from vio.signatures import PROVIDERS, SUITES, Algorithm, SignatureKeys, SignatureMode, encode


NAMES = ("risk", "operations", "treasury")


def keys_for(mode):
    return {algorithm: PROVIDERS[algorithm].generate() for algorithm in SUITES[mode]}


def public_keys(mode, private):
    return SignatureKeys(mode, {algorithm: key.public_key() for algorithm, key in private.items()})


def make_policy(version, mode):
    private = {name: keys_for(mode) for name in NAMES}
    return ApprovalPolicy(version, {name: public_keys(mode, private[name]) for name in NAMES}), private


def approvals(auth, keys, transfer):
    return tuple(sign_approval(auth.ledger_id, auth.active.version, transfer, name, keys[name]) for name in NAMES[:2])


def retained(auth, head):
    keys = keys_for(auth.active.mode)
    policy = CheckpointPolicy(auth.active.version, public_keys(auth.active.mode, keys))
    content = sign_checkpoint(head, auth.ledger_id, keys, policy_version=auth.active.version)
    return TrustedCheckpoint(content, auth.ledger_id, policy)


@pytest.mark.parametrize("mode", list(SignatureMode))
def test_approval_and_checkpoint_round_trip(tmp_path, mode):
    policy, keys = make_policy(1, mode)
    auth = Authorization("bank", {"a": 30, "b": 0}, (policy,), lambda: 1)
    path = tmp_path / "ledger.db"
    ledger = Ledger(path, authorization=auth)
    transfer = Transfer("t1", "a", "b", 5)
    signed = approvals(auth, keys, transfer)
    assert ledger.submit(transfer, approvals=signed) == Outcome.POSTED
    assert ledger.submit(transfer, approvals=signed) == Outcome.DUPLICATE
    with pytest.raises(RejectedTransaction, match="Invalid approval"):
        ledger.submit(replace(transfer, transaction_id="different"), approvals=signed)
    head = ledger.verify_audit()
    checkpoint = retained(auth, head)
    assert checkpoint.verify() == head
    assert Ledger(path, authorization=auth, checkpoint=checkpoint).balances() == {"a": 25, "b": 5}


@pytest.mark.parametrize("change", ["missing", "algorithm", "key_id", "invalid", "version"])
def test_hybrid_approval_rejects_altered_bundle(tmp_path, change):
    policy, keys = make_policy(1, SignatureMode.HYBRID)
    auth = Authorization("bank", {"a": 30, "b": 0}, (policy,), lambda: 1)
    ledger = Ledger(tmp_path / "ledger.db", authorization=auth)
    transfer = Transfer("t1", "a", "b", 5)
    first, second = approvals(auth, keys, transfer)
    ed, pq = first.signature
    changed = {"missing": (ed,), "algorithm": (ed, replace(pq, algorithm=ed.algorithm)),
               "key_id": (ed, replace(pq, key_id=ed.key_id)), "invalid": (ed, replace(pq, value=ed.value))}
    if change == "version":
        first = sign_approval(auth.ledger_id, 2, transfer, first.signer_id, keys[first.signer_id])
    else:
        first = replace(first, signature=changed[change])
    with pytest.raises(RejectedTransaction, match="Invalid approval"):
        ledger.submit(transfer, approvals=(first, second))
    assert ledger.verify_audit().sequence == 0


def test_hybrid_checkpoint_rejects_missing_substituted_and_reversioned_signatures(tmp_path):
    policy, _ = make_policy(3, SignatureMode.HYBRID)
    auth = Authorization("bank", {"a": 30}, (policy,), lambda: 3)
    path = tmp_path / "ledger.db"
    head = Ledger(path, authorization=auth).verify_audit()
    checkpoint = retained(auth, head)
    fields, signatures = json.loads(checkpoint.content)
    for tampered in (
        [fields, signatures[:1]],
        [fields, [signatures[0], [*signatures[1][:2], signatures[0][2]]]],
        [[fields[0], 2, fields[2]], signatures],
    ):
        with pytest.raises(AuditVerificationError):
            replace(checkpoint, content=encode(tampered)).verify()
    wrong_mode = replace(auth, policies=(make_policy(3, SignatureMode.CLASSICAL)[0],))
    with pytest.raises(AuditVerificationError, match="active signature suite"):
        Ledger(path, authorization=auth, checkpoint=retained(wrong_mode, head))


def test_legacy_and_hybrid_history_survive_pqc_rotation(tmp_path):
    path = tmp_path / "ledger.db"
    legacy_keys = {name: PROVIDERS[Algorithm.ED25519].generate() for name in NAMES}
    legacy_policy = ApprovalPolicy(1, {name: key.public_key() for name, key in legacy_keys.items()})
    legacy = Authorization("bank", {"a": 30, "b": 0}, (legacy_policy,))
    original = Ledger(path, authorization=legacy)
    transfer = Transfer("legacy", "a", "b", 4)
    original.submit(transfer, approvals=approvals(legacy, legacy_keys, transfer))
    active = [2]
    hybrid_policy, hybrid_keys = make_policy(2, SignatureMode.HYBRID)
    hybrid = replace(legacy, policies=(legacy_policy, hybrid_policy), active_version=lambda: active[0])
    transition = retained(hybrid, original.verify_audit())
    migrated = Ledger(path, authorization=hybrid, checkpoint=transition)
    with pytest.raises(AuditVerificationError, match="Legacy authorization"):
        original.verify_audit()
    transfer = Transfer("hybrid", "a", "b", 5)
    migrated.submit(transfer, approvals=approvals(hybrid, hybrid_keys, transfer))
    hybrid_head = migrated.verify_audit()
    old_checkpoint = retained(hybrid, hybrid_head)
    pq_policy, pq_keys = make_policy(3, SignatureMode.POST_QUANTUM)
    pq = replace(hybrid, policies=(*hybrid.policies, pq_policy))
    active[0] = 3
    with pytest.raises(AuditVerificationError, match="trusted active version"):
        migrated.submit(Transfer("stale", "a", "b", 1),
                        approvals=approvals(hybrid, hybrid_keys, Transfer("stale", "a", "b", 1)))
    with pytest.raises(AuditVerificationError, match="active signature suite"):
        Ledger(path, authorization=pq, checkpoint=old_checkpoint)
    assert old_checkpoint.verify() == hybrid_head
    current = Ledger(path, authorization=pq, checkpoint=retained(pq, hybrid_head))
    transfer = Transfer("pqc", "a", "b", 6)
    assert current.submit(transfer, approvals=approvals(pq, pq_keys, transfer)) == Outcome.POSTED
    assert current.balances() == {"a": 15, "b": 15}


def test_reject_policy_downgrade_replacement_and_stale_version(tmp_path):
    path = tmp_path / "ledger.db"
    hybrid, _ = make_policy(1, SignatureMode.HYBRID)
    auth = Authorization("bank", {"a": 30}, (hybrid,), lambda: 1)
    stale = Ledger(path, authorization=auth)
    with pytest.raises(ValueError, match="downgrade"):
        replace(auth, policies=(hybrid, make_policy(2, SignatureMode.CLASSICAL)[0]))
    with pytest.raises(AuditVerificationError, match="trusted history differs"):
        Ledger(path, authorization=replace(auth, policies=(make_policy(1, SignatureMode.HYBRID)[0],)))
    pq, _ = make_policy(2, SignatureMode.POST_QUANTUM)
    successor = replace(auth, policies=(hybrid, pq), active_version=lambda: 2)
    Ledger(path, authorization=successor)
    with pytest.raises(AuditVerificationError, match="newer"):
        stale.balances()


def test_version_change_before_commit_rolls_back(tmp_path):
    policy, keys = make_policy(1, SignatureMode.HYBRID)
    versions = iter([1, 1, 1, 1, 2])
    auth = Authorization("bank", {"a": 30, "b": 0}, (policy,), lambda: next(versions, 1))
    ledger = Ledger(tmp_path / "ledger.db", authorization=auth)
    transfer = Transfer("stale", "a", "b", 5)
    with pytest.raises(AuditVerificationError, match="trusted active version"):
        ledger.submit(transfer, approvals=approvals(auth, keys, transfer))
    assert ledger.verify_audit().sequence == 0
    assert ledger.balances() == {"a": 30, "b": 0}


def test_ml_kem_establishes_same_secret():
    assert key_establishment_demo() == (32, 1088)
