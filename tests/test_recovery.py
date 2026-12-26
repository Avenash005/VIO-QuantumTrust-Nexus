import pytest

from vio.__main__ import demo
from vio.ledger import Ledger, Outcome, RejectedTransaction, Transfer
from vio.migration import Migration, MigrationFailed, Mode, Step
from vio.simulator import DEPENDENCIES, OPENING_BALANCES, submit_payment


def test_replan_after_failed_step_preserves_ledger(tmp_path):
    ledger = Ledger(tmp_path / "ledger.sqlite3", OPENING_BALANCES)
    migration = Migration(DEPENDENCIES)
    original = Transfer("prior", "synthetic-alice", "synthetic-bob", 25)
    pending = Transfer("pending", "synthetic-alice", "synthetic-bob", 50)
    assert submit_payment(migration, ledger, Mode.CLASSICAL, original) == Outcome.POSTED
    target = dict.fromkeys(DEPENDENCIES, Mode.POST_QUANTUM)
    plan = migration.plan(target)
    completed = Step("identity", Mode.HYBRID)
    migration.apply(completed)
    checkpoint = migration.modes
    with pytest.raises(MigrationFailed):
        migration.apply(Step("gateway", Mode.HYBRID), deployment_succeeds=False)
    assert migration.modes == checkpoint
    with pytest.raises(RejectedTransaction):
        submit_payment(migration, ledger, Mode.POST_QUANTUM, pending)
    assert ledger.replay("prior") == Outcome.DUPLICATE
    assert ledger.balances() == {"synthetic-alice": 975, "synthetic-bob": 275}

    remaining = migration.plan(target)
    assert len(remaining) == len(plan) - 1
    assert completed not in remaining
    for step in remaining:
        migration.apply(step)
    assert submit_payment(migration, ledger, Mode.POST_QUANTUM, pending) == Outcome.POSTED
    assert ledger.balances() == {"synthetic-alice": 925, "synthetic-bob": 325}


def test_cli_demo(tmp_path, capsys):
    demo(tmp_path / "demo.sqlite3")
    output = capsys.readouterr().out
    expected = ["Unsafe migration rejected", "Transaction rejected", "Revised migration",
                "Deployment failure detected", "Replanned from active modes",
                "Transaction demo-001: posted", "Replay demo-001: duplicate"]
    positions = [output.index(message) for message in expected]
    assert positions == sorted(positions)
    assert "'synthetic-alice': 875, 'synthetic-bob': 375" in output
