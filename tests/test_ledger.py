from concurrent.futures import ThreadPoolExecutor

import pytest

from vio.ledger import MAX_AMOUNT, Ledger, Outcome, RejectedTransaction, Transfer


def test_persisted_transfer_and_replay(tmp_path):
    path = tmp_path / "ledger.sqlite3"
    fixture = {"a": 100, "b": 25}
    transfer = Transfer("t1", "a", "b", 40)
    assert Ledger(path, fixture).submit(transfer) == Outcome.POSTED
    ledger = Ledger(path, fixture)
    assert ledger.balances() == {"a": 60, "b": 65}
    assert ledger.submit(transfer) == Outcome.DUPLICATE
    assert ledger.replay("t1") == Outcome.DUPLICATE
    with pytest.raises(RejectedTransaction, match="different transfer"):
        ledger.submit(Transfer("t1", "a", "b", 41))
    assert ledger.balances() == {"a": 60, "b": 65}


@pytest.mark.parametrize("sender,recipient,amount", [
    ("a", "missing", 40), ("a", "full", 40), ("a", "b", 101),
    ("missing", "b", 40), ("a", "a", 20), ("a", "b", 0),
    ("a", "b", -1), ("a", "b", True), ("a", "b", 1.5), ("a", "b", MAX_AMOUNT + 1),
])
def test_rejected_transfer_leaves_balances_and_journal_unchanged(tmp_path, sender, recipient, amount):
    fixture = {"a": 100, "b": 25, "full": MAX_AMOUNT}
    ledger = Ledger(tmp_path / "ledger.sqlite3", fixture)
    with pytest.raises(RejectedTransaction):
        ledger.submit(Transfer("t1", sender, recipient, amount))
    assert ledger.balances() == fixture
    with pytest.raises(RejectedTransaction, match="Unknown transaction ID"):
        ledger.replay("t1")
    assert ledger.submit(Transfer("t1", "a", "b", 40)) == Outcome.POSTED


def test_concurrent_replays_post_once(tmp_path):
    ledger = Ledger(tmp_path / "ledger.sqlite3", {"a": 100, "b": 25})
    transfer = Transfer("t1", "a", "b", 40)
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(ledger.submit, [transfer] * 8))
    assert results.count(Outcome.POSTED) == 1
    assert results.count(Outcome.DUPLICATE) == 7
    assert ledger.balances() == {"a": 60, "b": 65}
