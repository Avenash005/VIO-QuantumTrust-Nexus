import hashlib
import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vio.audit import GENESIS, AuditVerificationError, TrustedCheckpoint, record_digest, sign_checkpoint
from vio.ledger import Ledger, Outcome, Transfer


@pytest.fixture
def journal(tmp_path):
    path = tmp_path / "ledger.sqlite3"
    ledger = Ledger(path, {"a": 100, "b": 25})
    assert ledger.verify_audit() == GENESIS
    ledger.submit(Transfer("t1", "a", "b", 10))
    ledger.submit(Transfer("t2", "a", "b", 20))
    return path, ledger


@pytest.fixture
def signer():
    # Fixed keys are test fixtures only.
    return Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def test_canonical_encoding():
    payload = rb'["vio.audit.transfer.v1",1,"a,b","\u00e9","\"",7,"' + b"0" * 64 + b'"]'
    assert record_digest(1, "a,b", "é", '"', 7, GENESIS.digest) == hashlib.sha256(payload).hexdigest()
    assert record_digest(1, "ab", "c", "d", 7, GENESIS.digest) != record_digest(
        1, "a", "bc", "d", 7, GENESIS.digest
    )


@pytest.mark.parametrize("tamper", [
    "DELETE FROM audit_records WHERE sequence = 1",
    "DELETE FROM audit_records WHERE sequence = 2",
    "UPDATE audit_records SET amount = 11 WHERE sequence = 1",
    "UPDATE transfers SET amount = 11 WHERE id = 't1'",
    "UPDATE audit_records SET digest = 'changed' WHERE sequence = 2",
    "UPDATE audit_records SET sequence = 3 WHERE sequence = 1;"
    "UPDATE audit_records SET sequence = 1 WHERE sequence = 2;"
    "UPDATE audit_records SET sequence = 2 WHERE sequence = 3",
    "DROP TABLE audit_records",
])
def test_tampering_fails_closed_without_repair(journal, tamper):
    path, ledger = journal
    with closing(sqlite3.connect(path)) as db:
        db.executescript(tamper)
        before = list(db.iterdump())
    for verify in (ledger.verify_audit, ledger.balances,
                   lambda: ledger.submit(Transfer("t3", "a", "b", 5)),
                   lambda: ledger.replay("t1"), lambda: Ledger(path)):
        with pytest.raises(AuditVerificationError):
            verify()
    with closing(sqlite3.connect(path)) as db:
        assert list(db.iterdump()) == before


def test_duplicate_audit_record_is_detected_without_unique_constraint(journal):
    path, ledger = journal
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""CREATE TABLE copy AS SELECT * FROM audit_records;
            DROP TABLE audit_records;
            ALTER TABLE copy RENAME TO audit_records;""")
        head = ledger.verify_audit()
        digest = record_digest(3, "t1", "a", "b", 10, head.digest)
        with db:
            db.execute("INSERT INTO audit_records VALUES (3, 't1', 'a', 'b', 10, ?, ?)",
                       (head.digest, digest))
    with pytest.raises(AuditVerificationError, match="duplicated"):
        ledger.verify_audit()


@pytest.mark.parametrize("rewrite", ["rehash", "truncate"])
def test_external_checkpoint_detects_consistent_database_rewrite(journal, signer, rewrite):
    path, ledger = journal
    head = ledger.verify_audit()
    checkpoint = TrustedCheckpoint(sign_checkpoint(head, "test-ledger", signer),
                                   "test-ledger", signer.public_key())
    anchored = Ledger(path, checkpoint=checkpoint)
    with closing(sqlite3.connect(path)) as db, db:
        if rewrite == "rehash":
            previous = db.execute("SELECT digest FROM audit_records WHERE sequence = 1").fetchone()[0]
            digest = record_digest(2, "t2", "a", "b", 21, previous)
            db.execute("UPDATE audit_records SET amount = 21, digest = ? WHERE sequence = 2", (digest,))
            db.execute("UPDATE transfers SET amount = 21 WHERE id = 't2'")
            db.execute("UPDATE accounts SET balance = balance - 1 WHERE id = 'a'")
            db.execute("UPDATE accounts SET balance = balance + 1 WHERE id = 'b'")
        else:
            db.execute("DELETE FROM audit_records WHERE sequence = 2")
            db.execute("DELETE FROM transfers WHERE id = 't2'")
            db.execute("UPDATE accounts SET balance = balance + 20 WHERE id = 'a'")
            db.execute("UPDATE accounts SET balance = balance - 20 WHERE id = 'b'")
    assert ledger.verify_audit() != head
    with pytest.raises(AuditVerificationError, match="trusted checkpoint"):
        anchored.verify_audit()
    with pytest.raises(AuditVerificationError, match="trusted checkpoint"):
        anchored.submit(Transfer("t3", "a", "b", 5))


def test_checkpoint_rejects_bad_signature_wrong_key_wrong_id_and_malformed_bytes(journal, signer):
    path, ledger = journal
    content = sign_checkpoint(ledger.verify_audit(), "test-ledger", signer)
    payload, signature = json.loads(content)
    tampered = json.dumps([[*payload[:2], 1, payload[3]], signature], separators=(",", ":")).encode()
    wrong_key = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32)))).public_key()
    for checkpoint in (
        TrustedCheckpoint(tampered, "test-ledger", signer.public_key()),
        TrustedCheckpoint(content, "test-ledger", wrong_key),
        TrustedCheckpoint(content, "other-ledger", signer.public_key()),
        TrustedCheckpoint(b"{}", "test-ledger", signer.public_key()),
    ):
        with pytest.raises(AuditVerificationError):
            Ledger(path, checkpoint=checkpoint)


def test_checkpoint_survives_restart_and_allows_new_records(journal, signer, tmp_path):
    path, ledger = journal
    head = ledger.verify_audit()
    checkpoint_file = tmp_path / "checkpoint.json"
    checkpoint_file.write_bytes(sign_checkpoint(head, "test-ledger", signer))
    checkpoint = TrustedCheckpoint(checkpoint_file.read_bytes(), "test-ledger", signer.public_key())
    reopened = Ledger(path, checkpoint=checkpoint)
    assert reopened.replay("t1") == Outcome.DUPLICATE
    assert reopened.submit(Transfer("t2", "a", "b", 20)) == Outcome.DUPLICATE
    assert reopened.verify_audit() == head
    assert reopened.submit(Transfer("t3", "a", "b", 5)) == Outcome.POSTED
    latest = reopened.verify_audit()
    assert latest.sequence == 3
    assert Ledger(path, checkpoint=checkpoint).verify_audit() == latest


@pytest.mark.parametrize("failure,expected_error", [
    ("ABORT, 'injected audit failure'", sqlite3.IntegrityError),
    ("IGNORE", AuditVerificationError),
])
def test_audit_insert_failure_rolls_back_balances_and_transfer(journal, failure, expected_error):
    path, ledger = journal
    head = ledger.verify_audit()
    opening = ledger.balances()
    with closing(sqlite3.connect(path)) as db:
        db.executescript(f"""CREATE TRIGGER fail_audit BEFORE INSERT ON audit_records
            BEGIN SELECT RAISE({failure}); END;""")
    transfer = Transfer("t3", "a", "b", 5)
    with pytest.raises(expected_error):
        ledger.submit(transfer)
    assert ledger.balances() == opening
    assert ledger.verify_audit() == head
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TRIGGER fail_audit")
    assert ledger.submit(transfer) == Outcome.POSTED


def test_process_exit_before_commit_keeps_previous_snapshot(journal):
    path, ledger = journal
    head, balances = ledger.verify_audit(), ledger.balances()
    child = subprocess.run([sys.executable, "-c", """
import os
import sqlite3
import sys
from pathlib import Path
from vio.ledger import Ledger, Transfer

class InterruptedConnection(sqlite3.Connection):
    def execute(self, sql, parameters=()):
        result = super().execute(sql, parameters)
        if sql.startswith("INSERT INTO audit_records"):
            os._exit(23)
        return result

class InterruptedLedger(Ledger):
    def _connect(self):
        return sqlite3.connect(self._path, factory=InterruptedConnection)

InterruptedLedger(Path(sys.argv[1])).submit(Transfer("t3", "a", "b", 5))
""", str(path)], capture_output=True, text=True, timeout=15)
    assert child.returncode == 23, child.stderr
    reopened = Ledger(path)
    assert reopened.verify_audit() == head
    assert reopened.balances() == balances
    assert reopened.submit(Transfer("t3", "a", "b", 5)) == Outcome.POSTED


def test_concurrent_distinct_and_duplicate_writes_share_one_chain(journal):
    _, ledger = journal
    transfers = [Transfer(f"parallel-{index}", "a", "b", 1) for index in range(8)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(ledger.submit, transfers * 2))
    assert outcomes.count(Outcome.POSTED) == outcomes.count(Outcome.DUPLICATE) == 8
    assert ledger.verify_audit().sequence == 10
    assert ledger.balances() == {"a": 62, "b": 63}


@pytest.mark.parametrize("existing_transactions", [False, True])
def test_legacy_v1_upgrade_does_not_fabricate_history(tmp_path, existing_transactions):
    path = tmp_path / "legacy.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""CREATE TABLE accounts (id TEXT PRIMARY KEY NOT NULL, balance INTEGER NOT NULL) STRICT;
            CREATE TABLE transfers (id TEXT PRIMARY KEY NOT NULL, sender TEXT NOT NULL,
                recipient TEXT NOT NULL, amount INTEGER NOT NULL) STRICT;
            INSERT INTO accounts VALUES ('a', 90), ('b', 35);""")
        if existing_transactions:
            with db:
                db.execute("INSERT INTO transfers VALUES ('v1-t1', 'a', 'b', 10)")
            before = list(db.iterdump())
            with pytest.raises(AuditVerificationError, match="v1 transactions"):
                Ledger(path)
            assert list(db.iterdump()) == before
            assert db.execute("PRAGMA user_version").fetchone() == (0,)
        else:
            upgraded = Ledger(path)
            assert upgraded.verify_audit() == GENESIS
            assert upgraded.balances() == {"a": 90, "b": 35}
