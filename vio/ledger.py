"""Atomic transfers, idempotent replay and audit verification in SQLite."""

import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from .audit import (GENESIS, AuditHead, AuditVerificationError, CheckpointPolicy, TrustedCheckpoint,
                    balance_digest, record_digest)
from .authorization import Approval, ApprovalError, Authorization, verify_approvals, verify_evidence


MAX_AMOUNT = 2**63 - 1
LEDGER_TABLES = {"accounts", "transfers", "audit_records", "approval_evidence", "signature_policy"}


class RejectedTransaction(ValueError):
    pass


class Outcome(StrEnum):
    POSTED = "posted"
    DUPLICATE = "duplicate (no balance change)"


@dataclass(frozen=True)
class Transfer:
    transaction_id: str
    sender: str
    recipient: str
    amount: int


class Ledger:
    def __init__(self, path: Path, opening_balances: Mapping[str, int] | None = None,
                 *, checkpoint: TrustedCheckpoint | None = None, authorization: Authorization | None = None):
        self._path = path
        self._authorization = authorization
        if authorization is not None and authorization.active.bundled and checkpoint is not None:
            policy = checkpoint.public_key
            if (not isinstance(policy, CheckpointPolicy) or policy.version != authorization.active.version
                    or policy.keys.mode != authorization.active.mode):
                raise AuditVerificationError("Checkpoint must use the active signature suite and policy version")
        self._anchor = checkpoint.verify() if checkpoint is not None else None
        balances = opening_balances if opening_balances is not None else {}
        if authorization is not None:
            if opening_balances is not None and dict(opening_balances) != authorization.opening_balances:
                raise ValueError("Opening balances must come from the trusted authorization configuration")
            balances = authorization.opening_balances
        for account, balance in balances.items():
            if not isinstance(account, str) or not account or type(balance) is not int or not (
                0 <= balance <= MAX_AMOUNT
            ):
                raise ValueError("Invalid opening balance or account")
        self._genesis = GENESIS
        self._version = 2
        if authorization is not None:
            digest = balance_digest(authorization.ledger_id, dict(balances))
            self._genesis = AuditHead(0, digest, digest)
            self._version = 3
        if self._anchor is not None:
            if (self._anchor.balance_digest is not None) != (authorization is not None) or (
                authorization is not None and checkpoint.ledger_id != authorization.ledger_id
            ):
                raise AuditVerificationError("Checkpoint does not match the protected ledger configuration")
            if self._anchor.sequence == 0 and self._anchor != self._genesis:
                raise AuditVerificationError("Opening balances differ from the trusted checkpoint")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                self._require_ordinary_tables(db)
                if authorization is not None and db.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1"
                ).fetchone() is not None:
                    raise AuditVerificationError("Protected mode requires a new or already protected database")
                self._initialize_audit(db)
                if authorization is not None:
                    db.execute("""CREATE TABLE approval_evidence (
                        sequence INTEGER PRIMARY KEY REFERENCES audit_records(sequence),
                        evidence BLOB NOT NULL
                    ) STRICT""")
                    db.executemany("INSERT INTO accounts VALUES (?, ?)", balances.items())
                db.execute(f"PRAGMA user_version = {self._version}")
            head = self._verify(db, configuring=True)
            if authorization is not None and authorization.active.bundled:
                db.execute("""CREATE TABLE IF NOT EXISTS signature_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL,
                    fingerprint TEXT NOT NULL
                ) STRICT""")
                recorded = db.execute("SELECT version FROM signature_policy WHERE id = 1").fetchone()
                version = authorization.active.version
                if recorded != (version,):
                    if head.sequence and self._anchor != head:
                        raise AuditVerificationError("Policy activation requires a checkpoint of the complete ledger")
                    db.execute("""INSERT INTO signature_policy VALUES (1, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET version = excluded.version, fingerprint = excluded.fingerprint
                        """, (version, authorization.fingerprint(version)))
                    if self._verify(db) != head:
                        raise AuditVerificationError("Signature policy activation changed the ledger history")
                else:
                    self._check_policy(db, configuring=False)
            if authorization is None:
                db.executemany("INSERT INTO accounts VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                               balances.items())

    def _initialize_audit(self, db: sqlite3.Connection) -> None:
        db.execute("""CREATE TABLE IF NOT EXISTS accounts (
            id TEXT PRIMARY KEY NOT NULL,
            balance INTEGER NOT NULL CHECK(balance >= 0)
        ) STRICT""")
        db.execute("""CREATE TABLE IF NOT EXISTS transfers (
            id TEXT PRIMARY KEY NOT NULL,
            sender TEXT NOT NULL REFERENCES accounts(id),
            recipient TEXT NOT NULL REFERENCES accounts(id),
            amount INTEGER NOT NULL CHECK(amount > 0),
            CHECK(sender <> recipient)
        ) STRICT""")
        if db.execute("SELECT 1 FROM transfers LIMIT 1").fetchone() is not None:
            raise AuditVerificationError("Existing v1 transactions have no verifiable audit history")
        db.execute("""CREATE TABLE audit_records (
            sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
            transaction_id TEXT NOT NULL UNIQUE REFERENCES transfers(id),
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            amount INTEGER NOT NULL CHECK(amount > 0),
            previous_digest TEXT NOT NULL,
            digest TEXT NOT NULL
        ) STRICT""")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path)
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def _assert_active_policy(self) -> None:
        if self._authorization is not None:
            try:
                self._authorization.assert_active()
            except ApprovalError as error:
                raise AuditVerificationError(str(error)) from error

    def _require_ordinary_tables(self, db: sqlite3.Connection) -> None:
        # Read schema metadata without querying or resolving a substitute view or virtual table.
        for name, kind, root_page in db.execute("SELECT name, type, rootpage FROM main.sqlite_schema"):
            if name.lower() in LEDGER_TABLES and (kind != "table" or not root_page or root_page < 1):
                raise AuditVerificationError(f"Ledger object {name} must be an ordinary table")

    def _check_policy(self, db: sqlite3.Connection, *, configuring: bool) -> None:
        auth = self._authorization
        self._assert_active_policy()
        has_policy = db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'signature_policy' COLLATE NOCASE").fetchone()
        if not has_policy:
            if auth is not None and auth.active.bundled and not configuring:
                raise AuditVerificationError("Missing recorded signature policy")
            return
        if auth is None or not auth.active.bundled:
            raise AuditVerificationError("Legacy authorization cannot open a signature-policy ledger")
        rows = db.execute("SELECT id, version, fingerprint FROM signature_policy").fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise AuditVerificationError("Invalid recorded signature policy")
        _, version, fingerprint = rows[0]
        if (version > auth.active.version or (not configuring and version != auth.active.version)
                or not any(policy.version == version for policy in auth.policies)
                or fingerprint != auth.fingerprint(version)):
            raise AuditVerificationError("Recorded signature policy is newer or its trusted history differs")

    def _verify(self, db: sqlite3.Connection, *, configuring: bool = False) -> AuditHead:
        head = self._genesis
        seen = set()
        auth = self._authorization
        anchor = self._anchor
        expected = dict(auth.opening_balances) if auth is not None else None
        last_policy = 0
        try:
            self._require_ordinary_tables(db)
            if db.execute("PRAGMA user_version").fetchone()[0] != self._version or (
                auth is None and db.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name = 'approval_evidence' COLLATE NOCASE"
                ).fetchone() is not None
            ):
                raise AuditVerificationError("Database schema does not match the configured ledger mode")
            self._check_policy(db, configuring=configuring)
            evidence_by_sequence = {}
            if auth is not None:
                evidence_rows = db.execute("SELECT sequence, evidence FROM approval_evidence").fetchall()
                evidence_by_sequence = dict(evidence_rows)
                if len(evidence_by_sequence) != len(evidence_rows):
                    raise AuditVerificationError("Duplicate approval evidence records")
            rows = db.execute("""SELECT a.sequence, a.transaction_id, a.sender, a.recipient,
                       a.amount, a.previous_digest, a.digest, t.sender, t.recipient, t.amount
                FROM audit_records AS a LEFT JOIN transfers AS t ON t.id = a.transaction_id
                ORDER BY a.sequence""")
            for sequence, transaction_id, sender, recipient, amount, previous, digest, *transfer in rows:
                if type(sequence) is not int or sequence != head.sequence + 1 or previous != head.digest:
                    raise AuditVerificationError("Audit sequence or previous digest does not match")
                if (any(not isinstance(value, str) or not value for value in (transaction_id, sender, recipient))
                        or sender == recipient or type(amount) is not int or amount <= 0):
                    raise AuditVerificationError("Invalid audited transfer")
                if (transaction_id in seen or transfer != [sender, recipient, amount]
                        or type(transfer[2]) is not int):
                    raise AuditVerificationError("Audit record is duplicated or differs from its transfer")
                evidence = None
                if auth is not None:
                    evidence = evidence_by_sequence.pop(sequence, None)
                    if not isinstance(evidence, bytes):
                        raise AuditVerificationError("Missing or invalid approval evidence")
                    try:
                        version = verify_evidence(auth, Transfer(transaction_id, sender, recipient, amount), evidence)
                    except ApprovalError as error:
                        raise AuditVerificationError("Recorded approvals could not be verified") from error
                    if version < last_policy or (version != auth.active.version
                                                 and (anchor is None or sequence > anchor.sequence)):
                        raise AuditVerificationError("Superseded approval policy outside its checkpointed history")
                    last_policy = version
                    if (sender not in expected or recipient not in expected or expected[sender] < amount
                            or expected[recipient] > MAX_AMOUNT - amount):
                        raise AuditVerificationError("Transfer violates the trusted balance history")
                    expected[sender] -= amount
                    expected[recipient] += amount
                if digest != record_digest(sequence, transaction_id, sender, recipient, amount, previous, evidence):
                    raise AuditVerificationError("Audit record digest does not match")
                head = AuditHead(sequence, digest)
                seen.add(transaction_id)
                if anchor is not None and sequence == anchor.sequence:
                    balances = balance_digest(auth.ledger_id, expected) if auth is not None else None
                    if AuditHead(sequence, digest, balances) != anchor:
                        raise AuditVerificationError("Audit history or balances differ from the trusted checkpoint")
            if head.sequence != db.execute("SELECT COUNT(*) FROM transfers").fetchone()[0]:
                raise AuditVerificationError("Transfers are missing audit records")
            if evidence_by_sequence:
                raise AuditVerificationError("Approval evidence is missing a corresponding audit record")
            if auth is not None:
                actual = db.execute("SELECT id, balance FROM accounts").fetchall()
                if (len(actual) != len(expected) or any(type(balance) is not int for _, balance in actual)
                        or dict(actual) != expected):
                    raise AuditVerificationError("Current balances differ from the trusted balance history")
                head = AuditHead(head.sequence, head.digest, balance_digest(auth.ledger_id, expected))
        except sqlite3.DatabaseError as error:
            raise AuditVerificationError("Unable to read the audit history") from error
        if anchor is not None and head.sequence < anchor.sequence:
            raise AuditVerificationError("Audit history ends before the trusted checkpoint")
        return head

    def verify_audit(self) -> AuditHead:
        """Verify a single database snapshot and return its current audit head."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            return self._verify(db)

    def balances(self) -> dict[str, int]:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            self._verify(db)
            return dict(db.execute("SELECT id, balance FROM accounts ORDER BY id"))

    def verified_snapshot(self) -> tuple[dict[str, int], dict[str, Transfer]]:
        """Read the balances and posted transfers from the same verified snapshot."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            self._verify(db)
            balances = dict(db.execute("SELECT id, balance FROM accounts ORDER BY id"))
            rows = db.execute("SELECT id, sender, recipient, amount FROM transfers ORDER BY id")
            return balances, {row[0]: Transfer(*row) for row in rows}

    def submit(self, transfer: Transfer, *, approvals: Sequence[Approval] = ()) -> Outcome:
        transaction_id, sender, recipient, amount = (
            transfer.transaction_id, transfer.sender, transfer.recipient, transfer.amount
        )
        if any(not isinstance(value, str) or not value for value in
               (transaction_id, sender, recipient)):
            raise RejectedTransaction("Transaction and account IDs are required")
        if sender == recipient or type(amount) is not int or not 0 < amount <= MAX_AMOUNT:
            raise RejectedTransaction("Transfer requires distinct accounts and a positive integer amount")
        evidence = None
        if self._authorization is not None:
            try:
                evidence = verify_approvals(self._authorization.ledger_id, self._authorization.active,
                                            transfer, approvals)
            except ApprovalError as error:
                raise RejectedTransaction(str(error)) from error
        elif approvals:
            raise RejectedTransaction("Approvals require a protected ledger")

        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            head = self._verify(db)
            previous = db.execute("SELECT sender, recipient, amount FROM transfers WHERE id = ?",
                                  (transaction_id,)).fetchone()
            if previous is not None:
                if previous != (sender, recipient, amount):
                    raise RejectedTransaction("Transaction ID already belongs to a different transfer")
                return Outcome.DUPLICATE

            debit = db.execute("UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?",
                               (amount, sender, amount))
            if debit.rowcount != 1:
                raise RejectedTransaction("Sender is unknown or has insufficient funds")
            credit = db.execute("UPDATE accounts SET balance = balance + ? WHERE id = ? AND balance <= ?",
                                (amount, recipient, MAX_AMOUNT - amount))
            if credit.rowcount != 1:
                raise RejectedTransaction("Recipient is unknown or would exceed the balance limit")
            db.execute("INSERT INTO transfers VALUES (?, ?, ?, ?)",
                       (transaction_id, sender, recipient, amount))
            sequence = head.sequence + 1
            digest = record_digest(sequence, transaction_id, sender, recipient, amount, head.digest, evidence)
            db.execute("INSERT INTO audit_records VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (sequence, transaction_id, sender, recipient, amount, head.digest, digest))
            if evidence is not None:
                db.execute("INSERT INTO approval_evidence VALUES (?, ?)", (sequence, evidence))
            verified = self._verify(db)
            if (verified.sequence, verified.digest) != (sequence, digest):
                raise AuditVerificationError("Audit append did not produce the expected head")
            self._assert_active_policy()
        return Outcome.POSTED

    def replay(self, transaction_id: str) -> Outcome:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            self._verify(db)
            row = db.execute("SELECT 1 FROM transfers WHERE id = ?",
                             (transaction_id,)).fetchone()
        if row is None:
            raise RejectedTransaction("Unknown transaction ID")
        return Outcome.DUPLICATE
