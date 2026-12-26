"""Atomic transfers and idempotent replay using a local SQLite file."""

import sqlite3
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


MAX_AMOUNT = 2**63 - 1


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
    def __init__(self, path: Path, opening_balances: Mapping[str, int] | None = None):
        self._path = path
        balances = opening_balances if opening_balances is not None else {}
        for account, balance in balances.items():
            if not isinstance(account, str) or not account or type(balance) is not int or not (
                0 <= balance <= MAX_AMOUNT
            ):
                raise ValueError("Invalid opening balance or account")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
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
            db.executemany("INSERT INTO accounts VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                           balances.items())

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path)
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def balances(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            return dict(db.execute("SELECT id, balance FROM accounts ORDER BY id"))

    def submit(self, transfer: Transfer) -> Outcome:
        transaction_id, sender, recipient, amount = (
            transfer.transaction_id, transfer.sender, transfer.recipient, transfer.amount
        )
        if any(not isinstance(value, str) or not value for value in
               (transaction_id, sender, recipient)):
            raise RejectedTransaction("Transaction and account IDs are required")
        if sender == recipient or type(amount) is not int or not 0 < amount <= MAX_AMOUNT:
            raise RejectedTransaction("Transfer requires distinct accounts and a positive integer amount")

        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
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
        return Outcome.POSTED

    def replay(self, transaction_id: str) -> Outcome:
        with closing(self._connect()) as db:
            row = db.execute("SELECT id, sender, recipient, amount FROM transfers WHERE id = ?",
                             (transaction_id,)).fetchone()
        if row is None:
            raise RejectedTransaction("Unknown transaction ID")
        return self.submit(Transfer(*row))
