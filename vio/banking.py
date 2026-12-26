"""Prefunded settlement across independently authorized synthetic bank ledgers."""

import hashlib
import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from dataclasses import astuple, dataclass
from enum import StrEnum
from itertools import combinations
from pathlib import Path

from .audit import CheckpointPolicy, TrustedCheckpoint
from .authorization import Approval, ApprovalError, Authorization, verify_approvals
from .ledger import MAX_AMOUNT, Ledger, Outcome, RejectedTransaction, Transfer
from .migration import Migration, Mode, compatible
from .signatures import SignatureKeys, SignatureMode, encode, read_signatures
from .simulator import submit_payment


RESERVE = "@vio-settlement-reserve"
LEG_PREFIX = "vio:settlement:v1:"


class SettlementError(ValueError):
    pass


class Phase(StrEnum):
    PREPARED = "prepared"
    IN_TRANSIT = "in_transit"
    SETTLED = "settled"


PHASES = tuple(Phase)


@dataclass(frozen=True)
class Bank:
    name: str
    path: Path
    authorization: Authorization
    checkpoint: TrustedCheckpoint
    migration: Migration

    @property
    def mode(self) -> Mode:
        return Mode(self.authorization.active.mode.value)


@dataclass(frozen=True)
class Payment:
    settlement_id: str
    source: str
    sender: str
    destination: str
    recipient: str
    amount: int


@dataclass(frozen=True)
class Reconciliation:
    phases: dict[str, Phase]
    balances: dict[str, dict[str, int]]
    customer_funds: int
    available_reserves: int
    funds_in_transit: int

    @property
    def total_funds(self) -> int:
        return self.customer_funds + self.available_reserves + self.funds_in_transit


class BankingNetwork:
    def __init__(self, path: Path, banks: Sequence[Bank]):
        self._path = path.resolve()
        self._banks = {bank.name: bank for bank in banks}
        if (len(banks) != 3 or len(self._banks) != 3
                or {bank.authorization.active.mode for bank in banks} != set(SignatureMode)):
            raise ValueError("Configure one classical, one hybrid and one post-quantum bank")
        if len({bank.authorization.ledger_id for bank in banks}) != 3:
            raise ValueError("Banks require distinct ledger identities")
        paths = [self._path, *(bank.path.resolve() for bank in banks)]
        if any(left == right or (left.exists() and right.exists() and left.samefile(right))
               for left, right in combinations(paths, 2)):
            raise ValueError("Banks and the settlement coordinator require separate database files")
        key_ids = set()
        for bank in banks:
            checkpoint_policy = bank.checkpoint.public_key
            if (not bank.name or not bank.authorization.active.bundled
                    or not isinstance(checkpoint_policy, CheckpointPolicy)
                    or "gateway" not in bank.migration.modes or RESERVE not in bank.authorization.opening_balances):
                raise ValueError("Each bank requires a gateway, reserve, protected policy and trusted checkpoint")
            approver_ids = set()
            for policy in bank.authorization.policies:
                for keys in policy.approvers.values():
                    if isinstance(keys, SignatureKeys):
                        approver_ids.update(key_id for _, key_id in keys.bindings())
                    else:
                        approver_ids.add(hashlib.sha256(keys.public_bytes_raw()).hexdigest())
            checkpoint_ids = {key_id for _, key_id in checkpoint_policy.keys.bindings()}
            if approver_ids & checkpoint_ids or key_ids & (approver_ids | checkpoint_ids):
                raise ValueError("Banks and checkpoint authorities must use independent signing keys")
            key_ids.update(approver_ids | checkpoint_ids)
        self._ledgers = {bank.name: Ledger(bank.path.resolve(), authorization=bank.authorization,
                                           checkpoint=bank.checkpoint) for bank in banks}
        self._opening_total = sum(sum(bank.authorization.opening_balances.values()) for bank in banks)
        with self._transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS settlements (
                id TEXT PRIMARY KEY NOT NULL,
                source TEXT NOT NULL, sender TEXT NOT NULL,
                destination TEXT NOT NULL, recipient TEXT NOT NULL,
                amount INTEGER NOT NULL CHECK (amount > 0),
                debit_evidence BLOB NOT NULL, credit_evidence BLOB NOT NULL,
                phase TEXT NOT NULL CHECK (phase IN ('prepared', 'in_transit', 'settled'))
            ) STRICT""")
            self._reconcile(db)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            schema = db.execute("SELECT type, rootpage FROM sqlite_schema WHERE tbl_name = 'settlements' COLLATE NOCASE")
            for kind, page in schema:
                if kind not in ("table", "index") or not page:
                    raise SettlementError("Settlement tracking requires an ordinary table without triggers")
            yield db

    def _bank(self, name: str) -> Bank:
        if name not in self._banks:
            raise SettlementError("Unknown bank")
        return self._banks[name]

    def _customer(self, bank: str, customer: str) -> None:
        if customer == RESERVE or customer not in self._bank(bank).authorization.opening_balances:
            raise SettlementError("Unknown customer or reserved settlement account")

    def _legs(self, payment: Payment) -> tuple[Transfer, Transfer]:
        if (any(not isinstance(field, str) or not field for field in astuple(payment)[:-1])
                or payment.source == payment.destination or type(payment.amount) is not int
                or not 0 < payment.amount <= MAX_AMOUNT):
            raise SettlementError("Interbank payment requires a settlement ID, distinct banks and a positive amount")
        source, destination = self._bank(payment.source), self._bank(payment.destination)
        self._customer(source.name, payment.sender)
        self._customer(destination.name, payment.recipient)
        digest = hashlib.sha256(encode([LEG_PREFIX, *astuple(payment), source.authorization.ledger_id,
                                        destination.authorization.ledger_id])).hexdigest()
        return (Transfer(f"{LEG_PREFIX}{digest}:debit", payment.sender, RESERVE, payment.amount),
                Transfer(f"{LEG_PREFIX}{digest}:credit", RESERVE, payment.recipient, payment.amount))

    def _require_route(self, payment: Payment, *, admission: bool) -> None:
        source, destination = self._bank(payment.source), self._bank(payment.destination)
        if not compatible(source.mode, destination.mode):
            raise SettlementError("Incompatible bank signature policies")
        if admission and (not source.migration.accepts("gateway", destination.mode)
                          or not destination.migration.accepts("gateway", source.mode)):
            raise SettlementError("Simulated gateways reject this route")

    def legs(self, payment: Payment) -> tuple[Transfer, Transfer]:
        """Return the two exact payloads to send to the independent bank approvers."""
        legs = self._legs(payment)
        self._require_route(payment, admission=True)
        return legs

    def _reconcile(self, db: sqlite3.Connection) -> Reconciliation:
        snapshots = {name: ledger.verified_snapshot() for name, ledger in self._ledgers.items()}
        balances = {name: snapshot[0] for name, snapshot in snapshots.items()}
        expected_legs = {name: set() for name in snapshots}
        held = dict.fromkeys(snapshots, 0)
        phases = {}
        for *fields, stored in db.execute("SELECT id, source, sender, destination, recipient, amount, phase FROM settlements"):
            payment = Payment(*fields)
            debit, credit = self._legs(payment)
            posted = []
            for bank, leg in ((payment.source, debit), (payment.destination, credit)):
                expected_legs[bank].add(leg.transaction_id)
                actual = snapshots[bank][1].get(leg.transaction_id)
                if actual is not None and actual != leg:
                    raise SettlementError("Verified ledger posting differs from its settlement intent")
                posted.append(actual is not None)
            if posted[1] and not posted[0]:
                raise SettlementError("Settlement credit exists without a verified debit")
            phase = PHASES[sum(posted)]
            if PHASES.index(Phase(stored)) > PHASES.index(phase):
                raise SettlementError("Settlement history moved backwards")
            if phase == Phase.IN_TRANSIT:
                held[payment.source] += payment.amount
            phases[payment.settlement_id] = phase
        for name, (_, journal) in snapshots.items():
            for tx_id, transfer in journal.items():
                if ((tx_id.startswith(LEG_PREFIX) or RESERVE in (transfer.sender, transfer.recipient))
                        and tx_id not in expected_legs[name]):
                    raise SettlementError("Untracked settlement posting")
            if held[name] > balances[name][RESERVE]:
                raise SettlementError("Source reserve no longer covers funds in transit")
        if sum(phase != Phase.SETTLED for phase in phases.values()) > 1:
            raise SettlementError("More than one unsettled intent requires reconciliation")
        report = Reconciliation(
            phases, balances,
            sum(balance for accounts in balances.values() for account, balance in accounts.items() if account != RESERVE),
            sum(balances[name][RESERVE] - held[name] for name in held), sum(held.values()),
        )
        if report.total_funds != self._opening_total:
            raise SettlementError("Reconciliation does not conserve opening funds")
        db.executemany("UPDATE settlements SET phase = ? WHERE id = ? AND phase <> ?",
                       [(phase, payment_id, phase) for payment_id, phase in phases.items()])
        return report

    def reconcile(self) -> Reconciliation:
        with self._transaction() as db:
            return self._reconcile(db)

    def _approval_evidence(self, name: str, transfer: Transfer, approvals: Sequence[Approval]) -> bytes:
        auth = self._bank(name).authorization
        try:
            auth.assert_active()
            return verify_approvals(auth.ledger_id, auth.active, transfer, approvals)
        except ApprovalError as error:
            raise RejectedTransaction(str(error)) from error

    def _restore_approvals(self, name: str, transfer: Transfer, evidence: bytes) -> tuple[Approval, ...]:
        try:
            _, rows = json.loads(evidence)
            approvals = tuple(Approval(signer, read_signatures(signatures)) for signer, signatures in rows)
        except (TypeError, ValueError) as error:
            raise SettlementError("Malformed saved settlement approvals") from error
        if self._approval_evidence(name, transfer, approvals) != evidence:
            raise SettlementError("Saved settlement approvals do not match the active policy or payload")
        return approvals

    @staticmethod
    def _require_capacity(accounts: dict[str, int], leg: Transfer) -> None:
        if accounts[leg.sender] < leg.amount or accounts[leg.recipient] > MAX_AMOUNT - leg.amount:
            raise SettlementError("Insufficient settlement liquidity or receiving balance capacity")

    def submit_intrabank(self, bank: str, client: Mode, transfer: Transfer,
                         *, approvals: Sequence[Approval]) -> Outcome:
        self._customer(bank, transfer.sender)
        self._customer(bank, transfer.recipient)
        if isinstance(transfer.transaction_id, str) and transfer.transaction_id.startswith(LEG_PREFIX):
            raise SettlementError("Settlement transaction IDs are reserved")
        with self._transaction() as db:
            report = self._reconcile(db)
            if any(phase != Phase.SETTLED for phase in report.phases.values()):
                raise SettlementError("Recover the outstanding settlement before posting another payment")
            return submit_payment(self._bank(bank).migration, self._ledgers[bank], client, transfer,
                                  approvals=approvals)

    def prepare(self, payment: Payment, *, source_approvals: Sequence[Approval],
                destination_approvals: Sequence[Approval]) -> Phase:
        debit, credit = self._legs(payment)
        with self._transaction() as db:
            report = self._reconcile(db)
            if payment.settlement_id in report.phases:
                row = db.execute("SELECT id, source, sender, destination, recipient, amount FROM settlements WHERE id = ?",
                                 (payment.settlement_id,)).fetchone()
                if row != astuple(payment):
                    raise SettlementError("Settlement ID belongs to a different payment")
                return report.phases[payment.settlement_id]
            if any(phase != Phase.SETTLED for phase in report.phases.values()):
                raise SettlementError("Recover the outstanding settlement before preparing another payment")
            self._require_route(payment, admission=True)
            self._require_capacity(report.balances[payment.source], debit)
            self._require_capacity(report.balances[payment.destination], credit)
            debit_evidence = self._approval_evidence(payment.source, debit, source_approvals)
            credit_evidence = self._approval_evidence(payment.destination, credit, destination_approvals)
            db.execute("INSERT INTO settlements VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (*astuple(payment), debit_evidence, credit_evidence, Phase.PREPARED))
        return Phase.PREPARED

    def advance(self, settlement_id: str) -> Phase:
        """Verify both journals and commit at most one previously unposted leg."""
        with self._transaction() as db:
            report = self._reconcile(db)
            phase = report.phases.get(settlement_id)
            if phase is None:
                raise SettlementError("Unknown settlement")
            if phase == Phase.SETTLED:
                return phase
            *fields, debit_evidence, credit_evidence = db.execute(
                "SELECT id, source, sender, destination, recipient, amount, debit_evidence, credit_evidence "
                "FROM settlements WHERE id = ?", (settlement_id,),
            ).fetchone()
            payment = Payment(*fields)
            debit, credit = self._legs(payment)
            self._require_route(payment, admission=False)
            self._require_capacity(report.balances[payment.destination], credit)
            destination_approvals = self._restore_approvals(payment.destination, credit, credit_evidence)
            if phase == Phase.PREPARED:
                self._require_capacity(report.balances[payment.source], debit)
                source_approvals = self._restore_approvals(payment.source, debit, debit_evidence)
                self._ledgers[payment.source].submit(debit, approvals=source_approvals)
            else:
                self._ledgers[payment.destination].submit(credit, approvals=destination_approvals)
            observed = self._reconcile(db).phases[settlement_id]
            if observed != PHASES[PHASES.index(phase) + 1]:
                raise SettlementError("The expected settlement posting could not be verified")
            return observed

    def recover(self, settlement_id: str) -> Phase:
        phase = self.advance(settlement_id)
        if phase == Phase.IN_TRANSIT:
            phase = self.advance(settlement_id)
        return phase
