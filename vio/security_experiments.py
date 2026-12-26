"""Fixed defensive checks against isolated V3 synthetic ledgers."""

import argparse
import json
import os
import platform
import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend

from .audit import AuditVerificationError
from .banking import RESERVE, BankingNetwork, Payment, Phase, Reconciliation, SettlementError
from .banking_demo import demo_bank
from .ledger import Ledger, Outcome, RejectedTransaction, Transfer
from .migration import Mode
from .signatures import Algorithm, SignatureKeys, SignatureMode


def runtime_metadata() -> dict:
    processor = platform.processor()
    if os.name == "nt":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                processor = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        except OSError:
            pass
    return {"platform": platform.platform(), "architecture": platform.machine(), "processor": processor,
            "logical_cpus": os.cpu_count(), "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "cryptography": cryptography.__version__, "crypto_backend": backend.openssl_version_text()}


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def financial(report: Reconciliation) -> dict:
    return {**asdict(report), "total_funds": report.total_funds}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


class Sandbox:
    def __init__(self, directory: Path):
        directory.mkdir()
        self.directory = directory
        self.path = directory / "settlements.sqlite3"
        pairs = [demo_bank(directory, mode.value, mode, {"alice": 100, "bob": 50, RESERVE: 100})
                 for mode in SignatureMode]
        self.banks = {bank.name: bank for bank, _ in pairs}
        self.signers = {bank.name: keys for bank, keys in pairs}
        self.network = BankingNetwork(self.path, tuple(self.banks.values()))

    def reopen(self, **banks) -> BankingNetwork:
        return BankingNetwork(self.path, tuple((self.banks | banks).values()))

    def approve(self, name: str, transfer: Transfer):
        return self.signers[name].approve(self.banks[name], transfer)

    def ledger(self, name: str) -> Ledger:
        bank = self.banks[name]
        return Ledger(bank.path, authorization=bank.authorization, checkpoint=bank.checkpoint)

    def prepare(self, source: str = "hybrid", destination: str = "post-quantum") -> Payment:
        payment = Payment("settlement", source, "alice", destination, "bob", 20)
        debit, credit = self.network.legs(payment)
        phase = self.network.prepare(payment, source_approvals=self.approve(source, debit),
                                     destination_approvals=self.approve(destination, credit))
        require(phase == Phase.PREPARED, "Settlement was not prepared")
        return payment


def rejected(action: Callable, error: type[Exception], message: str) -> dict:
    try:
        action()
    except error as caught:
        require(message.lower() in str(caught).lower(), f"Unexpected rejection: {caught}")
        return {"result": "rejected", "error_type": type(caught).__name__, "message": str(caught)}
    raise RuntimeError("Expected rejection, but the operation returned")


def reject_post(sandbox: Sandbox, transfer: Transfer, approvals, message: str) -> dict:
    before = sandbox.network.reconcile()
    observation = rejected(lambda: sandbox.network.submit_intrabank("hybrid", Mode.HYBRID, transfer,
                                                                    approvals=approvals),
                           RejectedTransaction, message)
    require(sandbox.network.reconcile() == before and sandbox.ledger("hybrid").verify_audit().sequence == 0,
            "Rejected payment altered the journal or balances")
    return observation


def single_approver(sandbox: Sandbox) -> dict:
    transfer = Transfer("single", "alice", "bob", 10)
    return reject_post(sandbox, transfer, sandbox.approve("hybrid", transfer)[:1], "Two independent")


def invalid_signature(sandbox: Sandbox) -> dict:
    transfer = Transfer("invalid", "alice", "bob", 10)
    first, second = sandbox.approve("hybrid", transfer)
    classical, pq = first.signature
    invalid = replace(pq, value=bytes([pq.value[0] ^ 1]) + pq.value[1:])
    return reject_post(sandbox, transfer, (replace(first, signature=(classical, invalid)), second), "Invalid approval")


def modified_transaction(sandbox: Sandbox) -> dict:
    transfer = Transfer("modified", "alice", "bob", 10)
    return reject_post(sandbox, replace(transfer, amount=11), sandbox.approve("hybrid", transfer), "Invalid approval")


def duplicate_and_replay(sandbox: Sandbox) -> dict:
    transfer = Transfer("duplicate", "alice", "bob", 10)
    approvals = sandbox.approve("hybrid", transfer)
    first = sandbox.network.submit_intrabank("hybrid", Mode.HYBRID, transfer, approvals=approvals)
    before_retry = sandbox.network.reconcile()
    retry = sandbox.network.submit_intrabank("hybrid", Mode.HYBRID, transfer, approvals=approvals)
    replay = sandbox.ledger("hybrid").replay(transfer.transaction_id)
    require(first == Outcome.POSTED and retry == replay == Outcome.DUPLICATE, "Unexpected retry or replay result")
    require(sandbox.network.reconcile() == before_retry and sandbox.ledger("hybrid").verify_audit().sequence == 1,
            "Retry or replay altered the journal or balances")
    return {"first": first, "retry": retry, "replay": replay, "posted_count": 1}


def copy_database(source: Path, destination: Path) -> None:
    with closing(sqlite3.connect(source)) as src, closing(sqlite3.connect(destination)) as dst:
        src.backup(dst)


def ledger_tampering(sandbox: Sandbox) -> dict:
    bank = sandbox.banks["hybrid"]
    backup = sandbox.directory / "untampered.sqlite3"
    copy_database(bank.path, backup)
    try:
        with closing(sqlite3.connect(bank.path)) as db, db:
            db.execute("UPDATE accounts SET balance = balance + 1 WHERE id = ?", ("alice",))
        observation = rejected(sandbox.network.reconcile, AuditVerificationError, "balances differ")
        return {**observation, "while_tampered": "reconciliation blocked", "fixture_restored_from_backup": True}
    finally:
        copy_database(backup, bank.path)


def checkpoint_rollback(sandbox: Sandbox, *, trusted_checkpoint_rolled_back: bool = False) -> dict:
    bank = sandbox.banks["classical"]
    older = sandbox.directory / "older.sqlite3"
    latest = sandbox.directory / "latest.sqlite3"
    copy_database(bank.path, older)
    transfer = Transfer("checkpoint", "alice", "bob", 10)
    sandbox.network.submit_intrabank(bank.name, bank.mode, transfer, approvals=sandbox.approve(bank.name, transfer))
    anchored = replace(bank, checkpoint=sandbox.signers[bank.name].checkpoint_for(
        bank.authorization, sandbox.ledger(bank.name).verify_audit(),
    ))
    copy_database(bank.path, latest)
    try:
        copy_database(older, bank.path)
        if trusted_checkpoint_rolled_back:
            report = sandbox.reopen().reconcile()
            require(report.balances[bank.name]["alice"] == 100, "Older trusted snapshot did not reopen")
            return {"result": "older trusted snapshot accepted", "rolled_back_snapshot": financial(report),
                    "fixture_restored_from_backup": True}
        observation = rejected(lambda: sandbox.reopen(classical=anchored), AuditVerificationError,
                               "ends before the trusted checkpoint")
        return {**observation, "while_rolled_back": "reconciliation blocked", "fixture_restored_from_backup": True}
    finally:
        copy_database(latest, bank.path)


def downgrade(sandbox: Sandbox) -> dict:
    auth = sandbox.banks["hybrid"].authorization
    weaker_keys = {name: SignatureKeys(SignatureMode.CLASSICAL, {Algorithm.ED25519: keys.keys[Algorithm.ED25519]})
                   for name, keys in auth.active.approvers.items()}
    weaker = replace(auth.active, version=2, approvers=weaker_keys)
    return rejected(lambda: replace(auth, policies=(*auth.policies, weaker)), ValueError, "downgrade")


def incomplete_hybrid(sandbox: Sandbox) -> dict:
    transfer = Transfer("hybrid", "alice", "bob", 10)
    first, second = sandbox.approve("hybrid", transfer)
    return reject_post(sandbox, transfer, (replace(first, signature=first.signature[:1]), second), "Invalid approval")


def stale_policy(sandbox: Sandbox) -> dict:
    original = sandbox.banks["hybrid"]
    version = [1]
    old = replace(original, authorization=replace(original.authorization, active_version=lambda: version[0]))
    writer = sandbox.reopen(hybrid=old)
    transfer = Transfer("stale", "alice", "bob", 10)
    approvals = sandbox.approve("hybrid", transfer)
    head = sandbox.ledger("hybrid").verify_audit()
    version[0] = 2
    observation = rejected(lambda: writer.submit_intrabank("hybrid", Mode.HYBRID, transfer, approvals=approvals),
                           AuditVerificationError, "not the trusted active version")
    auth = replace(old.authorization, policies=(*old.authorization.policies, replace(old.authorization.active, version=2)))
    successor = replace(old, authorization=auth, checkpoint=sandbox.signers["hybrid"].checkpoint_for(auth, head))
    sandbox.network = sandbox.reopen(hybrid=successor)
    sandbox.banks["hybrid"] = successor
    require(sandbox.ledger("hybrid").verify_audit() == head, "Stale writer altered the journal")
    return {**observation, "active_version": 2, "stale_version": 1}


def interrupted_settlement(sandbox: Sandbox) -> dict:
    payment = sandbox.prepare()
    phase = sandbox.network.advance(payment.settlement_id)
    interrupted = sandbox.network.reconcile()
    require(phase == Phase.IN_TRANSIT and interrupted.funds_in_transit == payment.amount,
            "Interrupted settlement was not accounted for in transit")
    sandbox.network = sandbox.reopen()
    recovered = sandbox.network.recover(payment.settlement_id)
    report = sandbox.network.reconcile()
    retry = sandbox.network.recover(payment.settlement_id)
    require(recovered == retry == Phase.SETTLED and sandbox.network.reconcile() == report
            and report.funds_in_transit == 0 and interrupted.total_funds == report.total_funds,
            "Recovery did not settle exactly once and conserve funds")
    return {"interrupted": phase, "recovered": recovered, "retry": retry, "in_transit": financial(interrupted)}


def incompatible_route(sandbox: Sandbox) -> dict:
    payment = Payment("route", "classical", "alice", "post-quantum", "bob", 10)
    incompatible = rejected(lambda: sandbox.network.prepare(payment, source_approvals=(), destination_approvals=()),
                            SettlementError, "Incompatible bank signature policies")
    gateway = sandbox.banks["hybrid"].migration
    routed = replace(payment, destination="hybrid")
    debit, credit = sandbox.network.legs(routed)
    source = sandbox.approve(routed.source, debit)
    destination = sandbox.approve(routed.destination, credit)
    for step in gateway.plan(dict.fromkeys(gateway.modes, Mode.POST_QUANTUM)):
        gateway.apply(step)
    simulated = rejected(lambda: sandbox.network.prepare(routed, source_approvals=source,
                                                       destination_approvals=destination),
                         SettlementError, "Simulated gateways reject this route")
    require(not sandbox.network.reconcile().phases, "Rejected routes created a settlement intent")
    return {"incompatible_real_policies": incompatible, "simulated_gateway_after_migration": simulated}


@dataclass(frozen=True)
class Case:
    name: str
    classification: str
    expected: str
    operation: Callable[[Sandbox], dict]


CASES = (
    Case("single_compromised_approver", "prevention", "One authority cannot meet the threshold.", single_approver),
    Case("invalid_signature", "prevention", "A corrupted signature blocks the posting.", invalid_signature),
    Case("transaction_modification", "prevention", "Signatures for the original amount cannot authorize a new amount.",
         modified_transaction),
    Case("duplicate_and_replay", "prevention", "A retry and a journal replay do not post again.", duplicate_and_replay),
    Case("ledger_tampering", "detection", "Reconciliation rejects a modified balance.", ledger_tampering),
    Case("ledger_rollback_with_retained_checkpoint", "detection", "An older database fails the latest retained checkpoint.",
         checkpoint_rollback),
    Case("ledger_and_trusted_checkpoint_rollback", "unsupported", "An older database with its older trusted anchor can verify.",
         lambda sandbox: checkpoint_rollback(sandbox, trusted_checkpoint_rolled_back=True)),
    Case("policy_downgrade", "prevention", "Hybrid cannot transition to a classical signature policy.", downgrade),
    Case("incomplete_hybrid_signatures", "prevention", "An authority missing its PQ signature does not count.", incomplete_hybrid),
    Case("stale_policy", "prevention", "A stale writer stops after the trusted version advances.", stale_policy),
    Case("interrupted_settlement", "recovery", "Recovery posts only the missing leg and accounts for funds in transit.",
         interrupted_settlement),
    Case("incompatible_migration_route", "prevention", "An incompatible classical-to-PQC route cannot prepare.", incompatible_route),
)


def run_experiments(root: Path) -> dict:
    results = []
    for case in CASES:
        result = {"case": case.name, "classification": case.classification, "expected": case.expected}
        sandbox = None
        try:
            sandbox = Sandbox(root / case.name)
            opening = sandbox.network.reconcile()
            result["opening"] = financial(opening)
            result["actual"] = case.operation(sandbox)
            closing_report = sandbox.network.reconcile()
            result["closing"] = financial(closing_report)
            require(closing_report.total_funds == opening.total_funds and closing_report.funds_in_transit == 0,
                    "Financial reconciliation did not conserve funds")
            result["status"] = "passed" if case.classification != "unsupported" else "unsupported_observed"
        except Exception as error:
            result["status"] = "failed"
            result["error"] = {"type": type(error).__name__, "message": str(error)}
            if sandbox is not None:
                try:
                    result["closing"] = financial(sandbox.network.reconcile())
                except Exception as blocked:
                    result["closing"] = {"status": "unavailable", "error": str(blocked)}
        results.append(result)
    return {"schema_version": 1, "report_type": "security_experiments", "runtime": runtime_metadata(), "cases": results}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Path for the JSON outcome report")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="vio-v32-experiments-") as directory:
        report = run_experiments(Path(directory))
    write_report(args.output, report)
    for case in report["cases"]:
        print(f"{case['case']}: {case['status']} ({case['classification']})")
    if any(case["status"] == "failed" for case in report["cases"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
