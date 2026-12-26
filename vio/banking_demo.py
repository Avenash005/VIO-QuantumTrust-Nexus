"""Run the VIO V3.1 synthetic banking network demonstration."""

from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit import CheckpointPolicy, TrustedCheckpoint, sign_checkpoint
from .authorization import Approval, ApprovalPolicy, Authorization, sign_approval
from .banking import RESERVE, Bank, BankingNetwork, Payment
from .ledger import Ledger, RejectedTransaction, Transfer
from .migration import Migration, Mode
from .signatures import PROVIDERS, SUITES, SignatureKeys, SignatureMode
from .simulator import DEPENDENCIES


@dataclass(frozen=True)
class BankSigners:
    """Ephemeral demo keys owned outside the coordinator."""

    approvals: dict
    checkpoint: dict

    def approve(self, bank: Bank, transfer: Transfer) -> tuple[Approval, ...]:
        auth = bank.authorization
        return tuple(sign_approval(auth.ledger_id, auth.active.version, transfer, name, self.approvals[name])
                     for name in ("operations", "risk"))

    def checkpoint_for(self, auth: Authorization, head) -> TrustedCheckpoint:
        version = auth.active.version
        policy = CheckpointPolicy(version, _public(auth.active.mode, self.checkpoint))
        content = sign_checkpoint(head, auth.ledger_id, self.checkpoint, policy_version=version)
        return TrustedCheckpoint(content, auth.ledger_id, policy)


def _public(mode: SignatureMode, private: dict) -> SignatureKeys:
    return SignatureKeys(mode, {algorithm: key.public_key() for algorithm, key in private.items()})


def demo_bank(directory: Path, name: str, mode: SignatureMode,
              opening_balances: dict[str, int]) -> tuple[Bank, BankSigners]:
    key_sets = [{algorithm: PROVIDERS[algorithm].generate() for algorithm in SUITES[mode]} for _ in range(4)]
    signers = BankSigners(dict(zip(("operations", "risk", "treasury"), key_sets[:3])), key_sets[3])
    approvers = {name: _public(mode, keys) for name, keys in signers.approvals.items()}
    auth = Authorization(f"synthetic-bank-{name}", opening_balances, (ApprovalPolicy(1, approvers),), lambda: 1)
    path = directory / f"{name}.sqlite3"
    head = Ledger(path, authorization=auth).verify_audit()
    checkpoint = signers.checkpoint_for(auth, head)
    migration = Migration(DEPENDENCIES, dict.fromkeys(DEPENDENCIES, Mode(mode.value)))
    return Bank(name, path, auth, checkpoint, migration), signers


def demo(directory: Path) -> None:
    cedar, cedar_keys = demo_bank(directory, "cedar", SignatureMode.CLASSICAL,
                                 {"alice": 500, "ben": 200, RESERVE: 300})
    maple, maple_keys = demo_bank(directory, "maple", SignatureMode.HYBRID, {"maya": 400, RESERVE: 300})
    pine, pine_keys = demo_bank(directory, "pine", SignatureMode.POST_QUANTUM, {"priya": 400, RESERVE: 300})
    banks = (cedar, maple, pine)
    path = directory / "settlements.sqlite3"
    network = BankingNetwork(path, banks)
    print("VIO V3.1 | Three synthetic banks with real signature policies and simulated service migration.")
    print(f"Opening reconciled funds: {network.reconcile().total_funds}")
    local = Transfer("cedar-local-1", "alice", "ben", 20)
    try:
        network.submit_intrabank("cedar", Mode.CLASSICAL, local, approvals=())
    except RejectedTransaction as error:
        print(f"Unauthorized payment rejected: {error}")
    outcome = network.submit_intrabank("cedar", Mode.CLASSICAL, local, approvals=cedar_keys.approve(cedar, local))
    print(f"Intrabank payment: {outcome}")

    target = dict.fromkeys(DEPENDENCIES, Mode.HYBRID)
    for step in cedar.migration.plan(target):
        cedar.migration.apply(step)
    print(f"Cedar simulated gateway: {cedar.migration.modes['gateway']}; real signature policy: {cedar.mode}")

    first = Payment("interbank-1", "cedar", "alice", "maple", "maya", 50)
    debit, credit = network.legs(first)
    network.prepare(first, source_approvals=cedar_keys.approve(cedar, debit),
                    destination_approvals=maple_keys.approve(maple, credit))
    print(f"Cedar to Maple: {network.recover(first.settlement_id)}")

    second = Payment("interbank-2", "maple", "maya", "pine", "priya", 75)
    debit, credit = network.legs(second)
    network.prepare(second, source_approvals=maple_keys.approve(maple, debit),
                    destination_approvals=pine_keys.approve(pine, credit))
    phase = network.advance(second.settlement_id)
    print(f"Interrupted Maple to Pine: {phase}, {network.reconcile().funds_in_transit} units in transit")
    reopened = BankingNetwork(path, banks)
    print(f"Recovered Maple to Pine: {reopened.recover(second.settlement_id)}")
    print(f"Retry: {reopened.recover(second.settlement_id)}")
    report = reopened.reconcile()
    for bank, signer in zip(banks, (cedar_keys, maple_keys, pine_keys), strict=True):
        ledger = Ledger(bank.path, authorization=bank.authorization, checkpoint=bank.checkpoint)
        checkpoint = signer.checkpoint_for(bank.authorization, ledger.verify_audit())
        print(f"{bank.name} independently checkpointed at sequence {checkpoint.verify().sequence}")
    print(f"Closing reconciled funds: {report.total_funds}; units in transit: {report.funds_in_transit}")


def main() -> None:
    with TemporaryDirectory(prefix="vio-v3-banking-") as directory:
        demo(Path(directory))


if __name__ == "__main__":
    main()
