"""Run the deterministic VIO v1 migration demonstration."""

from pathlib import Path
from tempfile import TemporaryDirectory

from .ledger import Ledger, RejectedTransaction, Transfer
from .migration import Migration, MigrationFailed, Mode, Step, UnsafeMigration
from .simulator import DEPENDENCIES, OPENING_BALANCES, submit_payment


def demo(path: Path) -> None:
    print("VIO v1 | Cryptographic capabilities are simulated labels only.")
    migration = Migration(DEPENDENCIES)
    ledger = Ledger(path, OPENING_BALANCES)
    transfer = Transfer("demo-001", "synthetic-alice", "synthetic-bob", 125)
    print(f"Opening balances: {ledger.balances()}")

    try:
        migration.apply(Step("gateway", Mode.POST_QUANTUM))
    except UnsafeMigration as error:
        print(f"Unsafe migration rejected: {error}")

    try:
        submit_payment(migration, ledger, Mode.POST_QUANTUM, transfer)
    except RejectedTransaction as error:
        print(f"Transaction rejected: {error}")

    target = dict.fromkeys(DEPENDENCIES, Mode.POST_QUANTUM)
    plan = migration.plan(target)
    print("Revised migration: move through hybrid while keeping every dependency compatible.")
    migration.apply(plan[0])
    print(f"  {plan[0].service} -> {plan[0].mode}")
    try:
        migration.apply(plan[1], deployment_succeeds=False)
    except MigrationFailed as error:
        print(f"Deployment failure detected: {error}")
        print(f"Balances after failure: {ledger.balances()}")

    remaining = migration.plan(target)
    print(f"Replanned from active modes: {len(remaining)} steps remaining.")
    for step in remaining:
        migration.apply(step)
        print(f"  {step.service} -> {step.mode}")

    outcome = submit_payment(migration, ledger, Mode.POST_QUANTUM, transfer)
    print(f"Transaction {transfer.transaction_id}: {outcome}")
    print(f"Replay {transfer.transaction_id}: {ledger.replay(transfer.transaction_id)}")
    print(f"Closing balances: {ledger.balances()}")


def main() -> None:
    with TemporaryDirectory(prefix="vio-v1-") as directory:
        demo(Path(directory) / "demo.sqlite3")


if __name__ == "__main__":
    main()
