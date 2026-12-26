"""Synthetic service topology and migration-aware transaction ingress."""

from .ledger import Ledger, Outcome, RejectedTransaction, Transfer
from .migration import Migration, Mode


DEPENDENCIES = {
    "gateway": ("payments", "identity"),
    "identity": ("key_registry",),
    "payments": ("ledger", "key_registry"),
    "ledger": (),
    "key_registry": (),
}
OPENING_BALANCES = {"synthetic-alice": 1_000, "synthetic-bob": 250}


def submit_payment(migration: Migration, ledger: Ledger, client: Mode,
                   transfer: Transfer) -> Outcome:
    if not migration.accepts("gateway", client):
        raise RejectedTransaction(f"Gateway cannot accept a {client} client")
    return ledger.submit(transfer)
