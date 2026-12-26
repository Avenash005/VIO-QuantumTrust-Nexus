# VIO — QuantumTrust Nexus

VIO is a local banking migration simulator. It checks whether five synthetic services can change capability modes without breaking a declared dependency, then exercises payments against a SQLite ledger. **Classical, hybrid and post-quantum are simulation labels and provide no PQC protection.** VIO v2 adds a tamper-evident audit trail and an optional protected ledger mode with independent approvals and balance verification.

## Run locally

Use Python 3.11 or newer with SQLite 3.37 or newer. From the repository root, create and activate a virtual environment, then install the development requirements.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m vio
python -m pytest -q
```

On macOS or Linux, activate with `source .venv/bin/activate`. For the demo alone, install `requirements.txt`.

The demo rejects a direct gateway migration because it would break a dependency. It then rejects a post-quantum-labeled client at the classical gateway. A revised plan introduces hybrid capability and detects an injected deployment failure. It replans from the last active modes, finishes the migration, and posts a 125-unit synthetic transfer. Replaying the transfer leaves the closing balances at 875 and 375 units. Each demo run uses a fresh temporary database.

## Migration and transaction rules

- The default dependency graph has `gateway`, `identity`, `payments`, `key_registry` and `ledger`. Change `DEPENDENCIES` in `vio/simulator.py` or pass a custom mapping to `Migration`. Each mapping entry lists the dependencies called by the service. Declare leaf services with empty tuples.
- Two services can communicate when their simulated capabilities overlap. Classical and post-quantum each offer their own capability. Hybrid offers both. The scheduler checks every dependency after each single-service upgrade through classical, hybrid and post-quantum, and rejects incompatible or unreachable targets.
- A simulated deployment failure leaves the affected service in its prior active mode. A fresh plan uses the active modes, including steps that already succeeded. Migration steps and payment admission are driven sequentially in the simulator.
- The ledger debits, credits and records the transfer and its audit entry in a single SQLite transaction. Identical submissions and journal replays return a duplicate result without a second posting or audit entry. Reusing a transaction ID with a different payload is rejected.

## Audit verification and checkpoints

Each successful posting appends one audit record. Its SHA-256 digest covers a versioned, compact ASCII JSON array containing the sequence number, transaction ID, sender, recipient, integer amount and previous digest. Strings use JSON escaping and retain their exact code points. Verification checks the order, hash links, unique transaction IDs and correspondence with the transfer journal. `Ledger.verify_audit()` returns the verified sequence and digest. A verification error raises `AuditVerificationError` and the ledger leaves the stored history intact.

**Tamper evidence** lets a verifier detect differences from trusted history. **Tamper prevention** limits who can change the database. SQLite file permissions and operational access controls provide that separate protection. Someone who controls the whole database can rewrite the journal and recompute every internal digest. Keep a signed checkpoint outside that person's modification domain to detect changes to the checkpointed prefix.

In the trusted signing environment, verify the ledger before issuing a checkpoint. If a prior trusted checkpoint exists, open the ledger with it before signing a new head. Use a distinct, stable ID for each ledger. The example assumes the signing environment already holds an Ed25519 private key.

```python
from vio.audit import sign_checkpoint

signed_bytes = sign_checkpoint(verified_ledger.verify_audit(), ledger_id, signing_key)
```

Retain the latest signed bytes under independent control, where a database writer cannot replace, delete or roll them back. Keep the signing key outside the database writer's reach. The verifier must obtain the expected ledger ID and Ed25519 public key independently of the database and checkpoint file.

```python
from vio.audit import TrustedCheckpoint
from vio.ledger import Ledger

checkpoint = TrustedCheckpoint(retained_bytes, expected_ledger_id, trusted_public_key)
ledger = Ledger(database_path, checkpoint=checkpoint)
head = ledger.verify_audit()
```

An anchored ledger checks the signed prefix on open, read and posting. Later entries receive consistency checks until a new checkpoint covers them. Compare `head` with `checkpoint.verify()` when the entire current history must match the retained checkpoint. A Phase 1 checkpoint covers posted transfers and their order. Protected mode also attests balances.

New databases and v1 databases with no posted transfers can start an audit chain. A v1 database with posted transfers is rejected and left intact because it has no original audit trail. Preserve it as legacy data and use a fresh database for Phase 1.

## Protected ledger mode

Create a fresh database with a trusted `Authorization` configuration. Supply the stable ledger ID, authoritative opening balances and the ordered policy history from outside SQLite. The latest policy is active. It names three distinct Ed25519 public keys held by independent approvers. The operator must verify that the three private keys are under separate control.

```python
from vio.authorization import ApprovalPolicy, Authorization
from vio.ledger import Ledger, Transfer

policy = ApprovalPolicy(version=1, approvers=trusted_approver_public_keys)
authorization = Authorization("synthetic-ledger-1", {"a": 100, "b": 25}, (policy,))
ledger = Ledger(new_database_path, authorization=authorization)
transfer = Transfer("payment-001", "a", "b", 10)
```

Each approver reviews the same transfer and can use `sign_approval(authorization.ledger_id, policy.version, transfer, signer_id, approver_private_key)` in their own signing environment. Pass the returned `Approval` objects to `ledger.submit(transfer, approvals=(first_approval, second_approval))`, or to `submit_payment` with the same keyword. The ledger rejects a submission if any supplied approval is invalid, repeated, unknown or revoked, or if fewer than two distinct approvers signed. Each signature binds the ledger ID, policy version, signer ID, transaction ID, sender, recipient and amount. Evidence commits atomically with the transfer. `replay()` only looks up already posted transactions and cannot post a new one.

Protected mode verifies current balances by applying every approved transfer in order to the trusted opening balances. A protected checkpoint signs the chain head and the derived balance digest. A sequence-zero checkpoint can attest the opening balances before the first transfer. Use the same signing and independent retention procedure described above, and pass both `authorization` and `checkpoint` when reopening. Legacy checkpoints cannot anchor protected ledgers.

Before changing approvers or revoking a key, retain a fresh protected checkpoint that covers every posting under the old version. Install a new, higher policy version and keep the prior policies for historical verification. Retire writers using old configuration before activating the new version. The ledger rejects superseded-policy records beyond the retained checkpoint and requires the active policy for new submissions.

Keep the policy history, opening balances, checkpoint and verification keys under trusted external control, and keep private keys in their separate signing environments. Trusted application configuration must always supply authorization for a protected ledger. The SQLite mode marker is a guard against accidental legacy opens. Protected mode requires a fresh or previously protected database and leaves legacy databases intact. Approval signatures authorize the transfer payload. They do not establish posting order or completeness for an uncheckpointed suffix.
