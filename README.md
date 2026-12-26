# VIO — QuantumTrust Nexus

VIO is a local banking migration simulator. The service capability labels in `python -m vio` simulate interoperability. Separately, the protected ledger can use real Ed25519 and ML-DSA-65 for transaction approvals and checkpoints, with an independent ML-KEM-768 key establishment demo.

## VIO v3 release summary

The dashboard brings together three synthetic banks, independently approved payments, recoverable two-leg settlement, checkpoint verification, and controlled security experiments. Acceptance used an extracted Git archive and a fresh virtual environment on Windows 11 x64 with Python 3.14.0, SQLite 3.50.4, NetworkX 3.7, PyCA cryptography 51.0.1 with OpenSSL 4.1.1, and Pytest 9.2.0. All 101 tests, the four non-benchmark CLI demos, and the desktop and mobile Chromium dashboard checks passed. The dependency files specify supported version ranges. Use `python -m pip freeze` to capture the exact package versions resolved on a particular machine.

The [recorded benchmark report](reports/v3.2-security-benchmarks.json) completed 100 postings for each signature policy. The 1,000-posting workloads were partial at 323 classical, 181 hybrid and 205 post-quantum postings. The 10,000-posting workloads were skipped. The [recorded experiments](reports/v3.2-security-experiments.json) identify rollback of both a ledger and its independently retained checkpoint as an unsupported threat. Release acceptance left the historical benchmark measurements intact.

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

Each successful posting appends one audit record. Its SHA-256 digest covers a versioned, compact ASCII JSON array containing the sequence number, transaction ID, sender, recipient, integer amount and previous digest. Protected records also bind the approval evidence. Strings use JSON escaping and retain their exact Unicode scalar values. Verification checks the order, hash links, unique transaction IDs and correspondence with the transfer journal. `Ledger.verify_audit()` returns the verified sequence and digest, plus the balance digest in protected mode. A verification error raises `AuditVerificationError` and the ledger leaves the stored history intact.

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

Create a fresh database with a trusted `Authorization` configuration. Supply the stable ledger ID, authoritative opening balances and the ordered policy history from outside SQLite. The latest policy is active. This example uses an Ed25519 policy with one distinct key per authority. Keep the three authorities under separate control. The signature suites used by V3 are described below.

```python
from vio.authorization import ApprovalPolicy, Authorization
from vio.ledger import Ledger, Transfer

policy = ApprovalPolicy(version=1, approvers=trusted_approver_public_keys)
authorization = Authorization("synthetic-ledger-1", {"a": 100, "b": 25}, (policy,))
ledger = Ledger(new_database_path, authorization=authorization)
transfer = Transfer("payment-001", "a", "b", 10)
```

Each approver reviews the same transfer and can use `sign_approval(authorization.ledger_id, policy.version, transfer, signer_id, approver_private_key)` in their own signing environment. Pass the returned `Approval` objects to `ledger.submit(transfer, approvals=(first_approval, second_approval))`, or to `submit_payment` with the same keyword. The ledger rejects a submission if any supplied approval is invalid, repeated, unknown or revoked, or if fewer than two distinct approvers signed. Each signature binds the ledger ID, policy version, signer ID, transaction ID, sender, recipient and amount. Evidence commits atomically with the transfer. `replay()` only looks up already posted transactions and cannot post a new one.

Protected mode verifies current balances by applying every approved transfer in order to the trusted opening balances. A protected checkpoint signs the chain head and the derived balance digest. A sequence-zero checkpoint can attest the opening balances before the first transfer. Use the same signing and independent retention procedure described above, and pass both `authorization` and `checkpoint` when reopening. Phase 1 chain-only checkpoints cannot anchor protected ledgers.

Before changing approvers or revoking a key, retain a fresh protected checkpoint that covers every posting under the old version. Install a new, higher policy version and keep the prior policies for historical verification. Retire writers using old configuration before activating the new version. The ledger rejects superseded-policy records beyond the retained checkpoint and requires the active policy for new submissions.

Keep the policy history, opening balances, checkpoint and verification keys under trusted external control, and keep private keys in their separate signing environments. Trusted application configuration must always supply authorization for a protected ledger. The SQLite mode marker is a guard against accidental legacy opens. Protected mode requires a fresh or previously protected database and leaves legacy databases intact. Approval signatures authorize the transfer payload. They do not establish posting order or completeness for an uncheckpointed suffix.

## Real signature policies and key establishment

Phase 3 uses PyCA `cryptography` 50.0.2 or newer. Ed25519, ML-DSA-65 and ML-KEM-768 were exercised on 64-bit Windows 11 with CPython 3.14.0 and PyCA's OpenSSL 4.0.3 backend. A backend without the requested algorithm fails the operation. FIPS 203 and 204 specify the algorithms. This prototype carries no FIPS certification or production readiness claim. [PyCA release notes](https://cryptography.io/en/50.0.2/changelog/)

Use `SignatureKeys(mode, public_keys_by_algorithm)` for each authority in a new `ApprovalPolicy`. The classical suite requires Ed25519, hybrid requires Ed25519 and ML-DSA-65 from **each** counted authority, and post-quantum requires ML-DSA-65. Two of the three authorities must still approve. Pass a mapping of private keys by `Algorithm` to `sign_approval` to produce a signature bundle. For checkpoints, pass the checkpoint authority's key mapping and `policy_version` to `sign_checkpoint`. Supply `CheckpointPolicy(version, signature_keys)` as the trusted key configuration to `TrustedCheckpoint`. Activating a new policy on a populated ledger requires a checkpoint with the successor version and suite. A historical checkpoint can be verified separately under its original trusted configuration.

For bundled policies, `Authorization.active_version` must retrieve the current version from a trusted source outside SQLite on each call. The ledger checks it during verification and immediately before committing a posting. SQLite also records the activated version and a fingerprint of its trusted policy history to reject stale or changed configurations. Neither check coordinates an external version flip with an in-flight SQLite commit. Pause and drain writers, verify the old history and sign its exact head under the successor checkpoint configuration, advance the external version, activate the successor with that checkpoint, then resume writers. Retire older binaries and keep the prior policies for history verification. Historic Ed25519 evidence keeps its original security properties.

```powershell
python -m vio.pqc_demo
python -m vio.pqc_demo --benchmark
```

The ML-KEM demo establishes a shared secret in memory. It performs no application-message encryption or peer authentication. The benchmark times individual operations with pre-generated keys and reports raw public-key and private-seed sizes. It excludes ledger, serialization and network overhead. [PyCA ML-KEM documentation](https://cryptography.io/en/50.0.2/hazmat/primitives/asymmetric/mlkem/)

## V3.1 synthetic banking network

```powershell
python -m vio.banking_demo
python -m pytest -q tests/test_banking.py
```

The demo runs Cedar, Maple and Pine with classical, hybrid and post-quantum signature policies. It uses separate SQLite ledgers, independent approvers and checkpoint keys, and a separate settlement database. The demo generates ephemeral keys and databases. A persistent installation supplies each `Bank` with its own protected `Authorization`, externally retained `TrustedCheckpoint`, database path and simulated `Migration` object. Configure synthetic customers and opening balances in `Authorization.opening_balances`, including a prefunded `RESERVE` account for each bank. The coordinator receives public trust configuration only. Approvers and checkpoint signers retain their private keys outside it.

For a local payment, submit the approved `Transfer` through `submit_intrabank`. For an interbank payment, `legs(payment)` gives each bank the exact payload to approve. Both leg IDs commit to the same settlement ID, banks, ledger identities, customers and amount. `prepare` verifies both banks' approvals and liquidity and persists the instruction and approval evidence before posting. `advance` performs at most one leg. `recover` resumes from verified postings using the saved approval evidence. The same settlement ID and payload can be retried. Reusing the ID for a different payment fails.

The source leg moves funds from the sender to its bank's reserve. The destination leg pays the recipient from its own prefunded reserve. Between legs, reconciliation counts the collected amount as funds in transit and subtracts it from available reserves. Settlement becomes complete after both matching postings verify. The coordinator can catch up when a ledger committed just before an interruption. It stops on a credit without a debit, an untracked reserve posting, or a rollback behind recorded progress.

Classical and post-quantum banks cannot settle directly. A hybrid bank can settle with either while each bank enforces its full signature suite. The simulated gateways also gate admission. An accepted intent can finish after a simulated migration. Keep real signing policies stable during settlement and finish outstanding work before rotating them.

Each leg is atomic in its own database. The coordinator serializes network writes and allows one outstanding settlement at a time. There is no distributed commit across the SQLite files. Route all payment writes through a single coordinator database per network and restrict direct ledger writes and database administration to trusted operators. Operators retain and advance each bank's checkpoints independently. Rolling back all uncheckpointed state can erase evidence, and unavailable liquidity, evidence or a bank database can delay recovery. Recovery stops on inconsistent state and leaves it for operator review. The sandbox uses one synthetic currency and prefunded balances.

## V3.2 controlled experiments and benchmarks

```powershell
python -m vio.security_experiments --output (Join-Path ([System.IO.Path]::GetTempPath()) 'vio-v3-live-experiments.json')
python -m vio.security_benchmarks --output (Join-Path ([System.IO.Path]::GetTempPath()) 'vio-v3-new-benchmarks.json') --budget-seconds 30
```

Both commands create fresh temporary synthetic databases. The fixed experiments record expected behavior, observed results, and financial reconciliation for prevention, detection, recovery and unsupported threats. The checkpoint rollback cases distinguish an older ledger rejected by the latest retained checkpoint from an older ledger accepted with its older trusted checkpoint. Backup restoration in the runner is part of the test fixture. It is separate from ledger recovery.

The benchmark is separate from Pytest. It requests 100, 1,000 and 10,000 postings per policy and stops each case at its time budget between transactions. Larger cases for that policy are marked unrun after a partial run. Use `--sizes` and `--budget-seconds` to select a longer run. Posting timings cover generation of two approvals and the audited bank ledger write. The report includes throughput, nearest-rank latency percentiles, closed main SQLite file growth, and a separately timed full history verification. Recovery is timed separately over fresh three-bank sandboxes on compatible routes, with coordinator reopen measured separately from settling the outstanding leg. Partial figures apply only to completed postings, and unrun cases have no measured latency or throughput.

## V3.3 hackathon dashboard

Install the existing project requirements, then start the dashboard from the repository root.

```powershell
python -m vio.dashboard
```

Open `http://127.0.0.1:8765` in a browser. Use `--port` to choose another loopback port. The dashboard uses Python's standard HTTP server and local HTML, CSS and JavaScript. All tabs connected to one server share its disposable synthetic session. **Reset sandbox** or a normal server shutdown discards the session databases. Dashboard actions use fixed synthetic payments and routes. The API has no key export or user-supplied database path.

1. Start with **Reset sandbox** if the dashboard has already been used. In **Payments & settlement**, try the payment without approvals, then send the authorized 10-unit Cedar payment. Cedar’s Alice and Bob balances move from 100 and 50 to 90 and 60 units.
2. In **Bank network**, advance Cedar's simulated capability to hybrid and then PQC. The Cedar signature policy stays Ed25519.
3. Choose **Interrupt after debit**. The overview shows 20 units in transit. Choose **Recover settlement** twice to observe completion and the idempotent retry. The reconciled total stays at 750 units.
4. In **Reconciliation**, verify and sign the current bank heads. Run the controlled experiments to see live results beside the separate recorded V3.2 outcomes.
5. In **Benchmarks**, compare recorded throughput, P95 latency, verification time and storage. Full-history verification gives a quadratic posting workload. The 1,000-transaction runs are partial and the 10,000-transaction runs were skipped. Running live experiments does not rerun or replace the benchmarks.
