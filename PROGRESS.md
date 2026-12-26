# VIO progress

## VIO v1

- Configurable NetworkX service dependency graph with deterministic synthetic defaults.
- Simulated compatibility checks and dependency-aware planning with impossible-target rejection.
- SQLite ledger with atomic integer transfers, persistent transaction IDs and replay protection.
- Injected deployment failure, preservation of active modes and replanning from the last successful step.
- CLI demonstration and Pytest coverage for compatibility, scheduling, integrity, concurrency, replay and failure recovery.

## VIO v2 Phase 1

- Each posted transfer appends a canonical SHA-256 audit record in the same SQLite transaction as the balances and transfer journal. Duplicate submissions and failed postings do not append records.
- Verification checks the complete visible chain and transfer journal. A verification error stops the operation without repairing history.
- Ed25519 checkpoints can be signed and retained independently, then supplied to the ledger as a trusted prefix on later opens. The v1 migration logic, CLI and existing tests were preserved.
- Added tests for missing, modified, reordered and duplicate records, coordinated rewrites, invalid checkpoints, rollback, restart, replay, concurrency and legacy databases.

## VIO v2 Phase 2

- Protected mode requires two independent Ed25519 approvals from a configured group of three and checks the ledger ID, signer, transaction payload and policy version. Authorization evidence is stored atomically with the posting.
- Protected verification replays approved transactions from externally trusted opening balances and compares the result with the current SQLite balances. Protected checkpoints authenticate the derived balances as well as the audit prefix.
- Policy rotation preserves earlier approvals inside a retained checkpoint and requires the active policy for new submissions. Protected mode rejects legacy posting paths and preserves the legacy demonstration and all existing tests.

## VIO v2 Phase 3

- Added PyCA Ed25519 and ML-DSA-65 signature suites for approvals and checkpoints. Hybrid requires both signatures from each authority. Bundles bind algorithm IDs, key IDs and policy versions.
- Kept historical verification under the original policies. Bundled policy activation compares the external active version, the recorded policy history and the successor checkpoint. Rotation requires an operator-controlled write pause.
- Added a standalone ML-KEM-768 demonstration and primitive benchmark. The 13 focused tests and all 76 tests passed on Windows, and the v1 simulator demo still completes.

## Limitations

- Migration capability labels model interoperability only. They provide no PQC protection.
- The planner handles small, acyclic graphs with sequential, forward-only upgrades. Migration modes are held in memory.
- The simulated deployment failure occurs before a new mode takes effect. Recovery retries the transient failure from the last active state. The simulator does not model a partially deployed service or persistent outage.
- The ledger stores integer units for one synthetic currency in a local SQLite file. The demo uses a temporary file, and journal replay is local to the originating ledger.
- Full audit checks scan the transaction history. Protected checkpoints depend on independent custody of policy history, authoritative opening balances, keys, ledger identity and the latest checkpoint. Phase 1 checkpoints do not attest balances. Approvals alone do not establish the order or completeness of an uncheckpointed suffix.
- V1 databases containing posted transfers require separate archival handling. Phase 1 leaves those databases intact.
- Protected mode starts with a fresh database and does not retrofit approvals to past legacy postings. Operators must retire writers with outdated policies when rotating keys.

Work ends at VIO v2 Phase 3.
