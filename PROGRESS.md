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

## Limitations

- Migration capability labels model interoperability only. They provide no PQC protection.
- The planner handles small, acyclic graphs with sequential, forward-only upgrades. Migration modes are held in memory.
- The simulated deployment failure occurs before a new mode takes effect. Recovery retries the transient failure from the last active state. The simulator does not model a partially deployed service or persistent outage.
- The ledger stores integer units for one synthetic currency in a local SQLite file. The demo uses a temporary file, and journal replay is local to the originating ledger.
- Full audit checks scan the transaction history. A retained checkpoint authenticates its prefix and depends on custody of the signing key, verification key, ledger identity and latest checkpoint. Account balances and uncheckpointed history lack independent attestation.
- V1 databases containing posted transfers require separate archival handling. Phase 1 leaves those databases intact.

Work ends at VIO v2 Phase 1.
