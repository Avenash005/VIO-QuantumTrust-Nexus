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

## Focused pre-V3 security audit

Reviewed posting and replay, hybrid signature and checkpoint verification, policy rotation, balance reconstruction, concurrency, SQLite recovery and key custody at `c43dbd82fd6d30a6bb65f4fa3d1e05eedb3bc00a`.

- **High, with database schema write access.** A view could impersonate the accounts table and present checkpoint-consistent balances while concealing changed storage. Ledger verification now requires ordinary storage tables at the ledger object names before querying them.
- **Medium, with malformed identifiers.** An explicit Unicode surrogate pair and the corresponding scalar produced identical signed JSON. Canonical encoding now rejects surrogates and preserves existing bytes for valid identifiers. This applies to both legacy and bundled signatures.
- **Medium, with a preexisting database trigger.** A policy change could alter balances after verification and still commit. Activation now verifies the ledger again inside its write transaction and rolls back if the history or balances changed.
- Four regression cases reproduced the defects at the base commit. All 81 tests passed after the fixes, including hybrid downgrade, rollback and concurrency coverage and a new test that exits a writer process before commit and verifies recovery on reopen. Physical power loss was outside the test scope.

The latest checkpoint, ledger ID, opening balances, policy history, external version source and signing keys still require independent trusted custody. Checkpoints cannot establish completeness for later entries or detect a rollback of the independently retained checkpoint itself. Rotation still requires draining active writers and retiring old binaries before resuming writes. Crash durability depends on SQLite, its journal and the filesystem honoring writes and locks.

The audit ran with SQLite 3.50.4 and PyCA 50.0.2. The ledger uses raw signature APIs, and the separate demo uses ML-KEM. The OpenSSL December fixes reviewed concern other entry points. The ledger's schema checks operate after SQLite opens a file and do not certify the native parser. Use a maintained, patched runtime for integration and keep arbitrary external SQLite files out of the ledger process. [SQLite vulnerability notes](https://sqlite.org/cves.html) · [OpenSSL December advisory](https://openssl-library.org/news/secadv/20261201.txt)

## Limitations

- Migration capability labels model interoperability only. They provide no PQC protection.
- The planner handles small, acyclic graphs with sequential, forward-only upgrades. Migration modes are held in memory.
- The simulated deployment failure occurs before a new mode takes effect. Recovery retries the transient failure from the last active state. The simulator does not model a partially deployed service or persistent outage.
- The ledger stores integer units for one synthetic currency in a local SQLite file. The demo uses a temporary file, and journal replay is local to the originating ledger.
- Full audit checks scan the transaction history. Protected checkpoints depend on independent custody of policy history, authoritative opening balances, keys, ledger identity and the latest checkpoint. Phase 1 checkpoints do not attest balances. Approvals alone do not establish the order or completeness of an uncheckpointed suffix.
- V1 databases containing posted transfers require separate archival handling. Phase 1 leaves those databases intact.
- Protected mode starts with a fresh database and does not retrofit approvals to past legacy postings. Operators must retire writers with outdated policies when rotating keys.

## VIO V3.1

- Added three independent protected bank ledgers with classical, hybrid and post-quantum approval and checkpoint policies. Synthetic customers and prefunded reserves are configurable per bank.
- Added authorized intrabank payments and recoverable interbank settlement. Verified ledger postings drive the prepared, in-transit and settled states. Reconciliation counts held funds once and stops on inconsistent, orphaned or rolled-back settlement history.
- The coordinator admits one outstanding settlement at a time. Each posting remains local to its SQLite ledger. Gateway migration gates new routes while independently retained bank checkpoints anchor verified history.
- All 12 focused tests and all 93 tests passed. The CLI demo rejected an unsigned payment, recovered an interruption with 75 units in transit, and reconciled 2,400 units before and after settlement.

## VIO V3.2

- The fixed experiment runner recorded eight prevention cases, two detection cases, one recovery case and one unsupported trust rollback. The 11 supported scenarios behaved as expected. Each case reconciled 750 synthetic units, and the interrupted case counted 20 of those units in transit before recovery. No new engine defect was confirmed.
- The 100-transaction posting workloads completed on Windows 11 x64 with an Intel Core i7-13650HX, Python 3.14.0, SQLite 3.50.4 and PyCA 50.0.2. Throughput was 28.83 classical, 10.31 hybrid and 13.63 post-quantum transactions per second. The 30-second budget limited the 1,000-transaction workloads to 323, 181 and 205 postings respectively. The 10,000-transaction workloads were unrun.
- Posting verifies the existing history before and after each append, so total verification work grows quadratically over a workload. Hybrid and post-quantum approval evidence also uses more storage. Across four compatible routes, median settlement recovery was 21.30–23.55 ms with five trials per route, excluding coordinator reopen time.
- The JSON reports include workload counts, latency percentiles, storage growth, verification measurements and reconciliation. The three focused tests and all 96 tests passed. Benchmark execution remains separate from the suite.

## VIO V3.3

- Added a dark loopback-only dashboard with verified financial metrics, the three-bank network, simulated migration, protected payment and interrupted settlement demos, checkpoint verification, controlled experiments and recorded benchmark charts. The audited engine and settlement model are intact.
- Dashboard actions use fixed inputs and disposable synthetic databases. Browser responses expose neither signing keys nor database paths. Live experiment results are separate from the checked-in V3.2 reports. Benchmark charts retain the quadratic verification cost, incomplete 1,000-transaction runs and skipped 10,000-transaction runs.
- All five dashboard integration tests and all 101 tests passed. Headless Chrome checked desktop and mobile rendering, authorized and rejected payments, recovery and retry, checkpoint verification, live experiments, recorded chart controls and reset. The Windows HTTP handler now reads bounded POST bodies before rejecting an origin so the browser can receive the error response reliably.
- Start with `python -m vio.dashboard` and open `http://127.0.0.1:8765`. Try an unsigned and signed payment, interrupt and recover the Maple-to-Pine settlement, verify bank checkpoints, then run the experiments and compare the recorded charts.

Work ends at VIO V3.3.

## V3 release acceptance

- Verified the linear V1–V3 history at `ef335f8`, including the V2 security fixes. A clean Git archive installed from the declared requirements, passed `pip check`, and passed all 101 tests with NetworkX 3.7, cryptography 51.0.1 and Pytest 9.2.0 on Windows 11 x64 with Python 3.14.0 and SQLite 3.50.4.
- Ran the four non-benchmark CLI demos and checked clean dashboard startup, payments and rejection, migration, settlement recovery and retry, checkpoints, experiments, recorded charts and reset in Chromium. The CLI banking demo conserved 2,400 units with 75 interrupted in transit. The dashboard demo conserved 750 units with 20 interrupted in transit.
- Checked the reachable history and tracked paths for credential patterns, absolute workstation paths and generated artifacts. Reviewed the recorded benchmark statuses and conservation fields without rerunning the workloads. No release-blocking code defects were found.
