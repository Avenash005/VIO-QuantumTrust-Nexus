# VIO v1 progress

## Implemented

- Configurable NetworkX service dependency graph with deterministic synthetic defaults.
- Simulated compatibility checks and dependency-aware planning with impossible-target rejection.
- SQLite ledger with atomic integer transfers, persistent transaction IDs and replay protection.
- Injected deployment failure, preservation of active modes and replanning from the last successful step.
- CLI demonstration and Pytest coverage for compatibility, scheduling, integrity, concurrency, replay and failure recovery.

## Limitations

- Capability labels model interoperability only. The simulator provides no cryptography, key management or PQC protection.
- The planner handles small, acyclic graphs with sequential, forward-only upgrades. Migration modes are held in memory.
- The simulated deployment failure occurs before a new mode takes effect. Recovery retries the transient failure from the last active state. The simulator does not model a partially deployed service or persistent outage.
- The ledger stores integer units for one synthetic currency in a local SQLite file. The demo uses a temporary file, and journal replay is local to the originating ledger.

The baseline ends at VIO v1.
