# VIO v1 — QuantumTrust Nexus

VIO is a local banking migration simulator. It checks whether five synthetic services can change capability modes without breaking a declared dependency, then exercises payments against a SQLite ledger. **Classical, hybrid and post-quantum are simulation labels. The simulator provides no cryptographic protection.**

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
- The ledger debits, credits and records the transfer in a single SQLite transaction. Identical submissions and journal replays return a duplicate result without a second posting. Reusing a transaction ID with a different payload is rejected.
