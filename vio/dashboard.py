"""Loopback-only dashboard over disposable VIO banking sandboxes."""

import argparse
import json
import sqlite3
from dataclasses import replace
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock

from .audit import AuditVerificationError
from .banking import Phase, SettlementError
from .ledger import RejectedTransaction, Transfer
from .migration import Mode, UnsafeMigration
from .security_experiments import Sandbox, financial, run_experiments


HOST = "127.0.0.1"
ASSETS = Path(__file__).with_name("dashboard_assets")
REPORTS = Path(__file__).resolve().parents[1] / "reports"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
          "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8")}
REPORT_FILES = {"benchmarks": ("v3.2-security-benchmarks.json", "security_benchmarks"),
                "experiments": ("v3.2-security-experiments.json", "security_experiments")}


class Dashboard:
    def __init__(self, reports: Path):
        self.recorded = {}
        for label, (filename, report_type) in REPORT_FILES.items():
            report = json.loads((reports / filename).read_text(encoding="utf-8"))
            if report.get("schema_version") != 1 or report.get("report_type") != report_type:
                raise ValueError(f"Unsupported recorded report: {filename}")
            self.recorded[label] = report
        self._lock = RLock()
        self._temp = None
        self._generation = 0
        self._actions = {
            "send-payment": self._pay, "reject-payment": self._reject_payment,
            "migrate": self._migrate, "interrupt-settlement": self._interrupt,
            "recover-settlement": self._recover, "verify-checkpoints": self._checkpoint,
            "run-experiments": self._experiments, "reset": self._reset,
        }
        self._reset()

    def close(self) -> None:
        with self._lock:
            self._temp.cleanup()

    def _reset(self) -> str:
        new = TemporaryDirectory(prefix="vio-dashboard-")
        try:
            sandbox = Sandbox(Path(new.name) / "banking")
        except BaseException:
            new.cleanup()
            raise
        if self._temp is not None:
            self._temp.cleanup()
        self._temp, self._sandbox = new, sandbox
        self._generation += 1
        self._payment_number = 0
        self._activity = []
        self._live_experiments = None
        return "A fresh synthetic sandbox is ready."

    def _payment(self, *, signed: bool) -> str:
        self._payment_number += 1
        transfer = Transfer(f"dashboard-payment-{self._payment_number}", "alice", "bob", 10)
        approvals = self._sandbox.approve("classical", transfer) if signed else ()
        client = Mode.CLASSICAL if signed else self._sandbox.banks["classical"].migration.modes["gateway"]
        outcome = self._sandbox.network.submit_intrabank("classical", client, transfer, approvals=approvals)
        return f"Payment {outcome}: 10 units from Alice to Bob at Cedar."

    def _pay(self) -> str:
        return self._payment(signed=True)

    def _reject_payment(self) -> str:
        return self._payment(signed=False)

    def _migrate(self) -> str:
        bank = self._sandbox.banks["classical"]
        modes = bank.migration.modes
        gateway = modes["gateway"]
        if gateway == Mode.POST_QUANTUM:
            raise UnsafeMigration("Cedar's simulated migration is already complete. Reset to run it again.")
        target = Mode.HYBRID if gateway == Mode.CLASSICAL else Mode.POST_QUANTUM
        steps = bank.migration.plan(dict.fromkeys(modes, target))
        for step in steps:
            bank.migration.apply(step)
        return f"Cedar simulated {len(steps)} upgrades to {target}; its signature policy is classical."

    def _interrupt(self) -> str:
        sandbox = self._sandbox
        if sandbox.network.reconcile().phases:
            raise SettlementError("The demo settlement already exists. Recover it or reset the sandbox.")
        payment = sandbox.prepare()
        phase = sandbox.network.advance(payment.settlement_id)
        if phase != Phase.IN_TRANSIT:
            raise SettlementError("The source posting could not be verified as in transit.")
        return "Maple debited 20 units. Pine's credit is pending."

    def _recover(self) -> str:
        sandbox = self._sandbox
        previous = sandbox.network.reconcile().phases.get("settlement")
        if previous is None:
            raise SettlementError("Interrupt a settlement before trying to recover it.")
        sandbox.network = sandbox.reopen()
        phase = sandbox.network.recover("settlement")
        if phase != Phase.SETTLED:
            raise SettlementError("Both postings could not be verified.")
        if previous == Phase.SETTLED:
            return "Already settled. Replay posted no further debit or credit."
        return "Recovery verified both postings. Pine received 20 units."

    def _checkpoint(self) -> str:
        sandbox = self._sandbox
        banks = {}
        for name, bank in sandbox.banks.items():
            head = sandbox.ledger(name).verify_audit()
            checkpoint = sandbox.signers[name].checkpoint_for(bank.authorization, head)
            banks[name] = replace(bank, checkpoint=checkpoint)
        network = sandbox.reopen(**banks)
        sandbox.banks.update(banks)
        sandbox.network = network
        return "All three heads were verified and signed by their independent checkpoint authorities."

    def _experiments(self) -> str:
        with TemporaryDirectory(prefix="experiments-", dir=self._temp.name) as root:
            cases = run_experiments(Path(root))["cases"]
        self._live_experiments = cases
        failed = sum(case["status"] == "failed" for case in cases)
        if failed:
            raise SettlementError(f"{failed} live experiment cases did not meet their expected outcomes.")
        return f"Finished {len(cases)} live cases in separate disposable sandboxes."

    def _state(self) -> dict:
        sandbox = self._sandbox
        report = financial(sandbox.network.reconcile())
        banks = []
        for name, bank in sandbox.banks.items():
            head = sandbox.ledger(name).verify_audit()
            anchor = bank.checkpoint.verify()
            banks.append({"id": name, "policy": bank.mode, "gateway": bank.migration.modes["gateway"],
                          "services": bank.migration.modes, "sequence": head.sequence,
                          "checkpoint_sequence": anchor.sequence, "checkpoint_digest": anchor.digest,
                          "checkpoint_current": anchor == head, "accounts": report["balances"][name]})
        return {"generation": self._generation, "banks": banks, "financial": report,
                "settlement": report["phases"].get("settlement", "idle"), "activity": self._activity[:8],
                "live_experiments": self._live_experiments}

    def state(self) -> dict:
        with self._lock:
            return self._state()

    def action(self, name: str) -> tuple[int, dict]:
        operation = self._actions.get(name)
        if operation is None:
            return HTTPStatus.BAD_REQUEST, {"message": "Unknown dashboard action."}
        with self._lock:
            try:
                message = operation()
                status = HTTPStatus.OK
            except (RejectedTransaction, SettlementError, UnsafeMigration) as error:
                message, status = str(error), HTTPStatus.CONFLICT
            self._activity = [{"action": name, "message": message, "ok": status == HTTPStatus.OK}, *self._activity[:7]]
            return status, {"message": message, "state": self._state()}


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    @property
    def _origin(self) -> str:
        return f"http://{HOST}:{self.server.server_port}"

    def _reply(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, payload: dict) -> None:
        self._reply(status, "application/json; charset=utf-8", json.dumps(payload, allow_nan=False).encode("utf-8"))

    def _host_allowed(self) -> bool:
        return self.headers.get_all("Host") == [self._origin.removeprefix("http://")]

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._json(HTTPStatus.FORBIDDEN, {"message": "Dashboard requests must use its loopback address."})
            return
        if self.path in STATIC:
            filename, content_type = STATIC[self.path]
            self._reply(HTTPStatus.OK, content_type, (ASSETS / filename).read_bytes())
        elif self.path == "/api/recorded":
            self._json(HTTPStatus.OK, self.server.dashboard.recorded)
        elif self.path == "/api/state":
            try:
                self._json(HTTPStatus.OK, self.server.dashboard.state())
            except (AuditVerificationError, SettlementError, OSError, RuntimeError, sqlite3.Error):
                self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "The synthetic sandbox could not be verified."})
        else:
            self._json(HTTPStatus.NOT_FOUND, {"message": "Dashboard resource not found."})

    def do_POST(self) -> None:
        lengths = self.headers.get_all("Content-Length", [])
        try:
            length = int(lengths[0]) if len(lengths) == 1 else 0
        except ValueError:
            length = 0
        # Read only bounded bodies before an early rejection, so closing the socket can deliver the error reply.
        body = self.rfile.read(length) if 0 < length <= 128 else b""
        if not self._host_allowed() or self.headers.get_all("Origin") != [self._origin]:
            self._json(HTTPStatus.FORBIDDEN, {"message": "Same-origin dashboard requests are required."})
            return
        if self.path != "/api/action":
            self._json(HTTPStatus.NOT_FOUND, {"message": "Dashboard resource not found."})
            return
        try:
            if not body or len(body) != length or self.headers.get_content_type() != "application/json":
                raise ValueError
            payload = json.loads(body)
            if not isinstance(payload, dict) or set(payload) != {"action"} or not isinstance(payload["action"], str):
                raise ValueError
        except (ValueError, RecursionError):
            self._json(HTTPStatus.BAD_REQUEST, {"message": "Send one supported dashboard action as JSON."})
            return
        try:
            status, result = self.server.dashboard.action(payload["action"])
        except (AuditVerificationError, OSError, RuntimeError, sqlite3.Error):
            self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "The synthetic operation could not be verified."})
        else:
            self._json(status, result)

    def log_message(self, format: str, *args) -> None:
        pass


class LocalServer(ThreadingHTTPServer):
    def __init__(self, port: int, reports: Path = REPORTS):
        super().__init__((HOST, port), Handler)
        try:
            self.dashboard = Dashboard(reports)
        except BaseException:
            super().server_close()
            raise

    def server_close(self) -> None:
        super().server_close()
        self.dashboard.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="Loopback port")
    args = parser.parse_args()
    with LocalServer(args.port) as server:
        print(f"VIO dashboard: http://{HOST}:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
