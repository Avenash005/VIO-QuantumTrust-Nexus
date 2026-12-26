import json
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from vio.dashboard import HOST, LocalServer


@pytest.fixture
def server():
    with LocalServer(0) as instance:
        worker = Thread(target=instance.serve_forever, daemon=True)
        worker.start()
        try:
            yield instance
        finally:
            instance.shutdown()
            worker.join(timeout=5)


def exchange(server, path, *, method="GET", headers=None, body=None):
    connection = HTTPConnection(HOST, server.server_port, timeout=10)
    try:
        connection.request(method, path, body, headers or {})
        reply = connection.getresponse()
        data = reply.read().decode()
        return reply.status, reply.headers, data
    finally:
        connection.close()


def action(server, name, **extra):
    headers = {"Origin": f"http://{HOST}:{server.server_port}", "Content-Type": "application/json"}
    status, _, data = exchange(server, "/api/action", method="POST", headers=headers,
                               body=json.dumps({"action": name, **extra}))
    return status, json.loads(data)


def test_startup_serves_assets_and_separates_recorded_and_live(server):
    status, headers, page = exchange(server, "/")
    assert status == 200 and "QuantumTrust Nexus" in page and 'src="/dashboard.js"' in page
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert exchange(server, "/dashboard.css")[1]["Content-Type"].startswith("text/css")
    assert exchange(server, "/dashboard.js")[1]["Content-Type"].startswith("text/javascript")
    state = json.loads(exchange(server, "/api/state")[2])
    assert state["financial"]["total_funds"] == 750 and state["live_experiments"] is None
    assert [bank["policy"] for bank in state["banks"]] == ["classical", "hybrid", "post-quantum"]
    assert all(bank["checkpoint_current"] for bank in state["banks"])
    recorded = json.loads(exchange(server, "/api/recorded")[2])
    assert len(recorded["experiments"]["cases"]) == 12
    workloads = recorded["benchmarks"]["posting_workloads"]
    assert all(row["status"] == "partial_time_budget" for row in workloads if row["requested_transactions"] == 1000)
    assert all(row["status"].startswith("not_run") for row in workloads if row["requested_transactions"] == 10000)


def test_payments_recovery_and_verified_checkpoints(server):
    status, result = action(server, "reject-payment")
    assert status == 409 and "Two independent" in result["message"]
    assert result["state"]["financial"]["balances"]["classical"]["alice"] == 100
    status, result = action(server, "send-payment")
    assert status == 200 and result["state"]["financial"]["balances"]["classical"]["alice"] == 90
    assert result["state"]["banks"][0]["checkpoint_current"] is False
    assert action(server, "recover-settlement")[0] == 409
    status, result = action(server, "interrupt-settlement")
    assert status == 200 and result["state"]["settlement"] == "in_transit"
    assert result["state"]["financial"]["funds_in_transit"] == 20
    status, result = action(server, "recover-settlement")
    assert status == 200 and result["state"]["settlement"] == "settled"
    assert result["state"]["financial"]["total_funds"] == 750
    assert result["state"]["financial"]["funds_in_transit"] == 0
    assert action(server, "recover-settlement")[1]["state"]["financial"] == result["state"]["financial"]
    status, result = action(server, "verify-checkpoints")
    assert status == 200 and all(bank["checkpoint_current"] for bank in result["state"]["banks"])
    assert [bank["checkpoint_sequence"] for bank in result["state"]["banks"]] == [1, 1, 1]


def test_migration_and_live_experiments_do_not_change_real_policies(server):
    assert action(server, "migrate")[1]["state"]["banks"][0]["gateway"] == "hybrid"
    migrated = action(server, "migrate")[1]["state"]["banks"][0]
    assert migrated["gateway"] == "post-quantum" and migrated["policy"] == "classical"
    assert action(server, "migrate")[0] == 409
    assert action(server, "send-payment")[0] == 409
    recorded_before = exchange(server, "/api/recorded")[2]
    status, result = action(server, "run-experiments")
    cases = result["state"]["live_experiments"]
    assert status == 200 and len(cases) == 12
    assert any(case["status"] == "unsupported_observed" for case in cases)
    assert result["state"]["financial"]["total_funds"] == 750
    assert exchange(server, "/api/recorded")[2] == recorded_before


def test_restricts_actions_origin_static_paths_and_payload(server):
    assert exchange(server, "/api/state", headers={"Host": "foreign.test"})[0] == 403
    assert exchange(server, "/api/action", method="POST", body='{"action":"reset"}')[0] == 403
    assert exchange(server, "/api/action", method="POST", body='{"action":"reset"}',
                    headers={"Origin": "http://foreign.test", "Content-Type": "application/json"})[0] == 403
    assert action(server, "reset", database_path="somewhere.sqlite3")[0] == 400
    assert action(server, "unknown")[0] == 400
    assert exchange(server, "/vio/dashboard.py")[0] == 404
    state = exchange(server, "/api/state")[2]
    assert "private_key" not in state and "sqlite3" not in state


def test_reset_discards_previous_database_and_shutdown_cleans_up(server):
    old = Path(server.dashboard._temp.name)
    assert action(server, "send-payment")[0] == 200
    status, result = action(server, "reset")
    assert status == 200 and result["state"]["generation"] == 2
    assert result["state"]["financial"]["balances"]["classical"]["alice"] == 100
    assert not old.exists()
    current = Path(server.dashboard._temp.name)
    server.dashboard.close()
    assert not current.exists()
