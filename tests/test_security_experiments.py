import json

import pytest

from vio.security_benchmarks import latency_summary
from vio.security_experiments import rejected, run_experiments, write_report


def test_security_report_covers_outcomes_and_conserves_funds(tmp_path):
    report = run_experiments(tmp_path)
    path = tmp_path / "security-report.json"
    write_report(path, report)
    exported = json.loads(path.read_text(encoding="utf-8"))
    assert exported["schema_version"] == 1
    results = {case["case"]: case for case in exported["cases"]}
    assert len(results) == 12
    assert {case["classification"] for case in results.values()} == {"prevention", "detection", "recovery", "unsupported"}
    assert all(case["status"] == "passed" for case in results.values() if case["classification"] != "unsupported")
    assert results["ledger_and_trusted_checkpoint_rollback"]["status"] == "unsupported_observed"
    assert results["ledger_rollback_with_retained_checkpoint"]["actual"]["while_rolled_back"] == "reconciliation blocked"
    assert results["incompatible_migration_route"]["actual"]["simulated_gateway_after_migration"]["result"] == "rejected"
    assert results["interrupted_settlement"]["actual"]["in_transit"]["funds_in_transit"] == 20
    for case in results.values():
        closing = case["closing"]
        assert closing["total_funds"] == case["opening"]["total_funds"] == 750
        assert closing["customer_funds"] + closing["available_reserves"] == closing["total_funds"]
        assert closing["funds_in_transit"] == 0


def test_missed_rejection_cannot_be_reported_as_prevented():
    with pytest.raises(RuntimeError, match="Expected rejection"):
        rejected(lambda: "accepted", ValueError, "should have failed")


def test_benchmark_percentiles_use_nearest_rank_without_running_workloads():
    assert latency_summary([]) == {}
    assert latency_summary([value * 1_000_000 for value in reversed(range(1, 101))]) == {
        "p50": 50, "p95": 95, "p99": 99,
    }
