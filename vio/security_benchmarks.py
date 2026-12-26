"""Time audited V3 posting and interrupted-settlement recovery on synthetic data."""

import argparse
from math import ceil, isfinite
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .banking import RESERVE, Phase
from .banking_demo import demo_bank
from .ledger import Ledger, Outcome, Transfer
from .security_experiments import Sandbox, financial, require, runtime_metadata, write_report
from .signatures import SignatureMode


def latency_summary(samples: list[int]) -> dict:
    ordered = sorted(samples)
    return {label: ordered[ceil(percentile * len(ordered)) - 1] / 1e6
            for label, percentile in (("p50", 0.50), ("p95", 0.95), ("p99", 0.99))} if ordered else {}


def posting_workload(directory: Path, mode: SignatureMode, count: int, budget_seconds: float) -> dict:
    directory.mkdir()
    opening = {"alice": 100, "bob": 100, RESERVE: 100}
    bank, signer = demo_bank(directory, mode.value, mode, opening)
    ledger = Ledger(bank.path, authorization=bank.authorization, checkpoint=bank.checkpoint)
    size_before = bank.path.stat().st_size
    samples = []
    started = perf_counter_ns()
    for index in range(count):
        if samples and perf_counter_ns() - started >= budget_seconds * 1e9:
            break
        sender, recipient = ("alice", "bob") if index % 2 == 0 else ("bob", "alice")
        transfer = Transfer(f"benchmark-{index:05d}", sender, recipient, 1)
        tick = perf_counter_ns()
        require(ledger.submit(transfer, approvals=signer.approve(bank, transfer)) == Outcome.POSTED,
                "Benchmark transaction was not posted")
        samples.append(perf_counter_ns() - tick)
    elapsed_ns = perf_counter_ns() - started
    size_after = bank.path.stat().st_size
    tick = perf_counter_ns()
    head = ledger.verify_audit()
    verify_ms = (perf_counter_ns() - tick) / 1e6
    balances, journal = ledger.verified_snapshot()
    posted = len(samples)
    expected = {**opening, "alice": opening["alice"] - posted % 2, "bob": opening["bob"] + posted % 2}
    require(head.sequence == len(journal) == posted and balances == expected, "Posting workload failed reconciliation")
    return {
        "policy": mode, "requested_transactions": count, "posted_transactions": posted,
        "status": "completed" if posted == count else "partial_time_budget",
        "elapsed_seconds": elapsed_ns / 1e9, "throughput_transactions_per_second": posted / (elapsed_ns / 1e9),
        "posting_latency_ms": latency_summary(samples), "verification_ms": verify_ms,
        "storage": {"main_database_before_bytes": size_before, "main_database_after_bytes": size_after,
                    "growth_bytes": size_after - size_before},
        "reconciliation": {"opening_total": sum(opening.values()), "closing_total": sum(balances.values()),
                           "funds_in_transit": 0, "balances": balances},
    }


def recovery_workload(root: Path, source: str, destination: str, count: int) -> dict:
    reopen_times, recovery_times = [], []
    in_transit_report = closing_report = None
    for index in range(count):
        sandbox = Sandbox(root / f"recover-{source}-{destination}-{index}")
        payment = sandbox.prepare(source, destination)
        require(sandbox.network.advance(payment.settlement_id) == Phase.IN_TRANSIT, "Recovery was not staged")
        in_transit = sandbox.network.reconcile()
        tick = perf_counter_ns()
        reopened = sandbox.reopen()
        reopen_times.append(perf_counter_ns() - tick)
        tick = perf_counter_ns()
        phase = reopened.recover(payment.settlement_id)
        recovery_times.append(perf_counter_ns() - tick)
        closing_report = reopened.reconcile()
        require(phase == Phase.SETTLED and in_transit.funds_in_transit == payment.amount
                and closing_report.funds_in_transit == 0 and closing_report.total_funds == in_transit.total_funds,
                "Recovery workload failed reconciliation")
        in_transit_report = in_transit
    return {"source_policy": source, "destination_policy": destination, "trials": count,
            "coordinator_reopen_ms": latency_summary(reopen_times), "settlement_recovery_ms": latency_summary(recovery_times),
            "last_trial_reconciliation": {"interrupted": financial(in_transit_report), "settled": financial(closing_report)}}


def run_benchmarks(root: Path, sizes: list[int], budget_seconds: float, recovery_trials: int) -> dict:
    posting = []
    for mode in SignatureMode:
        prior_partial = None
        for size in sorted(set(sizes)):
            if prior_partial is not None:
                posting.append({"policy": mode, "requested_transactions": size, "posted_transactions": 0,
                                "status": "not_run_after_time_budget", "smaller_workload_that_hit_budget": prior_partial})
                continue
            result = posting_workload(root / f"{mode}-{size}", mode, size, budget_seconds)
            posting.append(result)
            if result["status"] == "partial_time_budget":
                prior_partial = size
    recovery = [recovery_workload(root, source, destination, recovery_trials) for source, destination in (
        ("classical", "hybrid"), ("hybrid", "classical"), ("hybrid", "post-quantum"), ("post-quantum", "hybrid"),
    )]
    return {
        "schema_version": 1, "report_type": "security_benchmarks", "runtime": runtime_metadata(),
        "methodology": {
            "posting": "One writer, fresh protected bank per case, two signers, alternating one-unit intrabank transfers. "
                       "Timing includes approval generation and audited Ledger.submit. Setup and final verification are separate.",
            "latency": "Nearest-rank percentiles over completed operations only, measured using perf_counter_ns.",
            "verification": "One final verify_audit call over the completed history.",
            "storage": "Main SQLite database file growth with connections closed, excluding temporary journal space.",
            "recovery": "Fresh three-bank sandbox per trial; stop after verified debit, time coordinator reopen and then "
                        "recovery separately. Trials use one in-transit settlement and tiny histories.",
            "budget": "Per posting case, checked between transactions; skip larger sizes for a policy after a partial run.",
            "posting_budget_seconds": budget_seconds, "requested_sizes": sorted(set(sizes)),
        },
        "posting_workloads": posting, "settlement_recovery_workloads": recovery,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Path for the JSON measurement report")
    parser.add_argument("--sizes", type=int, nargs="+", default=[100, 1000, 10000])
    parser.add_argument("--budget-seconds", type=float, default=20)
    parser.add_argument("--recovery-trials", type=int, default=5)
    args = parser.parse_args()
    if min(args.sizes) < 1 or args.recovery_trials < 1 or not isfinite(args.budget_seconds) or args.budget_seconds <= 0:
        parser.error("workload sizes, recovery trials and the finite time budget must be positive")
    with TemporaryDirectory(prefix="vio-v32-benchmarks-") as directory:
        report = run_benchmarks(Path(directory), args.sizes, args.budget_seconds, args.recovery_trials)
    write_report(args.output, report)
    for case in report["posting_workloads"]:
        print(f"{case['policy']}: {case['posted_transactions']}/{case['requested_transactions']} ({case['status']})")


if __name__ == "__main__":
    main()
