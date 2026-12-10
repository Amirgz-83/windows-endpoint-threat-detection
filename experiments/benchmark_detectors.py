"""Run isolated performance benchmarks on synthetic endpoint telemetry."""

import argparse
import json
import platform
import sys
from dataclasses import asdict, replace
from pathlib import Path

from wetd.benchmark import (
    BenchmarkMeasurement,
    counterbalanced_order,
    measure_detection,
    relative_overhead_percent,
    run_isolated_benchmark,
    summarize_measurements,
    summarize_values,
)
from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.detector import BaselineDetector
from wetd.replay import replay_directory
from wetd.rule_loader import load_rules

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(__file__).resolve()


def load_synthetic_events():
    """Prepare a deterministic synthetic benchmark workload."""
    collection = replay_directory(
        ROOT / "tests" / "fixtures"
    )

    if (
        collection.accepted != 3
        or collection.rejected != 0
        or collection.unsupported != 0
    ):
        raise ValueError(
            "Unexpected synthetic fixture collection"
        )

    events = list(collection.events)

    events[0] = replace(
        events[0],
        image=r"C:\Windows\System32\cmd.exe",
    )

    fields = dict(events[2].fields)

    fields["TargetFilename"] = (
        r"C:\WETD-Lab\sample.exe"
    )

    events[2] = replace(
        events[2],
        fields=fields,
    )

    return tuple(events)


def run_worker(
    method: str,
    iterations: int,
) -> BenchmarkMeasurement:
    """Measure one detector inside an isolated process."""
    events = load_synthetic_events()

    baseline = BaselineDetector(
        load_rules(
            ROOT / "rules" / "baseline_rules.yaml"
        )
    )

    config = load_correlation_config(
        ROOT / "configs" / "correlation.yaml"
    )

    correlation = CorrelationEngine(
        baseline,
        config,
    )

    detector = (
        baseline
        if method == "baseline"
        else correlation
    )

    def detect():
        return detector.detect(events)

    return measure_detection(
        method=method,
        detect=detect,
        event_count=len(events),
        iterations=iterations,
    )


def run_experiment(
    repetitions: int,
    iterations: int,
) -> dict:
    """Run counterbalanced, isolated performance measurements."""
    if not 2 <= repetitions <= 100:
        raise ValueError(
            "Repetitions must be between 2 and 100"
        )

    baseline_results = []
    correlation_results = []
    paired_results = []

    for repetition in range(repetitions):
        order = counterbalanced_order(
            repetition
        )

        pair = {}

        for method in order:
            result = run_isolated_benchmark(
                method=method,
                script=SCRIPT,
                iterations=iterations,
            )

            pair[method] = result

        baseline = pair["baseline"]
        correlation = pair["correlation"]

        if baseline.event_count != correlation.event_count:
            raise ValueError(
                "Detector workloads do not match"
            )

        baseline_results.append(baseline)
        correlation_results.append(correlation)

        paired_results.append(
            {
                "repetition": repetition + 1,
                "execution_order": list(order),
                "baseline": baseline.to_dict(),
                "correlation": correlation.to_dict(),
                "execution_time_overhead_percent": (
                    relative_overhead_percent(
                        baseline.execution_time_per_iteration_ms,
                        correlation.execution_time_per_iteration_ms,
                    )
                ),
            }
        )

    baseline_summary = summarize_measurements(
        baseline_results
    )

    correlation_summary = summarize_measurements(
        correlation_results
    )

    paired_overheads = [
        pair["execution_time_overhead_percent"]
        for pair in paired_results
        if pair["execution_time_overhead_percent"] is not None
    ]

    return {
        "schema_version": 1,
        "experiment_type": (
            "performance_framework_verification"
        ),
        "dataset_type": "synthetic_fixture",
        "final_experimental_result": False,
        "environment": {
            "platform": platform.system(),
            "python_version": platform.python_version(),
            "architecture": platform.machine(),
        },
        "benchmark_configuration": {
            "repetitions_per_method": repetitions,
            "iterations_per_repetition": iterations,
            "process_isolation": True,
            "counterbalanced_execution": True,
            "warmup_iterations": 0,
            "event_count": (
                baseline_results[0].event_count
            ),
            "peak_memory_scope": (
                "process_lifetime_until_measurement"
            ),
        },
        "baseline": baseline_summary,
        "correlation": correlation_summary,
        "paired_execution_time_overhead_percent": (
            summarize_values(paired_overheads)
            if paired_overheads
            else None
        ),
        "paired_measurements": paired_results,
    }


def main() -> int:
    """Execute a benchmark worker or the parent experiment."""
    parser = argparse.ArgumentParser(
        description=(
            "Benchmark WETD detection engines"
        )
    )

    parser.add_argument(
        "--worker",
        choices=("baseline", "correlation"),
        default=None,
        help=argparse.SUPPRESS,
    )

    parser.add_argument(
        "--repetitions",
        type=int,
        default=10,
    )

    parser.add_argument(
        "--iterations",
        type=int,
        default=1000,
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=None,
    )

    args = parser.parse_args()

    if args.worker is not None:
        measurement = run_worker(
            args.worker,
            args.iterations,
        )

        print(
            json.dumps(
                asdict(measurement)
            )
        )

        return 0

    report = run_experiment(
        repetitions=args.repetitions,
        iterations=args.iterations,
    )

    output = json.dumps(
        report,
        indent=4,
    )

    if args.output is not None:
        args.output.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with args.output.open(
            "x",
            encoding="utf-8",
        ) as file:
            file.write(output)

    print(output)

    return 0


if __name__ == "__main__":
    sys.exit(main())