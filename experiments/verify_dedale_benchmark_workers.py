"""Verify isolated DEDALE benchmark workers using synthetic telemetry only."""

import argparse
import json
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

from wetd.benchmark import run_isolated_benchmark
from wetd.dedale_benchmark import (
    benchmark_schedule,
    build_workload,
    measure_workload,
    summarize_benchmark,
)
from wetd.dedale_evaluation_models import (
    Cohort,
    ObservedProcessHour,
)
from wetd.dedale_experiment_matrix import temporal_configuration
from wetd.dedale_experiment_runner import build_research_evaluator
from wetd.experiment_freeze import (
    sha256_file,
    write_json_exclusive,
)
from wetd.experiment_runner import (
    environment_metadata,
    get_git_state,
)
from wetd.models import EventType, SysmonEvent

ROOT = Path(__file__).resolve().parents[1]

RULES = ROOT / "rules/dedale_research_rules.yaml"

CONFIG = ROOT / "configs/dedale_correlation.yaml"

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_benchmark_worker_verification.json"
)

HOUR = datetime(
    2025, 1, 7, 11, tzinfo=UTC
)

HOST = "WETD-LAB"

EXPECTED_UNITS = 3

EXPECTED_EVENTS = 4

EXPECTED_ALERTS = {
    "baseline": 4,
    "correlation": 1,
}


def make_event(
    record_id,
    timestamp,
    guid,
    event_id,
):
    """Create inert synthetic telemetry without executing a process."""
    fields = {}

    if event_id == 11:
        fields["TargetFilename"] = (
            r"C:\Users\Test\Downloads\sample.exe"
        )

    return SysmonEvent(
        event_id=EventType(event_id),
        record_id=record_id,
        timestamp=timestamp,
        process_guid=guid,
        process_id=4200,
        image=r"C:\Windows\System32\cmd.exe",
        computer=HOST,
        fields=fields,
    )


def make_unit(
    guid,
    hour,
    events,
):
    """Construct an unlabelled synthetic process-hour."""
    return ObservedProcessHour(
        cohort=Cohort.ATTACK_PERIOD,
        computer=HOST,
        process_guid=guid,
        source_hour=hour,
        events=tuple(events),
        strict_label_keys=frozenset(),
        extended_label_keys=frozenset(),
    )


def synthetic_workload():
    """Create within-hour and cross-hour correlation test cases."""
    first_guid = UUID(int=1001)
    second_guid = UUID(int=2001)

    next_hour = HOUR + timedelta(hours=1)

    process_before_boundary = make_event(
        record_id=1001,
        timestamp=next_hour - timedelta(seconds=5),
        guid=first_guid,
        event_id=1,
    )

    file_after_boundary = make_event(
        record_id=1002,
        timestamp=next_hour + timedelta(seconds=5),
        guid=first_guid,
        event_id=11,
    )

    process_within_hour = make_event(
        record_id=2001,
        timestamp=HOUR + timedelta(seconds=10),
        guid=second_guid,
        event_id=1,
    )

    file_within_hour = make_event(
        record_id=2002,
        timestamp=HOUR + timedelta(seconds=20),
        guid=second_guid,
        event_id=11,
    )

    units = (
        make_unit(
            first_guid,
            HOUR,
            [process_before_boundary],
        ),
        make_unit(
            first_guid,
            next_hour,
            [file_after_boundary],
        ),
        make_unit(
            second_guid,
            HOUR,
            [
                process_within_hour,
                file_within_hour,
            ],
        ),
    )

    return build_workload(units)


def fingerprint():
    """Fingerprint code and research configuration inputs."""
    paths = {
        "verification_script": Path(__file__),
        "research_rules": RULES,
        "correlation_config": CONFIG,
        "benchmark_core": (
            ROOT / "src/wetd/dedale_benchmark.py"
        ),
        "benchmark_utilities": (
            ROOT / "src/wetd/benchmark.py"
        ),
        "dependency_lock": (
            ROOT / "requirements-lock.txt"
        ),
    }

    return {
        name: sha256_file(path)
        for name, path in paths.items()
    }


def worker(method, iterations):
    """Execute one synthetic measurement in a fresh Python process."""
    if iterations != 1:
        raise ValueError(
            "Exactly one workload iteration is required."
        )

    workload = synthetic_workload()

    evaluator = build_research_evaluator(
        RULES,
        CONFIG,
        temporal_configuration(30),
    )

    detector = (
        evaluator.baseline
        if method == "baseline"
        else evaluator.correlation
    )

    measurement = measure_workload(
        workload,
        method,
        detector,
    )

    if measurement.event_count != EXPECTED_EVENTS:
        raise RuntimeError(
            "Unexpected worker event count."
        )

    if measurement.alert_count != EXPECTED_ALERTS[method]:
        raise RuntimeError(
            "Unexpected synthetic alert count."
        )

    print(
        json.dumps(
            asdict(measurement),
            allow_nan=False,
        )
    )


def verify_hour_boundary():
    """Verify that correlation does not cross OPHU boundaries."""
    workload = synthetic_workload()

    evaluator = build_research_evaluator(
        RULES,
        CONFIG,
        temporal_configuration(30),
    )

    cross_hour_units = [
        unit
        for unit in workload.units
        if unit.process_guid == UUID(int=1001)
    ]

    combined = tuple(
        event
        for unit in cross_hour_units
        for event in unit.events
    )

    combined_alerts = evaluator.correlation.detect(
        combined
    )

    isolated_alerts = [
        alert
        for unit in cross_hour_units
        for alert in evaluator.correlation.detect(
            unit.events
        )
    ]

    if len(combined_alerts) != 1:
        raise RuntimeError(
            "Synthetic cross-hour test is not discriminative."
        )

    if isolated_alerts:
        raise RuntimeError(
            "Cross-hour correlation was not prevented."
        )

    return {
        "same_host_and_process": True,
        "event_gap_seconds": 10,
        "correlation_window_seconds": 30,
        "combined_stream_alerts": 1,
        "isolated_process_hour_alerts": 0,
        "cross_hour_correlation_prevented": True,
    }


def run_verification():
    """Launch and validate twenty sequential synthetic workers."""
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 70)
    print("WETD - ISOLATED BENCHMARK WORKER VERIFICATION")
    print("=" * 70)

    git_before = get_git_state(ROOT)

    hashes_before = fingerprint()

    workload = synthetic_workload()

    boundary = verify_hour_boundary()

    measurements = []

    for repetition, method in benchmark_schedule():
        print(
            f"Repetition {repetition:02d}/10 "
            f"- {method}"
        )

        measurement = run_isolated_benchmark(
            method=method,
            script=Path(__file__),
            iterations=1,
            timeout_seconds=120,
        )

        measurements.append(measurement)

    summary = summarize_benchmark(
        measurements,
        EXPECTED_EVENTS,
    )

    checks = {
        "expected_workload_units": (
            workload.unit_count == EXPECTED_UNITS
        ),
        "expected_workload_events": (
            workload.event_count == EXPECTED_EVENTS
        ),
        "twenty_worker_invocations_completed": (
            len(measurements) == 20
        ),
        "ten_baseline_workers": (
            sum(
                item.method == "baseline"
                for item in measurements
            ) == 10
        ),
        "ten_correlation_workers": (
            sum(
                item.method == "correlation"
                for item in measurements
            ) == 10
        ),
        "identical_event_counts": all(
            item.event_count == EXPECTED_EVENTS
            for item in measurements
        ),
        "single_iteration_per_worker": all(
            item.iterations == 1
            for item in measurements
        ),
        "expected_baseline_alert_counts": all(
            item.alert_count == EXPECTED_ALERTS["baseline"]
            for item in measurements
            if item.method == "baseline"
        ),
        "expected_correlation_alert_counts": all(
            item.alert_count == EXPECTED_ALERTS["correlation"]
            for item in measurements
            if item.method == "correlation"
        ),
        "counterbalanced_schedule_verified": (
            summary["paired_repetitions"] == 10
            and summary["measurements"] == 20
        ),
        "cross_hour_correlation_prevented": (
            boundary["cross_hour_correlation_prevented"]
        ),
        "positive_wall_clock_measurements": all(
            item.execution_time_ms > 0
            for item in measurements
        ),
        "input_fingerprints_preserved": (
            fingerprint() == hashes_before
        ),
        "git_state_preserved": (
            get_git_state(ROOT) == git_before
        ),
    }

    passed = all(checks.values())

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "19.6.3",
        "experiment_id": "WETD-BENCH-VERIFY-001",
        "purpose": "synthetic_worker_verification",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "git_commit": git_before.commit,
        "git_dirty": git_before.dirty,
        "environment": environment_metadata(),
        "fingerprint": hashes_before,
        "workload": workload.to_dict(),
        "hour_boundary_verification": boundary,
        "benchmark": summary,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "real_dataset_loaded": False,
        "held_out_detection_executed": False,
        "final_experimental_result": False,
        "configuration_frozen": False,
    }

    write_json_exclusive(
        OUTPUT,
        report,
    )

    print()
    print(json.dumps({
        "workload_units": workload.unit_count,
        "workload_events": workload.event_count,
        "worker_processes": len(measurements),
        "baseline_alerts_per_worker": (
            EXPECTED_ALERTS["baseline"]
        ),
        "correlation_alerts_per_worker": (
            EXPECTED_ALERTS["correlation"]
        ),
        "hour_boundary_verification": boundary,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "evidence_sha256": sha256_file(OUTPUT),
        "evidence_file": str(OUTPUT.relative_to(ROOT)),
        "final_experimental_result": False,
    }, indent=2))

    if not passed:
        raise SystemExit(
            "Benchmark worker verification failed."
        )

    print()
    print("ISOLATED BENCHMARK WORKER VERIFICATION: PASSED")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--worker",
        choices=("baseline", "correlation"),
    )

    parser.add_argument(
        "--iterations",
        type=int,
        default=1,
    )

    args = parser.parse_args()

    if args.worker is not None:
        worker(
            args.worker,
            args.iterations,
        )
    else:
        run_verification()


if __name__ == "__main__":
    main()