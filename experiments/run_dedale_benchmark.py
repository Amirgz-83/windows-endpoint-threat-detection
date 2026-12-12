"""Execute the authorized DEDALE computational benchmark."""

import argparse
import json
import os
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from wetd.benchmark import BenchmarkMeasurement
from wetd.dedale_benchmark import (
    benchmark_schedule,
    build_workload,
    measure_workload,
    summarize_benchmark,
    validate_measurement,
)
from wetd.dedale_experiment_freeze import require_checks
from wetd.dedale_experiment_matrix import temporal_configuration
from wetd.dedale_experiment_runner import build_research_evaluator
from wetd.dedale_freeze_enforcement import verify_research_freeze
from wetd.dedale_research_execution import (
    EXPECTED_EVENTS,
    EXPECTED_UNITS,
    OUTPUT_DIRECTORY,
    PRIMARY_CONFIGURATION_ID,
    load_research_population,
    verify_primary_completion,
)
from wetd.experiment_freeze import (
    read_json_object,
    sha256_file,
    write_json_exclusive,
)

ROOT = Path(__file__).resolve().parents[1]

EXPERIMENT_ID = "EXP-06"

RULES = ROOT / "rules/dedale_research_rules.yaml"

CONFIG = ROOT / "configs/dedale_correlation.yaml"

TIMEOUT_SECONDS = 600

VALID_METHODS = ("baseline", "correlation")


class BenchmarkExecutionError(ValueError):
    """Indicate an invalid production benchmark execution."""


def primary_alert_counts(expected_freeze_sha256):
    """Read verified alert totals from the primary experiment."""
    receipt = verify_primary_completion(
        ROOT,
        expected_freeze_sha256,
    )

    directory = (
        ROOT
        / OUTPUT_DIRECTORY
        / PRIMARY_CONFIGURATION_ID
    )

    manifest_path = directory / "evidence_manifest.json"

    manifest_hash = sha256_file(manifest_path)

    if manifest_hash != receipt["evidence_manifest_sha256"]:
        raise BenchmarkExecutionError(
            "Primary evidence fingerprint mismatch"
        )

    summary = read_json_object(
        directory / "summary.json"
    )

    strict = summary["scientific_summary"]["profiles"]["class_1"]

    extended = summary["scientific_summary"]["profiles"]["class_1_and_2"]

    strict_volume = strict["alert_volume"]

    extended_volume = extended["alert_volume"]

    require_checks({
        "primary_alert_volume_profile_independent": (
            strict_volume == extended_volume
        ),
        "primary_full_population": (
            summary["evaluation_units"] == EXPECTED_UNITS
        ),
        "primary_full_telemetry": (
            summary["retained_events"] == EXPECTED_EVENTS
        ),
    })

    counts = {
        "baseline": strict_volume["baseline_alert_count"],
        "correlation": strict_volume["correlation_alert_count"],
    }

    for count in counts.values():
        if type(count) is not int or count < 0:
            raise BenchmarkExecutionError(
                "Invalid primary alert count"
            )

    if sha256_file(manifest_path) != manifest_hash:
        raise BenchmarkExecutionError(
            "Primary evidence changed while reading"
        )

    return counts, manifest_hash


def execute_worker(method, expected_freeze_sha256):
    """Measure one detector in a fresh authorized Python process."""
    if method not in VALID_METHODS:
        raise BenchmarkExecutionError(
            "Invalid benchmark method"
        )

    freeze_before = verify_research_freeze(
        ROOT,
        expected_freeze_sha256,
    )

    expected_alerts, primary_hash = primary_alert_counts(
        expected_freeze_sha256
    )

    population = load_research_population(ROOT)

    workload = build_workload(population)

    require_checks({
        "expected_workload_units": (
            workload.unit_count == EXPECTED_UNITS
        ),
        "expected_workload_events": (
            workload.event_count == EXPECTED_EVENTS
        ),
    })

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

    validate_measurement(
        measurement,
        EXPECTED_EVENTS,
    )

    require_checks({
        "measurement_method_matches": (
            measurement.method == method
        ),
        "primary_alert_count_matches": (
            measurement.alert_count == expected_alerts[method]
        ),
        "freeze_preserved": (
            verify_research_freeze(
                ROOT,
                expected_freeze_sha256,
            ) == freeze_before
        ),
        "primary_evidence_preserved": (
            primary_alert_counts(expected_freeze_sha256)
            == (expected_alerts, primary_hash)
        ),
    })

    return {
        "schema_version": 1,
        "record_type": "dedale_benchmark_worker",
        "experiment_id": EXPERIMENT_ID,
        "process_id": os.getpid(),
        "parent_process_id": os.getppid(),
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "freeze_sha256": expected_freeze_sha256,
        "primary_evidence_manifest_sha256": primary_hash,
        "git_commit": freeze_before["inputs"]["git_commit"],
        "workload": workload.to_dict(),
        "measurement": asdict(measurement),
        "primary_alert_count_verified": True,
        "configuration_frozen": True,
    }


def launch_worker(method, expected_freeze_sha256):
    """Start one sequential subprocess using the current interpreter."""
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "worker",
        "--method",
        method,
        "--freeze-sha256",
        expected_freeze_sha256,
    ]

    completed = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=TIMEOUT_SECONDS,
    )

    try:
        document = json.loads(completed.stdout)

    except ValueError as error:
        raise BenchmarkExecutionError(
            "Worker returned invalid JSON"
        ) from error

    if not isinstance(document, dict):
        raise BenchmarkExecutionError(
            "Worker returned an invalid evidence document"
        )

    return document


def validate_worker_document(
    document,
    method,
    expected_freeze_sha256,
    expected_alerts,
    primary_hash,
    git_commit,
):
    """Validate worker provenance and measurement accounting."""
    require_checks({
        "worker_schema": (
            type(document.get("schema_version")) is int
            and document["schema_version"] == 1
        ),
        "worker_record_type": (
            document.get("record_type")
            == "dedale_benchmark_worker"
        ),
        "worker_experiment": (
            document.get("experiment_id") == EXPERIMENT_ID
        ),
        "worker_process_identity": (
            type(document.get("process_id")) is int
            and document["process_id"] > 0
            and document["process_id"] != os.getpid()
            and document.get("parent_process_id") == os.getpid()
        ),
        "worker_freeze_matches": (
            document.get("freeze_sha256")
            == expected_freeze_sha256
        ),
        "worker_git_commit_matches": (
            document.get("git_commit") == git_commit
        ),
        "worker_primary_evidence_matches": (
            document.get("primary_evidence_manifest_sha256")
            == primary_hash
        ),
        "worker_expected_units": (
            document["workload"]["unit_count"]
            == EXPECTED_UNITS
        ),
        "worker_expected_events": (
            document["workload"]["event_count"]
            == EXPECTED_EVENTS
        ),
        "worker_complete_telemetry": (
            document["workload"]["telemetry_loss_percentage"]
            == 0
        ),
        "worker_hour_isolation": (
            document["workload"]["reset_detector_state_per_unit"]
            is True
        ),
        "worker_alert_count_verified": (
            document.get("primary_alert_count_verified")
            is True
        ),
        "worker_configuration_frozen": (
            document.get("configuration_frozen")
            is True
        ),
    })

    measurement = BenchmarkMeasurement(
        **document["measurement"]
    )

    validate_measurement(
        measurement,
        EXPECTED_EVENTS,
    )

    require_checks({
        "worker_measurement_method": (
            measurement.method == method
        ),
        "worker_measurement_alert_count": (
            measurement.alert_count == expected_alerts[method]
        ),
    })

    return measurement


def file_metadata(path):
    """Fingerprint one benchmark evidence file."""
    return {
        "filename": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def run_benchmark(expected_freeze_sha256):
    """Execute the complete predefined benchmark without overwriting evidence."""
    freeze = verify_research_freeze(
        ROOT,
        expected_freeze_sha256,
    )

    git_commit = freeze["inputs"]["git_commit"]

    expected_alerts, primary_hash = primary_alert_counts(
        expected_freeze_sha256
    )

    output_root = ROOT / OUTPUT_DIRECTORY

    directory = output_root / EXPERIMENT_ID

    receipt_path = (
        output_root / f"{EXPERIMENT_ID}.receipt.json"
    )

    if directory.exists() or receipt_path.exists():
        raise BenchmarkExecutionError(
            "Existing benchmark evidence must not be overwritten"
        )

    directory.mkdir(
        parents=True,
        exist_ok=False,
    )

    measurements = []

    inventory = []

    worker_processes = []

    for repetition, method in benchmark_schedule():
        print(
            f"EXP-06 | Pair {repetition:02d}/10 | {method}",
            flush=True,
            file=sys.stderr,
        )

        document = launch_worker(
            method,
            expected_freeze_sha256,
        )

        measurement = validate_worker_document(
            document,
            method,
            expected_freeze_sha256,
            expected_alerts,
            primary_hash,
            git_commit,
        )

        document["repetition"] = repetition

        path = (
            directory
            / f"worker_{repetition:02d}_{method}.json"
        )

        write_json_exclusive(path, document)

        inventory.append(
            file_metadata(path)
        )

        measurements.append(measurement)

        worker_processes.append({
            "repetition": repetition,
            "method": method,
            "process_id": document["process_id"],
        })

    require_checks({
        "complete_worker_schedule": (
            len(measurements) == 20
        ),
        "freeze_preserved_after_workers": (
            verify_research_freeze(
                ROOT,
                expected_freeze_sha256,
            ) == freeze
        ),
        "primary_evidence_preserved_after_workers": (
            primary_alert_counts(expected_freeze_sha256)
            == (expected_alerts, primary_hash)
        ),
    })

    summary = summarize_benchmark(
        measurements,
        EXPECTED_EVENTS,
    )

    summary.update({
        "project": "WETD",
        "protocol_id": "WETD-EXP-002",
        "freeze_sha256": expected_freeze_sha256,
        "git_commit": git_commit,
        "environment": freeze["inputs"]["environment"],
        "workload_units": EXPECTED_UNITS,
        "primary_evidence_manifest_sha256": primary_hash,
        "expected_primary_alert_counts": expected_alerts,
        "worker_processes": worker_processes,
        "sequential_execution": True,
        "primary_alert_count_consistency_verified": True,
        "configuration_frozen": True,
        "final_experimental_result": True,
    })

    summary_path = directory / "benchmark_summary.json"

    write_json_exclusive(
        summary_path,
        summary,
    )

    inventory.append(
        file_metadata(summary_path)
    )

    for entry in inventory:
        path = directory / entry["filename"]

        if file_metadata(path) != entry:
            raise BenchmarkExecutionError(
                "Benchmark evidence changed during execution"
            )

    manifest = {
        "schema_version": 1,
        "record_type": "dedale_benchmark_evidence_manifest",
        "experiment_id": EXPERIMENT_ID,
        "status": "completed",
        "freeze_sha256": expected_freeze_sha256,
        "worker_count": len(measurements),
        "files": inventory,
        "private_evidence": True,
    }

    manifest_path = directory / "evidence_manifest.json"

    write_json_exclusive(
        manifest_path,
        manifest,
    )

    manifest_hash = sha256_file(manifest_path)

    require_checks({
        "freeze_preserved_before_receipt": (
            verify_research_freeze(
                ROOT,
                expected_freeze_sha256,
            ) == freeze
        ),
        "manifest_preserved_before_receipt": (
            sha256_file(manifest_path)
            == manifest_hash
        ),
        "all_worker_evidence_preserved": all(
            file_metadata(directory / entry["filename"]) == entry
            for entry in inventory
        ),
        "primary_evidence_preserved_before_receipt": (
            primary_alert_counts(expected_freeze_sha256)
            == (expected_alerts, primary_hash)
        ),
    })

    receipt = {
        "schema_version": 1,
        "record_type": "dedale_benchmark_receipt",
        "experiment_id": EXPERIMENT_ID,
        "status": "completed",
        "freeze_sha256": expected_freeze_sha256,
        "git_commit": git_commit,
        "worker_count": len(measurements),
        "paired_repetitions": 10,
        "workload_units": EXPECTED_UNITS,
        "workload_events": EXPECTED_EVENTS,
        "evidence_manifest_sha256": manifest_hash,
        "primary_evidence_manifest_sha256": primary_hash,
        "configuration_frozen": True,
        "final_experimental_result": True,
    }

    write_json_exclusive(
        receipt_path,
        receipt,
    )

    return receipt


def build_parser():
    """Require explicit benchmark execution arguments."""
    parser = argparse.ArgumentParser(
        description=__doc__
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    run = commands.add_parser(
        "run",
        help="Execute the approved EXP-06 benchmark.",
    )

    run.add_argument(
        "--freeze-sha256",
        required=True,
    )

    worker = commands.add_parser(
        "worker",
        help="Execute one authorized benchmark worker.",
    )

    worker.add_argument(
        "--method",
        choices=VALID_METHODS,
        required=True,
    )

    worker.add_argument(
        "--freeze-sha256",
        required=True,
    )

    return parser


def main():
    """Execute one explicitly selected benchmark command."""
    args = build_parser().parse_args()

    if args.command == "worker":
        result = execute_worker(
            args.method,
            args.freeze_sha256,
        )

    else:
        result = run_benchmark(
            args.freeze_sha256
        )

    print(json.dumps(
        result,
        indent=2,
        allow_nan=False,
    ))


if __name__ == "__main__":
    main()