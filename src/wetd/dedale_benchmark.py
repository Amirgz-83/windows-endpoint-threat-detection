"""Measure computational costs of predefined DEDALE detectors."""

from collections.abc import Iterable
from dataclasses import dataclass

from wetd.benchmark import (
    BenchmarkMeasurement,
    counterbalanced_order,
    measure_detection,
    relative_overhead_percent,
    summarize_measurements,
    summarize_values,
)
from wetd.dedale_evaluation_models import ObservedProcessHour
from wetd.dedale_experiment_matrix import (
    BENCHMARK_REPETITIONS,
    EXPECTED_BENCHMARK_WORKERS,
)
from wetd.dedale_experiment_runner import (
    validate_execution_population,
)

VALID_METHODS = ("baseline", "correlation")


class DedaleBenchmarkError(ValueError):
    """Indicate an invalid DEDALE benchmark configuration."""


@dataclass(frozen=True, slots=True)
class BenchmarkWorkload:
    """Represent an immutable collection of observed process-hours."""

    units: tuple[ObservedProcessHour, ...]

    def __post_init__(self):
        if not isinstance(self.units, tuple):
            raise DedaleBenchmarkError(
                "Benchmark workload must be immutable"
            )

        population = validate_execution_population(
            self.units
        )

        if self.units != population:
            raise DedaleBenchmarkError(
                "Benchmark workload order is not canonical"
            )

    @property
    def unit_count(self) -> int:
        """Return the number of evaluation units."""
        return len(self.units)

    @property
    def event_count(self) -> int:
        """Return the number of original events."""
        return sum(
            unit.event_count
            for unit in self.units
        )

    @property
    def telemetry(self) -> tuple:
        """Return telemetry grouped by original evaluation unit."""
        return tuple(
            unit.events
            for unit in self.units
        )

    def to_dict(self) -> dict:
        """Return aggregate workload metadata."""
        return {
            "evaluation_unit": "observed_process_hour",
            "unit_count": self.unit_count,
            "event_count": self.event_count,
            "telemetry_loss_percentage": 0,
            "reset_detector_state_per_unit": True,
        }


def build_workload(
    units: Iterable[ObservedProcessHour],
) -> BenchmarkWorkload:
    """Create a validated and canonically ordered workload."""
    return BenchmarkWorkload(
        units=validate_execution_population(units)
    )


def measure_workload(
    workload: BenchmarkWorkload,
    method: str,
    detector,
) -> BenchmarkMeasurement:
    """Measure detector execution without loading or scoring data."""
    if not isinstance(workload, BenchmarkWorkload):
        raise DedaleBenchmarkError(
            "Invalid benchmark workload"
        )

    if method not in VALID_METHODS:
        raise DedaleBenchmarkError(
            "Invalid benchmark method"
        )

    detect = getattr(detector, "detect", None)

    if not callable(detect):
        raise DedaleBenchmarkError(
            "Detector does not provide a detection method"
        )

    telemetry = workload.telemetry

    event_count = workload.event_count

    def detect_workload():
        alerts = []

        for events in telemetry:
            alerts.extend(
                detect(events)
            )

        return alerts

    return measure_detection(
        method=method,
        detect=detect_workload,
        event_count=event_count,
        iterations=1,
    )


def benchmark_schedule() -> tuple[tuple[int, str], ...]:
    """Return the predefined counterbalanced worker schedule."""
    return tuple(
        (repetition + 1, method)
        for repetition in range(BENCHMARK_REPETITIONS)
        for method in counterbalanced_order(repetition)
    )


def validate_measurement(
    measurement: BenchmarkMeasurement,
    expected_events: int,
) -> None:
    """Validate benchmark measurements before aggregation."""
    if not isinstance(
        measurement,
        BenchmarkMeasurement,
    ):
        raise DedaleBenchmarkError(
            "Invalid benchmark measurement"
        )

    if measurement.method not in VALID_METHODS:
        raise DedaleBenchmarkError(
            "Invalid measurement method"
        )

    if measurement.event_count != expected_events:
        raise DedaleBenchmarkError(
            "Benchmark event count mismatch"
        )

    if measurement.iterations != 1:
        raise DedaleBenchmarkError(
            "Benchmark requires exactly one workload iteration"
        )

    if measurement.execution_time_ms <= 0:
        raise DedaleBenchmarkError(
            "Invalid wall-clock execution time"
        )

    if measurement.cpu_time_ms < 0:
        raise DedaleBenchmarkError(
            "Invalid CPU time"
        )

    if measurement.alert_count < 0:
        raise DedaleBenchmarkError(
            "Invalid alert count"
        )

    if (
        measurement.initial_rss_bytes < 0
        or measurement.final_rss_bytes < 0
    ):
        raise DedaleBenchmarkError(
            "Invalid memory measurement"
        )

    if measurement.peak_rss_bytes is not None:
        if measurement.peak_rss_bytes < max(
            measurement.initial_rss_bytes,
            measurement.final_rss_bytes,
        ):
            raise DedaleBenchmarkError(
                "Peak RSS accounting mismatch"
            )


def measurement_throughput(
    measurement: BenchmarkMeasurement,
) -> float:
    """Calculate processed events per second."""
    return (
        measurement.event_count
        / (measurement.execution_time_ms / 1000)
    )


def summarize_benchmark(
    measurements: Iterable[BenchmarkMeasurement],
    expected_events: int,
) -> dict:
    """Aggregate the complete paired benchmark schedule."""
    observations = tuple(measurements)

    schedule = benchmark_schedule()

    if len(observations) != EXPECTED_BENCHMARK_WORKERS:
        raise DedaleBenchmarkError(
            "Incomplete benchmark worker population"
        )

    grouped = {
        method: []
        for method in VALID_METHODS
    }

    paired_wall_overheads = []
    paired_cpu_overheads = []
    paired_rss_differences = []

    for measurement, (_, expected_method) in zip(
        observations,
        schedule,
        strict=True,
    ):
        validate_measurement(
            measurement,
            expected_events,
        )

        if measurement.method != expected_method:
            raise DedaleBenchmarkError(
                "Benchmark execution order mismatch"
            )

        grouped[measurement.method].append(
            measurement
        )

    for method, items in grouped.items():
        alert_counts = {
            item.alert_count
            for item in items
        }

        if len(alert_counts) != 1:
            raise DedaleBenchmarkError(
                f"Inconsistent benchmark alert counts: {method}"
            )

    for index in range(BENCHMARK_REPETITIONS):
        baseline = grouped["baseline"][index]
        correlation = grouped["correlation"][index]

        wall_overhead = relative_overhead_percent(
            baseline.execution_time_ms,
            correlation.execution_time_ms,
        )

        if wall_overhead is not None:
            paired_wall_overheads.append(
                wall_overhead
            )

        cpu_overhead = relative_overhead_percent(
            baseline.cpu_time_ms,
            correlation.cpu_time_ms,
        )

        if cpu_overhead is not None:
            paired_cpu_overheads.append(
                cpu_overhead
            )

        if (
            baseline.peak_rss_bytes is not None
            and correlation.peak_rss_bytes is not None
        ):
            paired_rss_differences.append(
                correlation.peak_rss_bytes
                - baseline.peak_rss_bytes
            )

    summaries = {}

    for method, items in grouped.items():
        summary = summarize_measurements(items)

        summary["events_per_second"] = (
            summarize_values([
                measurement_throughput(item)
                for item in items
            ])
        )

        summary["initial_rss_bytes"] = (
            summarize_values([
                item.initial_rss_bytes
                for item in items
            ])
        )

        summary["final_rss_bytes"] = (
            summarize_values([
                item.final_rss_bytes
                for item in items
            ])
        )

        summaries[method] = summary

    return {
        "schema_version": 1,
        "experiment_id": "EXP-06",
        "event_count": expected_events,
        "paired_repetitions": BENCHMARK_REPETITIONS,
        "measurements": len(observations),
        "methods": summaries,
        "paired_effects": {
            "wall_time_overhead_percent": (
                summarize_values(
                    paired_wall_overheads
                )
                if paired_wall_overheads
                else None
            ),
            "cpu_time_overhead_percent": (
                summarize_values(
                    paired_cpu_overheads
                )
                if paired_cpu_overheads
                else None
            ),
            "peak_rss_difference_bytes": (
                summarize_values(
                    paired_rss_differences
                )
                if paired_rss_differences
                else None
            ),
        },
        "execution_schedule": [
            {
                "repetition": repetition,
                "method": method,
            }
            for repetition, method in schedule
        ],
        "observations": [
            item.to_dict()
            for item in observations
        ],
        "measurement_policy": {
            "dataset_loading_timed": False,
            "ground_truth_scoring_timed": False,
            "evaluator_integrity_checks_timed": False,
            "peak_rss_scope": (
                "whole_worker_process_lifetime"
            ),
            "rss_is_detector_only_allocation": False,
            "formal_significance_testing_performed": False,
        },
    }