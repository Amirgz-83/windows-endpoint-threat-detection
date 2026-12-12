"""Verify DEDALE benchmark workloads and paired aggregation."""

from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from tests.dedale_test_helpers import make_unit
from wetd.benchmark import BenchmarkMeasurement
from wetd.dedale_benchmark import (
    BenchmarkWorkload,
    DedaleBenchmarkError,
    benchmark_schedule,
    build_workload,
    measure_workload,
    measurement_throughput,
    summarize_benchmark,
    validate_measurement,
)
from wetd.dedale_evaluation_models import Cohort
from wetd.dedale_experiment_matrix import temporal_configuration
from wetd.dedale_experiment_runner import (
    build_research_evaluator,
)

ROOT = Path(__file__).resolve().parents[1]

RULES = ROOT / "rules/dedale_research_rules.yaml"

CONFIG = ROOT / "configs/dedale_correlation.yaml"


@pytest.fixture
def units():
    """Create synthetic units without accessing real datasets."""
    return (
        make_unit(
            record_id=1001,
            correlated=False,
        ),
        make_unit(
            record_id=2001,
            cohort=Cohort.NEGATIVE_CONTROL,
            correlated=False,
        ),
        make_unit(
            record_id=3001,
            correlated=False,
            matching=False,
        ),
    )


@pytest.fixture
def workload(units):
    return build_workload(units)


@pytest.fixture
def evaluator():
    return build_research_evaluator(
        RULES,
        CONFIG,
        temporal_configuration(30),
    )


def fake_measurement(method):
    """Construct a deterministic benchmark observation."""
    baseline = method == "baseline"

    return BenchmarkMeasurement(
        method=method,
        event_count=1000,
        alert_count=10 if baseline else 2,
        iterations=1,
        execution_time_ms=100.0 if baseline else 150.0,
        cpu_time_ms=80.0 if baseline else 100.0,
        initial_rss_bytes=1000000,
        final_rss_bytes=1200000,
        peak_rss_bytes=(
            1500000 if baseline else 2000000
        ),
    )


@pytest.fixture
def measurements():
    return tuple(
        fake_measurement(method)
        for _, method in benchmark_schedule()
    )


def test_workload_accounting(workload):
    assert workload.unit_count == 3
    assert workload.event_count == 3
    assert len(workload.telemetry) == 3


def test_workload_order_independent(units):
    assert build_workload(units) == (
        build_workload(reversed(units))
    )


def test_mutable_workload_rejected(units):
    with pytest.raises(DedaleBenchmarkError):
        BenchmarkWorkload(list(units))


def test_noncanonical_workload_rejected(workload):
    with pytest.raises(
        DedaleBenchmarkError,
        match="order is not canonical",
    ):
        BenchmarkWorkload(
            tuple(reversed(workload.units))
        )


def test_workload_metadata(workload):
    metadata = workload.to_dict()

    assert metadata["unit_count"] == 3
    assert metadata["event_count"] == 3
    assert metadata["telemetry_loss_percentage"] == 0

    assert (
        metadata["reset_detector_state_per_unit"]
        is True
    )


def test_schedule_size():
    assert len(benchmark_schedule()) == 20


def test_schedule_method_balance():
    counts = Counter(
        method
        for _, method in benchmark_schedule()
    )

    assert counts == {
        "baseline": 10,
        "correlation": 10,
    }


def test_counterbalanced_execution_order():
    schedule = benchmark_schedule()

    assert schedule[:4] == (
        (1, "baseline"),
        (1, "correlation"),
        (2, "correlation"),
        (2, "baseline"),
    )


def test_schedule_contains_complete_pairs():
    counts = Counter(
        repetition
        for repetition, _ in benchmark_schedule()
    )

    assert counts == {
        index: 2
        for index in range(1, 11)
    }


def test_baseline_workload_measurement(
    workload,
    evaluator,
):
    measurement = measure_workload(
        workload,
        "baseline",
        evaluator.baseline,
    )

    assert measurement.event_count == 3
    assert measurement.alert_count == 2
    assert measurement.iterations == 1
    assert measurement.execution_time_ms > 0


def test_correlation_workload_measurement(
    workload,
    evaluator,
):
    measurement = measure_workload(
        workload,
        "correlation",
        evaluator.correlation,
    )

    assert measurement.event_count == 3
    assert measurement.alert_count == 0
    assert measurement.iterations == 1


def test_invalid_workload_rejected(evaluator):
    with pytest.raises(DedaleBenchmarkError):
        measure_workload(
            None,
            "baseline",
            evaluator.baseline,
        )


def test_invalid_method_rejected(
    workload,
    evaluator,
):
    with pytest.raises(DedaleBenchmarkError):
        measure_workload(
            workload,
            "unknown",
            evaluator.baseline,
        )


def test_invalid_detector_rejected(workload):
    with pytest.raises(DedaleBenchmarkError):
        measure_workload(
            workload,
            "baseline",
            None,
        )


def test_detector_called_once_per_unit(workload):
    calls = []

    class RecordingDetector:
        def detect(self, events):
            calls.append(events)
            return []

    measure_workload(
        workload,
        "baseline",
        RecordingDetector(),
    )

    assert tuple(calls) == workload.telemetry


def test_valid_measurement():
    validate_measurement(
        fake_measurement("baseline"),
        1000,
    )


def test_invalid_measurement_type():
    with pytest.raises(DedaleBenchmarkError):
        validate_measurement(None, 1000)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("method", "unknown"),
        ("event_count", 999),
        ("iterations", 2),
        ("execution_time_ms", 0),
        ("cpu_time_ms", -1),
        ("alert_count", -1),
        ("initial_rss_bytes", -1),
        ("final_rss_bytes", -1),
        ("peak_rss_bytes", 1),
    ],
)
def test_invalid_measurements_rejected(field, value):
    measurement = replace(
        fake_measurement("baseline"),
        **{field: value},
    )

    with pytest.raises(DedaleBenchmarkError):
        validate_measurement(
            measurement,
            1000,
        )


def test_throughput_calculation():
    measurement = fake_measurement(
        "baseline"
    )

    assert measurement_throughput(
        measurement
    ) == pytest.approx(10000.0)


def test_complete_benchmark_summary(measurements):
    summary = summarize_benchmark(
        measurements,
        1000,
    )

    assert summary["paired_repetitions"] == 10
    assert summary["measurements"] == 20

    assert set(summary["methods"]) == {
        "baseline",
        "correlation",
    }

    assert len(summary["observations"]) == 20


def test_paired_wall_overhead(measurements):
    summary = summarize_benchmark(
        measurements,
        1000,
    )

    effect = summary["paired_effects"][
        "wall_time_overhead_percent"
    ]

    assert effect["median"] == pytest.approx(50.0)
    assert effect["count"] == 10
    assert effect["iqr"] == 0


def test_paired_cpu_overhead(measurements):
    summary = summarize_benchmark(
        measurements,
        1000,
    )

    effect = summary["paired_effects"][
        "cpu_time_overhead_percent"
    ]

    assert effect["median"] == pytest.approx(25.0)


def test_paired_rss_difference(measurements):
    summary = summarize_benchmark(
        measurements,
        1000,
    )

    effect = summary["paired_effects"][
        "peak_rss_difference_bytes"
    ]

    assert effect["median"] == 500000


def test_incomplete_measurements_rejected(
    measurements,
):
    with pytest.raises(
        DedaleBenchmarkError,
        match="Incomplete benchmark",
    ):
        summarize_benchmark(
            measurements[:-1],
            1000,
        )


def test_invalid_execution_order_rejected(
    measurements,
):
    modified = (
        measurements[1],
        measurements[0],
        *measurements[2:],
    )

    with pytest.raises(
        DedaleBenchmarkError,
        match="execution order mismatch",
    ):
        summarize_benchmark(
            modified,
            1000,
        )


def test_inconsistent_alert_counts_rejected(
    measurements,
):
    modified = (
        replace(
            measurements[0],
            alert_count=999,
        ),
        *measurements[1:],
    )

    with pytest.raises(
        DedaleBenchmarkError,
        match="Inconsistent benchmark alert counts",
    ):
        summarize_benchmark(
            modified,
            1000,
        )


def test_undefined_cpu_overhead(measurements):
    modified = tuple(
        replace(
            item,
            cpu_time_ms=0,
        )
        for item in measurements
    )

    summary = summarize_benchmark(
        modified,
        1000,
    )

    assert summary["paired_effects"][
        "cpu_time_overhead_percent"
    ] is None


def test_unavailable_peak_memory(measurements):
    modified = tuple(
        replace(
            item,
            peak_rss_bytes=None,
        )
        for item in measurements
    )

    summary = summarize_benchmark(
        modified,
        1000,
    )

    assert summary["paired_effects"][
        "peak_rss_difference_bytes"
    ] is None


def test_benchmark_measurement_policy(measurements):
    policy = summarize_benchmark(
        measurements,
        1000,
    )["measurement_policy"]

    assert policy["dataset_loading_timed"] is False
    assert policy["ground_truth_scoring_timed"] is False

    assert (
        policy["rss_is_detector_only_allocation"]
        is False
    )

    assert (
        policy["peak_rss_scope"]
        == "whole_worker_process_lifetime"
    )