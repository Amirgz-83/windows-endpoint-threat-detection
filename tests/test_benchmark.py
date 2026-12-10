"""Test isolated detector benchmarking and performance summaries."""

import json
import subprocess
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from wetd.benchmark import (
    MIB,
    BenchmarkMeasurement,
    counterbalanced_order,
    get_peak_rss_bytes,
    measure_detection,
    relative_overhead_percent,
    run_isolated_benchmark,
    summarize_measurements,
    summarize_values,
)


@pytest.fixture
def measurement():
    """Create a deterministic benchmark measurement."""
    return BenchmarkMeasurement(
        method="baseline",
        event_count=3,
        alert_count=1,
        iterations=100,
        execution_time_ms=20.0,
        cpu_time_ms=10.0,
        initial_rss_bytes=20 * MIB,
        final_rss_bytes=21 * MIB,
        peak_rss_bytes=24 * MIB,
    )


def test_execution_time_per_iteration(measurement):
    assert measurement.execution_time_per_iteration_ms == 0.2


def test_cpu_time_per_iteration(measurement):
    assert measurement.cpu_time_per_iteration_ms == 0.1


def test_cpu_utilization(measurement):
    assert measurement.cpu_utilization_percent == 50.0


def test_zero_execution_time(measurement):
    result = replace(
        measurement,
        execution_time_ms=0.0,
    )

    assert result.cpu_utilization_percent is None


def test_peak_memory_conversion(measurement):
    assert measurement.peak_rss_mib == 24.0


def test_unavailable_peak_memory(measurement):
    result = replace(
        measurement,
        peak_rss_bytes=None,
    )

    assert result.peak_rss_mib is None


def test_measurement_serialization(measurement):
    result = json.loads(
        json.dumps(measurement.to_dict())
    )

    assert result["method"] == "baseline"
    assert result["event_count"] == 3
    assert result["iterations"] == 100
    assert result["initial_rss_mib"] == 20.0
    assert result["final_rss_mib"] == 21.0
    assert result["peak_rss_mib"] == 24.0


def test_peak_working_set():
    memory = SimpleNamespace(
        rss=100,
        peak_wset=200,
    )

    assert get_peak_rss_bytes(memory) == 200


def test_peak_rss_attribute():
    memory = SimpleNamespace(
        rss=100,
        peak_rss=300,
    )

    assert get_peak_rss_bytes(memory) == 300


def test_missing_peak_memory_attribute():
    memory = SimpleNamespace(rss=100)

    assert get_peak_rss_bytes(memory) is None


def test_measure_detection():
    calls = []

    def detect():
        calls.append(1)
        return [object()]

    result = measure_detection(
        method="baseline",
        detect=detect,
        event_count=3,
        iterations=5,
    )

    assert len(calls) == 5
    assert result.event_count == 3
    assert result.alert_count == 1
    assert result.iterations == 5
    assert result.execution_time_ms >= 0
    assert result.cpu_time_ms >= 0
    assert result.initial_rss_bytes > 0
    assert result.final_rss_bytes > 0


def test_invalid_benchmark_method():
    with pytest.raises(
        ValueError,
        match="Invalid benchmark method",
    ):
        measure_detection(
            method="unknown",
            detect=lambda: [],
            event_count=3,
        )


@pytest.mark.parametrize(
    "event_count",
    [0, -1, True, 1.5],
)
def test_invalid_event_count(event_count):
    with pytest.raises(
        ValueError,
        match="Event count",
    ):
        measure_detection(
            method="baseline",
            detect=lambda: [],
            event_count=event_count,
        )


@pytest.mark.parametrize(
    "iterations",
    [0, -1, True, 100001],
)
def test_invalid_iteration_count(iterations):
    with pytest.raises(
        ValueError,
        match="Iterations must",
    ):
        measure_detection(
            method="baseline",
            detect=lambda: [],
            event_count=3,
            iterations=iterations,
        )


def test_summary_statistics():
    result = summarize_values(
        [1.0, 2.0, 3.0, 4.0, 5.0]
    )

    assert result["count"] == 5
    assert result["minimum"] == 1.0
    assert result["maximum"] == 5.0
    assert result["median"] == 3.0
    assert result["q1"] == 2.0
    assert result["q3"] == 4.0
    assert result["iqr"] == 2.0


def test_single_observation_summary():
    result = summarize_values([5.0])

    assert result["median"] == 5.0
    assert result["q1"] == 5.0
    assert result["q3"] == 5.0
    assert result["iqr"] == 0.0


def test_empty_summary_rejected():
    with pytest.raises(ValueError):
        summarize_values([])


def test_positive_overhead():
    assert relative_overhead_percent(
        10.0,
        15.0,
    ) == 50.0


def test_negative_overhead():
    assert relative_overhead_percent(
        10.0,
        5.0,
    ) == -50.0


def test_undefined_overhead():
    assert relative_overhead_percent(
        0.0,
        5.0,
    ) is None


def test_counterbalanced_order():
    assert counterbalanced_order(0) == (
        "baseline",
        "correlation",
    )

    assert counterbalanced_order(1) == (
        "correlation",
        "baseline",
    )


@pytest.mark.parametrize(
    "repetition",
    [-1, True, 1.5],
)
def test_invalid_repetition(repetition):
    with pytest.raises(ValueError):
        counterbalanced_order(repetition)


def test_summarize_measurements(measurement):
    result = summarize_measurements(
        [
            measurement,
            replace(
                measurement,
                execution_time_ms=40.0,
            ),
        ]
    )

    assert result["repetitions"] == 2

    assert result[
        "execution_time_per_iteration_ms"
    ]["median"] == pytest.approx(0.3)

    assert result[
        "peak_rss_mib"
    ]["median"] == 24.0


def test_empty_measurements_rejected():
    with pytest.raises(ValueError):
        summarize_measurements([])


def test_mixed_methods_rejected(measurement):
    with pytest.raises(
        ValueError,
        match="different detection methods",
    ):
        summarize_measurements(
            [
                measurement,
                replace(
                    measurement,
                    method="correlation",
                ),
            ]
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"event_count": 4},
        {"iterations": 200},
    ],
)
def test_different_workloads_rejected(
    measurement,
    changes,
):
    with pytest.raises(
        ValueError,
        match="workload must remain identical",
    ):
        summarize_measurements(
            [
                measurement,
                replace(
                    measurement,
                    **changes,
                ),
            ]
        )


def test_missing_peak_memory_summary(measurement):
    result = summarize_measurements(
        [
            replace(
                measurement,
                peak_rss_bytes=None,
            )
        ]
    )

    assert result["peak_rss_mib"] is None


def test_isolated_benchmark(
    monkeypatch,
    measurement,
):
    def fake_run(command, **kwargs):
        assert "--worker" in command
        assert kwargs["check"] is True

        return SimpleNamespace(
            stdout=json.dumps(
                asdict(measurement)
            )
        )

    monkeypatch.setattr(
        subprocess,
        "run",
        fake_run,
    )

    result = run_isolated_benchmark(
        method="baseline",
        script=Path("benchmark_detectors.py"),
        iterations=100,
    )

    assert result == measurement


def test_invalid_worker_output(monkeypatch):
    def fake_run(*args, **kwargs):
        return SimpleNamespace(
            stdout="invalid-json"
        )

    monkeypatch.setattr(
        subprocess,
        "run",
        fake_run,
    )

    with pytest.raises(
        ValueError,
        match="Invalid benchmark worker output",
    ):
        run_isolated_benchmark(
            method="baseline",
            script=Path("worker.py"),
            iterations=100,
        )


def test_inconsistent_worker_output(
    monkeypatch,
    measurement,
):
    result = replace(
        measurement,
        method="correlation",
    )

    def fake_run(*args, **kwargs):
        return SimpleNamespace(
            stdout=json.dumps(
                asdict(result)
            )
        )

    monkeypatch.setattr(
        subprocess,
        "run",
        fake_run,
    )

    with pytest.raises(
        ValueError,
        match="inconsistent metadata",
    ):
        run_isolated_benchmark(
            method="baseline",
            script=Path("worker.py"),
            iterations=100,
        )


def test_invalid_isolated_method():
    with pytest.raises(
        ValueError,
        match="Invalid benchmark method",
    ):
        run_isolated_benchmark(
            method="unknown",
            script=Path("worker.py"),
            iterations=100,
        )


def test_invalid_isolated_iterations():
    with pytest.raises(
        ValueError,
        match="Invalid iteration count",
    ):
        run_isolated_benchmark(
            method="baseline",
            script=Path("worker.py"),
            iterations=0,
        )