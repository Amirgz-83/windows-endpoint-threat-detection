"""Measure detector execution time, CPU time, and process memory."""

import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import median, quantiles
from time import perf_counter_ns, process_time_ns

import psutil

MIB = 1024 * 1024
VALID_METHODS = ("baseline", "correlation")


@dataclass(frozen=True, slots=True)
class BenchmarkMeasurement:
    """Store one detector performance measurement."""

    method: str
    event_count: int
    alert_count: int
    iterations: int
    execution_time_ms: float
    cpu_time_ms: float
    initial_rss_bytes: int
    final_rss_bytes: int
    peak_rss_bytes: int | None

    @property
    def execution_time_per_iteration_ms(self) -> float:
        """Return mean wall-clock time per detector invocation."""
        return self.execution_time_ms / self.iterations

    @property
    def cpu_time_per_iteration_ms(self) -> float:
        """Return mean CPU time per detector invocation."""
        return self.cpu_time_ms / self.iterations

    @property
    def cpu_utilization_percent(self) -> float | None:
        """Return CPU utilization relative to one logical CPU."""
        if self.execution_time_ms == 0:
            return None

        return (
            self.cpu_time_ms
            / self.execution_time_ms
            * 100
        )

    @property
    def peak_rss_mib(self) -> float | None:
        """Convert peak resident memory to MiB."""
        if self.peak_rss_bytes is None:
            return None

        return self.peak_rss_bytes / MIB

    def to_dict(self) -> dict:
        """Return a JSON-compatible measurement."""
        result = asdict(self)

        result.update(
            {
                "execution_time_per_iteration_ms": (
                    self.execution_time_per_iteration_ms
                ),
                "cpu_time_per_iteration_ms": (
                    self.cpu_time_per_iteration_ms
                ),
                "cpu_utilization_percent": (
                    self.cpu_utilization_percent
                ),
                "initial_rss_mib": (
                    self.initial_rss_bytes / MIB
                ),
                "final_rss_mib": (
                    self.final_rss_bytes / MIB
                ),
                "peak_rss_mib": self.peak_rss_mib,
            }
        )

        return result


def get_peak_rss_bytes(memory_info) -> int | None:
    """Read the process peak working set when available."""
    for attribute in ("peak_rss", "peak_wset"):
        value = getattr(
            memory_info,
            attribute,
            None,
        )

        if value is not None:
            return int(value)

    return None


def measure_detection(
    method: str,
    detect: Callable[[], Sequence],
    event_count: int,
    iterations: int = 1000,
) -> BenchmarkMeasurement:
    """Measure repeated detector execution in the current process."""
    if method not in VALID_METHODS:
        raise ValueError("Invalid benchmark method")

    if type(event_count) is not int or event_count <= 0:
        raise ValueError("Event count must be a positive integer")

    if type(iterations) is not int or not 1 <= iterations <= 100000:
        raise ValueError(
            "Iterations must be between 1 and 100000"
        )

    process = psutil.Process()

    initial_memory = process.memory_info()

    alerts = ()

    start_cpu = process_time_ns()
    start_wall = perf_counter_ns()

    for _ in range(iterations):
        alerts = detect()

    end_wall = perf_counter_ns()
    end_cpu = process_time_ns()

    final_memory = process.memory_info()

    return BenchmarkMeasurement(
        method=method,
        event_count=event_count,
        alert_count=len(alerts),
        iterations=iterations,
        execution_time_ms=(
            (end_wall - start_wall) / 1_000_000
        ),
        cpu_time_ms=(
            (end_cpu - start_cpu) / 1_000_000
        ),
        initial_rss_bytes=initial_memory.rss,
        final_rss_bytes=final_memory.rss,
        peak_rss_bytes=get_peak_rss_bytes(
            final_memory
        ),
    )


def summarize_values(
    values: Sequence[float],
) -> dict:
    """Summarize repeated performance observations."""
    values = tuple(values)

    if not values:
        raise ValueError(
            "At least one observation is required"
        )

    if len(values) == 1:
        q1 = values[0]
        q3 = values[0]
    else:
        q1, _, q3 = quantiles(
            values,
            n=4,
            method="inclusive",
        )

    return {
        "count": len(values),
        "minimum": min(values),
        "maximum": max(values),
        "median": median(values),
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1,
    }


def relative_overhead_percent(
    baseline: float,
    correlation: float,
) -> float | None:
    """Calculate relative correlation overhead."""
    if baseline == 0:
        return None

    return (
        (correlation - baseline)
        / baseline
        * 100
    )


def counterbalanced_order(
    repetition: int,
) -> tuple[str, str]:
    """Alternate detector execution order."""
    if type(repetition) is not int or repetition < 0:
        raise ValueError(
            "Repetition must be a non-negative integer"
        )

    if repetition % 2 == 0:
        return ("baseline", "correlation")

    return ("correlation", "baseline")


def summarize_measurements(
    measurements: Sequence[BenchmarkMeasurement],
) -> dict:
    """Summarize measurements from one detection method."""
    measurements = tuple(measurements)

    if not measurements:
        raise ValueError(
            "No benchmark measurements supplied"
        )

    first = measurements[0]

    for measurement in measurements:
        if measurement.method != first.method:
            raise ValueError(
                "Cannot combine different detection methods"
            )

        if (
            measurement.event_count != first.event_count
            or measurement.iterations != first.iterations
        ):
            raise ValueError(
                "Benchmark workload must remain identical"
            )

    wall_times = [
        item.execution_time_per_iteration_ms
        for item in measurements
    ]

    cpu_times = [
        item.cpu_time_per_iteration_ms
        for item in measurements
    ]

    peak_memory = [
        item.peak_rss_mib
        for item in measurements
        if item.peak_rss_mib is not None
    ]

    return {
        "method": first.method,
        "repetitions": len(measurements),
        "event_count": first.event_count,
        "iterations": first.iterations,
        "execution_time_per_iteration_ms": (
            summarize_values(wall_times)
        ),
        "cpu_time_per_iteration_ms": (
            summarize_values(cpu_times)
        ),
        "peak_rss_mib": (
            summarize_values(peak_memory)
            if peak_memory
            else None
        ),
        "alert_counts": [
            item.alert_count
            for item in measurements
        ],
    }


def run_isolated_benchmark(
    method: str,
    script: Path,
    iterations: int,
    timeout_seconds: int = 120,
) -> BenchmarkMeasurement:
    """Execute a benchmark worker in a fresh Python process."""
    if method not in VALID_METHODS:
        raise ValueError("Invalid benchmark method")

    if type(iterations) is not int or not 1 <= iterations <= 100000:
        raise ValueError("Invalid iteration count")

    completed = subprocess.run(
        [
            sys.executable,
            str(script.resolve()),
            "--worker",
            method,
            "--iterations",
            str(iterations),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        timeout=timeout_seconds,
        check=True,
    )

    try:
        payload = json.loads(completed.stdout)

        measurement = BenchmarkMeasurement(
            **payload
        )

    except (ValueError, TypeError) as error:
        raise ValueError(
            "Invalid benchmark worker output"
        ) from error

    if (
        measurement.method != method
        or measurement.iterations != iterations
    ):
        raise ValueError(
            "Benchmark worker returned inconsistent metadata"
        )

    return measurement