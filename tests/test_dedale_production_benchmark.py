"""Verify production benchmark gates using synthetic evidence only."""

import os
from dataclasses import asdict
from unittest.mock import Mock

import pytest
from experiments import run_dedale_benchmark as benchmark

from wetd.benchmark import BenchmarkMeasurement
from wetd.dedale_experiment_freeze import DedaleFreezeError

FINGERPRINT = "a" * 64

PRIMARY_HASH = "b" * 64

GIT_COMMIT = "c" * 40

EXPECTED_ALERTS = {
    "baseline": 100,
    "correlation": 20,
}


@pytest.fixture
def freeze_record():
    """Return a synthetic research freeze."""
    return {
        "inputs": {
            "git_commit": GIT_COMMIT,
            "environment": {
                "python_version": "3.12.2",
            },
        },
    }


def test_invalid_worker_method():
    with pytest.raises(
        benchmark.BenchmarkExecutionError
    ):
        benchmark.execute_worker(
            "unknown",
            FINGERPRINT,
        )


def test_worker_invalid_freeze_prevents_loading(monkeypatch):
    verify = Mock(
        side_effect=DedaleFreezeError("Invalid freeze")
    )

    loader = Mock()

    monkeypatch.setattr(
        benchmark,
        "verify_research_freeze",
        verify,
    )

    monkeypatch.setattr(
        benchmark,
        "load_research_population",
        loader,
    )

    with pytest.raises(DedaleFreezeError):
        benchmark.execute_worker(
            "baseline",
            FINGERPRINT,
        )

    loader.assert_not_called()


def test_parent_invalid_freeze_prevents_worker_launch(monkeypatch):
    verify = Mock(
        side_effect=DedaleFreezeError("Invalid freeze")
    )

    launcher = Mock()

    monkeypatch.setattr(
        benchmark,
        "verify_research_freeze",
        verify,
    )

    monkeypatch.setattr(
        benchmark,
        "launch_worker",
        launcher,
    )

    with pytest.raises(DedaleFreezeError):
        benchmark.run_benchmark(FINGERPRINT)

    launcher.assert_not_called()


def test_missing_primary_prevents_execution(
    monkeypatch,
    freeze_record,
):
    monkeypatch.setattr(
        benchmark,
        "verify_research_freeze",
        Mock(return_value=freeze_record),
    )

    monkeypatch.setattr(
        benchmark,
        "primary_alert_counts",
        Mock(
            side_effect=FileNotFoundError(
                "Missing primary receipt"
            )
        ),
    )

    launcher = Mock()

    monkeypatch.setattr(
        benchmark,
        "launch_worker",
        launcher,
    )

    with pytest.raises(FileNotFoundError):
        benchmark.run_benchmark(FINGERPRINT)

    launcher.assert_not_called()


def test_existing_benchmark_not_overwritten(
    tmp_path,
    monkeypatch,
    freeze_record,
):
    monkeypatch.setattr(
        benchmark,
        "ROOT",
        tmp_path,
    )

    monkeypatch.setattr(
        benchmark,
        "verify_research_freeze",
        Mock(return_value=freeze_record),
    )

    monkeypatch.setattr(
        benchmark,
        "primary_alert_counts",
        Mock(
            return_value=(
                EXPECTED_ALERTS,
                PRIMARY_HASH,
            )
        ),
    )

    directory = (
        tmp_path
        / benchmark.OUTPUT_DIRECTORY
        / "EXP-06"
    )

    directory.mkdir(parents=True)

    launcher = Mock()

    monkeypatch.setattr(
        benchmark,
        "launch_worker",
        launcher,
    )

    with pytest.raises(
        benchmark.BenchmarkExecutionError,
        match="must not be overwritten",
    ):
        benchmark.run_benchmark(FINGERPRINT)

    launcher.assert_not_called()


def make_worker_document(method):
    """Create one synthetic benchmark worker response."""
    measurement = BenchmarkMeasurement(
        method=method,
        event_count=359599,
        alert_count=EXPECTED_ALERTS[method],
        iterations=1,
        execution_time_ms=100.0,
        cpu_time_ms=80.0,
        initial_rss_bytes=1000000,
        final_rss_bytes=1200000,
        peak_rss_bytes=1500000,
    )

    return {
        "schema_version": 1,
        "record_type": "dedale_benchmark_worker",
        "experiment_id": "EXP-06",
        "process_id": os.getpid() + 1,
        "parent_process_id": os.getpid(),
        "freeze_sha256": FINGERPRINT,
        "git_commit": GIT_COMMIT,
        "primary_evidence_manifest_sha256": PRIMARY_HASH,
        "workload": {
            "unit_count": 11755,
            "event_count": 359599,
            "telemetry_loss_percentage": 0,
            "reset_detector_state_per_unit": True,
        },
        "measurement": asdict(measurement),
        "primary_alert_count_verified": True,
        "configuration_frozen": True,
    }


def validate(document, method="baseline"):
    """Validate a synthetic response."""
    return benchmark.validate_worker_document(
        document,
        method,
        FINGERPRINT,
        EXPECTED_ALERTS,
        PRIMARY_HASH,
        GIT_COMMIT,
    )


@pytest.mark.parametrize(
    "method",
    ["baseline", "correlation"],
)
def test_valid_worker_document(method):
    measurement = validate(
        make_worker_document(method),
        method,
    )

    assert measurement.method == method

    assert (
        measurement.alert_count
        == EXPECTED_ALERTS[method]
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("record_type", "unknown"),
        ("experiment_id", "EXP-99"),
        ("freeze_sha256", "0" * 64),
        ("git_commit", "0" * 40),
        ("primary_evidence_manifest_sha256", "0" * 64),
        ("parent_process_id", -1),
        ("primary_alert_count_verified", False),
        ("configuration_frozen", False),
    ],
)
def test_invalid_worker_provenance(field, value):
    document = make_worker_document("baseline")

    document[field] = value

    with pytest.raises(DedaleFreezeError):
        validate(document)


def test_parent_process_not_accepted_as_worker():
    document = make_worker_document("baseline")

    document["process_id"] = os.getpid()

    with pytest.raises(DedaleFreezeError):
        validate(document)


def test_worker_alert_count_mismatch_rejected():
    document = make_worker_document("baseline")

    document["measurement"]["alert_count"] = 999

    with pytest.raises(DedaleFreezeError):
        validate(document)


def test_worker_method_mismatch_rejected():
    document = make_worker_document("correlation")

    with pytest.raises(DedaleFreezeError):
        validate(document, "baseline")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("unit_count", 1),
        ("event_count", 1),
        ("telemetry_loss_percentage", 10),
        ("reset_detector_state_per_unit", False),
    ],
)
def test_invalid_worker_workload(field, value):
    document = make_worker_document("baseline")

    document["workload"][field] = value

    with pytest.raises(DedaleFreezeError):
        validate(document)


def test_complete_synthetic_benchmark(
    tmp_path,
    monkeypatch,
    freeze_record,
):
    monkeypatch.setattr(
        benchmark,
        "ROOT",
        tmp_path,
    )

    monkeypatch.setattr(
        benchmark,
        "verify_research_freeze",
        Mock(return_value=freeze_record),
    )

    monkeypatch.setattr(
        benchmark,
        "primary_alert_counts",
        Mock(
            return_value=(
                EXPECTED_ALERTS,
                PRIMARY_HASH,
            )
        ),
    )

    launcher = Mock(
        side_effect=lambda method, fingerprint: (
            make_worker_document(method)
        )
    )

    monkeypatch.setattr(
        benchmark,
        "launch_worker",
        launcher,
    )

    receipt = benchmark.run_benchmark(
        FINGERPRINT
    )

    assert receipt["status"] == "completed"
    assert receipt["worker_count"] == 20
    assert receipt["paired_repetitions"] == 10

    assert launcher.call_count == 20

    directory = (
        tmp_path
        / benchmark.OUTPUT_DIRECTORY
        / "EXP-06"
    )

    assert len(
        list(directory.glob("worker_*.json"))
    ) == 20

    assert (
        directory / "benchmark_summary.json"
    ).is_file()

    assert (
        directory / "evidence_manifest.json"
    ).is_file()

    assert (
        directory.parent / "EXP-06.receipt.json"
    ).is_file()


def test_failed_worker_preserves_partial_evidence(
    tmp_path,
    monkeypatch,
    freeze_record,
):
    monkeypatch.setattr(
        benchmark,
        "ROOT",
        tmp_path,
    )

    monkeypatch.setattr(
        benchmark,
        "verify_research_freeze",
        Mock(return_value=freeze_record),
    )

    monkeypatch.setattr(
        benchmark,
        "primary_alert_counts",
        Mock(
            return_value=(
                EXPECTED_ALERTS,
                PRIMARY_HASH,
            )
        ),
    )

    launcher = Mock(
        side_effect=[
            make_worker_document("baseline"),
            RuntimeError("Synthetic worker failure"),
        ]
    )

    monkeypatch.setattr(
        benchmark,
        "launch_worker",
        launcher,
    )

    with pytest.raises(
        RuntimeError,
        match="Synthetic worker failure",
    ):
        benchmark.run_benchmark(
            FINGERPRINT
        )

    directory = (
        tmp_path
        / benchmark.OUTPUT_DIRECTORY
        / "EXP-06"
    )

    assert (
        directory / "worker_01_baseline.json"
    ).is_file()

    assert not (
        directory / "evidence_manifest.json"
    ).exists()

    assert not (
        directory.parent / "EXP-06.receipt.json"
    ).exists()