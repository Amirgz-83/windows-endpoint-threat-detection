"""Verify authorization gates without opening real DEDALE telemetry."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from wetd import dedale_research_execution as execution
from wetd.dedale_experiment_freeze import DedaleFreezeError
from wetd.dedale_experiment_matrix import ExperimentMatrixError

PRIMARY = "EXP-01-W030-L000"

TEMPORAL = "EXP-02-W005-L000"

FINGERPRINT = "a" * 64


@pytest.fixture
def freeze_record():
    """Return a synthetic authorization record."""
    return {
        "freeze_id": "WETD-FREEZE-002",
        "inputs": {
            "git_commit": "b" * 40,
            "environment": {
                "python_version": "3.12.2",
            },
        },
    }


@pytest.fixture
def gates(monkeypatch, freeze_record):
    """Replace research dependencies with controlled test doubles."""
    verify = Mock(
        return_value=freeze_record
    )

    loader = Mock(
        return_value=()
    )

    detector = Mock()

    exporter = Mock()

    primary = Mock()

    monkeypatch.setattr(
        execution,
        "verify_research_freeze",
        verify,
    )

    monkeypatch.setattr(
        execution,
        "load_research_population",
        loader,
    )

    monkeypatch.setattr(
        execution,
        "execute_configuration",
        detector,
    )

    monkeypatch.setattr(
        execution,
        "export_configuration",
        exporter,
    )

    monkeypatch.setattr(
        execution,
        "verify_primary_completion",
        primary,
    )

    return SimpleNamespace(
        verify=verify,
        loader=loader,
        detector=detector,
        exporter=exporter,
        primary=primary,
    )


def test_unknown_configuration_rejected(
    tmp_path,
    gates,
):
    with pytest.raises(ExperimentMatrixError):
        execution.run_authorized_configuration(
            tmp_path,
            "EXP-99",
            FINGERPRINT,
        )

    gates.loader.assert_not_called()
    gates.detector.assert_not_called()


def test_invalid_freeze_prevents_loading(
    tmp_path,
    gates,
):
    gates.verify.side_effect = DedaleFreezeError(
        "Invalid freeze"
    )

    with pytest.raises(DedaleFreezeError):
        execution.run_authorized_configuration(
            tmp_path,
            PRIMARY,
            FINGERPRINT,
        )

    gates.loader.assert_not_called()
    gates.detector.assert_not_called()
    gates.exporter.assert_not_called()


def test_existing_directory_prevents_execution(
    tmp_path,
    gates,
):
    directory = (
        tmp_path
        / execution.OUTPUT_DIRECTORY
        / PRIMARY
    )

    directory.mkdir(
        parents=True
    )

    with pytest.raises(
        execution.ResearchExecutionError,
        match="must not be overwritten",
    ):
        execution.run_authorized_configuration(
            tmp_path,
            PRIMARY,
            FINGERPRINT,
        )

    gates.loader.assert_not_called()
    gates.detector.assert_not_called()


def test_sensitivity_requires_primary_completion(
    tmp_path,
    gates,
):
    gates.primary.side_effect = (
        execution.ResearchExecutionError(
            "Primary evidence unavailable"
        )
    )

    with pytest.raises(
        execution.ResearchExecutionError,
        match="Primary evidence unavailable",
    ):
        execution.run_authorized_configuration(
            tmp_path,
            TEMPORAL,
            FINGERPRINT,
        )

    gates.primary.assert_called_once()

    gates.loader.assert_not_called()
    gates.detector.assert_not_called()


def test_invalid_population_prevents_detection(
    tmp_path,
    gates,
):
    gates.loader.side_effect = DedaleFreezeError(
        "Population verification failed"
    )

    with pytest.raises(DedaleFreezeError):
        execution.run_authorized_configuration(
            tmp_path,
            PRIMARY,
            FINGERPRINT,
        )

    gates.detector.assert_not_called()
    gates.exporter.assert_not_called()


def test_invalid_result_accounting_prevents_export(
    tmp_path,
    gates,
):
    gates.detector.return_value = SimpleNamespace(
        unit_count=1,
        original_events=10,
        retained_events=10,
        removed_events=0,
    )

    with pytest.raises(DedaleFreezeError):
        execution.run_authorized_configuration(
            tmp_path,
            PRIMARY,
            FINGERPRINT,
        )

    gates.exporter.assert_not_called()


def test_changed_freeze_prevents_export(
    tmp_path,
    gates,
    freeze_record,
):
    gates.detector.return_value = SimpleNamespace(
        unit_count=11755,
        original_events=359599,
        retained_events=359599,
        removed_events=0,
    )

    gates.verify.side_effect = [
        freeze_record,
        {
            **freeze_record,
            "freeze_id": "CHANGED",
        },
    ]

    with pytest.raises(
        execution.ResearchExecutionError,
        match="changed during detection",
    ):
        execution.run_authorized_configuration(
            tmp_path,
            PRIMARY,
            FINGERPRINT,
        )

    gates.exporter.assert_not_called()


def test_detection_failure_prevents_export(
    tmp_path,
    gates,
):
    gates.detector.side_effect = RuntimeError(
        "Synthetic detector failure"
    )

    with pytest.raises(
        RuntimeError,
        match="Synthetic detector failure",
    ):
        execution.run_authorized_configuration(
            tmp_path,
            PRIMARY,
            FINGERPRINT,
        )

    gates.exporter.assert_not_called()


def test_successful_execution_creates_receipt(
    tmp_path,
    monkeypatch,
    gates,
):
    gates.detector.return_value = SimpleNamespace(
        unit_count=11755,
        original_events=359599,
        retained_events=359599,
        removed_events=0,
    )

    directory = (
        tmp_path
        / execution.OUTPUT_DIRECTORY
        / PRIMARY
    )

    def synthetic_export(*args):
        directory.mkdir(parents=True)

        manifest_path = (
            directory / "evidence_manifest.json"
        )

        manifest_path.write_text(
            "{}",
            encoding="utf-8",
        )

        return directory

    gates.exporter.side_effect = synthetic_export

    monkeypatch.setattr(
        execution,
        "verify_evidence",
        Mock(
            return_value={
                "outcome_rows": 47020,
            }
        ),
    )

    receipt = execution.run_authorized_configuration(
        tmp_path,
        PRIMARY,
        FINGERPRINT,
    )

    assert receipt["status"] == "completed"
    assert receipt["evaluation_units"] == 11755
    assert receipt["outcome_rows"] == 47020

    assert receipt["freeze_sha256"] == FINGERPRINT

    assert gates.verify.call_count == 3

    gates.primary.assert_not_called()

    receipt_path = (
        directory.parent
        / f"{PRIMARY}.receipt.json"
    )

    assert receipt_path.is_file()