"""Verify private evidence export using synthetic predictions only."""

import csv
import json
from pathlib import Path

import pytest

from tests.dedale_test_helpers import make_unit
from wetd.dedale_evaluation_models import Cohort, UnitLabel
from wetd.dedale_evidence_export import (
    CSV_FIELDS,
    EvidenceExportError,
    classification,
    export_configuration,
    outcome_rows,
    verify_evidence,
)
from wetd.dedale_experiment_matrix import (
    loss_configuration,
    temporal_configuration,
)
from wetd.dedale_experiment_runner import execute_configuration

ROOT = Path(__file__).resolve().parents[1]

RULES = ROOT / "rules/dedale_research_rules.yaml"

CONFIG = ROOT / "configs/dedale_correlation.yaml"

PROVENANCE = {
    "purpose": "synthetic_verification",
    "final_experimental_result": False,
    "configuration_frozen": False,
}


@pytest.fixture
def units():
    """Create positive, assumed-negative and unknown synthetic units."""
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
            cohort=Cohort.NEGATIVE_CONTROL,
            correlated=False,
            matching=False,
        ),
        make_unit(
            record_id=4001,
            correlated=False,
            strict=False,
            extended=True,
        ),
        make_unit(
            record_id=5001,
            correlated=False,
            strict=False,
            extended=False,
        ),
    )


def execute(units, configuration):
    """Run a synthetic configuration without opening real datasets."""
    return execute_configuration(
        units=units,
        configuration=configuration,
        rules_path=RULES,
        config_path=CONFIG,
    )


@pytest.fixture
def result(units):
    return execute(
        units,
        temporal_configuration(30),
    )


@pytest.fixture
def exported(tmp_path, result):
    return export_configuration(
        result,
        tmp_path,
        PROVENANCE,
    )


@pytest.mark.parametrize(
    ("label", "predicted", "expected"),
    [
        (UnitLabel.POSITIVE, True, "TP"),
        (UnitLabel.POSITIVE, False, "FN"),
        (UnitLabel.ASSUMED_NEGATIVE, True, "FP"),
        (UnitLabel.ASSUMED_NEGATIVE, False, "TN"),
        (UnitLabel.UNKNOWN, True, None),
        (UnitLabel.UNKNOWN, False, None),
    ],
)
def test_classification(label, predicted, expected):
    assert classification(label, predicted) == expected


def test_invalid_label_rejected():
    with pytest.raises(EvidenceExportError):
        classification(None, False)


def test_outcome_row_count(result):
    rows = list(outcome_rows(result))

    assert len(rows) == 20

    assert all(
        tuple(row) == CSV_FIELDS
        for row in rows
    )


def test_unique_row_identities(result):
    rows = list(outcome_rows(result))

    keys = {
        (
            row["unit_id"],
            row["ground_truth_profile"],
            row["method"],
        )
        for row in rows
    }

    assert len(keys) == len(rows)


def test_unknown_classification_preserved(result):
    rows = [
        row
        for row in outcome_rows(result)
        if row["ground_truth_label"] == "unknown"
    ]

    assert rows

    assert all(
        row["classification"] is None
        for row in rows
    )


def test_missed_detection_latency_is_null(result):
    rows = [
        row
        for row in outcome_rows(result)
        if not row["predicted_positive"]
    ]

    assert rows

    for row in rows:
        assert row["first_detection_at"] is None

        assert (
            row["delay_from_first_observed_seconds"]
            is None
        )

        assert (
            row["offset_from_first_labelled_seconds"]
            is None
        )


def test_no_raw_event_fields(result):
    forbidden = {
        "events",
        "fields",
        "image",
        "CommandLine",
        "TargetFilename",
    }

    for row in outcome_rows(result):
        assert not forbidden.intersection(row)


def test_primary_evidence_files(exported):
    assert {
        path.name
        for path in exported.iterdir()
    } == {
        "summary.json",
        "outcomes.csv",
        "scientific_analysis.json",
        "evidence_manifest.json",
    }


def test_nonprimary_export(tmp_path, units):
    result = execute(
        units,
        temporal_configuration(60),
    )

    directory = export_configuration(
        result,
        tmp_path,
        PROVENANCE,
    )

    assert {
        path.name
        for path in directory.iterdir()
    } == {
        "summary.json",
        "outcomes.csv",
        "evidence_manifest.json",
    }

    assert verify_evidence(directory)["outcome_rows"] == 20


def test_loss_export(tmp_path, units):
    result = execute(
        units,
        loss_configuration(50, 42),
    )

    directory = export_configuration(
        result,
        tmp_path,
        PROVENANCE,
    )

    summary = json.loads(
        (directory / "summary.json").read_text(
            encoding="utf-8"
        )
    )

    assert summary["evaluation_units"] == 5

    assert summary["original_events"] == 5
    assert summary["removed_events"] == 2
    assert summary["retained_events"] == 3

    assert summary["fully_removed_units"] == 2

    assert verify_evidence(directory)["outcome_rows"] == 20


def test_csv_schema(exported):
    with (exported / "outcomes.csv").open(
        encoding="utf-8",
        newline="",
    ) as file:
        reader = csv.DictReader(file)

        assert tuple(reader.fieldnames) == CSV_FIELDS

        assert len(list(reader)) == 20


def test_manifest_verification(exported):
    manifest = verify_evidence(exported)

    assert manifest["status"] == "completed"

    assert manifest["evaluation_units"] == 5
    assert manifest["outcome_rows"] == 20

    assert len(manifest["files"]) == 3

    for entry in manifest["files"]:
        assert len(entry["sha256"]) == 64
        assert entry["size_bytes"] > 0


def test_provenance_preserved(exported):
    summary = json.loads(
        (exported / "summary.json").read_text(
            encoding="utf-8"
        )
    )

    assert summary["provenance"] == PROVENANCE

    assert summary["private_evidence"] is True

    assert summary["raw_event_content_exported"] is False


def test_existing_evidence_not_overwritten(
    tmp_path,
    result,
):
    directory = export_configuration(
        result,
        tmp_path,
        PROVENANCE,
    )

    before = (
        directory / "summary.json"
    ).read_bytes()

    with pytest.raises(FileExistsError):
        export_configuration(
            result,
            tmp_path,
            PROVENANCE,
        )

    assert (
        directory / "summary.json"
    ).read_bytes() == before


@pytest.mark.parametrize(
    "filename",
    [
        "summary.json",
        "outcomes.csv",
        "scientific_analysis.json",
    ],
)
def test_modified_evidence_rejected(exported, filename):
    path = exported / filename

    with path.open("ab") as file:
        file.write(b"\nmodified")

    with pytest.raises(
        EvidenceExportError,
        match="fingerprint mismatch",
    ):
        verify_evidence(exported)


def test_missing_manifest_rejected(exported):
    (
        exported / "evidence_manifest.json"
    ).unlink()

    with pytest.raises(
        EvidenceExportError,
        match="Missing evidence completion manifest",
    ):
        verify_evidence(exported)


def test_missing_evidence_file_rejected(exported):
    (
        exported / "outcomes.csv"
    ).unlink()

    with pytest.raises(EvidenceExportError):
        verify_evidence(exported)


def test_unexpected_file_rejected(exported):
    (
        exported / "unexpected.txt"
    ).write_text(
        "unexpected",
        encoding="utf-8",
    )

    with pytest.raises(EvidenceExportError):
        verify_evidence(exported)


def test_invalid_result_rejected(tmp_path):
    with pytest.raises(EvidenceExportError):
        export_configuration(
            None,
            tmp_path,
            PROVENANCE,
        )


def test_invalid_provenance_rejected(tmp_path, result):
    with pytest.raises(EvidenceExportError):
        export_configuration(
            result,
            tmp_path,
            None,
        )


def test_export_does_not_rerun_detectors(
    monkeypatch,
    tmp_path,
    result,
):
    from wetd.correlation import CorrelationEngine
    from wetd.detector import BaselineDetector

    def unexpected_execution(*args, **kwargs):
        raise AssertionError("Detector was rerun")

    monkeypatch.setattr(
        BaselineDetector,
        "detect",
        unexpected_execution,
    )

    monkeypatch.setattr(
        CorrelationEngine,
        "detect",
        unexpected_execution,
    )

    directory = export_configuration(
        result,
        tmp_path,
        PROVENANCE,
    )

    assert verify_evidence(directory)["status"] == "completed"