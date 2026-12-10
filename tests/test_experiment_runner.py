"""Test reproducible evaluation orchestration and report export."""

import csv
import json
import subprocess
from types import SimpleNamespace

import pytest

from wetd.dataset_loader import DatasetSplit
from wetd.experiment_freeze import ExperimentIntegrityError
from wetd.experiment_runner import (
    CSV_FIELDS,
    environment_metadata,
    export_report,
    get_git_state,
    outcome_rows,
    run_evaluation,
    validate_research_dataset,
)

COMMIT = "a" * 40


@pytest.fixture
def report():
    baseline = {
        "run_id": "DEMO-001",
        "scenario_id": "DEMO-BENIGN",
        "method": "single_event",
        "actual_positive": False,
        "predicted_positive": True,
        "classification": "FP",
        "alerts_generated": 1,
        "attributed_alerts": 1,
        "background_alerts": 0,
        "first_detection_at": "2026-01-01T12:00:02+00:00",
        "detection_delay_seconds": 2.0,
    }

    correlation = {
        **baseline,
        "method": "multi_event",
        "predicted_positive": False,
        "classification": "TN",
        "alerts_generated": 0,
        "attributed_alerts": 0,
        "first_detection_at": None,
        "detection_delay_seconds": None,
    }

    return {
        "schema_version": 1,
        "purpose": "verification",
        "final_experimental_result": False,
        "evaluation": {
            "outcomes": [
                {
                    "baseline": baseline,
                    "correlation": correlation,
                },
            ],
        },
    }


def build_dataset(per_family):
    runs = []

    for family in range(6):
        for _ in range(per_family):
            runs.append(
                SimpleNamespace(
                    scenario_id=f"SCENARIO-{family}",
                    actual_positive=family >= 3,
                )
            )

    return SimpleNamespace(
        total_runs=len(runs),
        benign_runs=3 * per_family,
        suspicious_runs=3 * per_family,
        runs=runs,
    )


@pytest.mark.parametrize(
    ("split", "per_family"),
    [
        (DatasetSplit.PILOT, 5),
        (DatasetSplit.HELD_OUT, 10),
    ],
)
def test_valid_research_dataset(split, per_family):
    dataset = build_dataset(per_family)

    validate_research_dataset(
        dataset,
        split,
    )


def test_wrong_run_count_rejected():
    dataset = build_dataset(4)

    with pytest.raises(
        ExperimentIntegrityError,
        match="run count",
    ):
        validate_research_dataset(
            dataset,
            DatasetSplit.PILOT,
        )


def test_unbalanced_classes_rejected():
    dataset = build_dataset(5)
    dataset.benign_runs = 20
    dataset.suspicious_runs = 10

    with pytest.raises(
        ExperimentIntegrityError,
        match="balanced classes",
    ):
        validate_research_dataset(
            dataset,
            DatasetSplit.PILOT,
        )


def test_wrong_family_count_rejected():
    dataset = build_dataset(5)

    for run in dataset.runs:
        run.scenario_id = "SAME-FAMILY"

    with pytest.raises(
        ExperimentIntegrityError,
        match="six scenario families",
    ):
        validate_research_dataset(
            dataset,
            DatasetSplit.PILOT,
        )


def test_mixed_family_labels_rejected():
    dataset = build_dataset(5)

    dataset.runs[0].actual_positive = True

    with pytest.raises(
        ExperimentIntegrityError,
        match="family composition",
    ):
        validate_research_dataset(
            dataset,
            DatasetSplit.PILOT,
        )


def test_wrong_positive_family_count_rejected():
    dataset = build_dataset(5)

    for run in dataset.runs:
        run.actual_positive = False

    with pytest.raises(
        ExperimentIntegrityError,
        match="three benign and three suspicious",
    ):
        validate_research_dataset(
            dataset,
            DatasetSplit.PILOT,
        )


def test_git_state_clean(monkeypatch, tmp_path):
    def fake_run(command, **kwargs):
        output = COMMIT if "rev-parse" in command else ""

        return SimpleNamespace(stdout=output)

    monkeypatch.setattr(
        subprocess,
        "run",
        fake_run,
    )

    state = get_git_state(tmp_path)

    assert state.commit == COMMIT
    assert state.dirty is False


def test_git_state_dirty(monkeypatch, tmp_path):
    def fake_run(command, **kwargs):
        output = (
            COMMIT
            if "rev-parse" in command
            else " M src/wetd/detector.py"
        )

        return SimpleNamespace(stdout=output)

    monkeypatch.setattr(
        subprocess,
        "run",
        fake_run,
    )

    assert get_git_state(tmp_path).dirty is True


def test_environment_metadata():
    result = environment_metadata()

    assert result["python_version"]
    assert result["platform"]
    assert result["wetd_version"]
    assert "psutil" in result["dependencies"]


def test_outcome_rows(report):
    rows = outcome_rows(report)

    assert len(rows) == 2

    assert rows[0]["method"] == "single_event"
    assert rows[1]["method"] == "multi_event"

    assert rows[0]["classification"] == "FP"
    assert rows[1]["classification"] == "TN"

    assert set(rows[0]) == set(CSV_FIELDS)


def test_export_json_and_csv(tmp_path, report):
    directory = tmp_path / "evaluation"

    json_path, csv_path = export_report(
        report,
        directory,
    )

    assert json_path.is_file()
    assert csv_path.is_file()

    loaded = json.loads(
        json_path.read_text(encoding="utf-8")
    )

    assert loaded == report

    with csv_path.open(
        encoding="utf-8",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 2

    assert rows[0]["classification"] == "FP"
    assert rows[1]["classification"] == "TN"


def test_undefined_csv_values_remain_empty(
    tmp_path,
    report,
):
    _, csv_path = export_report(
        report,
        tmp_path / "evaluation",
    )

    with csv_path.open(
        encoding="utf-8",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert rows[1]["first_detection_at"] == ""
    assert rows[1]["detection_delay_seconds"] == ""


def test_report_overwrite_rejected(tmp_path, report):
    directory = tmp_path / "evaluation"

    export_report(
        report,
        directory,
    )

    with pytest.raises(FileExistsError):
        export_report(
            report,
            directory,
        )


def test_invalid_experiment_purpose(tmp_path):
    with pytest.raises(
        ExperimentIntegrityError,
        match="Invalid experiment purpose",
    ):
        run_evaluation(
            root=tmp_path,
            manifest_path=tmp_path / "manifest.json",
            split=DatasetSplit.PILOT,
            purpose="unknown",
            rules_path=tmp_path / "rules.yaml",
            config_path=tmp_path / "config.yaml",
        )


def test_invalid_experiment_split(tmp_path):
    with pytest.raises(
        ExperimentIntegrityError,
        match="Invalid experiment split",
    ):
        run_evaluation(
            root=tmp_path,
            manifest_path=tmp_path / "manifest.json",
            split="unknown",
            purpose="verification",
            rules_path=tmp_path / "rules.yaml",
            config_path=tmp_path / "config.yaml",
        )


def test_held_out_without_freeze_rejected(
    monkeypatch,
    tmp_path,
):
    def fake_run(command, **kwargs):
        output = COMMIT if "rev-parse" in command else ""

        return SimpleNamespace(stdout=output)

    monkeypatch.setattr(
        subprocess,
        "run",
        fake_run,
    )

    (tmp_path / "configs").mkdir()

    paths = (
        tmp_path / "manifest.json",
        tmp_path / "rules.yaml",
        tmp_path / "config.yaml",
        tmp_path / "requirements-lock.txt",
        tmp_path / "configs" / "sysmon.xml",
    )

    for path in paths:
        path.write_text(
            "synthetic input",
            encoding="utf-8",
        )

    with pytest.raises(
        ExperimentIntegrityError,
        match="requires freeze and pilot evidence",
    ):
        run_evaluation(
            root=tmp_path,
            manifest_path=paths[0],
            split=DatasetSplit.HELD_OUT,
            purpose="verification",
            rules_path=paths[1],
            config_path=paths[2],
        )