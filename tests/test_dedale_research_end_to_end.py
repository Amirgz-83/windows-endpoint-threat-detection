"""Verify the integrated DEDALE research pipeline using synthetic data."""

import csv
import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest
from experiments import run_dedale_benchmark as benchmark

from tests.dedale_test_helpers import make_unit
from wetd import dedale_research_execution as execution
from wetd.dedale_benchmark import build_workload, measure_workload
from wetd.dedale_evaluation_models import Cohort
from wetd.dedale_evidence_export import EvidenceExportError, verify_evidence
from wetd.dedale_experiment_freeze import DedaleFreezeError
from wetd.dedale_experiment_matrix import temporal_configuration
from wetd.dedale_experiment_runner import build_research_evaluator
from wetd.experiment_freeze import (
    ExperimentIntegrityError,
    sha256_file,
)

ROOT = Path(__file__).resolve().parents[1]

PRIMARY = "EXP-01-W030-L000"

TEMPORAL = "EXP-02-W005-L000"

LOSS = "EXP-03-W030-L050-S042"

FINGERPRINT = "a" * 64

GIT_COMMIT = "b" * 40


def correlated_unit(
    record_id,
    cohort=Cohort.ATTACK_PERIOD,
):
    """Create two matching indicators separated by fifteen seconds."""
    unit = make_unit(
        record_id=record_id,
        cohort=cohort,
    )

    first, second = unit.events

    second = replace(
        second,
        timestamp=first.timestamp + timedelta(seconds=15),
        fields={
            "TargetFilename": (
                r"C:\Users\Test\Downloads\sample.exe"
            ),
        },
    )

    return replace(
        unit,
        events=(first, second),
    )


@pytest.fixture
def population():
    """Create six units with positive, negative and unknown labels."""
    return (
        correlated_unit(1001),
        make_unit(
            record_id=2001,
            correlated=False,
        ),
        correlated_unit(
            3001,
            cohort=Cohort.NEGATIVE_CONTROL,
        ),
        make_unit(
            record_id=4001,
            cohort=Cohort.NEGATIVE_CONTROL,
            correlated=False,
            matching=False,
        ),
        make_unit(
            record_id=5001,
            correlated=False,
            strict=False,
            extended=True,
        ),
        make_unit(
            record_id=6001,
            correlated=False,
            strict=False,
            extended=False,
            matching=False,
        ),
    )


@pytest.fixture
def research_root(
    tmp_path,
    monkeypatch,
    population,
):
    """Create an isolated research environment without real telemetry."""
    rules = tmp_path / "rules"
    configs = tmp_path / "configs"

    rules.mkdir()
    configs.mkdir()

    rules_name = "dedale_research_rules.yaml"
    config_name = "dedale_correlation.yaml"

    (rules / rules_name).write_bytes(
        (ROOT / "rules" / rules_name).read_bytes()
    )

    (configs / config_name).write_bytes(
        (ROOT / "configs" / config_name).read_bytes()
    )

    freeze = {
        "freeze_id": "WETD-FREEZE-002",
        "inputs": {
            "git_commit": GIT_COMMIT,
            "environment": {
                "python_version": "3.12.2",
            },
        },
    }

    event_count = sum(
        unit.event_count for unit in population
    )

    monkeypatch.setattr(
        execution,
        "verify_research_freeze",
        Mock(return_value=freeze),
    )

    monkeypatch.setattr(
        execution,
        "load_research_population",
        Mock(return_value=population),
    )

    monkeypatch.setattr(
        execution,
        "EXPECTED_UNITS",
        len(population),
    )

    monkeypatch.setattr(
        execution,
        "EXPECTED_EVENTS",
        event_count,
    )

    monkeypatch.setattr(
        benchmark,
        "ROOT",
        tmp_path,
    )

    monkeypatch.setattr(
        benchmark,
        "RULES",
        rules / rules_name,
    )

    monkeypatch.setattr(
        benchmark,
        "CONFIG",
        configs / config_name,
    )

    monkeypatch.setattr(
        benchmark,
        "EXPECTED_UNITS",
        len(population),
    )

    monkeypatch.setattr(
        benchmark,
        "EXPECTED_EVENTS",
        event_count,
    )

    monkeypatch.setattr(
        benchmark,
        "verify_research_freeze",
        Mock(return_value=freeze),
    )

    monkeypatch.setattr(
        benchmark,
        "load_research_population",
        Mock(return_value=population),
    )

    return tmp_path


def run_configuration(root, configuration=PRIMARY):
    """Execute the actual integrated research pipeline."""
    return execution.run_authorized_configuration(
        root,
        configuration,
        FINGERPRINT,
    )


def result_directory(root, configuration=PRIMARY):
    return (
        root
        / execution.OUTPUT_DIRECTORY
        / configuration
    )


def read_summary(root, configuration=PRIMARY):
    return json.loads(
        (
            result_directory(root, configuration)
            / "summary.json"
        ).read_text(encoding="utf-8")
    )


def read_rows(root, configuration=PRIMARY):
    path = (
        result_directory(root, configuration)
        / "outcomes.csv"
    )

    with path.open(
        encoding="utf-8",
        newline="",
    ) as file:
        return list(csv.DictReader(file))


def test_primary_pipeline(research_root):
    receipt = run_configuration(research_root)

    assert receipt["status"] == "completed"
    assert receipt["evaluation_units"] == 6
    assert receipt["original_events"] == 8
    assert receipt["retained_events"] == 8
    assert receipt["removed_events"] == 0
    assert receipt["outcome_rows"] == 24

    directory = result_directory(research_root)

    manifest = verify_evidence(directory)

    assert manifest["evaluation_units"] == 6

    assert receipt["evidence_manifest_sha256"] == (
        sha256_file(directory / "evidence_manifest.json")
    )

    assert execution.verify_primary_completion(
        research_root,
        FINGERPRINT,
    ) == receipt


def test_primary_scientific_accounting(research_root):
    run_configuration(research_root)

    summary = read_summary(research_root)

    profiles = summary["scientific_summary"]["profiles"]

    strict = profiles["class_1"]
    extended = profiles["class_1_and_2"]

    assert strict["binary_evaluation_units"] == 4
    assert extended["binary_evaluation_units"] == 5

    assert (
        strict["alert_volume"]["baseline_alert_count"]
        == 6
    )

    assert (
        strict["alert_volume"]["correlation_alert_count"]
        == 2
    )

    assert (
        strict["alert_volume"]
        == extended["alert_volume"]
    )


def test_csv_predictions_match_summary(research_root):
    run_configuration(research_root)

    rows = read_rows(research_root)

    summary = read_summary(research_root)

    profiles = summary["scientific_summary"]["profiles"]

    assert len(rows) == 24

    for profile, metrics in profiles.items():
        selected = [
            row
            for row in rows
            if row["ground_truth_profile"] == profile
        ]

        for method, key in (
            ("single_event", "baseline_alert_count"),
            ("multi_event", "correlation_alert_count"),
        ):
            total = sum(
                int(row["alert_count"])
                for row in selected
                if row["method"] == method
            )

            assert total == metrics["alert_volume"][key]


def test_unknown_rows_not_classified(research_root):
    run_configuration(research_root)

    unknown = [
        row
        for row in read_rows(research_root)
        if row["ground_truth_label"] == "unknown"
    ]

    assert unknown

    assert all(
        row["classification"] == ""
        for row in unknown
    )


def test_temporal_pipeline(research_root):
    run_configuration(research_root)

    receipt = run_configuration(
        research_root,
        TEMPORAL,
    )

    assert receipt["status"] == "completed"
    assert receipt["evaluation_units"] == 6

    summary = read_summary(
        research_root,
        TEMPORAL,
    )

    volume = summary["scientific_summary"][
        "profiles"
    ]["class_1"]["alert_volume"]

    assert volume["baseline_alert_count"] == 6
    assert volume["correlation_alert_count"] == 0


def test_loss_pipeline(research_root):
    run_configuration(research_root)

    receipt = run_configuration(
        research_root,
        LOSS,
    )

    assert receipt["status"] == "completed"
    assert receipt["evaluation_units"] == 6
    assert receipt["original_events"] == 8
    assert receipt["removed_events"] == 4
    assert receipt["retained_events"] == 4
    assert receipt["outcome_rows"] == 24

    before = {
        (
            row["unit_id"],
            row["ground_truth_profile"],
            row["method"],
        ): row["ground_truth_label"]
        for row in read_rows(research_root)
    }

    after = {
        (
            row["unit_id"],
            row["ground_truth_profile"],
            row["method"],
        ): row["ground_truth_label"]
        for row in read_rows(research_root, LOSS)
    }

    assert before == after


def test_sensitivity_blocked_before_primary(research_root):
    with pytest.raises(
        ExperimentIntegrityError,
        match="Unable to read research evidence",
    ) as error:
        run_configuration(
            research_root,
            TEMPORAL,
        )

    assert isinstance(
        error.value.__cause__,
        FileNotFoundError,
    )

    assert not result_directory(
        research_root,
        TEMPORAL,
    ).exists()


def test_primary_evidence_cannot_be_overwritten(research_root):
    run_configuration(research_root)

    path = (
        result_directory(research_root)
        / "evidence_manifest.json"
    )

    before = sha256_file(path)

    with pytest.raises(
        execution.ResearchExecutionError,
        match="must not be overwritten",
    ):
        run_configuration(research_root)

    assert sha256_file(path) == before


def test_modified_primary_blocks_sensitivity(research_root):
    run_configuration(research_root)

    path = (
        result_directory(research_root)
        / "outcomes.csv"
    )

    with path.open("ab") as file:
        file.write(b"\nmodified")

    with pytest.raises(EvidenceExportError):
        run_configuration(
            research_root,
            TEMPORAL,
        )

    assert not result_directory(
        research_root,
        TEMPORAL,
    ).exists()


def test_modified_receipt_rejected(research_root):
    run_configuration(research_root)

    path = (
        research_root
        / execution.OUTPUT_DIRECTORY
        / f"{PRIMARY}.receipt.json"
    )

    document = json.loads(
        path.read_text(encoding="utf-8")
    )

    document["freeze_sha256"] = "0" * 64

    path.write_text(
        json.dumps(document),
        encoding="utf-8",
    )

    with pytest.raises(DedaleFreezeError):
        execution.verify_primary_completion(
            research_root,
            FINGERPRINT,
        )


def test_benchmark_reads_real_primary_summary(research_root):
    receipt = run_configuration(research_root)

    counts, fingerprint = benchmark.primary_alert_counts(
        FINGERPRINT
    )

    assert counts == {
        "baseline": 6,
        "correlation": 2,
    }

    assert fingerprint == (
        receipt["evidence_manifest_sha256"]
    )


@pytest.mark.parametrize(
    "method",
    ["baseline", "correlation"],
)
def test_benchmark_workload_matches_primary(
    research_root,
    population,
    method,
):
    run_configuration(research_root)

    expected, _ = benchmark.primary_alert_counts(
        FINGERPRINT
    )

    evaluator = build_research_evaluator(
        benchmark.RULES,
        benchmark.CONFIG,
        temporal_configuration(30),
    )

    detector = (
        evaluator.baseline
        if method == "baseline"
        else evaluator.correlation
    )

    measurement = measure_workload(
        build_workload(population),
        method,
        detector,
    )

    assert measurement.event_count == 8

    assert (
        measurement.alert_count
        == expected[method]
    )


@pytest.mark.parametrize(
    "method",
    ["baseline", "correlation"],
)
def test_production_worker_with_synthetic_population(
    research_root,
    method,
):
    receipt = run_configuration(research_root)

    document = benchmark.execute_worker(
        method,
        FINGERPRINT,
    )

    assert document["workload"]["unit_count"] == 6
    assert document["workload"]["event_count"] == 8
    assert document["primary_alert_count_verified"] is True

    assert (
        document["primary_evidence_manifest_sha256"]
        == receipt["evidence_manifest_sha256"]
    )

    expected_alerts = (
        6 if method == "baseline" else 2
    )

    assert (
        document["measurement"]["alert_count"]
        == expected_alerts
    )