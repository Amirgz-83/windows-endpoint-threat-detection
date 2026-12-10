"""Test paired detector evaluation with synthetic scenarios."""

import json
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.detector import BaselineDetector
from wetd.evaluation_models import (
    ScenarioLabel,
    ScenarioRun,
)
from wetd.evaluator import ComparativeEvaluator
from wetd.replay import replay_directory
from wetd.rule_loader import load_rules

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def evaluator():
    """Create both detectors using shared detection rules."""

    baseline = BaselineDetector(
        load_rules(
            ROOT / "rules" / "baseline_rules.yaml"
        )
    )

    correlation = CorrelationEngine(
        baseline,
        load_correlation_config(
            ROOT / "configs" / "correlation.yaml"
        ),
    )

    return ComparativeEvaluator(
        baseline,
        correlation,
    )


@pytest.fixture
def benign_scenario():
    """Create a benign scenario with one matching indicator."""

    events = tuple(
        replay_directory(FIXTURES).events
    )

    return ScenarioRun(
        run_id="BENIGN-001",
        scenario_id="TEST-BENIGN",
        label=ScenarioLabel.BENIGN,
        computer=events[0].computer,
        process_guid=events[0].process_guid,
        started_at=events[0].timestamp,
        ended_at=events[-1].timestamp,
        events=events,
    )


@pytest.fixture
def suspicious_scenario(benign_scenario):
    """Create a synthetic scenario with three indicators."""

    events = list(
        benign_scenario.events
    )

    events[0] = replace(
        events[0],
        image=r"C:\Windows\System32\cmd.exe",
    )

    fields = dict(events[2].fields)

    fields["TargetFilename"] = (
        r"C:\WETD-Lab\sample.exe"
    )

    events[2] = replace(
        events[2],
        fields=fields,
    )

    return replace(
        benign_scenario,
        run_id="SUSPICIOUS-001",
        scenario_id="TEST-SUSPICIOUS",
        label=ScenarioLabel.SUSPICIOUS,
        events=tuple(events),
    )


def test_benign_scenario_evaluation(
    evaluator,
    benign_scenario,
):
    outcome = evaluator.evaluate_run(
        benign_scenario
    )

    assert outcome.baseline.classification == "FP"
    assert outcome.correlation.classification == "TN"


def test_suspicious_scenario_evaluation(
    evaluator,
    suspicious_scenario,
):
    outcome = evaluator.evaluate_run(
        suspicious_scenario
    )

    assert outcome.baseline.classification == "TP"
    assert outcome.correlation.classification == "TP"

    assert outcome.baseline.alerts_generated == 3
    assert outcome.correlation.alerts_generated == 1


def test_detection_delay(
    evaluator,
    suspicious_scenario,
):
    outcome = evaluator.evaluate_run(
        suspicious_scenario
    )

    assert (
        outcome.baseline.detection_delay_seconds
        == 0.0
    )

    assert (
        outcome.correlation.detection_delay_seconds
        == 2.0
    )


def test_no_detection_delay(
    evaluator,
    benign_scenario,
):
    outcome = evaluator.evaluate_run(
        benign_scenario
    )

    assert (
        outcome.correlation.first_detection_at
        is None
    )

    assert (
        outcome.correlation.detection_delay_seconds
        is None
    )


def test_background_alerts_are_not_attributed(
    evaluator,
    benign_scenario,
):
    events = list(
        benign_scenario.events
    )

    events[1] = replace(
        events[1],
        process_guid=UUID(
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        ),
    )

    scenario = replace(
        benign_scenario,
        events=tuple(events),
    )

    outcome = evaluator.evaluate_run(
        scenario
    )

    assert outcome.baseline.alerts_generated == 1
    assert outcome.baseline.background_alerts == 1
    assert outcome.baseline.attributed_alerts == 0
    assert outcome.baseline.classification == "TN"


def test_background_alerts_do_not_hide_missed_detection(
    evaluator,
    benign_scenario,
):
    events = list(
        benign_scenario.events
    )

    events[1] = replace(
        events[1],
        process_guid=UUID(
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        ),
    )

    scenario = replace(
        benign_scenario,
        label=ScenarioLabel.SUSPICIOUS,
        events=tuple(events),
    )

    outcome = evaluator.evaluate_run(
        scenario
    )

    assert outcome.baseline.background_alerts == 1
    assert outcome.baseline.classification == "FN"


def test_aggregate_metrics(
    evaluator,
    benign_scenario,
    suspicious_scenario,
):
    report = evaluator.evaluate(
        [
            benign_scenario,
            suspicious_scenario,
        ]
    )

    assert report.total_runs == 2

    assert report.baseline_metrics.tp == 1
    assert report.baseline_metrics.fp == 1
    assert report.baseline_metrics.tn == 0
    assert report.baseline_metrics.fn == 0

    assert report.correlation_metrics.tp == 1
    assert report.correlation_metrics.tn == 1
    assert report.correlation_metrics.fp == 0
    assert report.correlation_metrics.fn == 0


def test_alert_volume_reduction(
    evaluator,
    benign_scenario,
    suspicious_scenario,
):
    report = evaluator.evaluate(
        [
            benign_scenario,
            suspicious_scenario,
        ]
    )

    assert report.baseline_alert_count == 4
    assert report.correlation_alert_count == 1

    assert (
        report.alert_volume_reduction_percent
        == 75.0
    )


def test_empty_evaluation_rejected(evaluator):
    with pytest.raises(ValueError):
        evaluator.evaluate([])


def test_duplicate_run_ids_rejected(
    evaluator,
    benign_scenario,
):
    with pytest.raises(ValueError):
        evaluator.evaluate(
            [
                benign_scenario,
                benign_scenario,
            ]
        )


def test_evaluation_is_reproducible(
    evaluator,
    suspicious_scenario,
):
    first = evaluator.evaluate(
        [suspicious_scenario]
    )

    second = evaluator.evaluate(
        [suspicious_scenario]
    )

    assert first.to_dict() == second.to_dict()


def test_report_serialization(
    evaluator,
    benign_scenario,
    suspicious_scenario,
):
    report = evaluator.evaluate(
        [
            benign_scenario,
            suspicious_scenario,
        ]
    )

    output = json.loads(
        json.dumps(
            report.to_dict()
        )
    )

    assert output["evaluation_unit"] == "scenario_run"
    assert output["total_runs"] == 2

    assert output["baseline"]["metrics"]["fp"] == 1

    assert output["correlation"]["metrics"]["tn"] == 1

    assert len(output["outcomes"]) == 2


def test_no_alert_volume_reduction_when_baseline_is_zero(
    evaluator,
    benign_scenario,
):
    events = list(
        benign_scenario.events
    )

    fields = dict(events[1].fields)
    fields["DestinationPort"] = "443"

    events[1] = replace(
        events[1],
        fields=fields,
    )

    scenario = replace(
        benign_scenario,
        events=tuple(events),
    )

    report = evaluator.evaluate(
        [scenario]
    )

    assert report.baseline_alert_count == 0
    assert report.correlation_alert_count == 0

    assert report.alert_volume_reduction_percent is None


def test_different_detector_rules_rejected(evaluator):
    different_baseline = BaselineDetector(
        evaluator.baseline.rules[:1]
    )

    with pytest.raises(
        ValueError,
        match="identical baseline rules",
    ):
        ComparativeEvaluator(
            different_baseline,
            evaluator.correlation,
        )