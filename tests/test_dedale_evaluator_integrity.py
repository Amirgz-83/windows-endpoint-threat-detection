"""Verify fail-closed behavior of the DEDALE comparative evaluator."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from uuid import UUID

import pytest

from tests.dedale_test_helpers import make_unit
from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.dedale_evaluator import (
    DedaleComparativeEvaluator,
    EvaluationIntegrityError,
    PairedUnitPrediction,
    UnitPrediction,
)
from wetd.detector import BaselineDetector
from wetd.rule_loader import load_rules

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def paired_evaluator():
    """Create detectors using existing synthetic verification rules."""
    baseline = BaselineDetector(
        load_rules(ROOT / "rules/baseline_rules.yaml")
    )

    correlation = CorrelationEngine(
        baseline,
        load_correlation_config(
            ROOT / "configs/correlation.yaml"
        ),
    )

    return DedaleComparativeEvaluator(
        baseline,
        correlation,
    )


@pytest.fixture
def unit():
    """Return one valid synthetic correlated evaluation unit."""
    return make_unit()


@pytest.fixture
def baseline_alerts(paired_evaluator, unit):
    """Return genuine baseline alerts for synthetic telemetry."""
    return paired_evaluator.baseline.detect(unit.events)


@pytest.fixture
def correlation_alert(paired_evaluator, unit):
    """Return a genuine correlation alert."""
    alerts = paired_evaluator.correlation.detect(
        unit.events
    )

    assert len(alerts) == 1

    return alerts[0]


def test_different_detector_rules_rejected(paired_evaluator):
    baseline = BaselineDetector(())

    with pytest.raises(
        EvaluationIntegrityError,
        match="identical baseline rules",
    ):
        DedaleComparativeEvaluator(
            baseline,
            paired_evaluator.correlation,
        )


def test_invalid_evaluation_unit(paired_evaluator):
    with pytest.raises(
        EvaluationIntegrityError,
        match="Invalid evaluation unit",
    ):
        paired_evaluator.evaluate_unit(None)


def test_invalid_original_unit(paired_evaluator, unit):
    result = paired_evaluator.evaluate_unit(unit)

    with pytest.raises(
        EvaluationIntegrityError,
        match="Invalid original evaluation unit",
    ):
        replace(result, unit=None)


def test_invalid_paired_methods(paired_evaluator, unit):
    result = paired_evaluator.evaluate_unit(unit)

    with pytest.raises(
        EvaluationIntegrityError,
        match="Invalid paired detector methods",
    ):
        replace(
            result,
            baseline=result.correlation,
        )


def test_non_datetime_detection_timestamp():
    with pytest.raises(
        EvaluationIntegrityError,
        match="Invalid detection timestamp",
    ):
        UnitPrediction(
            method="single_event",
            alert_count=1,
            first_detection_at="invalid",
        )


@pytest.mark.parametrize(
    "offset",
    [-1, 1],
)
def test_detection_outside_observed_interval(
    paired_evaluator,
    unit,
    offset,
):
    result = paired_evaluator.evaluate_unit(unit)

    if offset < 0:
        timestamp = (
            unit.first_observed_at
            - timedelta(seconds=1)
        )
    else:
        timestamp = (
            unit.last_observed_at
            + timedelta(seconds=1)
        )

    prediction = UnitPrediction(
        method="single_event",
        alert_count=1,
        first_detection_at=timestamp,
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="outside observed interval",
    ):
        replace(
            result,
            baseline=prediction,
        )


def test_correlation_cannot_precede_baseline(unit):
    baseline = UnitPrediction(
        method="single_event",
        alert_count=1,
        first_detection_at=unit.last_observed_at,
    )

    correlation = UnitPrediction(
        method="multi_event",
        alert_count=1,
        first_detection_at=unit.first_observed_at,
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="Correlation precedes",
    ):
        PairedUnitPrediction(
            unit=unit,
            retained_event_count=unit.event_count,
            baseline=baseline,
            correlation=correlation,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("record_id", 999999),
        ("computer", "OTHER-HOST"),
        ("process_guid", UUID(int=999)),
        ("event_id", 3),
    ],
)
def test_invalid_baseline_alert_attribution(
    monkeypatch,
    paired_evaluator,
    unit,
    baseline_alerts,
    field,
    value,
):
    modified = replace(
        baseline_alerts[0],
        **{field: value},
    )

    monkeypatch.setattr(
        paired_evaluator.baseline,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="Baseline alert attribution failed",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_invalid_baseline_alert_timestamp(
    monkeypatch,
    paired_evaluator,
    unit,
    baseline_alerts,
):
    modified = replace(
        baseline_alerts[0],
        timestamp=(
            baseline_alerts[0].timestamp
            + timedelta(seconds=1)
        ),
    )

    monkeypatch.setattr(
        paired_evaluator.baseline,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="Baseline alert attribution failed",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_multiple_correlation_alerts_rejected(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
):
    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [
            correlation_alert,
            correlation_alert,
        ],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="multiple correlation alerts",
    ):
        paired_evaluator.evaluate_unit(unit)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("computer", "OTHER-HOST"),
        ("process_guid", UUID(int=999)),
    ],
)
def test_invalid_correlation_attribution(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
    field,
    value,
):
    modified = replace(
        correlation_alert,
        **{field: value},
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="Correlation alert attribution failed",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_single_event_correlation_rejected(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
):
    modified = replace(
        correlation_alert,
        evidence_record_ids=(
            unit.events[0].record_id,
        ),
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="distinct source events",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_repeated_correlation_evidence_rejected(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
):
    first = unit.events[0].record_id
    second = unit.events[1].record_id

    modified = replace(
        correlation_alert,
        evidence_record_ids=(
            first,
            second,
            first,
        ),
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="Repeated correlation evidence identity",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_missing_correlation_evidence_rejected(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
):
    modified = replace(
        correlation_alert,
        evidence_record_ids=(
            unit.events[0].record_id,
            999999,
        ),
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="references missing telemetry",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_invalid_correlation_indicators_rejected(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
):
    modified = replace(
        correlation_alert,
        indicator_ids=("INVALID-RULE",),
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="indicator attribution failed",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_correlation_evidence_without_baseline_match(
    monkeypatch,
    paired_evaluator,
    unit,
    baseline_alerts,
    correlation_alert,
):
    first_alert = baseline_alerts[0]

    modified = replace(
        correlation_alert,
        indicator_ids=(first_alert.rule_id,),
    )

    monkeypatch.setattr(
        paired_evaluator.baseline,
        "detect",
        lambda events: [first_alert],
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="evidence has no baseline match",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_insufficient_distinct_indicators_rejected(
    monkeypatch,
    paired_evaluator,
    unit,
    baseline_alerts,
    correlation_alert,
):
    first_rule = baseline_alerts[0].rule_id

    modified_baseline = [
        replace(alert, rule_id=first_rule)
        for alert in baseline_alerts
    ]

    modified_correlation = replace(
        correlation_alert,
        indicator_ids=(first_rule,),
    )

    monkeypatch.setattr(
        paired_evaluator.baseline,
        "detect",
        lambda events: modified_baseline,
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified_correlation],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="indicator threshold not satisfied",
    ):
        paired_evaluator.evaluate_unit(unit)


@pytest.mark.parametrize(
    "field",
    ["first_seen", "timestamp"],
)
def test_invalid_correlation_evidence_timing(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
    field,
):
    modified = replace(
        correlation_alert,
        **{
            field: getattr(correlation_alert, field)
            + timedelta(seconds=1),
        },
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [modified],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="evidence timing mismatch",
    ):
        paired_evaluator.evaluate_unit(unit)


def test_correlation_window_violation_rejected(
    monkeypatch,
    paired_evaluator,
    unit,
    correlation_alert,
):
    modified_config = replace(
        paired_evaluator.correlation.config,
        window_seconds=1,
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "config",
        modified_config,
    )

    monkeypatch.setattr(
        paired_evaluator.correlation,
        "detect",
        lambda events: [correlation_alert],
    )

    with pytest.raises(
        EvaluationIntegrityError,
        match="exceeds the configured time window",
    ):
        paired_evaluator.evaluate_unit(unit)