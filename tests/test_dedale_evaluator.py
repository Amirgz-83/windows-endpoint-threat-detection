"""Test paired DEDALE detection evaluation and scientific metrics."""

from dataclasses import replace
from pathlib import Path

import pytest

from tests.dedale_test_helpers import HOUR, make_event, make_unit
from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
)
from wetd.dedale_evaluator import (
    DedaleComparativeEvaluator,
    EvaluationIntegrityError,
    PairedUnitPrediction,
    UnitPrediction,
    matthews_correlation_coefficient,
    optional_difference,
    relative_reduction,
    summarize_predictions,
    validate_telemetry,
)
from wetd.detector import BaselineDetector
from wetd.metrics import ConfusionMatrix
from wetd.rule_loader import load_rules

ROOT = Path(__file__).resolve().parents[1]

STRICT = GroundTruthProfile.STRICT
EXTENDED = GroundTruthProfile.EXTENDED


@pytest.fixture
def evaluator():
    """Use existing laboratory rules, not the research ruleset."""
    rules = load_rules(
        ROOT / "rules/baseline_rules.yaml"
    )

    baseline = BaselineDetector(rules)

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


@pytest.mark.parametrize(
    ("matrix", "expected"),
    [
        (ConfusionMatrix(tp=10, tn=10), 1.0),
        (ConfusionMatrix(fp=10, fn=10), -1.0),
        (ConfusionMatrix(tp=1, tn=1, fp=1, fn=1), 0.0),
        (ConfusionMatrix(tp=3, tn=4, fp=1, fn=2), 10 / (600 ** 0.5)),
        (ConfusionMatrix(), None),
        (ConfusionMatrix(tn=10, fn=5), None),
    ],
)
def test_mcc(matrix, expected):
    result = matthews_correlation_coefficient(matrix)

    if expected is None:
        assert result is None

    else:
        assert result == pytest.approx(expected)


def test_optional_difference():
    assert optional_difference(0.5, 0.2) == pytest.approx(0.3)
    assert optional_difference(None, 0.2) is None
    assert optional_difference(0.5, None) is None


def test_relative_reduction():
    assert relative_reduction(10, 4) == 60
    assert relative_reduction(0, 0) is None


def test_full_telemetry_validation():
    unit = make_unit()

    assert validate_telemetry(
        unit,
        unit.events,
    ) == unit.events


def test_subset_telemetry_validation():
    unit = make_unit()

    assert validate_telemetry(
        unit,
        unit.events[:1],
    ) == unit.events[:1]


def test_empty_telemetry_validation():
    assert validate_telemetry(
        make_unit(),
        [],
    ) == ()


def test_telemetry_order_restored():
    unit = make_unit()

    assert validate_telemetry(
        unit,
        reversed(unit.events),
    ) == unit.events


def test_duplicate_telemetry_rejected():
    unit = make_unit()

    with pytest.raises(EvaluationIntegrityError):
        validate_telemetry(
            unit,
            (*unit.events, unit.events[0]),
        )


def test_unknown_telemetry_rejected():
    unit = make_unit()

    with pytest.raises(EvaluationIntegrityError):
        validate_telemetry(
            unit,
            [make_event(record_id=9999)],
        )


def test_modified_telemetry_rejected():
    unit = make_unit()

    modified = replace(
        unit.events[0],
        process_id=9999,
    )

    with pytest.raises(EvaluationIntegrityError):
        validate_telemetry(
            unit,
            [modified],
        )


def test_invalid_telemetry_type():
    with pytest.raises(EvaluationIntegrityError):
        validate_telemetry(
            make_unit(),
            [None],
        )


def test_both_detectors_positive(evaluator):
    unit = make_unit()

    outcome = evaluator.evaluate_unit(unit)

    assert outcome.baseline.predicted_positive
    assert outcome.correlation.predicted_positive

    assert outcome.baseline.alert_count == 2
    assert outcome.correlation.alert_count == 1

    assert outcome.retained_event_count == 2


def test_baseline_only_detection(evaluator):
    unit = make_unit(correlated=False)

    outcome = evaluator.evaluate_unit(unit)

    assert outcome.baseline.predicted_positive
    assert not outcome.correlation.predicted_positive


def test_no_detection(evaluator):
    unit = make_unit(
        correlated=False,
        matching=False,
    )

    outcome = evaluator.evaluate_unit(unit)

    assert not outcome.baseline.predicted_positive
    assert not outcome.correlation.predicted_positive


def test_fully_removed_positive_unit(evaluator):
    unit = make_unit()

    outcome = evaluator.evaluate_unit(
        unit,
        telemetry=[],
    )

    assert outcome.retained_event_count == 0

    assert not outcome.baseline.predicted_positive
    assert not outcome.correlation.predicted_positive

    report = summarize_predictions(
        [outcome],
        STRICT,
    )

    assert report["fully_removed_units"] == 1

    assert report["baseline"]["fn"] == 1
    assert report["correlation"]["fn"] == 1

    assert report["binary_evaluation_units"] == 1


def test_removed_label_does_not_change_ground_truth(evaluator):
    unit = make_unit()

    outcome = evaluator.evaluate_unit(
        unit,
        telemetry=unit.events[:1],
    )

    report = summarize_predictions(
        [outcome],
        STRICT,
    )

    assert report["baseline"]["tp"] == 1
    assert report["correlation"]["fn"] == 1

    assert report["baseline"]["actual_positive"] == 1
    assert report["correlation"]["actual_positive"] == 1


def test_positive_latency(evaluator):
    outcome = evaluator.evaluate_unit(
        make_unit()
    )

    result = outcome.to_dict(STRICT)

    assert result["baseline"][
        "delay_from_first_observed_event_seconds"
    ] == 0

    assert result["baseline"][
        "offset_from_first_labelled_event_seconds"
    ] == -15

    assert result["correlation"][
        "delay_from_first_observed_event_seconds"
    ] == 15

    assert result["correlation"][
        "offset_from_first_labelled_event_seconds"
    ] == 0


def test_missed_detection_latency(evaluator):
    outcome = evaluator.evaluate_unit(
        make_unit(),
        telemetry=[],
    )

    result = outcome.to_dict(STRICT)

    assert result["baseline"][
        "delay_from_first_observed_event_seconds"
    ] is None

    assert result["correlation"][
        "offset_from_first_labelled_event_seconds"
    ] is None


def test_unknown_unit_not_binary(evaluator):
    unit = make_unit(
        strict=False,
        extended=False,
    )

    outcome = evaluator.evaluate_unit(unit)

    report = summarize_predictions(
        [outcome],
        STRICT,
    )

    assert report["binary_evaluation_units"] == 0

    assert report["baseline"]["total"] == 0

    assert report["alert_volume"][
        "baseline_alert_count"
    ] == 2

    assert outcome.to_dict(STRICT)[
        "baseline"
    ]["classification"] is None


def test_extended_only_positive(evaluator):
    unit = make_unit(strict=False)

    outcome = evaluator.evaluate_unit(unit)

    strict = summarize_predictions(
        [outcome],
        STRICT,
    )

    extended = summarize_predictions(
        [outcome],
        EXTENDED,
    )

    assert strict["binary_evaluation_units"] == 0
    assert extended["binary_evaluation_units"] == 1

    assert extended["baseline"]["tp"] == 1


def test_negative_control_classification(evaluator):
    unit = make_unit(
        cohort=Cohort.NEGATIVE_CONTROL
    )

    outcome = evaluator.evaluate_unit(unit)

    result = outcome.to_dict(STRICT)

    assert result["ground_truth_label"] == "assumed_negative"

    assert result["baseline"]["classification"] == "FP"
    assert result["correlation"]["classification"] == "FP"


def test_negative_control_without_detection(evaluator):
    unit = make_unit(
        cohort=Cohort.NEGATIVE_CONTROL,
        correlated=False,
        matching=False,
    )

    outcome = evaluator.evaluate_unit(unit)

    result = outcome.to_dict(STRICT)

    assert result["baseline"]["classification"] == "TN"
    assert result["correlation"]["classification"] == "TN"


def test_pilot_excluded_from_final_metrics(evaluator):
    unit = make_unit(cohort=Cohort.PILOT)

    outcome = evaluator.evaluate_unit(unit)

    with pytest.raises(EvaluationIntegrityError):
        summarize_predictions(
            [outcome],
            STRICT,
        )


def test_empty_evaluation_rejected(evaluator):
    with pytest.raises(EvaluationIntegrityError):
        evaluator.evaluate([])


def test_empty_summary_rejected():
    with pytest.raises(EvaluationIntegrityError):
        summarize_predictions(
            [],
            STRICT,
        )


def test_duplicate_unit_rejected(evaluator):
    unit = make_unit()

    with pytest.raises(EvaluationIntegrityError):
        evaluator.evaluate(
            [unit, unit]
        )


def test_duplicate_outcome_rejected(evaluator):
    outcome = evaluator.evaluate_unit(
        make_unit()
    )

    with pytest.raises(EvaluationIntegrityError):
        summarize_predictions(
            [outcome, outcome],
            STRICT,
        )


def test_invalid_profile_rejected(evaluator):
    outcome = evaluator.evaluate_unit(
        make_unit()
    )

    with pytest.raises(EvaluationIntegrityError):
        summarize_predictions(
            [outcome],
            "invalid",
        )


def test_invalid_prediction_method():
    with pytest.raises(EvaluationIntegrityError):
        UnitPrediction(
            method="invalid",
            alert_count=0,
            first_detection_at=None,
        )


@pytest.mark.parametrize(
    "count",
    [-1, True, 1.5],
)
def test_invalid_alert_count(count):
    with pytest.raises(EvaluationIntegrityError):
        UnitPrediction(
            method="single_event",
            alert_count=count,
            first_detection_at=None,
        )


def test_missing_detection_timestamp():
    with pytest.raises(EvaluationIntegrityError):
        UnitPrediction(
            method="single_event",
            alert_count=1,
            first_detection_at=None,
        )


def test_unexpected_detection_timestamp():
    with pytest.raises(EvaluationIntegrityError):
        UnitPrediction(
            method="single_event",
            alert_count=0,
            first_detection_at=HOUR,
        )


def test_naive_detection_timestamp():
    with pytest.raises(EvaluationIntegrityError):
        UnitPrediction(
            method="single_event",
            alert_count=1,
            first_detection_at=HOUR.replace(tzinfo=None),
        )


def test_correlation_only_is_invalid():
    unit = make_unit()

    baseline = UnitPrediction(
        method="single_event",
        alert_count=0,
        first_detection_at=None,
    )

    correlation = UnitPrediction(
        method="multi_event",
        alert_count=1,
        first_detection_at=unit.events[-1].timestamp,
    )

    with pytest.raises(EvaluationIntegrityError):
        PairedUnitPrediction(
            unit=unit,
            retained_event_count=2,
            baseline=baseline,
            correlation=correlation,
        )


def test_alert_without_telemetry_rejected(evaluator):
    outcome = evaluator.evaluate_unit(
        make_unit()
    )

    with pytest.raises(EvaluationIntegrityError):
        replace(
            outcome,
            retained_event_count=0,
        )


def test_invalid_retained_event_count(evaluator):
    outcome = evaluator.evaluate_unit(
        make_unit()
    )

    with pytest.raises(EvaluationIntegrityError):
        replace(
            outcome,
            retained_event_count=999,
        )


def test_paired_scientific_metrics(evaluator):
    units = [
        make_unit(record_id=1001),
        make_unit(
            record_id=2001,
            correlated=False,
        ),
        make_unit(
            record_id=3001,
            cohort=Cohort.NEGATIVE_CONTROL,
        ),
        make_unit(
            record_id=4001,
            cohort=Cohort.NEGATIVE_CONTROL,
            correlated=False,
        ),
        make_unit(
            record_id=5001,
            cohort=Cohort.NEGATIVE_CONTROL,
            correlated=False,
            matching=False,
        ),
        make_unit(
            record_id=6001,
            strict=False,
            extended=False,
        ),
    ]

    outcomes = evaluator.evaluate(units)

    report = summarize_predictions(
        outcomes,
        STRICT,
    )

    assert report["evaluated_units"] == 6
    assert report["binary_evaluation_units"] == 5

    assert report["baseline"]["tp"] == 2
    assert report["baseline"]["fp"] == 2
    assert report["baseline"]["tn"] == 1
    assert report["baseline"]["fn"] == 0

    assert report["correlation"]["tp"] == 1
    assert report["correlation"]["fp"] == 1
    assert report["correlation"]["tn"] == 2
    assert report["correlation"]["fn"] == 1

    assert report["effects"][
        "false_positives_removed"
    ] == 1

    assert report["effects"][
        "true_positives_lost"
    ] == 1

    assert report["effects"][
        "absolute_fpr_reduction"
    ] == pytest.approx(1 / 3)

    assert report["effects"][
        "absolute_recall_loss"
    ] == pytest.approx(0.5)

    assert report["effects"][
        "relative_false_positive_reduction_percent"
    ] == 50

    assert report["latency"][
        "additional_correlation_delay_seconds"
    ] == [15.0]

    assert report["paired_decisions_by_ground_truth"][
        "unknown"
    ]["units"] == 1


def test_no_cross_unit_correlation(evaluator):
    first = make_unit(
        correlated=False,
        record_id=1001,
    )

    second = make_unit(
        correlated=False,
        record_id=2001,
    )

    results = evaluator.evaluate(
        [first, second]
    )

    assert all(
        result.baseline.predicted_positive
        for result in results
    )

    assert not any(
        result.correlation.predicted_positive
        for result in results
    )