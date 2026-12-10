"""Test scenario-level classification metrics."""

import json

import pytest

from wetd.metrics import (
    ConfusionMatrix,
    calculate_confusion_matrix,
    safe_divide,
)


@pytest.fixture
def sample_matrix():
    """Create a known confusion matrix for metric verification."""
    return ConfusionMatrix(
        tp=24,
        tn=27,
        fp=3,
        fn=6,
    )


def test_safe_divide():
    """Verify ordinary division."""
    assert safe_divide(1, 2) == 0.5


def test_safe_divide_by_zero():
    """Return None for undefined division."""
    assert safe_divide(1, 0) is None


def test_empty_confusion_matrix():
    """Verify empty confusion matrix initialization."""
    matrix = ConfusionMatrix()

    assert matrix.total == 0
    assert matrix.tp == 0
    assert matrix.tn == 0
    assert matrix.fp == 0
    assert matrix.fn == 0


def test_total_scenarios(sample_matrix):
    """Verify the total number of evaluated scenarios."""
    assert sample_matrix.total == 60


def test_actual_class_counts(sample_matrix):
    """Verify actual positive and negative counts."""
    assert sample_matrix.actual_positive == 30
    assert sample_matrix.actual_negative == 30


def test_predicted_class_counts(sample_matrix):
    """Verify predicted positive and negative counts."""
    assert sample_matrix.predicted_positive == 27
    assert sample_matrix.predicted_negative == 33


def test_accuracy(sample_matrix):
    """Verify classification accuracy."""
    assert sample_matrix.accuracy == pytest.approx(
        51 / 60
    )


def test_precision(sample_matrix):
    """Verify positive predictive value."""
    assert sample_matrix.precision == pytest.approx(
        24 / 27
    )


def test_recall(sample_matrix):
    """Verify true positive rate."""
    assert sample_matrix.recall == pytest.approx(
        24 / 30
    )


def test_specificity(sample_matrix):
    """Verify true negative rate."""
    assert sample_matrix.specificity == pytest.approx(
        27 / 30
    )


def test_f1_score(sample_matrix):
    """Verify the harmonic classification metric."""
    assert sample_matrix.f1_score == pytest.approx(
        48 / 57
    )


def test_false_positive_rate(sample_matrix):
    """Verify false positive rate."""
    assert sample_matrix.false_positive_rate == pytest.approx(
        3 / 30
    )


def test_false_negative_rate(sample_matrix):
    """Verify false negative rate."""
    assert sample_matrix.false_negative_rate == pytest.approx(
        6 / 30
    )


def test_balanced_accuracy(sample_matrix):
    """Verify balanced classification accuracy."""
    assert sample_matrix.balanced_accuracy == pytest.approx(
        0.85
    )


def test_perfect_classification():
    """Verify metrics for perfect classification."""
    matrix = ConfusionMatrix(
        tp=30,
        tn=30,
    )

    assert matrix.accuracy == 1.0
    assert matrix.precision == 1.0
    assert matrix.recall == 1.0
    assert matrix.f1_score == 1.0
    assert matrix.specificity == 1.0
    assert matrix.balanced_accuracy == 1.0

    assert matrix.false_positive_rate == 0.0
    assert matrix.false_negative_rate == 0.0


def test_all_predictions_incorrect():
    """Verify metrics when every classification is incorrect."""
    matrix = ConfusionMatrix(
        fp=30,
        fn=30,
    )

    assert matrix.accuracy == 0.0
    assert matrix.precision == 0.0
    assert matrix.recall == 0.0
    assert matrix.f1_score == 0.0
    assert matrix.specificity == 0.0
    assert matrix.balanced_accuracy == 0.0

    assert matrix.false_positive_rate == 1.0
    assert matrix.false_negative_rate == 1.0


def test_no_predicted_positives():
    """Handle a detector that never generates a positive decision."""
    matrix = ConfusionMatrix(
        tn=30,
        fn=30,
    )

    assert matrix.precision is None
    assert matrix.recall == 0.0
    assert matrix.f1_score == 0.0
    assert matrix.false_positive_rate == 0.0


def test_no_actual_positives():
    """Handle datasets containing only benign scenarios."""
    matrix = ConfusionMatrix(
        tn=27,
        fp=3,
    )

    assert matrix.recall is None
    assert matrix.false_negative_rate is None
    assert matrix.balanced_accuracy is None

    assert matrix.false_positive_rate == pytest.approx(
        0.1
    )


def test_no_actual_negatives():
    """Handle datasets containing only suspicious scenarios."""
    matrix = ConfusionMatrix(
        tp=24,
        fn=6,
    )

    assert matrix.specificity is None
    assert matrix.false_positive_rate is None
    assert matrix.balanced_accuracy is None


def test_empty_matrix_undefined_metrics():
    """Ensure empty evaluation does not produce misleading metrics."""
    matrix = ConfusionMatrix()

    assert matrix.accuracy is None
    assert matrix.precision is None
    assert matrix.recall is None
    assert matrix.f1_score is None
    assert matrix.specificity is None
    assert matrix.false_positive_rate is None
    assert matrix.false_negative_rate is None
    assert matrix.balanced_accuracy is None


@pytest.mark.parametrize(
    "changes",
    [
        {"tp": -1},
        {"tn": -1},
        {"fp": -1},
        {"fn": -1},
        {"tp": 1.5},
        {"tp": True},
        {"tp": "1"},
    ],
)
def test_invalid_confusion_matrix_counts(changes):
    """Reject invalid confusion matrix values."""
    with pytest.raises(ValueError):
        ConfusionMatrix(**changes)


def test_calculate_confusion_matrix():
    """Verify all four binary classification outcomes."""
    actual = [
        True,
        False,
        False,
        True,
    ]

    predicted = [
        True,
        False,
        True,
        False,
    ]

    matrix = calculate_confusion_matrix(
        actual,
        predicted,
    )

    assert matrix.tp == 1
    assert matrix.tn == 1
    assert matrix.fp == 1
    assert matrix.fn == 1
    assert matrix.total == 4


def test_calculate_empty_confusion_matrix():
    """Support empty input without fabricated observations."""
    matrix = calculate_confusion_matrix(
        [],
        [],
    )

    assert matrix.total == 0
    assert matrix.accuracy is None


def test_mismatched_label_lengths():
    """Reject unequal actual and predicted label counts."""
    with pytest.raises(
        ValueError,
        match="label counts must match",
    ):
        calculate_confusion_matrix(
            [True, False],
            [True],
        )


@pytest.mark.parametrize(
    ("actual", "predicted"),
    [
        ([1], [True]),
        ([True], [0]),
        (["suspicious"], [True]),
        ([False], [None]),
    ],
)
def test_invalid_label_types(actual, predicted):
    """Reject labels that are not boolean values."""
    with pytest.raises(
        ValueError,
        match="boolean values",
    ):
        calculate_confusion_matrix(
            actual,
            predicted,
        )


def test_generator_input():
    """Support iterable labels without requiring lists."""
    actual = iter(
        [True, False, True]
    )

    predicted = iter(
        [True, False, False]
    )

    matrix = calculate_confusion_matrix(
        actual,
        predicted,
    )

    assert matrix.tp == 1
    assert matrix.tn == 1
    assert matrix.fn == 1


def test_metrics_serialization(sample_matrix):
    """Verify JSON-compatible evaluation output."""
    output = json.loads(
        json.dumps(sample_matrix.to_dict())
    )

    assert output["total"] == 60
    assert output["tp"] == 24
    assert output["tn"] == 27
    assert output["fp"] == 3
    assert output["fn"] == 6

    assert output["accuracy"] == pytest.approx(
        0.85
    )


def test_undefined_metrics_serialization():
    """Preserve undefined metrics as JSON null values."""
    output = json.loads(
        json.dumps(
            ConfusionMatrix().to_dict()
        )
    )

    assert output["precision"] is None
    assert output["recall"] is None
    assert output["f1_score"] is None