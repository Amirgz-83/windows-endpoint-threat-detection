"""Calculate scenario-level binary classification metrics."""

from collections.abc import Iterable
from dataclasses import dataclass


def safe_divide(
    numerator: int | float,
    denominator: int | float,
) -> float | None:
    """Return None when a metric is mathematically undefined."""
    if denominator == 0:
        return None

    return numerator / denominator


@dataclass(frozen=True, slots=True)
class ConfusionMatrix:
    """Store binary classification outcomes."""

    tp: int = 0
    tn: int = 0
    fp: int = 0
    fn: int = 0

    def __post_init__(self) -> None:
        """Validate all confusion matrix counts."""
        counts = (
            self.tp,
            self.tn,
            self.fp,
            self.fn,
        )

        for value in counts:
            if type(value) is not int or value < 0:
                raise ValueError(
                    "Confusion matrix counts must be non-negative integers"
                )

    @property
    def total(self) -> int:
        """Return the total number of evaluated scenarios."""
        return self.tp + self.tn + self.fp + self.fn

    @property
    def actual_positive(self) -> int:
        """Return the number of suspicious scenarios."""
        return self.tp + self.fn

    @property
    def actual_negative(self) -> int:
        """Return the number of benign scenarios."""
        return self.tn + self.fp

    @property
    def predicted_positive(self) -> int:
        """Return the number of positive detection decisions."""
        return self.tp + self.fp

    @property
    def predicted_negative(self) -> int:
        """Return the number of negative detection decisions."""
        return self.tn + self.fn

    @property
    def accuracy(self) -> float | None:
        """Return overall classification accuracy."""
        return safe_divide(
            self.tp + self.tn,
            self.total,
        )

    @property
    def precision(self) -> float | None:
        """Return positive predictive value."""
        return safe_divide(
            self.tp,
            self.tp + self.fp,
        )

    @property
    def recall(self) -> float | None:
        """Return the true positive rate."""
        return safe_divide(
            self.tp,
            self.tp + self.fn,
        )

    @property
    def specificity(self) -> float | None:
        """Return the true negative rate."""
        return safe_divide(
            self.tn,
            self.tn + self.fp,
        )

    @property
    def f1_score(self) -> float | None:
        """Return the F1-score."""
        return safe_divide(
            2 * self.tp,
            2 * self.tp + self.fp + self.fn,
        )

    @property
    def false_positive_rate(self) -> float | None:
        """Return the false positive rate."""
        return safe_divide(
            self.fp,
            self.fp + self.tn,
        )

    @property
    def false_negative_rate(self) -> float | None:
        """Return the false negative rate."""
        return safe_divide(
            self.fn,
            self.fn + self.tp,
        )

    @property
    def balanced_accuracy(self) -> float | None:
        """Return the mean of recall and specificity."""
        recall = self.recall
        specificity = self.specificity

        if recall is None or specificity is None:
            return None

        return (recall + specificity) / 2

    def to_dict(self) -> dict[str, int | float | None]:
        """Return a JSON-compatible metrics dictionary."""
        return {
            "tp": self.tp,
            "tn": self.tn,
            "fp": self.fp,
            "fn": self.fn,
            "total": self.total,
            "actual_positive": self.actual_positive,
            "actual_negative": self.actual_negative,
            "predicted_positive": self.predicted_positive,
            "predicted_negative": self.predicted_negative,
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "specificity": self.specificity,
            "f1_score": self.f1_score,
            "false_positive_rate": self.false_positive_rate,
            "false_negative_rate": self.false_negative_rate,
            "balanced_accuracy": self.balanced_accuracy,
        }


def calculate_confusion_matrix(
    actual_labels: Iterable[bool],
    predicted_labels: Iterable[bool],
) -> ConfusionMatrix:
    """Calculate classification outcomes from paired scenario labels."""
    actual = tuple(actual_labels)
    predicted = tuple(predicted_labels)

    if len(actual) != len(predicted):
        raise ValueError(
            "Actual and predicted label counts must match"
        )

    tp = 0
    tn = 0
    fp = 0
    fn = 0

    for truth, prediction in zip(
        actual,
        predicted,
        strict=True,
    ):
        if type(truth) is not bool or type(prediction) is not bool:
            raise ValueError(
                "Scenario labels must be boolean values"
            )

        if truth and prediction:
            tp += 1

        elif not truth and not prediction:
            tn += 1

        elif not truth and prediction:
            fp += 1

        else:
            fn += 1

    return ConfusionMatrix(
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
    )