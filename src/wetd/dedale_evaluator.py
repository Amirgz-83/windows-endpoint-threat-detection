"""Evaluate paired endpoint detectors on observed process-hour units."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from math import sqrt

from wetd.correlation import CorrelationEngine
from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    ObservedProcessHour,
    UnitLabel,
    event_key,
)
from wetd.detector import BaselineDetector
from wetd.metrics import ConfusionMatrix, calculate_confusion_matrix
from wetd.models import SysmonEvent


class EvaluationIntegrityError(ValueError):
    """Indicate an invalid paired evaluation or detection result."""


def matthews_correlation_coefficient(
    matrix: ConfusionMatrix,
) -> float | None:
    """Calculate MCC, preserving mathematically undefined values."""
    tp = matrix.tp
    tn = matrix.tn
    fp = matrix.fp
    fn = matrix.fn

    denominator = (
        (tp + fp)
        * (tp + fn)
        * (tn + fp)
        * (tn + fn)
    )

    if denominator == 0:
        return None

    return (
        tp * tn - fp * fn
    ) / sqrt(denominator)


def optional_difference(
    first: float | None,
    second: float | None,
) -> float | None:
    """Calculate a difference when both quantities are defined."""
    if first is None or second is None:
        return None

    return first - second


def relative_reduction(
    original: int,
    reduced: int,
) -> float | None:
    """Return a percentage reduction relative to the original count."""
    if original == 0:
        return None

    return (original - reduced) / original * 100


def validate_telemetry(
    unit: ObservedProcessHour,
    telemetry: Iterable[SysmonEvent],
) -> tuple[SysmonEvent, ...]:
    """Accept only an unchanged subset of the original unit events."""
    original = {
        event_key(event): event
        for event in unit.events
    }

    retained = set()

    for event in telemetry:
        if not isinstance(event, SysmonEvent):
            raise EvaluationIntegrityError(
                "Invalid evaluation telemetry."
            )

        key = event_key(event)

        if key in retained:
            raise EvaluationIntegrityError(
                "Repeated evaluation telemetry identity."
            )

        if key not in original:
            raise EvaluationIntegrityError(
                "Evaluation contains an unknown event."
            )

        if event != original[key]:
            raise EvaluationIntegrityError(
                "Original event content was modified."
            )

        retained.add(key)

    return tuple(
        event
        for event in unit.events
        if event_key(event) in retained
    )


@dataclass(frozen=True, slots=True)
class UnitPrediction:
    """Store one detector decision without using ground truth."""

    method: str
    alert_count: int
    first_detection_at: datetime | None

    def __post_init__(self) -> None:
        if self.method not in {
            "single_event",
            "multi_event",
        }:
            raise EvaluationIntegrityError(
                "Invalid detection method."
            )

        if (
            type(self.alert_count) is not int
            or self.alert_count < 0
        ):
            raise EvaluationIntegrityError(
                "Invalid alert count."
            )

        if (
            (self.alert_count > 0)
            != (self.first_detection_at is not None)
        ):
            raise EvaluationIntegrityError(
                "Inconsistent detection timestamp."
            )

        if (
            self.first_detection_at is not None
            and (
                not isinstance(
                    self.first_detection_at,
                    datetime,
                )
                or self.first_detection_at.utcoffset() is None
            )
        ):
            raise EvaluationIntegrityError(
                "Invalid detection timestamp."
            )

    @property
    def predicted_positive(self) -> bool:
        """Return the binary detector decision."""
        return self.alert_count > 0

    def to_dict(
        self,
        unit: ObservedProcessHour,
        profile: GroundTruthProfile,
    ) -> dict:
        """Export the prediction and profile-specific latency measures."""
        label = unit.label(profile)

        if label == UnitLabel.UNKNOWN:
            classification = None

        elif label == UnitLabel.POSITIVE:
            classification = (
                "TP"
                if self.predicted_positive
                else "FN"
            )

        else:
            classification = (
                "FP"
                if self.predicted_positive
                else "TN"
            )

        first_labelled = unit.first_labelled_at(profile)

        observed_delay = None
        labelled_offset = None

        if self.first_detection_at is not None:
            observed_delay = (
                self.first_detection_at
                - unit.first_observed_at
            ).total_seconds()

            if first_labelled is not None:
                labelled_offset = (
                    self.first_detection_at
                    - first_labelled
                ).total_seconds()

        return {
            "method": self.method,
            "predicted_positive": self.predicted_positive,
            "classification": classification,
            "alert_count": self.alert_count,
            "first_detection_at": (
                self.first_detection_at.isoformat()
                if self.first_detection_at is not None
                else None
            ),
            "delay_from_first_observed_event_seconds": (
                observed_delay
            ),
            "offset_from_first_labelled_event_seconds": (
                labelled_offset
            ),
        }


@dataclass(frozen=True, slots=True)
class PairedUnitPrediction:
    """Store both decisions for the same immutable evaluation unit."""

    unit: ObservedProcessHour
    retained_event_count: int
    baseline: UnitPrediction
    correlation: UnitPrediction

    def __post_init__(self) -> None:
        if not isinstance(self.unit, ObservedProcessHour):
            raise EvaluationIntegrityError(
                "Invalid original evaluation unit."
            )

        if (
            type(self.retained_event_count) is not int
            or not 0 <= self.retained_event_count <= self.unit.event_count
        ):
            raise EvaluationIntegrityError(
                "Invalid retained event count."
            )

        if (
            self.baseline.method != "single_event"
            or self.correlation.method != "multi_event"
        ):
            raise EvaluationIntegrityError(
                "Invalid paired detector methods."
            )

        if (
            self.retained_event_count == 0
            and (
                self.baseline.predicted_positive
                or self.correlation.predicted_positive
            )
        ):
            raise EvaluationIntegrityError(
                "Detection reported without retained telemetry."
            )

        if (
            self.correlation.predicted_positive
            and not self.baseline.predicted_positive
        ):
            raise EvaluationIntegrityError(
                "Correlation decision is not a subset of baseline."
            )

        for prediction in (
            self.baseline,
            self.correlation,
        ):
            timestamp = prediction.first_detection_at

            if timestamp is not None and not (
                self.unit.first_observed_at
                <= timestamp
                <= self.unit.last_observed_at
            ):
                raise EvaluationIntegrityError(
                    "Detection timestamp outside observed interval."
                )

        if self.correlation.predicted_positive:
            if (
                self.correlation.first_detection_at
                < self.baseline.first_detection_at
            ):
                raise EvaluationIntegrityError(
                    "Correlation precedes the first baseline detection."
                )

    def to_dict(
        self,
        profile: GroundTruthProfile,
    ) -> dict:
        """Export paired decisions using the selected annotation profile."""
        return {
            "unit_id": self.unit.unit_id,
            "cohort": self.unit.cohort.value,
            "computer": self.unit.computer,
            "process_guid": str(self.unit.process_guid),
            "source_hour_utc": (
                self.unit.source_hour.isoformat()
            ),
            "ground_truth_profile": profile.value,
            "ground_truth_label": self.unit.label(profile).value,
            "original_event_count": self.unit.event_count,
            "retained_event_count": self.retained_event_count,
            "removed_event_count": (
                self.unit.event_count
                - self.retained_event_count
            ),
            "baseline": self.baseline.to_dict(
                self.unit,
                profile,
            ),
            "correlation": self.correlation.to_dict(
                self.unit,
                profile,
            ),
        }


class DedaleComparativeEvaluator:
    """Execute both detectors using identical label-independent inputs."""

    def __init__(
        self,
        baseline: BaselineDetector,
        correlation: CorrelationEngine,
    ) -> None:
        if baseline.rules != correlation.detector.rules:
            raise EvaluationIntegrityError(
                "Both detectors must use identical baseline rules."
            )

        self.baseline = baseline
        self.correlation = correlation

    def evaluate_unit(
        self,
        unit: ObservedProcessHour,
        telemetry: Iterable[SysmonEvent] | None = None,
    ) -> PairedUnitPrediction:
        """Evaluate one unit with full or intentionally reduced telemetry."""
        if not isinstance(unit, ObservedProcessHour):
            raise EvaluationIntegrityError(
                "Invalid evaluation unit."
            )

        retained = validate_telemetry(
            unit,
            unit.events if telemetry is None else telemetry,
        )

        events_by_record = {
            event.record_id: event
            for event in retained
        }

        baseline_alerts = tuple(
            self.baseline.detect(retained)
        )

        correlation_alerts = tuple(
            self.correlation.detect(retained)
        )

        baseline_evidence = set()

        for alert in baseline_alerts:
            source = events_by_record.get(alert.record_id)

            if (
                source is None
                or alert.computer.casefold() != unit.computer
                or alert.process_guid != unit.process_guid
                or alert.timestamp != source.timestamp
                or alert.event_id != int(source.event_id)
            ):
                raise EvaluationIntegrityError(
                    "Baseline alert attribution failed."
                )

            baseline_evidence.add((
                alert.record_id,
                alert.rule_id,
            ))

        if len(correlation_alerts) > 1:
            raise EvaluationIntegrityError(
                "Unexpected multiple correlation alerts per unit."
            )

        for alert in correlation_alerts:
            if (
                alert.computer.casefold() != unit.computer
                or alert.process_guid != unit.process_guid
            ):
                raise EvaluationIntegrityError(
                    "Correlation alert attribution failed."
                )

            evidence_ids = set(alert.evidence_record_ids)

            if len(evidence_ids) < 2:
                raise EvaluationIntegrityError(
                    "Correlation requires distinct source events."
                )

            if len(evidence_ids) != len(alert.evidence_record_ids):
                raise EvaluationIntegrityError(
                    "Repeated correlation evidence identity."
                )

            if not evidence_ids <= set(events_by_record):
                raise EvaluationIntegrityError(
                    "Correlation references missing telemetry."
                )

            evidence_indicators = {
                rule_id
                for record_id, rule_id in baseline_evidence
                if record_id in evidence_ids
                and rule_id in self.correlation.config.indicator_ids
            }

            if set(alert.indicator_ids) != evidence_indicators:
                raise EvaluationIntegrityError(
                    "Correlation indicator attribution failed."
                )

            for record_id in evidence_ids:
                if not any(
                    evidence_record == record_id
                    and rule_id in evidence_indicators
                    for evidence_record, rule_id in baseline_evidence
                ):
                    raise EvaluationIntegrityError(
                        "Correlation evidence has no baseline match."
                    )

            if len(evidence_indicators) < (
                self.correlation.config.minimum_distinct_indicators
            ):
                raise EvaluationIntegrityError(
                    "Correlation indicator threshold not satisfied."
                )

            evidence_times = [
                events_by_record[record_id].timestamp
                for record_id in evidence_ids
            ]

            if (
                alert.first_seen != min(evidence_times)
                or alert.timestamp != max(evidence_times)
            ):
                raise EvaluationIntegrityError(
                    "Correlation evidence timing mismatch."
                )

            duration = (
                alert.timestamp - alert.first_seen
            ).total_seconds()

            if not (
                0 <= duration
                <= self.correlation.config.window_seconds
            ):
                raise EvaluationIntegrityError(
                    "Correlation exceeds the configured time window."
                )

        baseline = UnitPrediction(
            method="single_event",
            alert_count=len(baseline_alerts),
            first_detection_at=min(
                (
                    alert.timestamp
                    for alert in baseline_alerts
                ),
                default=None,
            ),
        )

        correlation = UnitPrediction(
            method="multi_event",
            alert_count=len(correlation_alerts),
            first_detection_at=min(
                (
                    alert.timestamp
                    for alert in correlation_alerts
                ),
                default=None,
            ),
        )

        return PairedUnitPrediction(
            unit=unit,
            retained_event_count=len(retained),
            baseline=baseline,
            correlation=correlation,
        )

    def evaluate(
        self,
        units: Iterable[ObservedProcessHour],
    ) -> tuple[PairedUnitPrediction, ...]:
        """Evaluate a collection of distinct original units."""
        units = tuple(units)

        if not units:
            raise EvaluationIntegrityError(
                "Evaluation population cannot be empty."
            )

        unit_ids = [
            unit.unit_id
            for unit in units
        ]

        if len(unit_ids) != len(set(unit_ids)):
            raise EvaluationIntegrityError(
                "Duplicate evaluation unit identifier."
            )

        return tuple(
            self.evaluate_unit(unit)
            for unit in units
        )


def metrics_with_mcc(
    matrix: ConfusionMatrix,
) -> dict:
    """Export binary classification metrics with MCC."""
    return {
        **matrix.to_dict(),
        "matthews_correlation_coefficient": (
            matthews_correlation_coefficient(matrix)
        ),
    }


def decision_category(
    outcome: PairedUnitPrediction,
) -> str:
    """Describe the paired detector decisions."""
    baseline = outcome.baseline.predicted_positive
    correlation = outcome.correlation.predicted_positive

    if baseline and correlation:
        return "both_positive"

    if baseline:
        return "baseline_only"

    if correlation:
        return "correlation_only"

    return "both_negative"


def summarize_predictions(
    outcomes: Iterable[PairedUnitPrediction],
    profile: GroundTruthProfile,
) -> dict:
    """Calculate cohort-conditional metrics from existing predictions."""
    if not isinstance(profile, GroundTruthProfile):
        raise EvaluationIntegrityError(
            "Invalid ground truth profile."
        )

    outcomes = tuple(outcomes)

    if not outcomes:
        raise EvaluationIntegrityError(
            "No paired evaluation outcomes."
        )

    unit_ids = [
        outcome.unit.unit_id
        for outcome in outcomes
    ]

    if len(unit_ids) != len(set(unit_ids)):
        raise EvaluationIntegrityError(
            "Duplicate paired evaluation outcome."
        )

    actual = []
    baseline_predictions = []
    correlation_predictions = []

    strata = {}

    labels = Counter()

    original_events = 0
    retained_events = 0
    fully_removed_units = 0

    baseline_alert_count = 0
    correlation_alert_count = 0

    common_positive_delays = []

    for outcome in outcomes:
        unit = outcome.unit

        if unit.cohort == Cohort.PILOT:
            raise EvaluationIntegrityError(
                "Pilot units cannot enter final evaluation metrics."
            )

        label = unit.label(profile)

        labels[label.value] += 1

        original_events += unit.event_count
        retained_events += outcome.retained_event_count

        if outcome.retained_event_count == 0:
            fully_removed_units += 1

        baseline_alert_count += outcome.baseline.alert_count
        correlation_alert_count += outcome.correlation.alert_count

        stratum = strata.setdefault(
            label.value,
            {
                "units": 0,
                "both_positive": 0,
                "baseline_only": 0,
                "correlation_only": 0,
                "both_negative": 0,
                "baseline_alert_count": 0,
                "correlation_alert_count": 0,
            },
        )

        stratum["units"] += 1
        stratum[decision_category(outcome)] += 1

        stratum["baseline_alert_count"] += (
            outcome.baseline.alert_count
        )

        stratum["correlation_alert_count"] += (
            outcome.correlation.alert_count
        )

        if label == UnitLabel.UNKNOWN:
            continue

        actual_positive = (
            label == UnitLabel.POSITIVE
        )

        actual.append(actual_positive)

        baseline_predictions.append(
            outcome.baseline.predicted_positive
        )

        correlation_predictions.append(
            outcome.correlation.predicted_positive
        )

        if (
            actual_positive
            and outcome.baseline.predicted_positive
            and outcome.correlation.predicted_positive
        ):
            common_positive_delays.append(
                (
                    outcome.correlation.first_detection_at
                    - outcome.baseline.first_detection_at
                ).total_seconds()
            )

    baseline_matrix = calculate_confusion_matrix(
        actual,
        baseline_predictions,
    )

    correlation_matrix = calculate_confusion_matrix(
        actual,
        correlation_predictions,
    )

    fpr_reduction = optional_difference(
        baseline_matrix.false_positive_rate,
        correlation_matrix.false_positive_rate,
    )

    recall_loss = optional_difference(
        baseline_matrix.recall,
        correlation_matrix.recall,
    )

    return {
        "evaluation_unit": "observed_process_hour",
        "ground_truth_profile": profile.value,
        "evaluated_units": len(outcomes),
        "binary_evaluation_units": len(actual),
        "unit_label_counts": dict(sorted(labels.items())),
        "original_events": original_events,
        "retained_events": retained_events,
        "fully_removed_units": fully_removed_units,
        "baseline": metrics_with_mcc(baseline_matrix),
        "correlation": metrics_with_mcc(correlation_matrix),
        "paired_decisions_by_ground_truth": strata,
        "effects": {
            "false_positives_removed": (
                baseline_matrix.fp
                - correlation_matrix.fp
            ),
            "true_positives_lost": (
                baseline_matrix.tp
                - correlation_matrix.tp
            ),
            "absolute_fpr_reduction": fpr_reduction,
            "absolute_recall_loss": recall_loss,
            "relative_false_positive_reduction_percent": (
                relative_reduction(
                    baseline_matrix.fp,
                    correlation_matrix.fp,
                )
            ),
            "relative_true_positive_loss_percent": (
                relative_reduction(
                    baseline_matrix.tp,
                    correlation_matrix.tp,
                )
            ),
            "precision_change": optional_difference(
                correlation_matrix.precision,
                baseline_matrix.precision,
            ),
            "f1_change": optional_difference(
                correlation_matrix.f1_score,
                baseline_matrix.f1_score,
            ),
            "mcc_change": optional_difference(
                matthews_correlation_coefficient(
                    correlation_matrix
                ),
                matthews_correlation_coefficient(
                    baseline_matrix
                ),
            ),
        },
        "alert_volume": {
            "baseline_alert_count": baseline_alert_count,
            "correlation_alert_count": correlation_alert_count,
            "relative_reduction_percent": relative_reduction(
                baseline_alert_count,
                correlation_alert_count,
            ),
            "unknown_units_included": True,
        },
        "latency": {
            "common_detected_positive_units": len(
                common_positive_delays
            ),
            "additional_correlation_delay_seconds": (
                common_positive_delays
            ),
        },
        "precision_is_cohort_conditional": True,
        "statistical_independence_assumed": False,
        "negative_individual_benign_status_verified": False,
    }