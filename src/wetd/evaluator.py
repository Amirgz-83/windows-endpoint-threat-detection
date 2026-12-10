"""Evaluate endpoint detectors using paired labeled scenarios."""

from collections.abc import Iterable
from dataclasses import dataclass

from wetd.alerts import SecurityAlert
from wetd.correlation import (
    CorrelationAlert,
    CorrelationEngine,
)
from wetd.detector import BaselineDetector
from wetd.evaluation_models import (
    DetectionOutcome,
    PairedOutcome,
    ScenarioRun,
)
from wetd.metrics import (
    ConfusionMatrix,
    calculate_confusion_matrix,
)


def build_detection_outcome(
    scenario: ScenarioRun,
    method: str,
    alerts: Iterable[SecurityAlert | CorrelationAlert],
) -> DetectionOutcome:
    """Convert detector alerts into one scenario-level decision."""

    alerts = tuple(alerts)

    attributed = tuple(
        alert
        for alert in alerts
        if (
            alert.computer.casefold()
            == scenario.computer.casefold()
            and alert.process_guid == scenario.process_guid
            and scenario.started_at
            <= alert.timestamp
            <= scenario.ended_at
        )
    )

    first_detection = (
        min(
            alert.timestamp
            for alert in attributed
        )
        if attributed
        else None
    )

    detection_delay = (
        (
            first_detection
            - scenario.started_at
        ).total_seconds()
        if first_detection is not None
        else None
    )

    return DetectionOutcome(
        run_id=scenario.run_id,
        scenario_id=scenario.scenario_id,
        method=method,
        actual_positive=scenario.actual_positive,
        predicted_positive=bool(attributed),
        alerts_generated=len(alerts),
        attributed_alerts=len(attributed),
        background_alerts=(
            len(alerts) - len(attributed)
        ),
        first_detection_at=first_detection,
        detection_delay_seconds=detection_delay,
    )


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    """Store paired evaluation results and aggregated metrics."""

    outcomes: tuple[PairedOutcome, ...]
    baseline_metrics: ConfusionMatrix
    correlation_metrics: ConfusionMatrix

    @property
    def total_runs(self) -> int:
        """Return the number of evaluated scenario runs."""
        return len(self.outcomes)

    @property
    def baseline_alert_count(self) -> int:
        """Return total baseline alerts across evaluated runs."""

        return sum(
            outcome.baseline.alerts_generated
            for outcome in self.outcomes
        )

    @property
    def correlation_alert_count(self) -> int:
        """Return total correlation alerts across evaluated runs."""

        return sum(
            outcome.correlation.alerts_generated
            for outcome in self.outcomes
        )

    @property
    def alert_volume_reduction_percent(
        self,
    ) -> float | None:
        """Calculate relative alert volume reduction."""

        baseline = self.baseline_alert_count

        if baseline == 0:
            return None

        return (
            (
                baseline
                - self.correlation_alert_count
            )
            / baseline
            * 100
        )

    def to_dict(self) -> dict:
        """Return a complete serializable evaluation report."""

        return {
            "evaluation_unit": "scenario_run",
            "total_runs": self.total_runs,
            "baseline": {
                "method": "single_event",
                "alerts_generated": (
                    self.baseline_alert_count
                ),
                "metrics": (
                    self.baseline_metrics.to_dict()
                ),
            },
            "correlation": {
                "method": "multi_event",
                "alerts_generated": (
                    self.correlation_alert_count
                ),
                "metrics": (
                    self.correlation_metrics.to_dict()
                ),
            },
            "alert_volume_reduction_percent": (
                self.alert_volume_reduction_percent
            ),
            "outcomes": [
                outcome.to_dict()
                for outcome in self.outcomes
            ],
        }


class ComparativeEvaluator:
    """Compare two detectors using identical scenario telemetry."""

    def __init__(
        self,
        baseline: BaselineDetector,
        correlation: CorrelationEngine,
    ) -> None:

        if baseline.rules != correlation.detector.rules:
            raise ValueError(
                "Both detectors must use identical baseline rules"
            )

        self.baseline = baseline
        self.correlation = correlation

    def evaluate_run(
        self,
        scenario: ScenarioRun,
    ) -> PairedOutcome:
        """Evaluate both detection methods on one scenario."""

        baseline_alerts = self.baseline.detect(
            scenario.events
        )

        correlation_alerts = self.correlation.detect(
            scenario.events
        )

        baseline_outcome = build_detection_outcome(
            scenario,
            "single_event",
            baseline_alerts,
        )

        correlation_outcome = build_detection_outcome(
            scenario,
            "multi_event",
            correlation_alerts,
        )

        return PairedOutcome(
            baseline=baseline_outcome,
            correlation=correlation_outcome,
        )

    def evaluate(
        self,
        scenarios: Iterable[ScenarioRun],
    ) -> EvaluationReport:
        """Evaluate a labeled collection of independent runs."""

        scenarios = tuple(scenarios)

        if not scenarios:
            raise ValueError(
                "Evaluation requires at least one scenario run"
            )

        run_ids = [
            scenario.run_id
            for scenario in scenarios
        ]

        if len(run_ids) != len(set(run_ids)):
            raise ValueError(
                "Duplicate scenario run identifiers"
            )

        outcomes = tuple(
            self.evaluate_run(scenario)
            for scenario in scenarios
        )

        actual = [
            outcome.baseline.actual_positive
            for outcome in outcomes
        ]

        baseline_predictions = [
            outcome.baseline.predicted_positive
            for outcome in outcomes
        ]

        correlation_predictions = [
            outcome.correlation.predicted_positive
            for outcome in outcomes
        ]

        return EvaluationReport(
            outcomes=outcomes,
            baseline_metrics=calculate_confusion_matrix(
                actual,
                baseline_predictions,
            ),
            correlation_metrics=calculate_confusion_matrix(
                actual,
                correlation_predictions,
            ),
        )