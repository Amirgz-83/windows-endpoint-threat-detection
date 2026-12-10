"""Define ground truth and scenario-level evaluation models."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID

from wetd.models import SysmonEvent


class ScenarioLabel(StrEnum):
    """Represent independently assigned scenario ground truth."""

    BENIGN = "benign"
    SUSPICIOUS = "suspicious"


@dataclass(frozen=True, slots=True)
class ScenarioRun:
    """Represent one labeled experimental scenario execution."""

    run_id: str
    scenario_id: str
    label: ScenarioLabel
    computer: str
    process_guid: UUID
    started_at: datetime
    ended_at: datetime
    events: tuple[SysmonEvent, ...]

    def __post_init__(self) -> None:
        """Validate scenario identity, timing, and telemetry."""

        for value in (
            self.run_id,
            self.scenario_id,
            self.computer,
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    "Scenario identifiers must be non-empty strings"
                )

        if not isinstance(self.label, ScenarioLabel):
            raise ValueError("Invalid scenario label")

        if (
            not isinstance(self.process_guid, UUID)
            or self.process_guid.int == 0
        ):
            raise ValueError("Invalid target process GUID")

        for timestamp in (
            self.started_at,
            self.ended_at,
        ):
            if (
                not isinstance(timestamp, datetime)
                or timestamp.utcoffset() != timedelta(0)
            ):
                raise ValueError(
                    "Scenario timestamps must be UTC-aware"
                )

        if self.ended_at < self.started_at:
            raise ValueError(
                "Scenario end time precedes start time"
            )

        events = tuple(self.events)

        if not events:
            raise ValueError(
                "Scenario requires non-empty telemetry"
            )

        seen_records = set()

        for event in events:
            if not isinstance(event, SysmonEvent):
                raise ValueError("Invalid scenario event")

            if not (
                self.started_at
                <= event.timestamp
                <= self.ended_at
            ):
                raise ValueError(
                    "Event timestamp outside scenario interval"
                )

            record_key = (
                event.computer.casefold(),
                event.record_id,
            )

            if record_key in seen_records:
                raise ValueError(
                    "Duplicate event record in scenario"
                )

            seen_records.add(record_key)

        if not any(
            event.computer.casefold()
            == self.computer.casefold()
            and event.process_guid == self.process_guid
            for event in events
        ):
            raise ValueError(
                "Target process telemetry is missing"
            )

        ordered_events = tuple(
            sorted(
                events,
                key=lambda event: (
                    event.timestamp,
                    event.computer.casefold(),
                    event.record_id,
                ),
            )
        )

        object.__setattr__(
            self,
            "events",
            ordered_events,
        )

    @property
    def actual_positive(self) -> bool:
        """Return the binary ground-truth label."""
        return self.label == ScenarioLabel.SUSPICIOUS

    @property
    def duration_seconds(self) -> float:
        """Return the scenario duration in seconds."""
        return (
            self.ended_at - self.started_at
        ).total_seconds()


@dataclass(frozen=True, slots=True)
class DetectionOutcome:
    """Represent one detector decision for one scenario."""

    run_id: str
    scenario_id: str
    method: str
    actual_positive: bool
    predicted_positive: bool
    alerts_generated: int
    attributed_alerts: int
    background_alerts: int
    first_detection_at: datetime | None
    detection_delay_seconds: float | None

    @property
    def classification(self) -> str:
        """Return the confusion matrix classification."""

        if self.actual_positive:
            return (
                "TP"
                if self.predicted_positive
                else "FN"
            )

        return (
            "FP"
            if self.predicted_positive
            else "TN"
        )

    def to_dict(self) -> dict:
        """Return a JSON-compatible detection outcome."""

        return {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "method": self.method,
            "actual_positive": self.actual_positive,
            "predicted_positive": self.predicted_positive,
            "classification": self.classification,
            "alerts_generated": self.alerts_generated,
            "attributed_alerts": self.attributed_alerts,
            "background_alerts": self.background_alerts,
            "first_detection_at": (
                self.first_detection_at.isoformat()
                if self.first_detection_at is not None
                else None
            ),
            "detection_delay_seconds": (
                self.detection_delay_seconds
            ),
        }


@dataclass(frozen=True, slots=True)
class PairedOutcome:
    """Store both detector outcomes for the same scenario."""

    baseline: DetectionOutcome
    correlation: DetectionOutcome

    def __post_init__(self) -> None:
        """Ensure both outcomes describe the same scenario."""

        if (
            self.baseline.run_id
            != self.correlation.run_id
        ):
            raise ValueError(
                "Paired outcomes must share the same run ID"
            )

        if (
            self.baseline.scenario_id
            != self.correlation.scenario_id
        ):
            raise ValueError(
                "Paired outcomes must share the same scenario ID"
            )

        if (
            self.baseline.actual_positive
            != self.correlation.actual_positive
        ):
            raise ValueError(
                "Paired outcomes must share the same ground truth"
            )

        if (
            self.baseline.method != "single_event"
            or self.correlation.method != "multi_event"
        ):
            raise ValueError(
                "Invalid paired detection methods"
            )

    def to_dict(self) -> dict:
        """Return both detector results."""

        return {
            "run_id": self.baseline.run_id,
            "scenario_id": self.baseline.scenario_id,
            "baseline": self.baseline.to_dict(),
            "correlation": self.correlation.to_dict(),
        }