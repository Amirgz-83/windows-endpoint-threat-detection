"""Correlate endpoint indicators within bounded time windows."""

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import UUID

import yaml

from wetd.alerts import SecurityAlert
from wetd.detector import BaselineDetector
from wetd.exceptions import RuleValidationError
from wetd.models import SysmonEvent


@dataclass(frozen=True, slots=True)
class CorrelationConfig:
    """Define the parameters of behavioral correlation."""

    rule_id: str
    name: str
    severity: str
    window_seconds: int
    minimum_distinct_indicators: int
    indicator_ids: tuple[str, ...]

    def __post_init__(self):
        if not self.rule_id.strip() or not self.name.strip():
            raise ValueError("Invalid correlation identity")

        if self.severity not in {"low", "medium", "high"}:
            raise ValueError("Invalid severity")

        if type(self.window_seconds) is not int:
            raise ValueError("Invalid correlation window")

        if not 1 <= self.window_seconds <= 3600:
            raise ValueError("Invalid correlation window")

        if len(set(self.indicator_ids)) != len(self.indicator_ids):
            raise ValueError("Duplicate indicator identifiers")

        minimum = self.minimum_distinct_indicators

        if type(minimum) is not int:
            raise ValueError("Invalid indicator threshold")

        if not 2 <= minimum <= len(self.indicator_ids):
            raise ValueError("Invalid indicator threshold")


@dataclass(frozen=True, slots=True)
class CorrelationAlert:
    """Represent a correlated set of endpoint indicators."""

    rule_id: str
    rule_name: str
    severity: str
    timestamp: datetime
    first_seen: datetime
    computer: str
    process_guid: UUID
    indicator_ids: tuple[str, ...]
    evidence_record_ids: tuple[int, ...]

    @property
    def duration_seconds(self) -> float:
        """Return the observed duration of the evidence."""
        return (
            self.timestamp - self.first_seen
        ).total_seconds()

    def to_dict(self) -> dict:
        """Return a serializable correlation alert."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat(),
            "first_seen": self.first_seen.isoformat(),
            "computer": self.computer,
            "process_guid": str(self.process_guid),
            "indicator_ids": list(self.indicator_ids),
            "evidence_record_ids": list(
                self.evidence_record_ids
            ),
            "duration_seconds": self.duration_seconds,
            "detection_method": "multi_event",
        }


def load_correlation_config(path: Path) -> CorrelationConfig:
    """Load and validate a local correlation configuration."""
    try:
        with Path(path).open("rb") as file:
            content = file.read(256001)

        if len(content) > 256000:
            raise ValueError("Configuration exceeds size limit")

        document = yaml.safe_load(
            content.decode("utf-8-sig")
        )

        if not isinstance(document, dict):
            raise ValueError("Invalid configuration document")

        version = document.get("schema_version")

        if type(version) is not int or version != 1:
            raise ValueError("Unsupported schema version")

        raw = document["correlation"]

        if not isinstance(raw, dict):
            raise ValueError("Invalid correlation mapping")

        for key in ("rule_id", "name", "severity"):
            if not isinstance(raw.get(key), str):
                raise ValueError(f"Invalid field: {key}")

        identifiers = raw["indicator_ids"]

        if not isinstance(identifiers, list):
            raise ValueError("Invalid indicator identifiers")

        if not all(
            isinstance(item, str) and item.strip()
            for item in identifiers
        ):
            raise ValueError("Invalid indicator identifiers")

        return CorrelationConfig(
            rule_id=raw["rule_id"],
            name=raw["name"],
            severity=raw["severity"],
            window_seconds=raw["window_seconds"],
            minimum_distinct_indicators=raw[
                "minimum_distinct_indicators"
            ],
            indicator_ids=tuple(identifiers),
        )

    except (
        OSError,
        UnicodeError,
        yaml.YAMLError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        raise RuleValidationError(
            "Invalid correlation configuration"
        ) from exc


class CorrelationEngine:
    """Link independent indicators by host, process and time."""

    def __init__(
        self,
        detector: BaselineDetector,
        config: CorrelationConfig,
    ) -> None:
        self.detector = detector
        self.config = config

        available = {
            rule.rule_id for rule in detector.rules
        }

        if not set(config.indicator_ids).issubset(available):
            raise RuleValidationError(
                "Unknown correlation indicator"
            )

    def detect(
        self,
        events: Iterable[SysmonEvent],
    ) -> list[CorrelationAlert]:
        """Detect correlated behavior in chronological order."""
        ordered = sorted(
            events,
            key=lambda event: (
                event.timestamp,
                event.computer,
                event.record_id,
            ),
        )

        windows: dict[
            tuple[str, UUID],
            deque[SecurityAlert],
        ] = defaultdict(deque)

        seen_records = set()
        emitted = set()
        results = []

        for event in ordered:
            host = event.computer.casefold()

            record_key = (host, event.record_id)

            if record_key in seen_records:
                continue

            seen_records.add(record_key)

            key = (host, event.process_guid)
            window = windows[key]

            while window:
                age = (
                    event.timestamp - window[0].timestamp
                ).total_seconds()

                if age <= self.config.window_seconds:
                    break

                window.popleft()

            for alert in self.detector.evaluate(event):
                if alert.rule_id in self.config.indicator_ids:
                    window.append(alert)

            distinct = {
                alert.rule_id for alert in window
            }

            if (
                len(distinct)
                < self.config.minimum_distinct_indicators
            ):
                continue

            # Emit at most one alert per process per batch.
            if key in emitted:
                continue

            emitted.add(key)

            results.append(
                CorrelationAlert(
                    rule_id=self.config.rule_id,
                    rule_name=self.config.name,
                    severity=self.config.severity,
                    timestamp=window[-1].timestamp,
                    first_seen=window[0].timestamp,
                    computer=event.computer,
                    process_guid=event.process_guid,
                    indicator_ids=tuple(sorted(distinct)),
                    evidence_record_ids=tuple(
                        dict.fromkeys(
                            alert.record_id
                            for alert in window
                        )
                    ),
                )
            )

        return results