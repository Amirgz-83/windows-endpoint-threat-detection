"""Define observed process-hour evaluation units for DEDALE."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID

from wetd.models import SysmonEvent


class Cohort(StrEnum):
    """Represent the three research cohorts."""

    PILOT = "pilot"
    ATTACK_PERIOD = "attack_period"
    NEGATIVE_CONTROL = "negative_control"


class GroundTruthProfile(StrEnum):
    """Represent the published DEDALE annotation profiles."""

    STRICT = "class_1"
    EXTENDED = "class_1_and_2"


class UnitLabel(StrEnum):
    """Represent the scientific status of an evaluation unit."""

    POSITIVE = "positive"
    ASSUMED_NEGATIVE = "assumed_negative"
    UNKNOWN = "unknown"


EventKey = tuple[str, int]


def validate_source_hour(value: datetime) -> None:
    """Require an exact UTC hourly boundary."""
    if not isinstance(value, datetime):
        raise ValueError("Source hour must be a datetime.")

    if value.utcoffset() != timedelta(0):
        raise ValueError("Source hour must be UTC-aware.")

    if value.minute or value.second or value.microsecond:
        raise ValueError("Source hour must be aligned to an hour.")


def event_key(event: SysmonEvent) -> EventKey:
    """Return an event identity within the fixed Sysmon channel."""
    return (
        event.computer.casefold(),
        event.record_id,
    )


@dataclass(frozen=True, slots=True)
class ObservedProcessHour:
    """Represent one observed process within one UTC source hour."""

    cohort: Cohort
    computer: str
    process_guid: UUID
    source_hour: datetime
    events: tuple[SysmonEvent, ...]
    strict_label_keys: frozenset[EventKey] = frozenset()
    extended_label_keys: frozenset[EventKey] = frozenset()

    def __post_init__(self) -> None:
        """Validate identity, telemetry boundaries and annotations."""
        if not isinstance(self.cohort, Cohort):
            raise ValueError("Invalid research cohort.")

        if (
            not isinstance(self.computer, str)
            or not self.computer.strip()
        ):
            raise ValueError("Invalid computer name.")

        if (
            not isinstance(self.process_guid, UUID)
            or self.process_guid.int == 0
        ):
            raise ValueError("Invalid process GUID.")

        validate_source_hour(self.source_hour)

        events = tuple(self.events)

        if not events:
            raise ValueError(
                "Observed process-hour requires telemetry."
            )

        host = self.computer.casefold()
        end = self.source_hour + timedelta(hours=1)

        identities = set()

        for event in events:
            if not isinstance(event, SysmonEvent):
                raise ValueError("Invalid telemetry event.")

            if int(event.event_id) not in (1, 11):
                raise ValueError("Unsupported evaluation event type.")

            if event.computer.casefold() != host:
                raise ValueError("Event belongs to another host.")

            if event.process_guid != self.process_guid:
                raise ValueError("Event belongs to another process.")

            if not self.source_hour <= event.timestamp < end:
                raise ValueError("Event outside source-hour interval.")

            key = event_key(event)

            if key in identities:
                raise ValueError("Duplicate event identity.")

            identities.add(key)

        strict = frozenset(self.strict_label_keys)
        extended = frozenset(self.extended_label_keys)

        if not strict <= extended:
            raise ValueError(
                "Strict annotations must be a subset of extended annotations."
            )

        if not extended <= identities:
            raise ValueError(
                "Annotation refers to missing unit telemetry."
            )

        if self.cohort != Cohort.ATTACK_PERIOD and extended:
            raise ValueError(
                "Published attack labels found outside attack cohort."
            )

        ordered = tuple(
            sorted(
                events,
                key=lambda event: (
                    event.timestamp,
                    event.computer.casefold(),
                    event.record_id,
                ),
            )
        )

        object.__setattr__(self, "computer", host)
        object.__setattr__(self, "events", ordered)
        object.__setattr__(self, "strict_label_keys", strict)
        object.__setattr__(self, "extended_label_keys", extended)

    @property
    def unit_id(self) -> str:
        """Return a deterministic identifier for the observation."""
        return (
            f"{self.cohort.value}|"
            f"{self.computer}|"
            f"{self.process_guid}|"
            f"{self.source_hour.isoformat()}"
        )

    @property
    def source_hour_end(self) -> datetime:
        """Return the exclusive upper interval boundary."""
        return self.source_hour + timedelta(hours=1)

    @property
    def event_count(self) -> int:
        """Return the original number of observed events."""
        return len(self.events)

    @property
    def first_observed_at(self) -> datetime:
        """Return the earliest observed event timestamp."""
        return self.events[0].timestamp

    @property
    def last_observed_at(self) -> datetime:
        """Return the latest observed event timestamp."""
        return self.events[-1].timestamp

    @property
    def observed_span_seconds(self) -> float:
        """Return the observed span, not the process lifetime."""
        return (
            self.last_observed_at
            - self.first_observed_at
        ).total_seconds()

    def label_keys(
        self,
        profile: GroundTruthProfile,
    ) -> frozenset[EventKey]:
        """Return the selected published annotation identities."""
        if profile == GroundTruthProfile.STRICT:
            return self.strict_label_keys

        if profile == GroundTruthProfile.EXTENDED:
            return self.extended_label_keys

        raise ValueError("Invalid ground truth profile.")

    def label(
        self,
        profile: GroundTruthProfile,
    ) -> UnitLabel:
        """Assign a unit label under the selected research profile."""
        keys = self.label_keys(profile)

        if self.cohort == Cohort.ATTACK_PERIOD:
            if keys:
                return UnitLabel.POSITIVE

            return UnitLabel.UNKNOWN

        if self.cohort == Cohort.NEGATIVE_CONTROL:
            return UnitLabel.ASSUMED_NEGATIVE

        # Pilot telemetry is reserved for calibration.
        # It is not part of the final negative evaluation cohort.
        return UnitLabel.UNKNOWN

    def first_labelled_at(
        self,
        profile: GroundTruthProfile,
    ) -> datetime | None:
        """Return the earliest published labelled event timestamp."""
        keys = self.label_keys(profile)

        return min(
            (
                event.timestamp
                for event in self.events
                if event_key(event) in keys
            ),
            default=None,
        )

    def to_metadata(self) -> dict:
        """Return metadata without exposing raw event content."""
        strict_first = self.first_labelled_at(
            GroundTruthProfile.STRICT
        )

        extended_first = self.first_labelled_at(
            GroundTruthProfile.EXTENDED
        )

        return {
            "unit_id": self.unit_id,
            "cohort": self.cohort.value,
            "computer": self.computer,
            "process_guid": str(self.process_guid),
            "source_hour_utc": self.source_hour.isoformat(),
            "source_hour_end_utc": (
                self.source_hour_end.isoformat()
            ),
            "event_count": self.event_count,
            "first_observed_at": (
                self.first_observed_at.isoformat()
            ),
            "last_observed_at": (
                self.last_observed_at.isoformat()
            ),
            "observed_span_seconds": (
                self.observed_span_seconds
            ),
            "strict_label": self.label(
                GroundTruthProfile.STRICT
            ).value,
            "extended_label": self.label(
                GroundTruthProfile.EXTENDED
            ).value,
            "strict_labelled_events": len(
                self.strict_label_keys
            ),
            "extended_labelled_events": len(
                self.extended_label_keys
            ),
            "first_strict_labelled_at": (
                strict_first.isoformat()
                if strict_first is not None
                else None
            ),
            "first_extended_labelled_at": (
                extended_first.isoformat()
                if extended_first is not None
                else None
            ),
        }


def build_process_hour_units(
    cohort: Cohort,
    source_hour: datetime,
    events: Iterable[SysmonEvent],
    strict_label_keys: Iterable[EventKey] = (),
    extended_label_keys: Iterable[EventKey] = (),
) -> tuple[ObservedProcessHour, ...]:
    """Group validated, deduplicated telemetry from one source hour.

    Annotation identities must already be restricted to this hour.
    The input must contain only the selected Sysmon channel and scope.
    """
    if not isinstance(cohort, Cohort):
        raise ValueError("Invalid research cohort.")

    validate_source_hour(source_hour)

    strict = frozenset(strict_label_keys)
    extended = frozenset(extended_label_keys)

    if not strict <= extended:
        raise ValueError("Invalid published annotation subset.")

    if cohort != Cohort.ATTACK_PERIOD and extended:
        raise ValueError("Unexpected attack annotations.")

    groups: dict[
        tuple[str, UUID],
        list[SysmonEvent],
    ] = {}

    identities = set()
    end = source_hour + timedelta(hours=1)

    for event in events:
        if not isinstance(event, SysmonEvent):
            raise ValueError("Invalid telemetry event.")

        if not source_hour <= event.timestamp < end:
            raise ValueError("Event outside source-hour interval.")

        identity = event_key(event)

        if identity in identities:
            raise ValueError("Duplicate source event identity.")

        identities.add(identity)

        group = (
            event.computer.casefold(),
            event.process_guid,
        )

        groups.setdefault(group, []).append(event)

    if not extended <= identities:
        raise ValueError(
            "Published annotation missing from source telemetry."
        )

    units = []

    for (host, guid), group_events in groups.items():
        group_keys = {
            event_key(event)
            for event in group_events
        }

        units.append(
            ObservedProcessHour(
                cohort=cohort,
                computer=host,
                process_guid=guid,
                source_hour=source_hour,
                events=tuple(group_events),
                strict_label_keys=frozenset(
                    strict & group_keys
                ),
                extended_label_keys=frozenset(
                    extended & group_keys
                ),
            )
        )

    return tuple(
        sorted(
            units,
            key=lambda unit: unit.unit_id,
        )
    )