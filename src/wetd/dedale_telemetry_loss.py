"""Generate reproducible, label-independent DEDALE telemetry loss masks."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from random import Random

from wetd.dedale_evaluation_models import (
    EventKey,
    ObservedProcessHour,
    event_key,
)
from wetd.models import SysmonEvent

ALLOWED_LOSS_PERCENTAGES = (0, 5, 10, 20, 30, 50)

ALLOWED_SEEDS = (
    42,
    73,
    101,
    137,
    211,
    307,
    401,
    503,
    601,
    701,
)


class TelemetryLossError(ValueError):
    """Indicate an invalid telemetry loss configuration or population."""


def validate_loss_percentage(loss_percentage: int) -> None:
    """Validate a predefined experimental loss percentage."""
    if (
        type(loss_percentage) is not int
        or loss_percentage not in ALLOWED_LOSS_PERCENTAGES
    ):
        raise TelemetryLossError(
            "Unsupported telemetry loss percentage"
        )


def validate_seed(seed: int) -> None:
    """Validate a predefined experimental random seed."""
    if (
        type(seed) is not int
        or seed not in ALLOWED_SEEDS
    ):
        raise TelemetryLossError(
            "Unsupported telemetry loss seed"
        )


def removed_event_count(
    total_events: int,
    loss_percentage: int,
) -> int:
    """Calculate the exact number of events to remove."""
    validate_loss_percentage(loss_percentage)

    if type(total_events) is not int or total_events <= 0:
        raise TelemetryLossError(
            "Event population must be a positive integer"
        )

    return total_events * loss_percentage // 100


def canonical_event_population(
    units: Iterable[ObservedProcessHour],
) -> tuple[EventKey, ...]:
    """Collect unique event identities without consulting annotations."""
    identities = set()

    unit_ids = set()

    for unit in units:
        if not isinstance(unit, ObservedProcessHour):
            raise TelemetryLossError(
                "Invalid evaluation unit"
            )

        if unit.unit_id in unit_ids:
            raise TelemetryLossError(
                "Duplicate evaluation unit"
            )

        unit_ids.add(unit.unit_id)

        for event in unit.events:
            key = event_key(event)

            if key in identities:
                raise TelemetryLossError(
                    "Duplicate event identity in population"
                )

            identities.add(key)

    if not identities:
        raise TelemetryLossError(
            "Empty event population"
        )

    return tuple(sorted(identities))


def identity_fingerprint(
    identities: Iterable[EventKey],
) -> str:
    """Hash a canonical sequence of event identities."""
    payload = json.dumps(
        sorted(identities),
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    )

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class TelemetryLossMask:
    """Represent one immutable, paired telemetry removal mask."""

    loss_percentage: int

    seed: int

    population: frozenset[EventKey]

    removed_keys: frozenset[EventKey]

    def __post_init__(self):
        validate_loss_percentage(
            self.loss_percentage
        )

        validate_seed(self.seed)

        if (
            not isinstance(self.population, frozenset)
            or not self.population
        ):
            raise TelemetryLossError(
                "Invalid mask population"
            )

        if not isinstance(self.removed_keys, frozenset):
            raise TelemetryLossError(
                "Removed identities must be immutable"
            )

        for key in self.population:
            if (
                not isinstance(key, tuple)
                or len(key) != 2
                or not isinstance(key[0], str)
                or not key[0]
                or key[0] != key[0].casefold()
                or type(key[1]) is not int
                or key[1] <= 0
            ):
                raise TelemetryLossError(
                    "Invalid event identity"
                )

        if not self.removed_keys <= self.population:
            raise TelemetryLossError(
                "Mask references unknown event identities"
            )

        expected = removed_event_count(
            len(self.population),
            self.loss_percentage,
        )

        if len(self.removed_keys) != expected:
            raise TelemetryLossError(
                "Incorrect number of removed events"
            )

    @property
    def total_events(self) -> int:
        """Return the original event population size."""
        return len(self.population)

    @property
    def removed_events(self) -> int:
        """Return the number of removed events."""
        return len(self.removed_keys)

    @property
    def retained_events(self) -> int:
        """Return the number of retained events."""
        return self.total_events - self.removed_events

    @property
    def actual_loss_percentage(self) -> float:
        """Return the realized percentage of removed events."""
        return (
            self.removed_events
            / self.total_events
            * 100
        )

    @property
    def population_sha256(self) -> str:
        """Fingerprint the original event population."""
        return identity_fingerprint(
            self.population
        )

    @property
    def removed_keys_sha256(self) -> str:
        """Fingerprint the selected removal identities."""
        return identity_fingerprint(
            self.removed_keys
        )

    def retained_telemetry(
        self,
        unit: ObservedProcessHour,
    ) -> tuple[SysmonEvent, ...]:
        """Return unchanged events not selected for removal."""
        if not isinstance(unit, ObservedProcessHour):
            raise TelemetryLossError(
                "Invalid evaluation unit"
            )

        keys = {
            event_key(event)
            for event in unit.events
        }

        if not keys <= self.population:
            raise TelemetryLossError(
                "Unit contains events outside mask population"
            )

        return tuple(
            event
            for event in unit.events
            if event_key(event) not in self.removed_keys
        )

    def to_dict(self) -> dict:
        """Return aggregate mask metadata without raw telemetry."""
        return {
            "sampling_model": (
                "uniform_sampling_without_replacement"
            ),
            "random_generator": "python_random.Random",
            "sampling_implementation": "sample",
            "loss_percentage": self.loss_percentage,
            "seed": self.seed,
            "total_events": self.total_events,
            "removed_events": self.removed_events,
            "retained_events": self.retained_events,
            "actual_loss_percentage": (
                self.actual_loss_percentage
            ),
            "population_sha256": self.population_sha256,
            "removed_keys_sha256": (
                self.removed_keys_sha256
            ),
            "ground_truth_modified": False,
            "original_evaluation_units_preserved": True,
        }


def generate_loss_mask(
    units: Iterable[ObservedProcessHour],
    loss_percentage: int,
    seed: int,
) -> TelemetryLossMask:
    """Sample exact event identities using the predefined protocol."""
    validate_loss_percentage(loss_percentage)

    validate_seed(seed)

    population = canonical_event_population(
        units
    )

    count = removed_event_count(
        len(population),
        loss_percentage,
    )

    random_generator = Random(seed)

    removed_keys = frozenset(
        random_generator.sample(
            population,
            count,
        )
    )

    return TelemetryLossMask(
        loss_percentage=loss_percentage,
        seed=seed,
        population=frozenset(population),
        removed_keys=removed_keys,
    )