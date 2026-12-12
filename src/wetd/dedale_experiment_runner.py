"""Execute predefined paired DEDALE detector configurations."""

from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    ObservedProcessHour,
)
from wetd.dedale_evaluator import (
    DedaleComparativeEvaluator,
    PairedUnitPrediction,
    summarize_predictions,
)
from wetd.dedale_experiment_matrix import (
    ExperimentConfiguration,
    get_configuration,
)
from wetd.dedale_telemetry_loss import (
    canonical_event_population,
    generate_loss_mask,
    identity_fingerprint,
)
from wetd.detector import BaselineDetector
from wetd.rule_loader import load_rules


class DedaleExperimentError(ValueError):
    """Indicate an invalid DEDALE experimental execution."""


@dataclass(frozen=True, slots=True)
class ConfigurationResult:
    """Store paired predictions for one predefined configuration."""

    configuration: ExperimentConfiguration
    outcomes: tuple[PairedUnitPrediction, ...]
    mask_metadata: dict

    def __post_init__(self):
        if not isinstance(
            self.configuration,
            ExperimentConfiguration,
        ):
            raise DedaleExperimentError(
                "Invalid experiment configuration"
            )

        if not isinstance(self.outcomes, tuple) or not self.outcomes:
            raise DedaleExperimentError(
                "Expected nonempty immutable outcomes"
            )

        if any(
            not isinstance(outcome, PairedUnitPrediction)
            for outcome in self.outcomes
        ):
            raise DedaleExperimentError(
                "Invalid paired outcome"
            )

        unit_ids = [
            outcome.unit.unit_id
            for outcome in self.outcomes
        ]

        if len(set(unit_ids)) != len(unit_ids):
            raise DedaleExperimentError(
                "Duplicate outcome unit identity"
            )

        if not isinstance(self.mask_metadata, dict):
            raise DedaleExperimentError(
                "Invalid mask metadata"
            )

        if self.mask_metadata.get("total_events") != self.original_events:
            raise DedaleExperimentError(
                "Original event accounting mismatch"
            )

        if self.mask_metadata.get("retained_events") != self.retained_events:
            raise DedaleExperimentError(
                "Retained event accounting mismatch"
            )

        if self.mask_metadata.get("removed_events") != self.removed_events:
            raise DedaleExperimentError(
                "Removed event accounting mismatch"
            )

        if (
            self.mask_metadata.get("loss_percentage")
            != self.configuration.loss_percentage
        ):
            raise DedaleExperimentError(
                "Loss configuration mismatch"
            )

        if self.mask_metadata.get("seed") != self.configuration.seed:
            raise DedaleExperimentError(
                "Seed configuration mismatch"
            )

    @property
    def original_events(self) -> int:
        """Return the number of original events."""
        return sum(
            outcome.unit.event_count
            for outcome in self.outcomes
        )

    @property
    def retained_events(self) -> int:
        """Return the number of retained events."""
        return sum(
            outcome.retained_event_count
            for outcome in self.outcomes
        )

    @property
    def removed_events(self) -> int:
        """Return the number of removed events."""
        return self.original_events - self.retained_events

    @property
    def unit_count(self) -> int:
        """Return the unchanged evaluation population size."""
        return len(self.outcomes)

    @property
    def fully_removed_units(self) -> int:
        """Count units with no retained telemetry."""
        return sum(
            outcome.retained_event_count == 0
            for outcome in self.outcomes
        )

    def summarize(self, profile: GroundTruthProfile) -> dict:
        """Score existing predictions under one annotation profile."""
        return summarize_predictions(
            self.outcomes,
            profile,
        )


def validate_configuration(
    configuration: ExperimentConfiguration,
) -> None:
    """Require a configuration from the predefined experiment matrix."""
    if not isinstance(
        configuration,
        ExperimentConfiguration,
    ):
        raise DedaleExperimentError(
            "Invalid experiment configuration"
        )

    expected = get_configuration(
        configuration.configuration_id
    )

    if configuration != expected:
        raise DedaleExperimentError(
            "Configuration differs from predefined plan"
        )


def validate_execution_population(
    units: Iterable[ObservedProcessHour],
) -> tuple[ObservedProcessHour, ...]:
    """Validate identities and cohort scope before paired execution."""
    population = tuple(units)

    if not population:
        raise DedaleExperimentError(
            "Empty execution population"
        )

    for unit in population:
        if not isinstance(unit, ObservedProcessHour):
            raise DedaleExperimentError(
                "Invalid evaluation unit"
            )

        if unit.cohort not in (
            Cohort.ATTACK_PERIOD,
            Cohort.NEGATIVE_CONTROL,
        ):
            raise DedaleExperimentError(
                "Unexpected execution cohort"
            )

    canonical_event_population(population)

    return tuple(
        sorted(
            population,
            key=lambda unit: (
                unit.source_hour,
                unit.unit_id,
            ),
        )
    )


def build_research_evaluator(
    rules_path: Path,
    config_path: Path,
    configuration: ExperimentConfiguration,
) -> DedaleComparativeEvaluator:
    """Construct detectors sharing the predefined research rules."""
    validate_configuration(configuration)

    rules = load_rules(rules_path)

    scope = {
        rule.rule_id: int(rule.event_id)
        for rule in rules
    }

    if len(rules) != 2 or scope != {
        "WETD-R001": 1,
        "WETD-R002": 11,
    }:
        raise DedaleExperimentError(
            "Unexpected research rule structure"
        )

    original_config = load_correlation_config(
        config_path
    )

    if (
        original_config.rule_id != "WETD-RC001"
        or original_config.window_seconds != 30
        or original_config.minimum_distinct_indicators != 2
        or set(original_config.indicator_ids) != set(scope)
    ):
        raise DedaleExperimentError(
            "Unexpected research correlation configuration"
        )

    effective_config = replace(
        original_config,
        window_seconds=configuration.window_seconds,
    )

    baseline = BaselineDetector(rules)

    correlation = CorrelationEngine(
        baseline,
        effective_config,
    )

    return DedaleComparativeEvaluator(
        baseline,
        correlation,
    )


def execute_configuration(
    units: Iterable[ObservedProcessHour],
    configuration: ExperimentConfiguration,
    rules_path: Path,
    config_path: Path,
) -> ConfigurationResult:
    """Execute one paired configuration on supplied in-memory units.

    This core function does not load datasets or authorize held-out
    evaluation. Production callers must verify the configuration freeze
    before supplying held-out units.
    """
    validate_configuration(configuration)

    population = validate_execution_population(units)

    evaluator = build_research_evaluator(
        rules_path,
        config_path,
        configuration,
    )

    mask = None

    if configuration.loss_percentage:
        if configuration.seed is None:
            raise DedaleExperimentError(
                "Missing telemetry loss seed"
            )

        mask = generate_loss_mask(
            population,
            configuration.loss_percentage,
            configuration.seed,
        )

        mask_metadata = mask.to_dict()

    else:
        identities = canonical_event_population(
            population
        )

        event_count = len(identities)

        mask_metadata = {
            "sampling_model": "no_removal",
            "loss_percentage": 0,
            "seed": None,
            "total_events": event_count,
            "removed_events": 0,
            "retained_events": event_count,
            "actual_loss_percentage": 0.0,
            "population_sha256": identity_fingerprint(
                identities
            ),
            "removed_keys_sha256": identity_fingerprint(
                ()
            ),
            "ground_truth_modified": False,
            "original_evaluation_units_preserved": True,
        }

    outcomes = []

    for unit in population:
        telemetry = (
            unit.events
            if mask is None
            else mask.retained_telemetry(unit)
        )

        outcome = evaluator.evaluate_unit(
            unit,
            telemetry,
        )

        outcomes.append(outcome)

    result = ConfigurationResult(
        configuration=configuration,
        outcomes=tuple(outcomes),
        mask_metadata=mask_metadata,
    )

    if result.unit_count != len(population):
        raise DedaleExperimentError(
            "Evaluation population size changed"
        )

    if tuple(
        outcome.unit.unit_id
        for outcome in result.outcomes
    ) != tuple(
        unit.unit_id
        for unit in population
    ):
        raise DedaleExperimentError(
            "Evaluation population identity changed"
        )

    return result