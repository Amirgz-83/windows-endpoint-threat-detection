"""Define the predefined DEDALE experimental configuration matrix."""

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum

from wetd.dedale_telemetry_loss import (
    ALLOWED_LOSS_PERCENTAGES,
    ALLOWED_SEEDS,
)

PRIMARY_WINDOW_SECONDS = 30

TEMPORAL_WINDOWS = (5, 15, 30, 60, 120)

EXPECTED_CONFIGURATION_COUNT = 55

BENCHMARK_REPETITIONS = 10

EXPECTED_BENCHMARK_WORKERS = 20


class ExperimentMatrixError(ValueError):
    """Indicate an invalid experimental configuration."""


class ExperimentKind(StrEnum):
    """Identify independent detector execution experiments."""

    PRIMARY = "EXP-01"

    TEMPORAL = "EXP-02"

    TELEMETRY_LOSS = "EXP-03"


@dataclass(frozen=True, slots=True)
class ExperimentConfiguration:
    """Represent one predefined paired detector execution."""

    experiment: ExperimentKind

    window_seconds: int

    loss_percentage: int = 0

    seed: int | None = None

    def __post_init__(self):
        if not isinstance(self.experiment, ExperimentKind):
            raise ExperimentMatrixError(
                "Invalid experiment kind"
            )

        if (
            type(self.window_seconds) is not int
            or self.window_seconds not in TEMPORAL_WINDOWS
        ):
            raise ExperimentMatrixError(
                "Unsupported correlation window"
            )

        if (
            type(self.loss_percentage) is not int
            or self.loss_percentage not in ALLOWED_LOSS_PERCENTAGES
        ):
            raise ExperimentMatrixError(
                "Unsupported telemetry loss percentage"
            )

        if self.seed is not None and (
            type(self.seed) is not int
            or self.seed not in ALLOWED_SEEDS
        ):
            raise ExperimentMatrixError(
                "Unsupported experiment seed"
            )

        if self.experiment == ExperimentKind.PRIMARY:
            if (
                self.window_seconds != PRIMARY_WINDOW_SECONDS
                or self.loss_percentage != 0
                or self.seed is not None
            ):
                raise ExperimentMatrixError(
                    "Invalid primary experiment configuration"
                )

        elif self.experiment == ExperimentKind.TEMPORAL:
            if (
                self.window_seconds == PRIMARY_WINDOW_SECONDS
                or self.loss_percentage != 0
                or self.seed is not None
            ):
                raise ExperimentMatrixError(
                    "Invalid temporal experiment configuration"
                )

        elif self.experiment == ExperimentKind.TELEMETRY_LOSS:
            if (
                self.window_seconds != PRIMARY_WINDOW_SECONDS
                or self.loss_percentage == 0
                or self.seed is None
            ):
                raise ExperimentMatrixError(
                    "Invalid telemetry loss experiment configuration"
                )

    @property
    def configuration_id(self) -> str:
        """Return a stable and unique configuration identifier."""
        if self.experiment == ExperimentKind.PRIMARY:
            return "EXP-01-W030-L000"

        if self.experiment == ExperimentKind.TEMPORAL:
            return (
                f"EXP-02-W{self.window_seconds:03d}-L000"
            )

        return (
            f"EXP-03-W{self.window_seconds:03d}"
            f"-L{self.loss_percentage:03d}"
            f"-S{self.seed:03d}"
        )

    def to_dict(self) -> dict:
        """Return JSON-compatible configuration metadata."""
        return {
            "configuration_id": self.configuration_id,
            "experiment": self.experiment.value,
            "window_seconds": self.window_seconds,
            "loss_percentage": self.loss_percentage,
            "seed": self.seed,
            "paired_detectors_required": True,
        }


def build_experiment_matrix() -> tuple[ExperimentConfiguration, ...]:
    """Build the complete predefined detection experiment matrix."""
    configurations = [
        ExperimentConfiguration(
            experiment=ExperimentKind.PRIMARY,
            window_seconds=PRIMARY_WINDOW_SECONDS,
        )
    ]

    for window in TEMPORAL_WINDOWS:
        if window == PRIMARY_WINDOW_SECONDS:
            continue

        configurations.append(
            ExperimentConfiguration(
                experiment=ExperimentKind.TEMPORAL,
                window_seconds=window,
            )
        )

    for percentage in ALLOWED_LOSS_PERCENTAGES:
        if percentage == 0:
            continue

        for seed in ALLOWED_SEEDS:
            configurations.append(
                ExperimentConfiguration(
                    experiment=ExperimentKind.TELEMETRY_LOSS,
                    window_seconds=PRIMARY_WINDOW_SECONDS,
                    loss_percentage=percentage,
                    seed=seed,
                )
            )

    result = tuple(configurations)

    validate_experiment_matrix(result)

    return result


def validate_experiment_matrix(
    configurations: tuple[ExperimentConfiguration, ...],
) -> None:
    """Reject missing, duplicate, reordered, or unplanned configurations."""
    if not isinstance(configurations, tuple):
        raise ExperimentMatrixError(
            "Experiment matrix must be immutable"
        )

    if len(configurations) != EXPECTED_CONFIGURATION_COUNT:
        raise ExperimentMatrixError(
            "Unexpected experiment configuration count"
        )

    if any(
        not isinstance(item, ExperimentConfiguration)
        for item in configurations
    ):
        raise ExperimentMatrixError(
            "Invalid matrix configuration"
        )

    identifiers = [
        item.configuration_id
        for item in configurations
    ]

    if len(set(identifiers)) != len(identifiers):
        raise ExperimentMatrixError(
            "Duplicate experiment configuration"
        )

    expected = [
        (
            ExperimentKind.PRIMARY,
            PRIMARY_WINDOW_SECONDS,
            0,
            None,
        )
    ]

    expected.extend(
        (
            ExperimentKind.TEMPORAL,
            window,
            0,
            None,
        )
        for window in TEMPORAL_WINDOWS
        if window != PRIMARY_WINDOW_SECONDS
    )

    expected.extend(
        (
            ExperimentKind.TELEMETRY_LOSS,
            PRIMARY_WINDOW_SECONDS,
            percentage,
            seed,
        )
        for percentage in ALLOWED_LOSS_PERCENTAGES
        if percentage != 0
        for seed in ALLOWED_SEEDS
    )

    actual = [
        (
            item.experiment,
            item.window_seconds,
            item.loss_percentage,
            item.seed,
        )
        for item in configurations
    ]

    if actual != expected:
        raise ExperimentMatrixError(
            "Experiment matrix differs from the predefined plan"
        )


def get_configuration(
    configuration_id: str,
) -> ExperimentConfiguration:
    """Retrieve an authorized detector execution configuration."""
    if not isinstance(configuration_id, str):
        raise ExperimentMatrixError(
            "Invalid configuration identifier"
        )

    for configuration in build_experiment_matrix():
        if configuration.configuration_id == configuration_id:
            return configuration

    raise ExperimentMatrixError(
        f"Unknown experiment configuration: {configuration_id}"
    )


def temporal_configuration(
    window_seconds: int,
) -> ExperimentConfiguration:
    """Resolve a temporal sensitivity request to an existing execution."""
    if (
        type(window_seconds) is not int
        or window_seconds not in TEMPORAL_WINDOWS
    ):
        raise ExperimentMatrixError(
            "Unsupported correlation window"
        )

    if window_seconds == PRIMARY_WINDOW_SECONDS:
        return get_configuration("EXP-01-W030-L000")

    return get_configuration(
        f"EXP-02-W{window_seconds:03d}-L000"
    )


def loss_configuration(
    loss_percentage: int,
    seed: int,
) -> ExperimentConfiguration:
    """Resolve a telemetry loss request without duplicating zero-loss runs."""
    if (
        type(loss_percentage) is not int
        or loss_percentage not in ALLOWED_LOSS_PERCENTAGES
    ):
        raise ExperimentMatrixError(
            "Unsupported telemetry loss percentage"
        )

    if type(seed) is not int or seed not in ALLOWED_SEEDS:
        raise ExperimentMatrixError(
            "Unsupported experiment seed"
        )

    if loss_percentage == 0:
        return get_configuration("EXP-01-W030-L000")

    return get_configuration(
        f"EXP-03-W030-L{loss_percentage:03d}-S{seed:03d}"
    )


def matrix_fingerprint(
    configurations: tuple[ExperimentConfiguration, ...],
) -> str:
    """Fingerprint the ordered experimental execution plan."""
    validate_experiment_matrix(configurations)

    payload = json.dumps(
        [
            item.to_dict()
            for item in configurations
        ],
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    )

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


def summarize_matrix(
    configurations: tuple[ExperimentConfiguration, ...],
) -> dict:
    """Return descriptive metadata about the experimental plan."""
    validate_experiment_matrix(configurations)

    counts = {
        kind.value: sum(
            item.experiment == kind
            for item in configurations
        )
        for kind in ExperimentKind
    }

    return {
        "schema_version": 1,
        "protocol_id": "WETD-EXP-002",
        "matrix_id": "WETD-MATRIX-001",
        "distinct_detection_configurations": len(configurations),
        "configurations_by_experiment": counts,
        "primary_window_seconds": PRIMARY_WINDOW_SECONDS,
        "temporal_windows": list(TEMPORAL_WINDOWS),
        "loss_percentages": list(ALLOWED_LOSS_PERCENTAGES),
        "random_seeds": list(ALLOWED_SEEDS),
        "primary_predictions_reused_for_30_second_window": True,
        "primary_predictions_reused_for_zero_loss": True,
        "ground_truth_profiles_require_new_detection": False,
        "stratification_requires_new_detection": False,
        "benchmark_paired_repetitions": BENCHMARK_REPETITIONS,
        "benchmark_worker_processes": EXPECTED_BENCHMARK_WORKERS,
        "matrix_sha256": matrix_fingerprint(configurations),
    }