"""Verify the predefined DEDALE experimental execution matrix."""

import json
from collections import Counter
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from wetd.dedale_experiment_matrix import (
    BENCHMARK_REPETITIONS,
    EXPECTED_BENCHMARK_WORKERS,
    EXPECTED_CONFIGURATION_COUNT,
    PRIMARY_WINDOW_SECONDS,
    TEMPORAL_WINDOWS,
    ExperimentConfiguration,
    ExperimentKind,
    ExperimentMatrixError,
    build_experiment_matrix,
    get_configuration,
    loss_configuration,
    matrix_fingerprint,
    summarize_matrix,
    temporal_configuration,
    validate_experiment_matrix,
)
from wetd.dedale_telemetry_loss import (
    ALLOWED_LOSS_PERCENTAGES,
    ALLOWED_SEEDS,
)

ROOT = Path(__file__).resolve().parents[1]

PROTOCOL_PATH = (
    ROOT
    / "experiments"
    / "dedale_evaluation_protocol_final.json"
)


@pytest.fixture
def matrix():
    """Return the complete experimental configuration matrix."""
    return build_experiment_matrix()


def test_expected_configuration_count(matrix):
    assert len(matrix) == EXPECTED_CONFIGURATION_COUNT
    assert len(matrix) == 55


def test_matrix_is_immutable(matrix):
    assert isinstance(matrix, tuple)


def test_configuration_is_immutable(matrix):
    with pytest.raises(FrozenInstanceError):
        matrix[0].window_seconds = 60


def test_experiment_distribution(matrix):
    counts = Counter(
        item.experiment.value
        for item in matrix
    )

    assert counts == {
        "EXP-01": 1,
        "EXP-02": 4,
        "EXP-03": 50,
    }


def test_primary_configuration_is_first(matrix):
    primary = matrix[0]

    assert primary.experiment == ExperimentKind.PRIMARY
    assert primary.window_seconds == 30
    assert primary.loss_percentage == 0
    assert primary.seed is None

    assert (
        primary.configuration_id
        == "EXP-01-W030-L000"
    )


def test_unique_configuration_identifiers(matrix):
    identifiers = {
        item.configuration_id
        for item in matrix
    }

    assert len(identifiers) == 55


def test_unique_execution_parameters(matrix):
    parameters = {
        (
            item.window_seconds,
            item.loss_percentage,
            item.seed,
        )
        for item in matrix
    }

    assert len(parameters) == 55


def test_temporal_experiment_windows(matrix):
    windows = [
        item.window_seconds
        for item in matrix
        if item.experiment == ExperimentKind.TEMPORAL
    ]

    assert windows == [5, 15, 60, 120]


def test_telemetry_loss_uses_primary_window(matrix):
    configurations = [
        item
        for item in matrix
        if item.experiment == ExperimentKind.TELEMETRY_LOSS
    ]

    assert all(
        item.window_seconds == 30
        for item in configurations
    )


def test_complete_loss_seed_combinations(matrix):
    actual = {
        (
            item.loss_percentage,
            item.seed,
        )
        for item in matrix
        if item.experiment == ExperimentKind.TELEMETRY_LOSS
    }

    expected = {
        (percentage, seed)
        for percentage in ALLOWED_LOSS_PERCENTAGES
        if percentage != 0
        for seed in ALLOWED_SEEDS
    }

    assert actual == expected
    assert len(actual) == 50


def test_ten_seeds_per_nonzero_loss_level(matrix):
    counts = Counter(
        item.loss_percentage
        for item in matrix
        if item.experiment == ExperimentKind.TELEMETRY_LOSS
    )

    assert counts == {
        5: 10,
        10: 10,
        20: 10,
        30: 10,
        50: 10,
    }


def test_only_one_primary_workload(matrix):
    configurations = [
        item
        for item in matrix
        if item.window_seconds == 30
        and item.loss_percentage == 0
    ]

    assert len(configurations) == 1


@pytest.mark.parametrize(
    "window",
    TEMPORAL_WINDOWS,
)
def test_temporal_configuration_lookup(window):
    configuration = temporal_configuration(window)

    assert configuration.window_seconds == window
    assert configuration.loss_percentage == 0
    assert configuration.seed is None

    if window == 30:
        assert configuration.experiment == ExperimentKind.PRIMARY

    else:
        assert configuration.experiment == ExperimentKind.TEMPORAL


@pytest.mark.parametrize(
    "seed",
    ALLOWED_SEEDS,
)
def test_zero_loss_reuses_primary_configuration(seed):
    configuration = loss_configuration(0, seed)

    assert (
        configuration.configuration_id
        == "EXP-01-W030-L000"
    )

    assert configuration.seed is None


@pytest.mark.parametrize(
    "percentage",
    [5, 10, 20, 30, 50],
)
def test_nonzero_loss_configuration_lookup(percentage):
    configuration = loss_configuration(
        percentage,
        42,
    )

    assert configuration.experiment == ExperimentKind.TELEMETRY_LOSS
    assert configuration.window_seconds == 30
    assert configuration.loss_percentage == percentage
    assert configuration.seed == 42


def test_lookup_all_configurations(matrix):
    for configuration in matrix:
        assert (
            get_configuration(
                configuration.configuration_id
            )
            == configuration
        )


def test_unknown_configuration_rejected():
    with pytest.raises(
        ExperimentMatrixError,
        match="Unknown experiment configuration",
    ):
        get_configuration("EXP-99")


def test_invalid_identifier_type_rejected():
    with pytest.raises(ExperimentMatrixError):
        get_configuration(None)


@pytest.mark.parametrize(
    "window",
    [0, -1, 25, 300, True, 30.0, "30", None],
)
def test_invalid_windows_rejected(window):
    with pytest.raises(ExperimentMatrixError):
        temporal_configuration(window)


@pytest.mark.parametrize(
    "percentage",
    [-1, 1, 25, 100, True, 5.0, "5", None],
)
def test_invalid_loss_lookup_rejected(percentage):
    with pytest.raises(ExperimentMatrixError):
        loss_configuration(
            percentage,
            42,
        )


@pytest.mark.parametrize(
    "seed",
    [-1, 0, 43, True, 42.0, "42", None],
)
def test_invalid_seed_lookup_rejected(seed):
    with pytest.raises(ExperimentMatrixError):
        loss_configuration(
            20,
            seed,
        )


@pytest.mark.parametrize(
    ("experiment", "window", "percentage", "seed"),
    [
        ("EXP-01", 30, 0, None),
        (ExperimentKind.PRIMARY, 60, 0, None),
        (ExperimentKind.PRIMARY, 30, 10, 42),
        (ExperimentKind.PRIMARY, 30, 0, 42),
        (ExperimentKind.TEMPORAL, 30, 0, None),
        (ExperimentKind.TEMPORAL, 60, 10, 42),
        (ExperimentKind.TEMPORAL, 60, 0, 42),
        (ExperimentKind.TELEMETRY_LOSS, 30, 0, 42),
        (ExperimentKind.TELEMETRY_LOSS, 30, 10, None),
        (ExperimentKind.TELEMETRY_LOSS, 60, 10, 42),
        (ExperimentKind.PRIMARY, 25, 0, None),
        (ExperimentKind.PRIMARY, True, 0, None),
        (ExperimentKind.TELEMETRY_LOSS, 30, 25, 42),
        (ExperimentKind.TELEMETRY_LOSS, 30, True, 42),
        (ExperimentKind.TELEMETRY_LOSS, 30, 10, 999),
        (ExperimentKind.TELEMETRY_LOSS, 30, 10, True),
    ],
)
def test_invalid_configurations_rejected(
    experiment,
    window,
    percentage,
    seed,
):
    with pytest.raises(ExperimentMatrixError):
        ExperimentConfiguration(
            experiment=experiment,
            window_seconds=window,
            loss_percentage=percentage,
            seed=seed,
        )


def test_missing_configuration_rejected(matrix):
    with pytest.raises(
        ExperimentMatrixError,
        match="Unexpected experiment configuration count",
    ):
        validate_experiment_matrix(
            matrix[:-1]
        )


def test_duplicate_configuration_rejected(matrix):
    modified = (
        matrix[:-1]
        + (matrix[0],)
    )

    with pytest.raises(
        ExperimentMatrixError,
        match="Duplicate experiment configuration",
    ):
        validate_experiment_matrix(modified)


def test_reordered_matrix_rejected(matrix):
    with pytest.raises(
        ExperimentMatrixError,
        match="differs from the predefined plan",
    ):
        validate_experiment_matrix(
            tuple(reversed(matrix))
        )


def test_mutable_matrix_rejected(matrix):
    with pytest.raises(
        ExperimentMatrixError,
        match="must be immutable",
    ):
        validate_experiment_matrix(
            list(matrix)
        )


def test_invalid_matrix_item_rejected(matrix):
    modified = (
        matrix[:-1]
        + (None,)
    )

    with pytest.raises(
        ExperimentMatrixError,
        match="Invalid matrix configuration",
    ):
        validate_experiment_matrix(modified)


def test_configuration_identifier_format():
    configuration = loss_configuration(
        5,
        42,
    )

    assert (
        configuration.configuration_id
        == "EXP-03-W030-L005-S042"
    )


def test_configuration_metadata():
    configuration = loss_configuration(
        20,
        137,
    )

    assert configuration.to_dict() == {
        "configuration_id": "EXP-03-W030-L020-S137",
        "experiment": "EXP-03",
        "window_seconds": 30,
        "loss_percentage": 20,
        "seed": 137,
        "paired_detectors_required": True,
    }


def test_configuration_can_be_replaced_safely():
    configuration = temporal_configuration(5)

    modified = replace(
        configuration,
        window_seconds=15,
    )

    assert modified == temporal_configuration(15)


def test_deterministic_matrix_generation(matrix):
    assert matrix == build_experiment_matrix()


def test_stable_matrix_fingerprint(matrix):
    first = matrix_fingerprint(matrix)

    second = matrix_fingerprint(
        build_experiment_matrix()
    )

    assert first == second
    assert len(first) == 64

    assert all(
        character in "0123456789abcdef"
        for character in first
    )


def test_invalid_matrix_cannot_be_fingerprinted(matrix):
    with pytest.raises(ExperimentMatrixError):
        matrix_fingerprint(
            matrix[:-1]
        )


def test_matrix_summary(matrix):
    summary = summarize_matrix(matrix)

    assert summary["distinct_detection_configurations"] == 55

    assert summary["configurations_by_experiment"] == {
        "EXP-01": 1,
        "EXP-02": 4,
        "EXP-03": 50,
    }

    assert summary["benchmark_paired_repetitions"] == 10
    assert summary["benchmark_worker_processes"] == 20

    assert (
        summary["ground_truth_profiles_require_new_detection"]
        is False
    )

    assert (
        summary["stratification_requires_new_detection"]
        is False
    )

    assert summary["matrix_sha256"] == matrix_fingerprint(matrix)


def test_matrix_matches_final_protocol(matrix):
    protocol = json.loads(
        PROTOCOL_PATH.read_text(
            encoding="utf-8-sig"
        )
    )

    experiments = protocol["experiments"]
    execution = protocol["execution_plan"]

    assert protocol["protocol_id"] == "WETD-EXP-002"

    assert (
        experiments["EXP-01"]["correlation_window_seconds"]
        == PRIMARY_WINDOW_SECONDS
    )

    assert (
        experiments["EXP-02"]["window_seconds"]
        == list(TEMPORAL_WINDOWS)
    )

    assert (
        experiments["EXP-02"]["reuse_primary_30_second_predictions"]
        is True
    )

    assert (
        experiments["EXP-03"]["loss_percentages"]
        == list(ALLOWED_LOSS_PERCENTAGES)
    )

    assert (
        experiments["EXP-03"]["random_seeds"]
        == list(ALLOWED_SEEDS)
    )

    assert (
        experiments["EXP-03"]["reuse_zero_loss_predictions"]
        is True
    )

    assert (
        experiments["EXP-06"]["paired_repetitions"]
        == BENCHMARK_REPETITIONS
    )

    assert (
        experiments["EXP-06"]["worker_processes"]
        == EXPECTED_BENCHMARK_WORKERS
    )

    assert (
        execution["distinct_detection_configurations"]
        == len(matrix)
    )

    assert (
        execution["additional_temporal_configurations"]
        == 4
    )

    assert (
        execution["additional_telemetry_loss_configurations"]
        == 50
    )