"""Verify paired DEDALE execution using synthetic telemetry only."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from tests.dedale_test_helpers import make_unit
from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    UnitLabel,
)
from wetd.dedale_experiment_matrix import (
    get_configuration,
    loss_configuration,
    temporal_configuration,
)
from wetd.dedale_experiment_runner import (
    DedaleExperimentError,
    build_research_evaluator,
    execute_configuration,
    validate_configuration,
    validate_execution_population,
)
from wetd.dedale_telemetry_loss import TelemetryLossError

ROOT = Path(__file__).resolve().parents[1]

RULES = ROOT / "rules/dedale_research_rules.yaml"

CONFIG = ROOT / "configs/dedale_correlation.yaml"

STRICT = GroundTruthProfile.STRICT

EXTENDED = GroundTruthProfile.EXTENDED


def matching_unit(
    record_id=1001,
    cohort=Cohort.ATTACK_PERIOD,
    strict=True,
    extended=True,
    gap=15,
):
    """Create a synthetic unit matching both research rules."""
    unit = make_unit(
        cohort=cohort,
        record_id=record_id,
        strict=strict,
        extended=extended,
    )

    first, second = unit.events

    second = replace(
        second,
        timestamp=first.timestamp + timedelta(
            seconds=gap
        ),
        fields={
            "TargetFilename": (
                r"C:\Users\Test\Downloads\sample.exe"
            ),
        },
    )

    return replace(
        unit,
        events=(first, second),
    )


@pytest.fixture
def primary():
    """Return the primary predefined configuration."""
    return get_configuration(
        "EXP-01-W030-L000"
    )


@pytest.fixture
def units():
    """Create positive, assumed-negative and unknown units."""
    return (
        matching_unit(
            record_id=1001,
        ),
        make_unit(
            record_id=2001,
            correlated=False,
        ),
        matching_unit(
            record_id=3001,
            cohort=Cohort.NEGATIVE_CONTROL,
        ),
        make_unit(
            record_id=4001,
            cohort=Cohort.NEGATIVE_CONTROL,
            correlated=False,
            matching=False,
        ),
        matching_unit(
            record_id=5001,
            strict=False,
            extended=True,
        ),
        make_unit(
            record_id=6001,
            strict=False,
            extended=False,
            correlated=False,
            matching=False,
        ),
    )


def execute(units, configuration):
    """Run a configuration without accessing real data."""
    return execute_configuration(
        units=units,
        configuration=configuration,
        rules_path=RULES,
        config_path=CONFIG,
    )


def test_valid_primary_configuration(primary):
    validate_configuration(primary)


def test_invalid_configuration():
    with pytest.raises(DedaleExperimentError):
        validate_configuration(None)


def test_empty_population_rejected():
    with pytest.raises(
        DedaleExperimentError,
        match="Empty execution population",
    ):
        validate_execution_population([])


def test_invalid_unit_rejected():
    with pytest.raises(
        DedaleExperimentError,
        match="Invalid evaluation unit",
    ):
        validate_execution_population([None])


def test_pilot_population_rejected():
    unit = make_unit(
        cohort=Cohort.PILOT,
    )

    with pytest.raises(
        DedaleExperimentError,
        match="Unexpected execution cohort",
    ):
        validate_execution_population([unit])


def test_duplicate_units_rejected(units):
    with pytest.raises(TelemetryLossError):
        validate_execution_population(
            [units[0], units[0]]
        )


def test_population_order_deterministic(units):
    assert validate_execution_population(units) == (
        validate_execution_population(
            reversed(units)
        )
    )


def test_evaluator_uses_shared_rules(primary):
    evaluator = build_research_evaluator(
        RULES,
        CONFIG,
        primary,
    )

    assert evaluator.baseline.rules == (
        evaluator.correlation.detector.rules
    )

    assert (
        evaluator.correlation.config.window_seconds
        == 30
    )


@pytest.mark.parametrize(
    "window",
    [5, 15, 30, 60, 120],
)
def test_effective_window(window):
    evaluator = build_research_evaluator(
        RULES,
        CONFIG,
        temporal_configuration(window),
    )

    assert (
        evaluator.correlation.config.window_seconds
        == window
    )


def test_configuration_file_unchanged(units):
    before = CONFIG.read_bytes()

    execute(
        units,
        temporal_configuration(120),
    )

    assert CONFIG.read_bytes() == before


def test_primary_execution(units, primary):
    result = execute(units, primary)

    assert result.unit_count == 6

    assert result.original_events == 9
    assert result.retained_events == 9
    assert result.removed_events == 0
    assert result.fully_removed_units == 0

    assert len(result.outcomes) == 6


def test_original_units_preserved(units, primary):
    result = execute(units, primary)

    original = {
        unit.unit_id: unit
        for unit in units
    }

    for outcome in result.outcomes:
        assert outcome.unit == original[
            outcome.unit.unit_id
        ]


def test_zero_loss_metadata(units, primary):
    result = execute(units, primary)

    metadata = result.mask_metadata

    assert metadata["loss_percentage"] == 0
    assert metadata["seed"] is None
    assert metadata["removed_events"] == 0

    assert len(metadata["population_sha256"]) == 64
    assert len(metadata["removed_keys_sha256"]) == 64


def test_temporal_sensitivity():
    unit = matching_unit(gap=15)

    short = execute(
        [unit],
        temporal_configuration(5),
    )

    inclusive = execute(
        [unit],
        temporal_configuration(15),
    )

    assert short.outcomes[0].baseline.predicted_positive
    assert not short.outcomes[0].correlation.predicted_positive

    assert inclusive.outcomes[0].baseline.predicted_positive
    assert inclusive.outcomes[0].correlation.predicted_positive


def test_baseline_invariant_across_windows(units):
    results = [
        execute(
            units,
            temporal_configuration(window),
        )
        for window in (5, 15, 30, 60, 120)
    ]

    expected = tuple(
        outcome.baseline
        for outcome in results[0].outcomes
    )

    for result in results:
        assert tuple(
            outcome.baseline
            for outcome in result.outcomes
        ) == expected


def test_correlation_monotonic_across_windows(units):
    previous = set()

    for window in (5, 15, 30, 60, 120):
        result = execute(
            units,
            temporal_configuration(window),
        )

        current = {
            outcome.unit.unit_id
            for outcome in result.outcomes
            if outcome.correlation.predicted_positive
        }

        assert previous <= current

        previous = current


def test_telemetry_loss_accounting(units):
    result = execute(
        units,
        loss_configuration(50, 42),
    )

    assert result.unit_count == 6
    assert result.original_events == 9
    assert result.removed_events == 4
    assert result.retained_events == 5


def test_telemetry_loss_reproducibility(units):
    configuration = loss_configuration(
        50,
        42,
    )

    first = execute(units, configuration)
    second = execute(units, configuration)

    assert first.outcomes == second.outcomes

    assert (
        first.mask_metadata
        == second.mask_metadata
    )


def test_telemetry_loss_preserves_labels(units):
    result = execute(
        units,
        loss_configuration(50, 42),
    )

    original = {
        unit.unit_id: (
            unit.label(STRICT),
            unit.label(EXTENDED),
        )
        for unit in units
    }

    for outcome in result.outcomes:
        assert (
            outcome.unit.label(STRICT),
            outcome.unit.label(EXTENDED),
        ) == original[outcome.unit.unit_id]


def test_fully_removed_units_preserved():
    population = tuple(
        make_unit(
            record_id=1000 + index * 10,
            correlated=False,
        )
        for index in range(20)
    )

    result = execute(
        population,
        loss_configuration(50, 42),
    )

    assert result.unit_count == 20
    assert result.fully_removed_units == 10

    for outcome in result.outcomes:
        if outcome.retained_event_count == 0:
            assert not outcome.baseline.predicted_positive
            assert not outcome.correlation.predicted_positive

            assert (
                outcome.unit.label(STRICT)
                == UnitLabel.POSITIVE
            )


def test_correlation_subset_preserved(units):
    result = execute(
        units,
        loss_configuration(30, 73),
    )

    for outcome in result.outcomes:
        if outcome.correlation.predicted_positive:
            assert outcome.baseline.predicted_positive


def test_strict_and_extended_reuse_predictions(
    units,
    primary,
):
    result = execute(units, primary)

    before = result.outcomes

    strict = result.summarize(STRICT)
    extended = result.summarize(EXTENDED)

    assert result.outcomes == before

    assert strict["binary_evaluation_units"] == 4
    assert extended["binary_evaluation_units"] == 5


def test_execution_order_independence(units, primary):
    first = execute(units, primary)

    second = execute(
        reversed(units),
        primary,
    )

    assert first.outcomes == second.outcomes

    assert (
        first.mask_metadata
        == second.mask_metadata
    )


def test_invalid_result_configuration(units, primary):
    result = execute(units, primary)

    with pytest.raises(DedaleExperimentError):
        replace(
            result,
            configuration=None,
        )


def test_empty_result_rejected(units, primary):
    result = execute(units, primary)

    with pytest.raises(DedaleExperimentError):
        replace(
            result,
            outcomes=(),
        )


def test_duplicate_outcome_rejected(units, primary):
    result = execute(units, primary)

    with pytest.raises(
        DedaleExperimentError,
        match="Duplicate outcome unit identity",
    ):
        replace(
            result,
            outcomes=(
                result.outcomes[0],
                result.outcomes[0],
            ),
        )


@pytest.mark.parametrize(
    "key",
    [
        "total_events",
        "retained_events",
        "removed_events",
        "loss_percentage",
        "seed",
    ],
)
def test_invalid_mask_accounting(
    units,
    primary,
    key,
):
    result = execute(units, primary)

    metadata = {
        **result.mask_metadata,
        key: -999,
    }

    with pytest.raises(DedaleExperimentError):
        replace(
            result,
            mask_metadata=metadata,
        )