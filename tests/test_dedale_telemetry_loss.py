"""Test deterministic and label-independent telemetry removal."""

from dataclasses import FrozenInstanceError, replace

import pytest

from tests.dedale_test_helpers import make_unit
from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    UnitLabel,
    event_key,
)
from wetd.dedale_telemetry_loss import (
    ALLOWED_LOSS_PERCENTAGES,
    ALLOWED_SEEDS,
    TelemetryLossError,
    TelemetryLossMask,
    canonical_event_population,
    generate_loss_mask,
    identity_fingerprint,
    removed_event_count,
    validate_loss_percentage,
    validate_seed,
)


@pytest.fixture
def units():
    """Create 100 synthetic units containing 200 unique events."""
    return tuple(
        make_unit(
            record_id=1000 + index * 10,
        )
        for index in range(100)
    )


@pytest.mark.parametrize(
    ("percentage", "expected"),
    [
        (0, 0),
        (5, 17979),
        (10, 35959),
        (20, 71919),
        (30, 107879),
        (50, 179799),
    ],
)
def test_protocol_removed_event_count(
    percentage,
    expected,
):
    assert removed_event_count(
        359599,
        percentage,
    ) == expected


@pytest.mark.parametrize(
    "percentage",
    ALLOWED_LOSS_PERCENTAGES,
)
def test_valid_loss_percentage(percentage):
    validate_loss_percentage(percentage)


@pytest.mark.parametrize(
    "percentage",
    [-1, 1, 25, 100, 101, True, 5.0, "5", None],
)
def test_invalid_loss_percentage(percentage):
    with pytest.raises(TelemetryLossError):
        validate_loss_percentage(percentage)


@pytest.mark.parametrize(
    "seed",
    ALLOWED_SEEDS,
)
def test_valid_seed(seed):
    validate_seed(seed)


@pytest.mark.parametrize(
    "seed",
    [-1, 0, 43, 999, True, 42.0, "42", None],
)
def test_invalid_seed(seed):
    with pytest.raises(TelemetryLossError):
        validate_seed(seed)


@pytest.mark.parametrize(
    "total",
    [0, -1, True, 10.0, None],
)
def test_invalid_event_population_size(total):
    with pytest.raises(TelemetryLossError):
        removed_event_count(total, 10)


def test_canonical_population(units):
    population = canonical_event_population(units)

    assert len(population) == 200
    assert population == tuple(sorted(population))
    assert len(set(population)) == 200


def test_population_order_independent(units):
    assert canonical_event_population(units) == (
        canonical_event_population(reversed(units))
    )


def test_empty_population_rejected():
    with pytest.raises(
        TelemetryLossError,
        match="Empty event population",
    ):
        canonical_event_population([])


def test_invalid_unit_rejected():
    with pytest.raises(
        TelemetryLossError,
        match="Invalid evaluation unit",
    ):
        canonical_event_population([None])


def test_duplicate_unit_rejected(units):
    with pytest.raises(
        TelemetryLossError,
        match="Duplicate evaluation unit",
    ):
        canonical_event_population([
            units[0],
            units[0],
        ])


def test_duplicate_event_identity_rejected(units):
    first = units[0]

    second = replace(
        first,
        cohort=Cohort.NEGATIVE_CONTROL,
        strict_label_keys=frozenset(),
        extended_label_keys=frozenset(),
    )

    with pytest.raises(
        TelemetryLossError,
        match="Duplicate event identity",
    ):
        canonical_event_population([
            first,
            second,
        ])


@pytest.mark.parametrize(
    "percentage",
    ALLOWED_LOSS_PERCENTAGES,
)
def test_exact_removal_count(units, percentage):
    mask = generate_loss_mask(
        units,
        percentage,
        42,
    )

    assert mask.total_events == 200

    assert mask.removed_events == (
        200 * percentage // 100
    )

    assert (
        mask.removed_events
        + mask.retained_events
        == 200
    )


def test_same_seed_reproduces_mask(units):
    first = generate_loss_mask(
        units,
        20,
        42,
    )

    second = generate_loss_mask(
        units,
        20,
        42,
    )

    assert first == second

    assert (
        first.removed_keys_sha256
        == second.removed_keys_sha256
    )


def test_different_seeds_change_mask(units):
    first = generate_loss_mask(
        units,
        20,
        42,
    )

    second = generate_loss_mask(
        units,
        20,
        73,
    )

    assert first.removed_events == second.removed_events

    assert first.removed_keys != second.removed_keys


def test_unit_order_does_not_change_mask(units):
    first = generate_loss_mask(
        units,
        30,
        42,
    )

    second = generate_loss_mask(
        reversed(units),
        30,
        42,
    )

    assert first == second


def test_zero_loss_preserves_all_events(units):
    mask = generate_loss_mask(
        units,
        0,
        42,
    )

    assert mask.removed_events == 0

    for unit in units:
        assert mask.retained_telemetry(unit) == unit.events


def test_zero_loss_mask_independent_of_seed(units):
    first = generate_loss_mask(
        units,
        0,
        42,
    )

    second = generate_loss_mask(
        units,
        0,
        73,
    )

    assert first.removed_keys == second.removed_keys

    assert (
        first.removed_keys_sha256
        == second.removed_keys_sha256
    )


def test_original_telemetry_preserved(units):
    before = tuple(
        unit.events
        for unit in units
    )

    mask = generate_loss_mask(
        units,
        50,
        42,
    )

    for unit in units:
        mask.retained_telemetry(unit)

    after = tuple(
        unit.events
        for unit in units
    )

    assert before == after


def test_retained_event_accounting(units):
    mask = generate_loss_mask(
        units,
        30,
        42,
    )

    retained = [
        event
        for unit in units
        for event in mask.retained_telemetry(unit)
    ]

    assert len(retained) == mask.retained_events

    retained_keys = {
        event_key(event)
        for event in retained
    }

    assert not (
        retained_keys
        & mask.removed_keys
    )

    assert (
        retained_keys
        | mask.removed_keys
        == mask.population
    )


def test_retained_order_preserved(units):
    mask = generate_loss_mask(
        units,
        50,
        42,
    )

    for unit in units:
        expected = tuple(
            event
            for event in unit.events
            if event_key(event) not in mask.removed_keys
        )

        assert (
            mask.retained_telemetry(unit)
            == expected
        )


def test_mask_is_label_independent(units):
    unlabelled = tuple(
        replace(
            unit,
            strict_label_keys=frozenset(),
            extended_label_keys=frozenset(),
        )
        for unit in units
    )

    labelled_mask = generate_loss_mask(
        units,
        30,
        42,
    )

    unlabelled_mask = generate_loss_mask(
        unlabelled,
        30,
        42,
    )

    assert labelled_mask == unlabelled_mask


def test_ground_truth_preserved_after_loss(units):
    mask = generate_loss_mask(
        units,
        50,
        42,
    )

    for unit in units:
        mask.retained_telemetry(unit)

        assert (
            unit.label(GroundTruthProfile.STRICT)
            == UnitLabel.POSITIVE
        )


def test_fully_removed_positive_unit():
    positive = make_unit(
        record_id=1001,
        correlated=False,
    )

    other = make_unit(
        record_id=2001,
        correlated=False,
    )

    population = frozenset(
        canonical_event_population([
            positive,
            other,
        ])
    )

    mask = TelemetryLossMask(
        loss_percentage=50,
        seed=42,
        population=population,
        removed_keys=frozenset({
            event_key(positive.events[0]),
        }),
    )

    assert mask.retained_telemetry(positive) == ()

    assert (
        positive.label(GroundTruthProfile.STRICT)
        == UnitLabel.POSITIVE
    )

    assert positive.event_count == 1


def test_small_population_floor_policy():
    unit = make_unit(
        correlated=False,
    )

    mask = generate_loss_mask(
        [unit],
        50,
        42,
    )

    assert mask.total_events == 1
    assert mask.removed_events == 0
    assert mask.retained_events == 1


def test_unknown_unit_events_rejected(units):
    mask = generate_loss_mask(
        units,
        10,
        42,
    )

    unknown = make_unit(
        record_id=999999,
    )

    with pytest.raises(
        TelemetryLossError,
        match="outside mask population",
    ):
        mask.retained_telemetry(unknown)


def test_invalid_mask_unit_rejected(units):
    mask = generate_loss_mask(
        units,
        10,
        42,
    )

    with pytest.raises(TelemetryLossError):
        mask.retained_telemetry(None)


def test_mask_is_immutable(units):
    mask = generate_loss_mask(
        units,
        10,
        42,
    )

    with pytest.raises(FrozenInstanceError):
        mask.seed = 73


def test_empty_mask_population_rejected():
    with pytest.raises(TelemetryLossError):
        TelemetryLossMask(
            loss_percentage=0,
            seed=42,
            population=frozenset(),
            removed_keys=frozenset(),
        )


def test_mutable_population_rejected():
    with pytest.raises(TelemetryLossError):
        TelemetryLossMask(
            loss_percentage=0,
            seed=42,
            population={("host", 1)},
            removed_keys=frozenset(),
        )


def test_mutable_removed_keys_rejected():
    with pytest.raises(TelemetryLossError):
        TelemetryLossMask(
            loss_percentage=0,
            seed=42,
            population=frozenset({
                ("host", 1),
            }),
            removed_keys=set(),
        )


@pytest.mark.parametrize(
    "identity",
    [
        ("", 1),
        ("HOST", 1),
        ("host", 0),
        ("host", -1),
        ("host", True),
        ("host", "1"),
        ("host",),
        "invalid",
    ],
)
def test_invalid_identity_rejected(identity):
    with pytest.raises(
        TelemetryLossError,
        match="Invalid event identity",
    ):
        TelemetryLossMask(
            loss_percentage=0,
            seed=42,
            population=frozenset({
                identity,
            }),
            removed_keys=frozenset(),
        )


def test_unknown_removed_identity_rejected():
    with pytest.raises(
        TelemetryLossError,
        match="unknown event identities",
    ):
        TelemetryLossMask(
            loss_percentage=50,
            seed=42,
            population=frozenset({
                ("host", 1),
                ("host", 2),
            }),
            removed_keys=frozenset({
                ("host", 999),
            }),
        )


def test_incorrect_removal_count_rejected():
    with pytest.raises(
        TelemetryLossError,
        match="Incorrect number",
    ):
        TelemetryLossMask(
            loss_percentage=50,
            seed=42,
            population=frozenset({
                ("host", 1),
                ("host", 2),
            }),
            removed_keys=frozenset(),
        )


def test_identity_fingerprint_order_independent():
    first = [
        ("host", 1),
        ("host", 2),
    ]

    assert identity_fingerprint(first) == (
        identity_fingerprint(reversed(first))
    )


def test_identity_fingerprint_content_sensitive():
    assert identity_fingerprint([
        ("host", 1),
    ]) != identity_fingerprint([
        ("host", 2),
    ])


def test_mask_metadata(units):
    mask = generate_loss_mask(
        units,
        20,
        42,
    )

    metadata = mask.to_dict()

    assert metadata["loss_percentage"] == 20
    assert metadata["seed"] == 42
    assert metadata["total_events"] == 200
    assert metadata["removed_events"] == 40
    assert metadata["retained_events"] == 160

    assert metadata["actual_loss_percentage"] == (
        pytest.approx(20.0)
    )

    assert len(metadata["population_sha256"]) == 64

    assert len(metadata["removed_keys_sha256"]) == 64

    assert metadata["ground_truth_modified"] is False

    assert metadata[
        "original_evaluation_units_preserved"
    ] is True

    assert "population" not in metadata
    assert "removed_keys" not in metadata