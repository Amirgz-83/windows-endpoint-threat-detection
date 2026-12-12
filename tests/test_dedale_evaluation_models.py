"""Test observed process-hour construction and annotation semantics."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    ObservedProcessHour,
    UnitLabel,
    build_process_hour_units,
    event_key,
    validate_source_hour,
)
from wetd.models import EventType, SysmonEvent

HOUR = datetime(2025, 1, 7, 11, tzinfo=UTC)

GUID = UUID("11111111-2222-3333-4444-555555555555")
OTHER_GUID = UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

STRICT = GroundTruthProfile.STRICT
EXTENDED = GroundTruthProfile.EXTENDED


def make_event(
    record_id=1001,
    seconds=5,
    host="WETD-LAB",
    guid=GUID,
    event_id=1,
):
    """Create synthetic normalized telemetry."""
    return SysmonEvent(
        event_id=EventType(event_id),
        record_id=record_id,
        timestamp=HOUR + timedelta(seconds=seconds),
        process_guid=guid,
        process_id=4200,
        image=r"C:\WETD-Lab\application.exe",
        computer=host,
        fields={},
    )


@pytest.fixture
def events():
    """Provide one observed process with two events."""
    return (
        make_event(),
        make_event(
            record_id=1002,
            seconds=20,
            event_id=11,
        ),
    )


@pytest.fixture
def positive_unit(events):
    """Provide a strictly labelled attack-period unit."""
    keys = frozenset({
        event_key(events[1]),
    })

    return ObservedProcessHour(
        cohort=Cohort.ATTACK_PERIOD,
        computer="WETD-LAB",
        process_guid=GUID,
        source_hour=HOUR,
        events=events,
        strict_label_keys=keys,
        extended_label_keys=keys,
    )


def test_valid_source_hour():
    validate_source_hour(HOUR)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "2025-01-07T11:00:00Z",
        HOUR.replace(tzinfo=None),
        HOUR.replace(minute=1),
        HOUR.replace(second=1),
        HOUR.replace(microsecond=1),
        HOUR.astimezone(
            __import__("datetime").timezone(
                timedelta(hours=1)
            )
        ),
    ],
)
def test_invalid_source_hour(value):
    with pytest.raises(ValueError):
        validate_source_hour(value)


def test_event_key(events):
    assert event_key(events[0]) == (
        "wetd-lab",
        1001,
    )


def test_valid_unit(positive_unit):
    assert positive_unit.event_count == 2
    assert positive_unit.computer == "wetd-lab"


def test_unit_identifier(positive_unit):
    assert positive_unit.unit_id == (
        f"attack_period|wetd-lab|{GUID}|"
        "2025-01-07T11:00:00+00:00"
    )


def test_source_hour_end(positive_unit):
    assert positive_unit.source_hour_end == (
        HOUR + timedelta(hours=1)
    )


def test_observation_timestamps(positive_unit):
    assert positive_unit.first_observed_at == (
        HOUR + timedelta(seconds=5)
    )

    assert positive_unit.last_observed_at == (
        HOUR + timedelta(seconds=20)
    )

    assert positive_unit.observed_span_seconds == 15


def test_strict_positive(positive_unit):
    assert positive_unit.label(STRICT) == UnitLabel.POSITIVE


def test_extended_positive(positive_unit):
    assert positive_unit.label(EXTENDED) == UnitLabel.POSITIVE


def test_first_labelled_timestamp(positive_unit):
    expected = HOUR + timedelta(seconds=20)

    assert positive_unit.first_labelled_at(STRICT) == expected
    assert positive_unit.first_labelled_at(EXTENDED) == expected


def test_class_2_only_is_unknown_under_strict(positive_unit):
    unit = replace(
        positive_unit,
        strict_label_keys=frozenset(),
    )

    assert unit.label(STRICT) == UnitLabel.UNKNOWN
    assert unit.label(EXTENDED) == UnitLabel.POSITIVE


def test_unlabelled_attack_unit_is_unknown(positive_unit):
    unit = replace(
        positive_unit,
        strict_label_keys=frozenset(),
        extended_label_keys=frozenset(),
    )

    assert unit.label(STRICT) == UnitLabel.UNKNOWN
    assert unit.label(EXTENDED) == UnitLabel.UNKNOWN
    assert unit.first_labelled_at(STRICT) is None


def test_negative_control_is_assumed_negative(positive_unit):
    unit = replace(
        positive_unit,
        cohort=Cohort.NEGATIVE_CONTROL,
        strict_label_keys=frozenset(),
        extended_label_keys=frozenset(),
    )

    assert unit.label(STRICT) == UnitLabel.ASSUMED_NEGATIVE
    assert unit.label(EXTENDED) == UnitLabel.ASSUMED_NEGATIVE


def test_pilot_is_not_final_negative(positive_unit):
    unit = replace(
        positive_unit,
        cohort=Cohort.PILOT,
        strict_label_keys=frozenset(),
        extended_label_keys=frozenset(),
    )

    assert unit.label(STRICT) == UnitLabel.UNKNOWN


def test_invalid_profile(positive_unit):
    with pytest.raises(ValueError):
        positive_unit.label("invalid")


def test_invalid_cohort(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            cohort="invalid",
        )


@pytest.mark.parametrize(
    "host",
    [
        None,
        "",
        " ",
        123,
    ],
)
def test_invalid_computer(positive_unit, host):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            computer=host,
        )


@pytest.mark.parametrize(
    "guid",
    [
        None,
        "invalid",
        UUID(int=0),
    ],
)
def test_invalid_guid(positive_unit, guid):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            process_guid=guid,
        )


def test_empty_unit_rejected(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            events=(),
        )


def test_invalid_event_rejected(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            events=(None,),
        )


def test_different_host_rejected(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            events=(
                make_event(host="OTHER-HOST"),
            ),
        )


def test_different_process_rejected(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            events=(
                make_event(guid=OTHER_GUID),
            ),
        )


def test_network_event_outside_scope(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            events=(
                make_event(event_id=3),
            ),
        )


@pytest.mark.parametrize(
    "seconds",
    [-1, 3600, 3601],
)
def test_out_of_hour_event_rejected(positive_unit, seconds):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            events=(
                make_event(seconds=seconds),
            ),
        )


def test_inclusive_start_boundary():
    units = build_process_hour_units(
        Cohort.PILOT,
        HOUR,
        [make_event(seconds=0)],
    )

    assert len(units) == 1
    assert units[0].first_observed_at == HOUR


def test_duplicate_identity_rejected(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            events=(
                positive_unit.events[0],
                positive_unit.events[0],
            ),
        )


def test_strict_subset_required(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            extended_label_keys=frozenset(),
        )


def test_missing_annotation_rejected(positive_unit):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            extended_label_keys=(
                positive_unit.extended_label_keys
                | {("wetd-lab", 9999)}
            ),
        )


@pytest.mark.parametrize(
    "cohort",
    [
        Cohort.PILOT,
        Cohort.NEGATIVE_CONTROL,
    ],
)
def test_attack_annotations_outside_attack_cohort(
    positive_unit,
    cohort,
):
    with pytest.raises(ValueError):
        replace(
            positive_unit,
            cohort=cohort,
        )


def test_events_sorted(positive_unit):
    unit = replace(
        positive_unit,
        events=tuple(
            reversed(positive_unit.events)
        ),
    )

    assert unit.events == positive_unit.events


def test_metadata_export(positive_unit):
    result = positive_unit.to_metadata()

    assert result["event_count"] == 2
    assert result["strict_label"] == "positive"
    assert result["extended_label"] == "positive"
    assert result["strict_labelled_events"] == 1
    assert result["extended_labelled_events"] == 1
    assert "events" not in result


def test_metadata_without_annotations(events):
    units = build_process_hour_units(
        Cohort.NEGATIVE_CONTROL,
        HOUR,
        events,
    )

    result = units[0].to_metadata()

    assert result["first_strict_labelled_at"] is None
    assert result["first_extended_labelled_at"] is None


def test_builder_single_process(events):
    units = build_process_hour_units(
        Cohort.PILOT,
        HOUR,
        events,
    )

    assert len(units) == 1
    assert units[0].event_count == 2


def test_builder_separates_processes(events):
    other = make_event(
        record_id=1003,
        guid=OTHER_GUID,
    )

    units = build_process_hour_units(
        Cohort.PILOT,
        HOUR,
        (*events, other),
    )

    assert len(units) == 2
    assert sum(unit.event_count for unit in units) == 3


def test_builder_separates_hosts(events):
    other = make_event(
        record_id=1001,
        host="OTHER-HOST",
    )

    units = build_process_hour_units(
        Cohort.PILOT,
        HOUR,
        (*events, other),
    )

    assert len(units) == 2


def test_builder_empty_hour_creates_no_units():
    units = build_process_hour_units(
        Cohort.NEGATIVE_CONTROL,
        HOUR,
        [],
    )

    assert units == ()


def test_builder_assigns_labels_to_correct_process(events):
    other = make_event(
        record_id=1003,
        guid=OTHER_GUID,
    )

    strict = {
        event_key(events[0]),
    }

    extended = strict | {
        event_key(other),
    }

    units = build_process_hour_units(
        Cohort.ATTACK_PERIOD,
        HOUR,
        (*events, other),
        strict,
        extended,
    )

    by_guid = {
        unit.process_guid: unit
        for unit in units
    }

    assert by_guid[GUID].label(STRICT) == UnitLabel.POSITIVE

    assert (
        by_guid[OTHER_GUID].label(STRICT)
        == UnitLabel.UNKNOWN
    )

    assert (
        by_guid[OTHER_GUID].label(EXTENDED)
        == UnitLabel.POSITIVE
    )


def test_builder_rejects_missing_annotations(events):
    with pytest.raises(ValueError):
        build_process_hour_units(
            Cohort.ATTACK_PERIOD,
            HOUR,
            events,
            extended_label_keys={
                ("wetd-lab", 9999),
            },
        )


def test_builder_rejects_invalid_annotation_subset(events):
    with pytest.raises(ValueError):
        build_process_hour_units(
            Cohort.ATTACK_PERIOD,
            HOUR,
            events,
            strict_label_keys={
                event_key(events[0]),
            },
        )


def test_builder_rejects_attack_annotations_in_control(events):
    with pytest.raises(ValueError):
        build_process_hour_units(
            Cohort.NEGATIVE_CONTROL,
            HOUR,
            events,
            extended_label_keys={
                event_key(events[0]),
            },
        )


def test_builder_rejects_duplicate_source_events(events):
    with pytest.raises(ValueError):
        build_process_hour_units(
            Cohort.PILOT,
            HOUR,
            (*events, events[0]),
        )


def test_builder_rejects_duplicate_identity_across_groups(events):
    other = make_event(
        record_id=1001,
        guid=OTHER_GUID,
    )

    with pytest.raises(ValueError):
        build_process_hour_units(
            Cohort.PILOT,
            HOUR,
            (*events, other),
        )


def test_builder_rejects_out_of_hour_events(events):
    with pytest.raises(ValueError):
        build_process_hour_units(
            Cohort.PILOT,
            HOUR,
            (
                *events,
                make_event(
                    record_id=1003,
                    seconds=3600,
                ),
            ),
        )


def test_builder_rejects_invalid_event():
    with pytest.raises(ValueError):
        build_process_hour_units(
            Cohort.PILOT,
            HOUR,
            [None],
        )


def test_builder_rejects_invalid_cohort(events):
    with pytest.raises(ValueError):
        build_process_hour_units(
            "invalid",
            HOUR,
            events,
        )


def test_builder_deterministic_order(events):
    other = make_event(
        record_id=1003,
        guid=OTHER_GUID,
    )

    source = (*events, other)

    first = build_process_hour_units(
        Cohort.PILOT,
        HOUR,
        source,
    )

    second = build_process_hour_units(
        Cohort.PILOT,
        HOUR,
        reversed(source),
    )

    assert first == second


def test_same_process_in_different_hours_is_separate():
    first = make_event(seconds=10)

    second = make_event(
        record_id=1002,
        seconds=3610,
    )

    first_units = build_process_hour_units(
        Cohort.PILOT,
        HOUR,
        [first],
    )

    second_units = build_process_hour_units(
        Cohort.PILOT,
        HOUR + timedelta(hours=1),
        [second],
    )

    assert (
        first_units[0].process_guid
        == second_units[0].process_guid
    )

    assert (
        first_units[0].unit_id
        != second_units[0].unit_id
    )