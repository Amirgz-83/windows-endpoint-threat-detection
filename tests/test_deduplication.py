"""Unit tests for label-independent event deduplication."""

from copy import deepcopy

import pytest

from wetd.deduplication import (
    DuplicateConflictError,
    EventDeduplicator,
    canonical_digest,
    event_identity,
)


@pytest.fixture
def record():
    """Create synthetic Windows event metadata."""
    return {
        "@timestamp": "2025-01-07T11:00:00Z",
        "winlog": {
            "computer_name": "WETD-LAB",
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "record_id": 1001,
            "event_id": 1,
        },
        "process": {
            "pid": 4200,
            "executable": r"C:\WETD-Lab\application.exe",
        },
    }


def test_identity_key(record):
    assert event_identity(record) == (
        "wetd-lab",
        "microsoft-windows-sysmon/operational",
        1001,
    )


def test_identity_host_normalization(record):
    record["winlog"]["computer_name"] = " WETD-LAB "

    assert event_identity(record)[0] == "wetd-lab"


def test_identity_channel_normalization(record):
    record["winlog"]["channel"] = "SYSMON"

    assert event_identity(record)[1] == "sysmon"


def test_first_event_is_retained(record):
    detector = EventDeduplicator()

    assert detector.register(record) is True
    assert detector.unique_records == 1
    assert detector.total_records == 1


def test_exact_duplicate_is_skipped(record):
    detector = EventDeduplicator()

    assert detector.register(record) is True
    assert detector.register(deepcopy(record)) is False

    assert detector.unique_records == 1
    assert detector.duplicate_records == 1
    assert detector.total_records == 2


def test_multiple_duplicates(record):
    detector = EventDeduplicator()

    assert detector.register(record) is True

    for _ in range(10):
        assert detector.register(deepcopy(record)) is False

    assert detector.unique_records == 1
    assert detector.duplicate_records == 10
    assert detector.total_records == 11


def test_property_order_does_not_change_digest(record):
    reordered = {
        key: record[key]
        for key in reversed(record)
    }

    assert canonical_digest(record) == canonical_digest(
        reordered
    )


def test_nested_property_order_does_not_change_digest(record):
    reordered = deepcopy(record)

    reordered["winlog"] = {
        key: record["winlog"][key]
        for key in reversed(record["winlog"])
    }

    assert canonical_digest(record) == canonical_digest(
        reordered
    )


def test_property_order_duplicate_is_skipped(record):
    detector = EventDeduplicator()

    reordered = {
        key: record[key]
        for key in reversed(record)
    }

    assert detector.register(record) is True
    assert detector.register(reordered) is False


def test_changed_content_changes_digest(record):
    modified = deepcopy(record)
    modified["process"]["pid"] = 5000

    assert canonical_digest(record) != canonical_digest(
        modified
    )


def test_conflicting_identity_is_rejected(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["process"]["pid"] = 5000

    assert detector.register(record) is True

    with pytest.raises(DuplicateConflictError):
        detector.register(modified)

    assert detector.unique_records == 1
    assert detector.conflicting_records == 1
    assert detector.duplicate_records == 0
    assert detector.total_records == 2


def test_conflict_does_not_replace_original(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["process"]["pid"] = 5000

    detector.register(record)

    with pytest.raises(DuplicateConflictError):
        detector.register(modified)

    assert detector.register(record) is False


def test_different_record_ids_are_preserved(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["winlog"]["record_id"] = 1002

    assert detector.register(record) is True
    assert detector.register(modified) is True
    assert detector.unique_records == 2


def test_different_hosts_are_preserved(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["winlog"]["computer_name"] = "WETD-LAB-2"

    assert detector.register(record) is True
    assert detector.register(modified) is True


def test_different_channels_are_preserved(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["winlog"]["channel"] = "Another-Channel"

    assert detector.register(record) is True
    assert detector.register(modified) is True


def test_same_identity_with_changed_host_case_conflicts(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["winlog"]["computer_name"] = "wetd-lab"

    detector.register(record)

    with pytest.raises(DuplicateConflictError):
        detector.register(modified)


def test_same_identity_with_changed_timestamp_conflicts(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["@timestamp"] = "2025-01-07T11:00:01Z"

    detector.register(record)

    with pytest.raises(DuplicateConflictError):
        detector.register(modified)


def test_input_record_is_not_modified(record):
    detector = EventDeduplicator()

    original = deepcopy(record)

    detector.register(record)
    detector.register(record)

    assert record == original


def test_instances_are_independent(record):
    first = EventDeduplicator()
    second = EventDeduplicator()

    assert first.register(record) is True
    assert second.register(record) is True


def test_initial_statistics():
    detector = EventDeduplicator()

    assert detector.statistics() == {
        "total_records": 0,
        "unique_records": 0,
        "duplicate_records": 0,
        "conflicting_records": 0,
    }


def test_statistics_accounting(record):
    detector = EventDeduplicator()

    modified = deepcopy(record)
    modified["process"]["pid"] = 5000

    detector.register(record)
    detector.register(record)

    with pytest.raises(DuplicateConflictError):
        detector.register(modified)

    assert detector.statistics() == {
        "total_records": 3,
        "unique_records": 1,
        "duplicate_records": 1,
        "conflicting_records": 1,
    }


def test_statistics_are_independent_copies(record):
    detector = EventDeduplicator()

    detector.register(record)

    statistics = detector.statistics()
    statistics["unique_records"] = 999

    assert detector.unique_records == 1


@pytest.mark.parametrize(
    "invalid_record",
    [None, [], "", 123],
)
def test_invalid_record_type(invalid_record):
    with pytest.raises(ValueError):
        event_identity(invalid_record)


@pytest.mark.parametrize(
    "invalid_winlog",
    [None, [], "", 123],
)
def test_invalid_winlog_type(invalid_winlog):
    with pytest.raises(ValueError):
        event_identity({"winlog": invalid_winlog})


def test_missing_winlog():
    with pytest.raises(ValueError):
        event_identity({})


@pytest.mark.parametrize(
    "field",
    [
        "computer_name",
        "channel",
        "record_id",
    ],
)
def test_missing_identity_field(record, field):
    del record["winlog"][field]

    with pytest.raises(ValueError):
        event_identity(record)


@pytest.mark.parametrize(
    "invalid_host",
    [None, "", " ", 123, True],
)
def test_invalid_computer_name(record, invalid_host):
    record["winlog"]["computer_name"] = invalid_host

    with pytest.raises(ValueError):
        event_identity(record)


@pytest.mark.parametrize(
    "invalid_channel",
    [None, "", " ", 123, True],
)
def test_invalid_channel(record, invalid_channel):
    record["winlog"]["channel"] = invalid_channel

    with pytest.raises(ValueError):
        event_identity(record)


@pytest.mark.parametrize(
    "invalid_id",
    [
        None,
        0,
        -1,
        True,
        False,
        1.5,
        "1001",
    ],
)
def test_invalid_record_id(record, invalid_id):
    record["winlog"]["record_id"] = invalid_id

    with pytest.raises(ValueError):
        event_identity(record)


def test_invalid_record_does_not_change_statistics(record):
    detector = EventDeduplicator()

    record["winlog"]["record_id"] = 0

    with pytest.raises(ValueError):
        detector.register(record)

    assert detector.total_records == 0
    assert detector.unique_records == 0


@pytest.mark.parametrize(
    "invalid_number",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_non_finite_json_values_are_rejected(
    record,
    invalid_number,
):
    detector = EventDeduplicator()

    record["invalid_number"] = invalid_number

    with pytest.raises(ValueError):
        detector.register(record)

    assert detector.total_records == 0


def test_duplicate_filter_preserves_first_occurrence_order(record):
    detector = EventDeduplicator()

    second = deepcopy(record)
    second["winlog"]["record_id"] = 1002

    third = deepcopy(record)
    third["winlog"]["record_id"] = 1003

    records = [
        record,
        second,
        record,
        third,
        second,
    ]

    retained = [
        item
        for item in records
        if detector.register(item)
    ]

    assert retained == [
        record,
        second,
        third,
    ]

    assert detector.duplicate_records == 2
    assert detector.unique_records == 3