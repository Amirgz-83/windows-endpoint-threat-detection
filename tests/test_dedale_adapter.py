"""Unit tests for DEDALE event normalization."""

from copy import deepcopy
from datetime import UTC, datetime
from uuid import UUID

import pytest

from wetd.dedale_adapter import normalize_dedale_event
from wetd.exceptions import (
    EventParseError,
    EventValidationError,
    UnsupportedEventError,
)
from wetd.models import EventType, SysmonEvent

PROCESS_GUID = "{11111111-2222-3333-4444-555555555555}"
PARENT_GUID = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
ZERO_GUID = "{00000000-0000-0000-0000-000000000000}"

TIMESTAMP = "2024-12-25T15:00:00.059Z"
RAW_UTC_TIME = "2024-12-25 15:00:00.059"

PROCESS_IMAGE = r"C:\Windows\System32\cmd.exe"
TARGET_FILE = r"C:\WETD-Lab\output.txt"


@pytest.fixture
def process_record():
    """Return a synthetic DEDALE process creation record."""
    return {
        "@timestamp": TIMESTAMP,
        "message": (
            "Process Create:\r\n"
            f"UtcTime: {RAW_UTC_TIME}\r\n"
        ),
        "winlog": {
            "provider_name": "Microsoft-Windows-Sysmon",
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer_name": "WETD-TEST",
            "event_id": 1,
            "record_id": 1001,
        },
        "process": {
            "entity_id": PROCESS_GUID,
            "pid": 4200,
            "executable": PROCESS_IMAGE,
            "command_line": "cmd.exe /c echo WETD",
            "parent": {
                "entity_id": PARENT_GUID,
            },
        },
    }


@pytest.fixture
def file_record(process_record):
    """Return a synthetic DEDALE file creation record."""
    record = deepcopy(process_record)

    record["winlog"]["event_id"] = 11
    record["winlog"]["record_id"] = 1002

    record["message"] = (
        "File created:\n"
        f"UtcTime: {RAW_UTC_TIME}\n"
        "CreationUtcTime: 2024-12-25 14:00:00.000\n"
    )

    record["process"].pop("command_line")
    record["process"].pop("parent")

    record["file"] = {
        "path": TARGET_FILE,
    }

    return record


def _set_field(record, path, value):
    """Set a nested test field."""
    parts = path.split(".")
    parent = record

    for part in parts[:-1]:
        parent = parent[part]

    parent[parts[-1]] = value


def _remove_field(record, path):
    """Remove a nested test field."""
    parts = path.split(".")
    parent = record

    for part in parts[:-1]:
        parent = parent[part]

    del parent[parts[-1]]


def test_normalize_process_creation(process_record):
    event = normalize_dedale_event(process_record)

    assert isinstance(event, SysmonEvent)
    assert event.event_id == EventType.PROCESS_CREATE
    assert event.record_id == 1001
    assert event.process_guid == UUID(PROCESS_GUID)
    assert event.process_id == 4200
    assert event.image == PROCESS_IMAGE
    assert event.computer == "WETD-TEST"

    assert event.timestamp == datetime(
        2024,
        12,
        25,
        15,
        0,
        0,
        59000,
        tzinfo=UTC,
    )

    assert event.get_field("Image") == PROCESS_IMAGE
    assert event.get_field("ProcessGuid") == PROCESS_GUID
    assert event.get_field("ProcessId") == "4200"
    assert event.get_field("UtcTime") == RAW_UTC_TIME
    assert event.get_field("CommandLine") == (
        "cmd.exe /c echo WETD"
    )
    assert event.get_field("ParentProcessGuid") == PARENT_GUID


def test_normalize_file_creation(file_record):
    event = normalize_dedale_event(file_record)

    assert event.event_id == EventType.FILE_CREATE
    assert event.record_id == 1002
    assert event.process_guid == UUID(PROCESS_GUID)
    assert event.get_field("TargetFilename") == TARGET_FILE
    assert event.get_field("Image") == PROCESS_IMAGE
    assert event.get_field("CommandLine") == ""


def test_input_record_is_not_modified(process_record):
    original = deepcopy(process_record)

    normalize_dedale_event(process_record)

    assert process_record == original


def test_normalized_fields_are_immutable(process_record):
    event = normalize_dedale_event(process_record)

    with pytest.raises(TypeError):
        event.fields["Image"] = "modified"


def test_normalized_fields_are_independent(process_record):
    event = normalize_dedale_event(process_record)

    process_record["process"]["executable"] = "modified"

    assert event.image == PROCESS_IMAGE
    assert event.get_field("Image") == PROCESS_IMAGE


def test_ground_truth_is_not_copied(process_record):
    process_record["label"] = "malicious"
    process_record["ground_truth"] = {"class": 1}
    process_record["event"] = {"outcome": "success"}

    event = normalize_dedale_event(process_record)

    assert "label" not in event.fields
    assert "ground_truth" not in event.fields
    assert "event" not in event.fields


def test_serialization(process_record):
    event = normalize_dedale_event(process_record)
    serialized = event.to_dict()

    assert serialized["event_id"] == 1
    assert serialized["process_guid"] == str(UUID(PROCESS_GUID))
    assert serialized["fields"]["Image"] == PROCESS_IMAGE


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        "",
        123,
        True,
    ],
)
def test_reject_non_mapping_input(value):
    with pytest.raises(EventParseError):
        normalize_dedale_event(value)


@pytest.mark.parametrize(
    "event_id",
    [
        2,
        3,
        5,
        7,
        10,
        22,
        999,
    ],
)
def test_reject_unsupported_events(process_record, event_id):
    process_record["winlog"]["event_id"] = event_id

    with pytest.raises(UnsupportedEventError):
        normalize_dedale_event(process_record)


@pytest.mark.parametrize(
    "value",
    [
        "1",
        1.0,
        True,
        False,
        None,
        0,
        -1,
    ],
)
def test_reject_invalid_event_id(process_record, value):
    process_record["winlog"]["event_id"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


def test_reject_non_sysmon_provider(process_record):
    process_record["winlog"]["provider_name"] = (
        "Microsoft-Windows-PowerShell"
    )

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


def test_reject_invalid_channel(process_record):
    process_record["winlog"]["channel"] = "Security"

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


def test_provider_and_channel_are_case_insensitive(process_record):
    process_record["winlog"]["provider_name"] = (
        "MICROSOFT-WINDOWS-SYSMON"
    )
    process_record["winlog"]["channel"] = (
        "MICROSOFT-WINDOWS-SYSMON/OPERATIONAL"
    )

    event = normalize_dedale_event(process_record)

    assert event.event_id == EventType.PROCESS_CREATE


@pytest.mark.parametrize(
    "path",
    [
        "@timestamp",
        "message",
        "winlog.provider_name",
        "winlog.channel",
        "winlog.computer_name",
        "winlog.event_id",
        "winlog.record_id",
        "process.entity_id",
        "process.pid",
        "process.executable",
        "process.command_line",
        "process.parent.entity_id",
    ],
)
def test_reject_missing_required_fields(process_record, path):
    _remove_field(process_record, path)

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


@pytest.mark.parametrize(
    "path",
    [
        "winlog",
        "process",
        "process.parent",
    ],
)
def test_reject_invalid_nested_structure(process_record, path):
    _set_field(process_record, path, [])

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        " ",
        "-",
        "null",
        "none",
        "nan",
        "n/a",
        123,
        [],
    ],
)
def test_reject_invalid_image(process_record, value):
    process_record["process"]["executable"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


@pytest.mark.parametrize(
    "value",
    [
        0,
        -1,
        "1001",
        1.5,
        True,
        None,
    ],
)
def test_reject_invalid_record_id(process_record, value):
    process_record["winlog"]["record_id"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


@pytest.mark.parametrize(
    "value",
    [
        -1,
        "4200",
        4200.0,
        True,
        None,
    ],
)
def test_reject_invalid_pid(process_record, value):
    process_record["process"]["pid"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


def test_accept_zero_pid(process_record):
    process_record["process"]["pid"] = 0

    event = normalize_dedale_event(process_record)

    assert event.process_id == 0
    assert event.get_field("ProcessId") == "0"


@pytest.mark.parametrize(
    "value",
    [
        "invalid-guid",
        ZERO_GUID,
        "",
        None,
        123,
    ],
)
def test_reject_invalid_process_guid(process_record, value):
    process_record["process"]["entity_id"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


@pytest.mark.parametrize(
    "value",
    [
        "invalid-parent",
        "",
        None,
        123,
    ],
)
def test_reject_invalid_parent_guid(process_record, value):
    process_record["process"]["parent"]["entity_id"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


def test_accept_zero_parent_guid(process_record):
    process_record["process"]["parent"]["entity_id"] = ZERO_GUID

    event = normalize_dedale_event(process_record)

    assert event.get_field("ParentProcessGuid") == ZERO_GUID


@pytest.mark.parametrize(
    "value",
    [
        "invalid-timestamp",
        "2024-12-25T15:00:00.059",
        "2024-02-31T15:00:00Z",
        "2024-12-25T15:00:00.060Z",
        "",
        None,
        123,
    ],
)
def test_reject_invalid_ecs_timestamp(process_record, value):
    process_record["@timestamp"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


def test_convert_equivalent_timezone_to_utc(process_record):
    process_record["@timestamp"] = (
        "2024-12-25T16:00:00.059+01:00"
    )

    event = normalize_dedale_event(process_record)

    assert event.timestamp.tzinfo == UTC
    assert event.timestamp.hour == 15


@pytest.mark.parametrize(
    "message",
    [
        "Process Create:",
        "UtcTime: invalid-time",
        "UtcTime: 2024-12-25 15:00:00.060",
        (
            f"UtcTime: {RAW_UTC_TIME}\n"
            f"UtcTime: {RAW_UTC_TIME}"
        ),
        f"CreationUtcTime: {RAW_UTC_TIME}",
        None,
        123,
    ],
)
def test_reject_invalid_rendered_timestamp(process_record, message):
    process_record["message"] = message

    with pytest.raises(EventValidationError):
        normalize_dedale_event(process_record)


def test_accept_rendered_timestamp_with_timezone(process_record):
    process_record["message"] = (
        "Process Create:\n"
        "UtcTime: 2024-12-25T15:00:00.059+00:00\n"
    )

    event = normalize_dedale_event(process_record)

    assert event.timestamp.tzinfo == UTC


def test_creation_time_does_not_replace_event_time(file_record):
    event = normalize_dedale_event(file_record)

    assert event.timestamp.hour == 15
    assert event.get_field("UtcTime") == RAW_UTC_TIME


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        " ",
        "-",
        123,
        [],
    ],
)
def test_reject_invalid_file_path(file_record, value):
    file_record["file"]["path"] = value

    with pytest.raises(EventValidationError):
        normalize_dedale_event(file_record)


def test_reject_missing_file_path(file_record):
    del file_record["file"]["path"]

    with pytest.raises(EventValidationError):
        normalize_dedale_event(file_record)