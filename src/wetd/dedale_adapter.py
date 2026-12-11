"""Normalize DEDALE Winlogbeat telemetry into WETD events."""

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from uuid import UUID

from wetd.exceptions import (
    EventParseError,
    EventValidationError,
    UnsupportedEventError,
)
from wetd.models import EventType, SysmonEvent

SYSMON_PROVIDER = "microsoft-windows-sysmon"
SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"

SUPPORTED_EVENT_TYPES = frozenset(
    {
        EventType.PROCESS_CREATE,
        EventType.FILE_CREATE,
    }
)

UTC_PATTERN = re.compile(
    r"(?m)^UtcTime:[ \t]*([^\r\n]+)"
)

MISSING_TEXT_VALUES = frozenset(
    {
        "",
        "-",
        "null",
        "none",
        "nan",
        "n/a",
    }
)


def _get_field(record: Mapping, path: str):
    """Retrieve a nested ECS field."""
    value = record

    for part in path.split("."):
        if not isinstance(value, Mapping):
            return None

        value = value.get(part)

    return value


def _required_text(record: Mapping, path: str) -> str:
    """Return a valid required text field."""
    value = _get_field(record, path)

    if not isinstance(value, str):
        raise EventValidationError(
            f"Invalid text field: {path}"
        )

    if value.strip().casefold() in MISSING_TEXT_VALUES:
        raise EventValidationError(
            f"Missing required field: {path}"
        )

    return value


def _required_integer(
    record: Mapping,
    path: str,
    minimum: int = 0,
) -> int:
    """Return a validated integer without implicit conversion."""
    value = _get_field(record, path)

    if type(value) is not int or value < minimum:
        raise EventValidationError(
            f"Invalid integer field: {path}"
        )

    return value


def _parse_guid(
    value: str,
    field_name: str,
    *,
    allow_zero: bool = False,
) -> UUID:
    """Validate a process UUID."""
    try:
        guid = UUID(value.strip())

    except (ValueError, AttributeError) as exc:
        raise EventValidationError(
            f"Invalid GUID field: {field_name}"
        ) from exc

    if not allow_zero and guid.int == 0:
        raise EventValidationError(
            f"Zero GUID is not permitted: {field_name}"
        )

    return guid


def _parse_ecs_timestamp(value: str) -> datetime:
    """Parse an explicitly timezone-aware ECS timestamp."""
    try:
        timestamp = datetime.fromisoformat(value.strip())

        if timestamp.utcoffset() is None:
            raise ValueError("Missing timestamp timezone")

        return timestamp.astimezone(UTC)

    except (ValueError, OverflowError) as exc:
        raise EventValidationError(
            "Invalid ECS timestamp"
        ) from exc


def _extract_sysmon_timestamp(
    message: str,
) -> tuple[str, datetime]:
    """Extract the rendered Sysmon UtcTime field."""
    matches = UTC_PATTERN.findall(message)

    if len(matches) != 1:
        raise EventValidationError(
            "Expected exactly one rendered Sysmon UtcTime"
        )

    raw_timestamp = matches[0].strip()

    try:
        timestamp = datetime.fromisoformat(raw_timestamp)

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        else:
            timestamp = timestamp.astimezone(UTC)

    except (ValueError, OverflowError) as exc:
        raise EventValidationError(
            "Invalid rendered Sysmon timestamp"
        ) from exc

    return raw_timestamp, timestamp


def normalize_dedale_event(record: Mapping) -> SysmonEvent:
    """Convert one DEDALE ECS record into a normalized Sysmon event."""
    if not isinstance(record, Mapping):
        raise EventParseError(
            "DEDALE input must be a mapping"
        )

    provider = _required_text(
        record,
        "winlog.provider_name",
    )

    if provider.casefold() != SYSMON_PROVIDER:
        raise EventValidationError(
            "Event provider is not Sysmon"
        )

    channel = _required_text(
        record,
        "winlog.channel",
    )

    if channel.casefold() != SYSMON_CHANNEL:
        raise EventValidationError(
            "Invalid Sysmon channel"
        )

    event_id = _required_integer(
        record,
        "winlog.event_id",
        minimum=1,
    )

    try:
        event_type = EventType(event_id)

    except ValueError as exc:
        raise UnsupportedEventError(
            f"Unsupported DEDALE event ID: {event_id}"
        ) from exc

    if event_type not in SUPPORTED_EVENT_TYPES:
        raise UnsupportedEventError(
            f"Event ID outside DEDALE evaluation scope: {event_id}"
        )

    record_id = _required_integer(
        record,
        "winlog.record_id",
        minimum=1,
    )

    computer = _required_text(
        record,
        "winlog.computer_name",
    ).strip()

    process_guid_text = _required_text(
        record,
        "process.entity_id",
    )

    process_guid = _parse_guid(
        process_guid_text,
        "process.entity_id",
    )

    process_id = _required_integer(
        record,
        "process.pid",
    )

    image = _required_text(
        record,
        "process.executable",
    ).strip()

    timestamp = _parse_ecs_timestamp(
        _required_text(record, "@timestamp")
    )

    raw_utc_time, sysmon_timestamp = _extract_sysmon_timestamp(
        _required_text(record, "message")
    )

    if timestamp != sysmon_timestamp:
        raise EventValidationError(
            "ECS timestamp differs from rendered Sysmon UtcTime"
        )

    fields = {
        "UtcTime": raw_utc_time,
        "ProcessGuid": process_guid_text,
        "ProcessId": str(process_id),
        "Image": image,
    }

    if event_type == EventType.PROCESS_CREATE:
        command_line = _required_text(
            record,
            "process.command_line",
        )

        parent_guid = _required_text(
            record,
            "process.parent.entity_id",
        )

        _parse_guid(
            parent_guid,
            "process.parent.entity_id",
            allow_zero=True,
        )

        fields.update(
            {
                "CommandLine": command_line,
                "ParentProcessGuid": parent_guid,
            }
        )

    elif event_type == EventType.FILE_CREATE:
        fields["TargetFilename"] = _required_text(
            record,
            "file.path",
        )

    try:
        return SysmonEvent(
            event_id=event_type,
            record_id=record_id,
            timestamp=timestamp,
            process_guid=process_guid,
            process_id=process_id,
            image=image,
            computer=computer,
            fields=fields,
        )

    except ValueError as exc:
        raise EventValidationError(
            "Invalid normalized DEDALE event"
        ) from exc