"""Parse Windows Sysmon XML into normalized event objects."""

import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from uuid import UUID

from wetd.exceptions import (
    EventParseError,
    EventValidationError,
    UnsupportedEventError,
)
from wetd.models import EventType, SysmonEvent

NAMESPACE = {
    "win": "http://schemas.microsoft.com/win/2004/08/events/event"
}

SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
MAX_XML_LENGTH = 1_000_000

REQUIRED_EVENT_FIELDS = {
    EventType.PROCESS_CREATE: (
        "CommandLine",
        "ParentProcessGuid",
    ),
    EventType.NETWORK_CONNECT: (
        "DestinationIp",
        "DestinationPort",
        "Protocol",
    ),
    EventType.FILE_CREATE: (
        "TargetFilename",
    ),
}


def _required(
    fields: dict[str, str],
    name: str,
) -> str:
    """Return a required field or raise a validation error."""
    value = fields.get(name, "").strip()

    if not value:
        raise EventValidationError(
            f"Missing required field: {name}"
        )

    return value


def _parse_timestamp(value: str) -> datetime:
    """Convert a Sysmon UTC timestamp into an aware datetime."""
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError as exc:
        raise EventValidationError(
            "Invalid event timestamp"
        ) from exc

    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)

    if timestamp.utcoffset() != timedelta(0):
        raise EventValidationError(
            "Expected a UTC timestamp"
        )

    return timestamp.astimezone(UTC)


def _extract_fields(root: ET.Element) -> dict[str, str]:
    """Extract named event data and reject duplicate fields."""
    fields = {}

    for element in root.findall(
        "win:EventData/win:Data",
        NAMESPACE,
    ):
        name = element.attrib.get("Name")

        if not name:
            continue

        if name in fields:
            raise EventValidationError(
                f"Duplicate event field: {name}"
            )

        fields[name] = element.text or ""

    return fields


def parse_event(xml_text: str) -> SysmonEvent:
    """Parse one Sysmon event from Windows Event Log XML."""
    if not isinstance(xml_text, str):
        raise EventParseError("XML input must be a string")

    if not xml_text.strip():
        raise EventParseError("Empty XML input")

    if len(xml_text) > MAX_XML_LENGTH:
        raise EventParseError("XML input exceeds size limit")

    upper_xml = xml_text.upper()

    if "<!DOCTYPE" in upper_xml or "<!ENTITY" in upper_xml:
        raise EventParseError("XML declarations are not permitted")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise EventParseError("Malformed event XML") from exc

    expected_root = f"{{{NAMESPACE['win']}}}Event"

    if root.tag != expected_root:
        raise EventValidationError(
            "Invalid Windows event root"
        )

    system = root.find("win:System", NAMESPACE)

    if system is None:
        raise EventValidationError(
            "Missing System element"
        )

    provider = system.find("win:Provider", NAMESPACE)

    if (
        provider is None
        or provider.attrib.get("Name") != SYSMON_PROVIDER
    ):
        raise EventValidationError(
            "Event provider is not Sysmon"
        )

    event_id_text = system.findtext(
        "win:EventID",
        namespaces=NAMESPACE,
    )

    try:
        event_id_number = int(event_id_text or "")
    except ValueError as exc:
        raise EventValidationError(
            "Invalid event ID"
        ) from exc

    try:
        event_type = EventType(event_id_number)
    except ValueError as exc:
        raise UnsupportedEventError(
            f"Unsupported Sysmon event ID: {event_id_number}"
        ) from exc

    fields = _extract_fields(root)

    try:
        for name in REQUIRED_EVENT_FIELDS[event_type]:
            _required(fields, name)

        record_id = int(
            system.findtext(
                "win:EventRecordID",
                namespaces=NAMESPACE,
            ) or ""
        )

        computer = system.findtext(
            "win:Computer",
            namespaces=NAMESPACE,
        ) or ""

        timestamp = _parse_timestamp(
            _required(fields, "UtcTime")
        )

        process_guid = UUID(
            _required(fields, "ProcessGuid")
        )

        process_id = int(
            _required(fields, "ProcessId")
        )

        image = _required(fields, "Image")

        if event_type == EventType.NETWORK_CONNECT:
            port = int(
                _required(fields, "DestinationPort")
            )

            if not 0 <= port <= 65535:
                raise ValueError("Invalid destination port")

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
            "Invalid event data"
        ) from exc