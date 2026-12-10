"""Test Sysmon XML parsing and validation."""

from datetime import UTC
from pathlib import Path
from uuid import UUID

import pytest

from wetd.exceptions import (
    EventParseError,
    EventValidationError,
    UnsupportedEventError,
)
from wetd.models import EventType
from wetd.parser import MAX_XML_LENGTH, parse_event

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> str:
    """Load a synthetic XML fixture."""
    return (FIXTURES / name).read_text(encoding="utf-8")


@pytest.fixture
def process_xml():
    return load_fixture("process_create.xml")


@pytest.mark.parametrize(
    ("filename", "expected_type"),
    [
        ("process_create.xml", EventType.PROCESS_CREATE),
        ("network_connect.xml", EventType.NETWORK_CONNECT),
        ("file_create.xml", EventType.FILE_CREATE),
    ],
)
def test_supported_events(filename, expected_type):
    event = parse_event(load_fixture(filename))

    assert event.event_id == expected_type
    assert event.process_id == 4200
    assert event.computer == "WETD-LAB"
    assert event.timestamp.tzinfo == UTC
    assert event.process_guid == UUID(
        "11111111-2222-3333-4444-555555555555"
    )


def test_process_event_fields(process_xml):
    event = parse_event(process_xml)

    assert event.record_id == 1001
    assert event.get_field("CommandLine") == (
        "lab_application.exe --test"
    )


def test_network_event_fields():
    event = parse_event(
        load_fixture("network_connect.xml")
    )

    assert event.get_field("DestinationIp") == "127.0.0.1"
    assert event.get_field("DestinationPort") == "8080"


def test_file_event_fields():
    event = parse_event(
        load_fixture("file_create.xml")
    )

    assert event.get_field("TargetFilename") == (
        r"C:\WETD-Lab\output.txt"
    )


def test_shared_process_identity():
    events = [
        parse_event(load_fixture(name))
        for name in (
            "process_create.xml",
            "network_connect.xml",
            "file_create.xml",
        )
    ]

    assert len({event.process_guid for event in events}) == 1

    assert (
        events[2].timestamp - events[0].timestamp
    ).total_seconds() == 4


def test_empty_xml():
    with pytest.raises(EventParseError):
        parse_event("")


def test_malformed_xml():
    with pytest.raises(EventParseError):
        parse_event("<Event>")


def test_oversized_xml():
    with pytest.raises(EventParseError):
        parse_event("X" * (MAX_XML_LENGTH + 1))


def test_disallowed_doctype():
    with pytest.raises(EventParseError):
        parse_event("<!DOCTYPE Event><Event />")


def test_invalid_root():
    with pytest.raises(EventValidationError):
        parse_event("<Invalid />")


def test_invalid_provider(process_xml):
    xml = process_xml.replace(
        "Microsoft-Windows-Sysmon",
        "Unrelated-Provider",
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_unsupported_event(process_xml):
    xml = process_xml.replace(
        "<EventID>1</EventID>",
        "<EventID>99</EventID>",
    )

    with pytest.raises(UnsupportedEventError):
        parse_event(xml)


def test_invalid_event_id(process_xml):
    xml = process_xml.replace(
        "<EventID>1</EventID>",
        "<EventID>abc</EventID>",
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_missing_process_guid(process_xml):
    xml = process_xml.replace(
        'Name="ProcessGuid"',
        'Name="UnknownGuid"',
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_invalid_process_guid(process_xml):
    xml = process_xml.replace(
        "{11111111-2222-3333-4444-555555555555}",
        "invalid-guid",
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_invalid_timestamp(process_xml):
    xml = process_xml.replace(
        "2026-01-01 12:00:00.000",
        "invalid-time",
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_non_utc_timestamp(process_xml):
    xml = process_xml.replace(
        "2026-01-01 12:00:00.000",
        "2026-01-01T12:00:00+02:00",
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_duplicate_field(process_xml):
    xml = process_xml.replace(
        "</EventData>",
        '<Data Name="ProcessId">5000</Data></EventData>',
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_invalid_destination_port():
    xml = load_fixture("network_connect.xml").replace(
        ">8080<",
        ">99999<",
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_missing_file_target():
    xml = load_fixture("file_create.xml").replace(
        'Name="TargetFilename"',
        'Name="UnknownField"',
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)

def test_non_string_xml_input():
    """Reject inputs that are not XML strings."""
    with pytest.raises(EventParseError):
        parse_event(None)


def test_missing_system_element():
    """Reject Windows events without a System element."""
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<EventData />"
        "</Event>"
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_unnamed_event_data_is_ignored(process_xml):
    """Ignore event data without a field name."""
    xml = process_xml.replace(
        "</EventData>",
        "<Data>ignored-value</Data></EventData>",
    )

    event = parse_event(xml)

    assert "ignored-value" not in event.fields.values()


def test_explicit_utc_timestamp(process_xml):
    """Accept timestamps with explicit UTC timezone information."""
    xml = process_xml.replace(
        "2026-01-01 12:00:00.000",
        "2026-01-01T12:00:00+00:00",
    )

    event = parse_event(xml)

    assert event.timestamp.tzinfo == UTC


def test_invalid_record_id(process_xml):
    """Reject non-numeric event record identifiers."""
    xml = process_xml.replace(
        "<EventRecordID>1001</EventRecordID>",
        "<EventRecordID>invalid</EventRecordID>",
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_missing_image(process_xml):
    """Reject events without an executable image."""
    xml = process_xml.replace(
        'Name="Image"',
        'Name="UnknownImage"',
    )

    with pytest.raises(EventValidationError):
        parse_event(xml)


def test_entity_declaration_rejected():
    """Reject XML containing an entity declaration."""
    xml = '<!ENTITY example "test"><Event />'

    with pytest.raises(EventParseError):
        parse_event(xml)