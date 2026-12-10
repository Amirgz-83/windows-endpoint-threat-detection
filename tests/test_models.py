"""Test normalized endpoint event models."""

import json
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from uuid import UUID

import pytest

from wetd.models import EventType, SysmonEvent


@pytest.fixture
def sample_event():
    """Create a valid synthetic endpoint event."""
    return SysmonEvent(
        event_id=EventType.PROCESS_CREATE,
        record_id=1001,
        timestamp=datetime(
            2026, 1, 1, 12, 0, 0, tzinfo=UTC
        ),
        process_guid=UUID(
            "11111111-2222-3333-4444-555555555555"
        ),
        process_id=4200,
        image=r"C:\WETD-Lab\lab_application.exe",
        computer="WETD-LAB",
        fields={"CommandLine": "lab_application.exe --test"},
    )


def test_event_name(sample_event):
    assert sample_event.event_name == "PROCESS_CREATE"


def test_event_is_immutable(sample_event):
    with pytest.raises(FrozenInstanceError):
        sample_event.process_id = 5000


def test_event_fields_are_immutable(sample_event):
    with pytest.raises(TypeError):
        sample_event.fields["NewField"] = "value"


def test_get_existing_field(sample_event):
    assert sample_event.get_field(
        "CommandLine"
    ) == "lab_application.exe --test"


def test_get_missing_field(sample_event):
    assert sample_event.get_field(
        "UnknownField", "default"
    ) == "default"


def test_serialization(sample_event):
    result = json.loads(json.dumps(sample_event.to_dict()))

    assert result["event_id"] == 1
    assert result["record_id"] == 1001
    assert result["timestamp"].endswith("+00:00")


def test_negative_process_id(sample_event):
    with pytest.raises(ValueError):
        replace(sample_event, process_id=-1)


def test_invalid_record_id(sample_event):
    with pytest.raises(ValueError):
        replace(sample_event, record_id=0)


def test_naive_timestamp(sample_event):
    with pytest.raises(ValueError):
        replace(
            sample_event,
            timestamp=datetime(2026, 1, 1),
        )


def test_empty_image(sample_event):
    with pytest.raises(ValueError):
        replace(sample_event, image="")


def test_empty_process_guid(sample_event):
    with pytest.raises(ValueError):
        replace(sample_event, process_guid=UUID(int=0))


def test_empty_computer(sample_event):
    with pytest.raises(ValueError):
        replace(sample_event, computer="")

def test_unsupported_event_type(sample_event):
    """Reject event types outside the normalized enum."""
    with pytest.raises(ValueError, match="Unsupported event type"):
        replace(sample_event, event_id=99)


def test_invalid_process_guid_type(sample_event):
    """Reject process identifiers that are not UUID objects."""
    with pytest.raises(ValueError, match="Invalid process GUID"):
        replace(sample_event, process_guid="invalid-guid")


def test_event_fields_defensive_copy(sample_event):
    """Prevent external changes to the original fields dictionary."""
    original_fields = {"CommandLine": "original"}

    event = replace(
        sample_event,
        fields=original_fields,
    )

    original_fields["CommandLine"] = "modified"

    assert event.get_field("CommandLine") == "original"