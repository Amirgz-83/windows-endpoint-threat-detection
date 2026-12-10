"""Normalized data models for endpoint telemetry."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import IntEnum
from types import MappingProxyType
from uuid import UUID


class EventType(IntEnum):
    """Supported Sysmon event types."""

    PROCESS_CREATE = 1
    NETWORK_CONNECT = 3
    FILE_CREATE = 11


@dataclass(frozen=True, slots=True)
class SysmonEvent:
    """Immutable representation of a normalized Sysmon event."""

    event_id: EventType
    record_id: int
    timestamp: datetime
    process_guid: UUID
    process_id: int
    image: str
    computer: str
    fields: Mapping[str, str] = field(
        default_factory=dict,
        repr=False,
    )

    def __post_init__(self):
        """Validate and protect normalized event data."""
        if not isinstance(self.event_id, EventType):
            raise ValueError("Unsupported event type")

        if self.record_id <= 0:
            raise ValueError("Record ID must be positive")

        if self.process_id < 0:
            raise ValueError("Process ID cannot be negative")

        if not isinstance(self.process_guid, UUID):
            raise ValueError("Invalid process GUID")

        if self.process_guid.int == 0:
            raise ValueError("Process GUID cannot be empty")

        if self.timestamp.utcoffset() != timedelta(0):
            raise ValueError("Timestamp must be UTC-aware")

        if not self.image.strip():
            raise ValueError("Image cannot be empty")

        if not self.computer.strip():
            raise ValueError("Computer cannot be empty")

        object.__setattr__(
            self,
            "fields",
            MappingProxyType(dict(self.fields)),
        )

    @property
    def event_name(self) -> str:
        """Return the symbolic event type."""
        return self.event_id.name

    def get_field(
        self,
        name: str,
        default: str = "",
    ) -> str:
        """Retrieve an optional event-specific field."""
        return self.fields.get(name, default)

    def to_dict(self) -> dict:
        """Convert the event into a serializable dictionary."""
        return {
            "event_id": int(self.event_id),
            "event_name": self.event_name,
            "record_id": self.record_id,
            "timestamp": self.timestamp.isoformat(),
            "process_guid": str(self.process_guid),
            "process_id": self.process_id,
            "image": self.image,
            "computer": self.computer,
            "fields": dict(self.fields),
        }