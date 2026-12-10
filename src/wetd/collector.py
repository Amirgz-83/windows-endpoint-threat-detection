"""Read bounded batches of Sysmon telemetry from Windows Event Log."""

from dataclasses import dataclass, field

import pywintypes
import win32evtlog

from wetd.exceptions import (
    CollectionError,
    EventParseError,
    UnsupportedEventError,
)
from wetd.models import SysmonEvent
from wetd.parser import parse_event

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

EVENT_QUERY = "*[System[(EventID=1 or EventID=3 or EventID=11)]]"

MAX_EVENTS_PER_COLLECTION = 100_000


@dataclass(slots=True)
class CollectionResult:
    """Store normalized events and ingestion statistics."""

    events: list[SysmonEvent] = field(default_factory=list)
    rejected: int = 0
    unsupported: int = 0

    @property
    def accepted(self) -> int:
        """Return the number of accepted events."""
        return len(self.events)

    @property
    def total(self) -> int:
        """Return the total number of processed events."""
        return self.accepted + self.rejected + self.unsupported

    def summary(self) -> dict[str, int]:
        """Return collection statistics without sensitive event data."""
        return {
            "total": self.total,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "unsupported": self.unsupported,
        }


def ingest_xml(
    xml_text: str,
    result: CollectionResult,
) -> None:
    """Normalize one XML event and update ingestion statistics."""
    try:
        event = parse_event(xml_text)
    except UnsupportedEventError:
        result.unsupported += 1
    except EventParseError:
        result.rejected += 1
    else:
        result.events.append(event)


def collect_events(
    max_events: int = 1000,
) -> CollectionResult:
    """Read a bounded batch of existing Sysmon events."""
    if not 1 <= max_events <= MAX_EVENTS_PER_COLLECTION:
        raise ValueError("Invalid collection limit")

    result = CollectionResult()
    query_handle = None

    try:
        query_handle = win32evtlog.EvtQuery(
            SYSMON_CHANNEL,
            win32evtlog.EvtQueryChannelPath
            | win32evtlog.EvtQueryForwardDirection,
            EVENT_QUERY,
        )

        while result.total < max_events:
            handles = win32evtlog.EvtNext(
                query_handle,
                1,
                5000,
                0,
            )

            if not handles:
                break

            for handle in handles:
                try:
                    xml_text = win32evtlog.EvtRender(
                        handle,
                        win32evtlog.EvtRenderEventXml,
                    )
                    ingest_xml(xml_text, result)
                finally:
                    handle.Close()

    except pywintypes.error as exc:
        raise CollectionError(
            "Unable to read Sysmon event log"
        ) from exc

    finally:
        if query_handle is not None:
            query_handle.Close()

    return result