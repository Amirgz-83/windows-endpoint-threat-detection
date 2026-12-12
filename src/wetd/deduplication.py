"""Label-independent event deduplication for DEDALE telemetry."""

import hashlib
import json
from collections.abc import Mapping


class DuplicateConflictError(ValueError):
    """Raised when an existing event identity has different content."""


def event_identity(
    record: Mapping,
) -> tuple[str, str, int]:
    """Return a validated Windows event identity."""
    if not isinstance(record, Mapping):
        raise ValueError("Record must be a mapping.")

    winlog = record.get("winlog")

    if not isinstance(winlog, Mapping):
        raise ValueError("Missing or invalid winlog data.")

    host = winlog.get("computer_name")
    channel = winlog.get("channel")
    record_id = winlog.get("record_id")

    if not isinstance(host, str) or not host.strip():
        raise ValueError("Invalid computer name.")

    if not isinstance(channel, str) or not channel.strip():
        raise ValueError("Invalid event channel.")

    if type(record_id) is not int or record_id <= 0:
        raise ValueError("Invalid event record ID.")

    return (
        host.strip().casefold(),
        channel.casefold(),
        record_id,
    )


def canonical_digest(record: Mapping) -> str:
    """Calculate a canonical JSON SHA-256 fingerprint."""
    canonical = json.dumps(
        dict(record),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


class EventDeduplicator:
    """Track unique event identities without using ground truth labels."""

    def __init__(self) -> None:
        self._seen: dict[
            tuple[str, str, int], str
        ] = {}

        self._total_records = 0
        self._duplicate_records = 0
        self._conflicting_records = 0

    @property
    def total_records(self) -> int:
        """Return the number of registered valid records."""
        return self._total_records

    @property
    def unique_records(self) -> int:
        """Return the number of unique event identities."""
        return len(self._seen)

    @property
    def duplicate_records(self) -> int:
        """Return the number of identical additional records."""
        return self._duplicate_records

    @property
    def conflicting_records(self) -> int:
        """Return the number of conflicting additional records."""
        return self._conflicting_records

    def register(self, record: Mapping) -> bool:
        """Return True for new events and False for identical duplicates.

        A conflicting identity raises DuplicateConflictError.
        Callers must normalize and validate telemetry before registration.
        """
        identity = event_identity(record)
        digest = canonical_digest(record)

        self._total_records += 1

        previous = self._seen.get(identity)

        if previous is None:
            self._seen[identity] = digest

            return True

        if previous != digest:
            self._conflicting_records += 1

            raise DuplicateConflictError(
                "Identical event identity has different JSON content."
            )

        self._duplicate_records += 1

        return False

    def statistics(self) -> dict[str, int]:
        """Return aggregate deduplication counters."""
        return {
            "total_records": self.total_records,
            "unique_records": self.unique_records,
            "duplicate_records": self.duplicate_records,
            "conflicting_records": self.conflicting_records,
        }