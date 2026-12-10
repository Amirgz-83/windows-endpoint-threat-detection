"""Structured security alert models."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    """Represent a detection result with traceable evidence."""

    rule_id: str
    rule_name: str
    severity: str
    timestamp: datetime
    event_id: int
    record_id: int
    process_guid: UUID
    computer: str
    matched_fields: tuple[str, ...]
    detection_method: str = "single_event"

    def to_dict(self) -> dict:
        """Convert the alert into a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat(),
            "event_id": self.event_id,
            "record_id": self.record_id,
            "process_guid": str(self.process_guid),
            "computer": self.computer,
            "matched_fields": list(self.matched_fields),
            "detection_method": self.detection_method,
        }