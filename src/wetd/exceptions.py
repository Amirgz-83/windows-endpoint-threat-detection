"""Domain-specific exceptions for WETD."""


class WETDError(Exception):
    """Base exception for the WETD package."""


class EventParseError(WETDError):
    """Raised when an event cannot be parsed."""


class UnsupportedEventError(EventParseError):
    """Raised when an event type is outside the research scope."""


class EventValidationError(EventParseError):
    """Raised when required event data is invalid."""
class CollectionError(WETDError):
    """Raised when endpoint telemetry cannot be collected."""
class RuleValidationError(WETDError):
    """Raised when a detection rule is invalid."""