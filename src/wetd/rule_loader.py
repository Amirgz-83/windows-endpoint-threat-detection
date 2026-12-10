"""Load and validate declarative detection rules."""

from dataclasses import dataclass
from pathlib import Path

import yaml

from wetd.exceptions import RuleValidationError
from wetd.models import EventType

SUPPORTED_OPERATORS = {
    "equals",
    "startswith",
    "endswith_any",
    "contains_any",
}

SUPPORTED_SEVERITIES = {
    "low",
    "medium",
    "high",
}

ALLOWED_FIELDS = {
    EventType.PROCESS_CREATE: {
        "Image",
        "CommandLine",
        "ParentImage",
    },
    EventType.NETWORK_CONNECT: {
        "Image",
        "DestinationIp",
        "DestinationPort",
        "Protocol",
    },
    EventType.FILE_CREATE: {
        "Image",
        "TargetFilename",
    },
}

MAX_RULE_FILE_SIZE = 256_000


@dataclass(frozen=True, slots=True)
class RuleCondition:
    """Represent one declarative matching condition."""

    field: str
    operator: str
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """Represent a validated single-event detection rule."""

    rule_id: str
    name: str
    description: str
    event_id: EventType
    severity: str
    conditions: tuple[RuleCondition, ...]


def _required_string(data: dict, key: str) -> str:
    """Validate a required non-empty string."""
    value = data.get(key)

    if not isinstance(value, str) or not value.strip():
        raise RuleValidationError(f"Invalid rule field: {key}")

    return value.strip()


def _parse_condition(
    raw: dict,
    event_id: EventType,
) -> RuleCondition:
    """Validate one condition."""
    if not isinstance(raw, dict):
        raise RuleValidationError("Condition must be a mapping")

    name = _required_string(raw, "field")
    operator = _required_string(raw, "operator")
    values = raw.get("values")

    if name not in ALLOWED_FIELDS[event_id]:
        raise RuleValidationError(f"Unsupported field: {name}")

    if operator not in SUPPORTED_OPERATORS:
        raise RuleValidationError(
            f"Unsupported operator: {operator}"
        )

    if (
        not isinstance(values, list)
        or not values
        or not all(
            isinstance(value, str) and value.strip()
            for value in values
        )
    ):
        raise RuleValidationError("Invalid condition values")

    if operator in {"equals", "startswith"} and len(values) != 1:
        raise RuleValidationError(
            f"{operator} requires exactly one value"
        )

    return RuleCondition(
        field=name,
        operator=operator,
        values=tuple(values),
    )


def _parse_rule(raw: dict) -> DetectionRule:
    """Validate and construct a detection rule."""
    if not isinstance(raw, dict):
        raise RuleValidationError("Rule must be a mapping")

    rule_id = _required_string(raw, "id")
    name = _required_string(raw, "name")
    description = _required_string(raw, "description")
    severity = _required_string(raw, "severity")

    if severity not in SUPPORTED_SEVERITIES:
        raise RuleValidationError("Invalid severity")

    try:
        if type(raw.get("event_id")) is not int:
            raise ValueError("Expected integer event ID")

        event_id = EventType(raw["event_id"])

    except (ValueError, KeyError) as exc:
        raise RuleValidationError(
            "Unsupported rule event ID"
        ) from exc

    conditions = raw.get("conditions")

    if not isinstance(conditions, list) or not conditions:
        raise RuleValidationError(
            "Rule requires at least one condition"
        )

    return DetectionRule(
        rule_id=rule_id,
        name=name,
        description=description,
        event_id=event_id,
        severity=severity,
        conditions=tuple(
            _parse_condition(condition, event_id)
            for condition in conditions
        ),
    )


def load_rules(path: Path) -> tuple[DetectionRule, ...]:
    """Read, validate, and return detection rules."""
    path = Path(path)

    try:
        with path.open("rb") as file:
            content = file.read(MAX_RULE_FILE_SIZE + 1)

        if len(content) > MAX_RULE_FILE_SIZE:
            raise RuleValidationError("Rule file exceeds size limit")

        document = yaml.safe_load(
            content.decode("utf-8-sig")
        )

    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise RuleValidationError(
            "Unable to load rule file"
        ) from exc

    if not isinstance(document, dict):
        raise RuleValidationError("Invalid rule document")

    if type(document.get("schema_version")) is not int:
        raise RuleValidationError("Invalid rule schema version")

    if document["schema_version"] != 1:
        raise RuleValidationError("Unsupported rule schema version")

    raw_rules = document.get("rules")

    if not isinstance(raw_rules, list) or not raw_rules:
        raise RuleValidationError("No detection rules defined")

    rules = tuple(_parse_rule(raw) for raw in raw_rules)

    identifiers = [rule.rule_id for rule in rules]

    if len(identifiers) != len(set(identifiers)):
        raise RuleValidationError("Duplicate rule identifiers")

    return rules