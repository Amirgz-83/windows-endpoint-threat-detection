"""Evaluate independent endpoint events against detection rules."""

from collections.abc import Iterable

from wetd.alerts import SecurityAlert
from wetd.models import SysmonEvent
from wetd.rule_loader import DetectionRule, RuleCondition


def match_condition(
    event: SysmonEvent,
    condition: RuleCondition,
) -> bool:
    """Evaluate one condition against one event."""
    if condition.field == "Image":
        raw_value = event.image
    else:
        raw_value = event.get_field(condition.field)

    if not raw_value:
        return False

    value = raw_value.casefold()
    expected = tuple(
        item.casefold()
        for item in condition.values
    )

    if condition.operator == "equals":
        return value == expected[0]

    if condition.operator == "startswith":
        return value.startswith(expected[0])

    if condition.operator == "endswith_any":
        return value.endswith(expected)

    if condition.operator == "contains_any":
        return any(item in value for item in expected)

    return False


class BaselineDetector:
    """Detect suspicious indicators using independent events."""

    def __init__(
        self,
        rules: Iterable[DetectionRule],
    ) -> None:
        self.rules = tuple(rules)

    def evaluate(
        self,
        event: SysmonEvent,
    ) -> list[SecurityAlert]:
        """Evaluate all applicable rules against one event."""
        alerts = []

        for rule in self.rules:
            if event.event_id != rule.event_id:
                continue

            if not all(
                match_condition(event, condition)
                for condition in rule.conditions
            ):
                continue

            alerts.append(
                SecurityAlert(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    timestamp=event.timestamp,
                    event_id=int(event.event_id),
                    record_id=event.record_id,
                    process_guid=event.process_guid,
                    computer=event.computer,
                    matched_fields=tuple(
                        dict.fromkeys(
                            condition.field
                            for condition in rule.conditions
                        )
                    ),
                )
            )

        return alerts

    def detect(
        self,
        events: Iterable[SysmonEvent],
    ) -> list[SecurityAlert]:
        """Evaluate events independently."""
        alerts = []

        for event in events:
            alerts.extend(self.evaluate(event))

        return alerts