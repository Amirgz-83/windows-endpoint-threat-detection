"""Provide shared synthetic telemetry for DEDALE evaluation tests."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from wetd.dedale_evaluation_models import (
    Cohort,
    ObservedProcessHour,
    event_key,
)
from wetd.models import EventType, SysmonEvent

HOUR = datetime(2025, 1, 7, 11, tzinfo=UTC)

GUID = UUID("11111111-2222-3333-4444-555555555555")


def make_event(
    record_id=1001,
    seconds=5,
    event_id=1,
    image=r"C:\Windows\System32\cmd.exe",
    guid=GUID,
):
    """Create synthetic laboratory telemetry."""
    fields = {}

    if event_id == 11:
        fields["TargetFilename"] = (
            r"C:\WETD-Lab\sample.exe"
        )

    return SysmonEvent(
        event_id=EventType(event_id),
        record_id=record_id,
        timestamp=HOUR + timedelta(seconds=seconds),
        process_guid=guid,
        process_id=4200,
        image=image,
        computer="WETD-LAB",
        fields=fields,
    )


def make_unit(
    cohort=Cohort.ATTACK_PERIOD,
    record_id=1001,
    correlated=True,
    strict=True,
    extended=True,
    matching=True,
):
    """Construct a synthetic unit with independent annotation keys."""
    guid = UUID(int=record_id)

    image = (
        r"C:\Windows\System32\cmd.exe"
        if matching
        else r"C:\WETD-Lab\application.exe"
    )

    first = make_event(
        record_id=record_id,
        guid=guid,
        image=image,
    )

    events = [first]

    if correlated:
        events.append(
            make_event(
                record_id=record_id + 1,
                seconds=20,
                event_id=11,
                guid=guid,
                image=image,
            )
        )

    strict_keys = frozenset()
    extended_keys = frozenset()

    if cohort == Cohort.ATTACK_PERIOD:
        if strict:
            strict_keys = frozenset({
                event_key(events[-1]),
            })

        if extended:
            extended_keys = frozenset({
                event_key(events[-1]),
            })

    return ObservedProcessHour(
        cohort=cohort,
        computer="WETD-LAB",
        process_guid=guid,
        source_hour=HOUR,
        events=tuple(events),
        strict_label_keys=strict_keys,
        extended_label_keys=extended_keys,
    )