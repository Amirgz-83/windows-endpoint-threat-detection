"""Test behavioral correlation using synthetic telemetry."""

import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from uuid import UUID

import pytest

from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.detector import BaselineDetector
from wetd.exceptions import RuleValidationError
from wetd.replay import replay_directory
from wetd.rule_loader import load_rules

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def engine():
    """Create a configured behavioral correlation engine."""
    rules = load_rules(
        ROOT / "rules" / "baseline_rules.yaml"
    )

    config = load_correlation_config(
        ROOT / "configs" / "correlation.yaml"
    )

    return CorrelationEngine(
        BaselineDetector(rules),
        config,
    )


@pytest.fixture
def matching_events():
    """Create synthetic events containing matching indicators."""
    events = replay_directory(FIXTURES).events

    process = replace(
        events[0],
        image=r"C:\Windows\System32\cmd.exe",
    )

    network = events[1]

    fields = dict(events[2].fields)
    fields["TargetFilename"] = r"C:\WETD-Lab\sample.exe"

    file_event = replace(
        events[2],
        fields=fields,
    )

    return [process, network, file_event]


def test_empty_input(engine):
    """Ensure empty input does not generate alerts."""
    assert engine.detect([]) == []


def test_single_indicator_not_correlated(engine, matching_events):
    """Ensure one indicator is insufficient for correlation."""
    assert engine.detect(matching_events[:1]) == []


def test_two_indicators_correlated(engine, matching_events):
    """Detect two distinct indicators within the time window."""
    alerts = engine.detect(matching_events[:2])

    assert len(alerts) == 1
    assert alerts[0].rule_id == "WETD-C001"
    assert alerts[0].indicator_ids == (
        "WETD-001",
        "WETD-002",
    )


def test_outside_time_window(engine, matching_events):
    """Reject indicators outside the configured time window."""
    first, second = matching_events[:2]

    second = replace(
        second,
        timestamp=first.timestamp + timedelta(seconds=31),
    )

    assert engine.detect([first, second]) == []


def test_time_window_boundary(engine, matching_events):
    """Accept indicators exactly at the time window boundary."""
    first, second = matching_events[:2]

    second = replace(
        second,
        timestamp=first.timestamp + timedelta(seconds=30),
    )

    assert len(engine.detect([first, second])) == 1


def test_different_processes_not_correlated(engine, matching_events):
    """Prevent correlation between unrelated processes."""
    first, second = matching_events[:2]

    second = replace(
        second,
        process_guid=UUID(
            "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
        ),
    )

    assert engine.detect([first, second]) == []


def test_different_hosts_not_correlated(engine, matching_events):
    """Prevent correlation across different endpoint hosts."""
    first, second = matching_events[:2]

    second = replace(
        second,
        computer="OTHER-LAB",
    )

    assert engine.detect([first, second]) == []


def test_duplicate_records(engine, matching_events):
    """Ensure duplicate records do not trigger correlation."""
    event = matching_events[0]

    assert engine.detect([event, event]) == []


def test_repeated_indicator_not_correlated(engine, matching_events):
    """Require distinct indicators rather than repeated matches."""
    first = matching_events[0]

    repeated = replace(
        first,
        record_id=9999,
        timestamp=first.timestamp + timedelta(seconds=1),
    )

    assert engine.detect([first, repeated]) == []


def test_out_of_order_input(engine, matching_events):
    """Ensure chronological normalization produces stable results."""
    original = engine.detect(matching_events)

    reversed_input = engine.detect(
        reversed(matching_events)
    )

    assert original == reversed_input


def test_batch_state_is_independent(engine, matching_events):
    """Ensure separate detection batches do not share state."""
    first = engine.detect(matching_events)
    second = engine.detect(matching_events)

    assert first == second


def test_one_alert_per_process(engine, matching_events):
    """Limit correlated alerts to one per process per batch."""
    alerts = engine.detect(matching_events)

    assert len(alerts) == 1


def test_evidence_records(engine, matching_events):
    """Verify that alerts contain traceable evidence records."""
    alert = engine.detect(matching_events)[0]

    assert alert.evidence_record_ids == (1001, 1002)
    assert alert.duration_seconds == 2


def test_alert_serialization(engine, matching_events):
    """Ensure correlated alerts can be serialized into JSON."""
    alert = engine.detect(matching_events)[0]

    output = json.loads(
        json.dumps(alert.to_dict())
    )

    assert output["rule_id"] == "WETD-C001"
    assert output["detection_method"] == "multi_event"
    assert output["duration_seconds"] == 2


def test_original_fixtures_do_not_correlate(engine):
    """Ensure the original fixtures do not satisfy correlation."""
    events = replay_directory(FIXTURES).events

    assert engine.detect(events) == []


def test_invalid_threshold(engine):
    """Reject invalid minimum indicator thresholds."""
    with pytest.raises(ValueError):
        replace(
            engine.config,
            minimum_distinct_indicators=1,
        )


def test_invalid_window(engine):
    """Reject invalid correlation time windows."""
    with pytest.raises(ValueError):
        replace(
            engine.config,
            window_seconds=0,
        )


def test_unknown_indicator(engine):
    """Reject correlation rules referencing unknown indicators."""
    config = replace(
        engine.config,
        indicator_ids=("WETD-001", "UNKNOWN"),
    )

    with pytest.raises(RuleValidationError):
        CorrelationEngine(
            engine.detector,
            config,
        )


def test_missing_configuration(tmp_path):
    """Handle missing correlation configuration files."""
    with pytest.raises(RuleValidationError):
        load_correlation_config(
            tmp_path / "missing.yaml"
        )

@pytest.mark.parametrize(
    "changes",
    [
        {"rule_id": ""},
        {"name": ""},
        {"severity": "invalid"},
        {"window_seconds": "30"},
        {"window_seconds": 3601},
        {"minimum_distinct_indicators": "2"},
        {"minimum_distinct_indicators": 4},
        {"indicator_ids": ("WETD-001", "WETD-001")},
    ],
)
def test_invalid_correlation_config_values(engine, changes):
    """Reject invalid correlation configuration values."""
    with pytest.raises(ValueError):
        replace(engine.config, **changes)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "schema_version: 99",
        "schema_version: true",
        "schema_version: 1\ncorrelation: []",
        "schema_version: 1\ncorrelation: {}",
        "correlation: [",
    ],
)
def test_invalid_configuration_document(tmp_path, content):
    """Reject malformed or unsupported configuration documents."""
    path = tmp_path / "correlation.yaml"

    path.write_text(
        content,
        encoding="utf-8",
    )

    with pytest.raises(RuleValidationError):
        load_correlation_config(path)


def test_oversized_configuration(tmp_path):
    """Reject configuration files exceeding the size limit."""
    path = tmp_path / "correlation.yaml"

    path.write_text(
        "x" * 256001,
        encoding="utf-8",
    )

    with pytest.raises(RuleValidationError):
        load_correlation_config(path)


def test_invalid_configuration_encoding(tmp_path):
    """Reject configuration files with invalid encoding."""
    path = tmp_path / "correlation.yaml"

    path.write_bytes(b"\xff\xff\xff")

    with pytest.raises(RuleValidationError):
        load_correlation_config(path)


def test_three_indicator_threshold(engine, matching_events):
    """Require all three indicators when configured."""
    config = replace(
        engine.config,
        minimum_distinct_indicators=3,
    )

    detector = CorrelationEngine(
        engine.detector,
        config,
    )

    assert detector.detect(matching_events[:2]) == []

    alerts = detector.detect(matching_events)

    assert len(alerts) == 1

    assert alerts[0].indicator_ids == (
        "WETD-001",
        "WETD-002",
        "WETD-003",
    )

    assert alerts[0].evidence_record_ids == (
        1001,
        1002,
        1003,
    )

    assert alerts[0].duration_seconds == 4.0


def test_independent_process_alerts(engine, matching_events):
    """Generate separate alerts for independent processes."""
    first, second = matching_events[:2]

    other_guid = UUID(
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    )

    third = replace(
        first,
        process_guid=other_guid,
        record_id=2001,
    )

    fourth = replace(
        second,
        process_guid=other_guid,
        record_id=2002,
    )

    alerts = engine.detect(
        [first, second, third, fourth]
    )

    assert len(alerts) == 2

    assert len({
        alert.process_guid
        for alert in alerts
    }) == 2


def test_case_insensitive_host_identity(engine, matching_events):
    """Normalize endpoint host identities during correlation."""
    first, second = matching_events[:2]

    second = replace(
        second,
        computer=first.computer.lower(),
    )

    alerts = engine.detect([first, second])

    assert len(alerts) == 1


def test_duplicate_records_with_valid_correlation(
    engine, matching_events
):
    """Ensure duplicate records do not duplicate alert evidence."""
    first, second = matching_events[:2]

    alerts = engine.detect(
        [first, first, second, second]
    )

    assert len(alerts) == 1

    assert alerts[0].evidence_record_ids == (
        1001,
        1002,
    )