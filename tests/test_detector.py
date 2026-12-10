"""Test independent event detection behavior."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from wetd.detector import BaselineDetector, match_condition
from wetd.models import EventType
from wetd.replay import replay_directory
from wetd.rule_loader import RuleCondition, load_rules

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def detector():
    return BaselineDetector(
        load_rules(ROOT / "rules" / "baseline_rules.yaml")
    )


@pytest.fixture
def events():
    return replay_directory(FIXTURES).events


def test_empty_input(detector):
    assert detector.detect([]) == []


def test_baseline_fixture_detection(detector, events):
    alerts = detector.detect(events)

    assert len(alerts) == 1
    assert alerts[0].rule_id == "WETD-002"
    assert alerts[0].event_id == 3


def test_command_interpreter_detection(detector, events):
    event = replace(
        events[0],
        image=r"C:\Windows\System32\cmd.exe",
    )

    alerts = detector.evaluate(event)

    assert len(alerts) == 1
    assert alerts[0].rule_id == "WETD-001"


def test_case_insensitive_matching(detector, events):
    event = replace(
        events[0],
        image=r"C:\Windows\System32\CMD.EXE",
    )

    assert len(detector.evaluate(event)) == 1


def test_benign_process_not_detected(detector, events):
    assert detector.evaluate(events[0]) == []


def test_network_requires_all_conditions(detector, events):
    fields = dict(events[1].fields)
    fields["DestinationPort"] = "443"

    event = replace(events[1], fields=fields)

    assert detector.evaluate(event) == []


def test_wrong_destination_ip(detector, events):
    fields = dict(events[1].fields)
    fields["DestinationIp"] = "192.0.2.10"

    event = replace(events[1], fields=fields)

    assert detector.evaluate(event) == []


def test_executable_file_detection(detector, events):
    fields = dict(events[2].fields)
    fields["TargetFilename"] = r"C:\WETD-Lab\sample.exe"

    event = replace(events[2], fields=fields)

    alerts = detector.evaluate(event)

    assert len(alerts) == 1
    assert alerts[0].rule_id == "WETD-003"


def test_non_executable_file(detector, events):
    assert detector.evaluate(events[2]) == []


def test_file_outside_lab_directory(detector, events):
    fields = dict(events[2].fields)
    fields["TargetFilename"] = r"C:\Other\sample.exe"

    event = replace(events[2], fields=fields)

    assert detector.evaluate(event) == []


def test_missing_field_does_not_match(detector, events):
    event = replace(events[1], fields={})

    assert detector.evaluate(event) == []


def test_contains_operator(events):
    condition = RuleCondition(
        field="CommandLine",
        operator="contains_any",
        values=("--test",),
    )

    assert match_condition(events[0], condition)


def test_unsupported_operator(events):
    condition = RuleCondition(
        field="Image",
        operator="unknown",
        values=("test",),
    )

    assert not match_condition(events[0], condition)


def test_alert_serialization(detector, events):
    alert = detector.evaluate(events[1])[0]
    result = json.loads(json.dumps(alert.to_dict()))

    assert result["rule_id"] == "WETD-002"
    assert result["record_id"] == 1002
    assert result["detection_method"] == "single_event"


def test_independent_event_processing(detector, events):
    original = detector.detect(events)
    reversed_input = detector.detect(reversed(events))

    assert original == reversed_input


def test_event_type_is_respected(detector, events):
    event = replace(
        events[0],
        event_id=EventType.FILE_CREATE,
        image=r"C:\Windows\System32\cmd.exe",
    )

    assert detector.evaluate(event) == []