"""Verify the independently designed DEDALE research ruleset."""

import json
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from tests.dedale_test_helpers import make_event
from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.detector import BaselineDetector
from wetd.rule_loader import load_rules

ROOT = Path(__file__).resolve().parents[1]

RULES_PATH = ROOT / "rules/dedale_research_rules.yaml"

CONFIG_PATH = ROOT / "configs/dedale_correlation.yaml"

RATIONALE_PATH = (
    ROOT / "experiments/dedale_ruleset_rationale.json"
)

PROCESS_RULE = "WETD-R001"
FILE_RULE = "WETD-R002"
CORRELATION_RULE = "WETD-RC001"


@pytest.fixture
def baseline():
    """Load the research baseline detector."""
    return BaselineDetector(
        load_rules(RULES_PATH)
    )


@pytest.fixture
def correlation(baseline):
    """Load the research correlation engine."""
    return CorrelationEngine(
        baseline,
        load_correlation_config(CONFIG_PATH),
    )


def process_event(
    image=r"C:\Windows\System32\cmd.exe",
    seconds=5,
):
    """Construct synthetic process creation telemetry."""
    return make_event(
        record_id=1001,
        seconds=seconds,
        event_id=1,
        image=image,
    )


def file_event(
    target=r"C:\Users\Test\Downloads\sample.exe",
    seconds=20,
):
    """Construct synthetic file creation telemetry."""
    event = make_event(
        record_id=1002,
        seconds=seconds,
        event_id=11,
    )

    return replace(
        event,
        fields={"TargetFilename": target},
    )


def test_research_rule_structure(baseline):
    assert len(baseline.rules) == 2

    rules = {
        rule.rule_id: int(rule.event_id)
        for rule in baseline.rules
    }

    assert rules == {
        PROCESS_RULE: 1,
        FILE_RULE: 11,
    }


def test_correlation_configuration(correlation):
    config = correlation.config

    assert config.rule_id == CORRELATION_RULE
    assert config.window_seconds == 30
    assert config.minimum_distinct_indicators == 2

    assert set(config.indicator_ids) == {
        PROCESS_RULE,
        FILE_RULE,
    }


def test_rationale_consistency(baseline, correlation):
    rationale = json.loads(
        RATIONALE_PATH.read_text(
            encoding="utf-8-sig"
        )
    )

    assert rationale["ruleset_id"] == "WETD-RULESET-002"

    declared_rules = {
        item["rule_id"]: item["event_id"]
        for item in rationale["rules"]
    }

    actual_rules = {
        rule.rule_id: int(rule.event_id)
        for rule in baseline.rules
    }

    assert declared_rules == actual_rules

    declared = rationale["correlation"]
    config = correlation.config

    assert declared["rule_id"] == config.rule_id
    assert declared["window_seconds"] == config.window_seconds

    assert (
        declared["minimum_distinct_indicators"]
        == config.minimum_distinct_indicators
    )

    assert set(declared["indicator_ids"]) == set(
        config.indicator_ids
    )


@pytest.mark.parametrize(
    "image",
    [
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Program Files\PowerShell\7\pwsh.exe",
        r"C:\Windows\System32\wscript.exe",
        r"C:\Windows\System32\cscript.exe",
        r"C:\WINDOWS\SYSTEM32\CMD.EXE",
    ],
)
def test_matching_interpreters(baseline, image):
    alerts = baseline.detect(
        [process_event(image=image)]
    )

    assert len(alerts) == 1
    assert alerts[0].rule_id == PROCESS_RULE


@pytest.mark.parametrize(
    "image",
    [
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\notepad.exe",
        r"C:\Applications\application.exe",
        r"C:\Applications\mycmd.exe",
        r"C:\Applications\cmd.exe.bak",
    ],
)
def test_nonmatching_processes(baseline, image):
    assert baseline.detect(
        [process_event(image=image)]
    ) == []


@pytest.mark.parametrize(
    "directory",
    [
        r"C:\Users\Test\AppData\Local\Temp",
        r"C:\Windows\Temp",
        r"C:\Users\Test\Downloads",
        r"C:\Users\Test\AppData\Roaming",
    ],
)
def test_matching_file_locations(baseline, directory):
    event = file_event(
        target=directory + r"\sample.exe"
    )

    alerts = baseline.detect([event])

    assert len(alerts) == 1
    assert alerts[0].rule_id == FILE_RULE


@pytest.mark.parametrize(
    "extension",
    [
        ".exe",
        ".dll",
        ".ps1",
        ".bat",
        ".cmd",
        ".vbs",
        ".js",
        ".EXE",
    ],
)
def test_matching_file_extensions(baseline, extension):
    event = file_event(
        target=(
            r"C:\Users\Test\Downloads\sample"
            + extension
        )
    )

    alerts = baseline.detect([event])

    assert len(alerts) == 1
    assert alerts[0].rule_id == FILE_RULE


@pytest.mark.parametrize(
    "target",
    [
        r"C:\Users\Test\Downloads\document.txt",
        r"C:\Users\Test\Downloads\image.png",
        r"C:\Users\Test\Downloads\sample.exe.bak",
        r"C:\Program Files\Application\sample.exe",
        r"C:\Windows\System32\sample.dll",
        r"C:\Users\Test\Documents\sample.ps1",
        r"C:\Users\Test\DownloadsBackup\sample.exe",
    ],
)
def test_nonmatching_file_creation(baseline, target):
    assert baseline.detect(
        [file_event(target=target)]
    ) == []


def test_file_rule_requires_both_conditions(baseline):
    matching_location = file_event(
        target=r"C:\Users\Test\Downloads\notes.txt"
    )

    matching_extension = file_event(
        target=r"C:\Applications\sample.exe"
    )

    assert baseline.detect(
        [matching_location]
    ) == []

    assert baseline.detect(
        [matching_extension]
    ) == []


def test_missing_target_filename(baseline):
    event = replace(
        file_event(),
        fields={},
    )

    assert baseline.detect([event]) == []


def test_network_event_outside_research_scope(baseline):
    event = make_event(
        event_id=3,
    )

    assert baseline.detect([event]) == []


def test_interpreter_alone_cannot_correlate(
    baseline,
    correlation,
):
    events = [process_event()]

    assert len(baseline.detect(events)) == 1
    assert correlation.detect(events) == []


def test_file_creation_alone_cannot_correlate(
    baseline,
    correlation,
):
    events = [file_event()]

    assert len(baseline.detect(events)) == 1
    assert correlation.detect(events) == []


@pytest.mark.parametrize(
    ("gap", "expected"),
    [
        (0, True),
        (1, True),
        (5, True),
        (15, True),
        (29, True),
        (30, True),
        (31, False),
        (60, False),
        (120, False),
    ],
)
def test_temporal_window(
    baseline,
    correlation,
    gap,
    expected,
):
    events = [
        process_event(seconds=5),
        file_event(seconds=5 + gap),
    ]

    assert len(baseline.detect(events)) == 2

    alerts = correlation.detect(events)

    assert bool(alerts) is expected

    if expected:
        assert len(alerts) == 1

        assert alerts[0].rule_id == CORRELATION_RULE

        assert set(alerts[0].indicator_ids) == {
            PROCESS_RULE,
            FILE_RULE,
        }

        assert set(alerts[0].evidence_record_ids) == {
            1001,
            1002,
        }

        assert alerts[0].duration_seconds == gap


def test_different_hosts_cannot_correlate(correlation):
    events = [
        process_event(),
        replace(
            file_event(),
            computer="OTHER-HOST",
        ),
    ]

    assert correlation.detect(events) == []


def test_different_processes_cannot_correlate(correlation):
    events = [
        process_event(),
        replace(
            file_event(),
            process_guid=UUID(int=999),
        ),
    ]

    assert correlation.detect(events) == []


def test_host_case_insensitive_correlation(correlation):
    events = [
        process_event(),
        replace(
            file_event(),
            computer="wetd-lab",
        ),
    ]

    assert len(correlation.detect(events)) == 1


def test_duplicate_event_cannot_correlate(correlation):
    event = process_event()

    assert correlation.detect(
        [event, event]
    ) == []


def test_repeated_same_indicator_cannot_correlate(
    correlation,
):
    first = process_event()

    second = replace(
        process_event(seconds=10),
        record_id=1003,
    )

    assert correlation.detect(
        [first, second]
    ) == []


def test_unordered_input_is_supported(correlation):
    events = [
        process_event(),
        file_event(),
    ]

    assert correlation.detect(events) == (
        correlation.detect(reversed(events))
    )


def test_sequence_order_is_not_required(correlation):
    events = [
        file_event(seconds=5),
        process_event(seconds=20),
    ]

    assert len(correlation.detect(events)) == 1


def test_detector_state_is_reset_between_calls(correlation):
    assert correlation.detect(
        [process_event()]
    ) == []

    assert correlation.detect(
        [file_event()]
    ) == []


def test_maximum_one_correlation_alert(correlation):
    first = process_event(seconds=5)
    second = file_event(seconds=10)

    third = replace(
        file_event(seconds=15),
        record_id=1003,
    )

    fourth = replace(
        file_event(seconds=20),
        record_id=1004,
    )

    alerts = correlation.detect(
        [first, second, third, fourth]
    )

    assert len(alerts) == 1


def test_single_event_never_matches_both_rules(baseline):
    events = [
        process_event(),
        file_event(),
        process_event(
            image=r"C:\Windows\explorer.exe",
        ),
        file_event(
            target=r"C:\Users\Test\Downloads\notes.txt",
        ),
    ]

    for event in events:
        assert len(
            baseline.evaluate(event)
        ) <= 1