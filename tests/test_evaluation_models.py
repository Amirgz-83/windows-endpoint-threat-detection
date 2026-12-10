"""Test ground truth and scenario evaluation models."""

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from pathlib import Path
from uuid import UUID

import pytest

from wetd.evaluation_models import (
    DetectionOutcome,
    PairedOutcome,
    ScenarioLabel,
    ScenarioRun,
)
from wetd.replay import replay_directory

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def scenario():
    """Create one valid synthetic scenario."""
    events = tuple(replay_directory(FIXTURES).events)

    return ScenarioRun(
        run_id="TEST-001",
        scenario_id="TEST-SCENARIO",
        label=ScenarioLabel.SUSPICIOUS,
        computer=events[0].computer,
        process_guid=events[0].process_guid,
        started_at=events[0].timestamp,
        ended_at=events[-1].timestamp,
        events=events,
    )


@pytest.fixture
def baseline_outcome():
    """Create a valid baseline detection outcome."""
    return DetectionOutcome(
        run_id="RUN-001",
        scenario_id="TEST-SCENARIO",
        method="single_event",
        actual_positive=True,
        predicted_positive=False,
        alerts_generated=0,
        attributed_alerts=0,
        background_alerts=0,
        first_detection_at=None,
        detection_delay_seconds=None,
    )


def test_valid_scenario(scenario):
    assert scenario.run_id == "TEST-001"
    assert len(scenario.events) == 3
    assert scenario.actual_positive is True


def test_benign_ground_truth(scenario):
    benign = replace(
        scenario,
        label=ScenarioLabel.BENIGN,
    )

    assert benign.actual_positive is False


def test_scenario_duration(scenario):
    assert scenario.duration_seconds == 4.0


def test_scenario_is_immutable(scenario):
    with pytest.raises(FrozenInstanceError):
        scenario.run_id = "CHANGED"


def test_invalid_run_id(scenario):
    with pytest.raises(ValueError):
        replace(scenario, run_id="")


def test_invalid_scenario_label(scenario):
    with pytest.raises(ValueError):
        replace(scenario, label="unknown")


def test_invalid_process_guid(scenario):
    with pytest.raises(ValueError):
        replace(
            scenario,
            process_guid=UUID(int=0),
        )


def test_invalid_time_interval(scenario):
    with pytest.raises(ValueError):
        replace(
            scenario,
            ended_at=(
                scenario.started_at
                - timedelta(seconds=1)
            ),
        )


def test_naive_timestamp(scenario):
    with pytest.raises(ValueError):
        replace(
            scenario,
            started_at=(
                scenario.started_at.replace(tzinfo=None)
            ),
        )


def test_empty_telemetry(scenario):
    with pytest.raises(ValueError):
        replace(scenario, events=())


def test_missing_target_telemetry(scenario):
    with pytest.raises(ValueError):
        replace(
            scenario,
            process_guid=UUID(
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            ),
        )


def test_event_outside_scenario_interval(scenario):
    with pytest.raises(ValueError):
        replace(
            scenario,
            ended_at=(
                scenario.started_at
                + timedelta(seconds=1)
            ),
        )


def test_duplicate_records_rejected(scenario):
    with pytest.raises(ValueError):
        replace(
            scenario,
            events=(
                *scenario.events,
                scenario.events[0],
            ),
        )


def test_events_are_sorted(scenario):
    reordered = replace(
        scenario,
        events=tuple(reversed(scenario.events)),
    )

    assert reordered.events == scenario.events


def test_invalid_event_object_rejected(scenario):
    """Reject objects that are not normalized Sysmon events."""
    with pytest.raises(
        ValueError,
        match="Invalid scenario event",
    ):
        replace(
            scenario,
            events=(
                *scenario.events,
                "invalid-event",
            ),
        )


@pytest.mark.parametrize(
    ("actual", "predicted", "expected"),
    [
        (True, True, "TP"),
        (True, False, "FN"),
        (False, True, "FP"),
        (False, False, "TN"),
    ],
)
def test_outcome_classification(
    actual,
    predicted,
    expected,
):
    outcome = DetectionOutcome(
        run_id="TEST-001",
        scenario_id="TEST-SCENARIO",
        method="single_event",
        actual_positive=actual,
        predicted_positive=predicted,
        alerts_generated=int(predicted),
        attributed_alerts=int(predicted),
        background_alerts=0,
        first_detection_at=None,
        detection_delay_seconds=None,
    )

    assert outcome.classification == expected


def test_paired_outcome_rejects_different_runs(
    baseline_outcome,
):
    correlation = replace(
        baseline_outcome,
        run_id="RUN-002",
        method="multi_event",
    )

    with pytest.raises(
        ValueError,
        match="same run ID",
    ):
        PairedOutcome(
            baseline=baseline_outcome,
            correlation=correlation,
        )


def test_paired_outcome_rejects_different_scenarios(
    baseline_outcome,
):
    """Require identical scenario identifiers."""
    correlation = replace(
        baseline_outcome,
        scenario_id="OTHER-SCENARIO",
        method="multi_event",
    )

    with pytest.raises(
        ValueError,
        match="same scenario ID",
    ):
        PairedOutcome(
            baseline=baseline_outcome,
            correlation=correlation,
        )


def test_paired_outcome_rejects_different_ground_truth(
    baseline_outcome,
):
    """Prevent comparisons using inconsistent ground truth."""
    correlation = replace(
        baseline_outcome,
        actual_positive=False,
        method="multi_event",
    )

    with pytest.raises(
        ValueError,
        match="same ground truth",
    ):
        PairedOutcome(
            baseline=baseline_outcome,
            correlation=correlation,
        )


def test_paired_outcome_rejects_invalid_methods(
    baseline_outcome,
):
    """Require the expected baseline and correlation methods."""
    correlation = replace(
        baseline_outcome,
        method="single_event",
    )

    with pytest.raises(
        ValueError,
        match="Invalid paired detection methods",
    ):
        PairedOutcome(
            baseline=baseline_outcome,
            correlation=correlation,
        )