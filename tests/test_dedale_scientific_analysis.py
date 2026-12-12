"""Verify scientific analyses on existing synthetic paired predictions."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.dedale_test_helpers import make_unit
from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    event_key,
)
from wetd.dedale_experiment_matrix import (
    loss_configuration,
    temporal_configuration,
)
from wetd.dedale_experiment_runner import execute_configuration
from wetd.dedale_scientific_analysis import (
    ScientificAnalysisError,
    StratificationDimension,
    analyze_primary_result,
    stratify_predictions,
    stratum_key,
    summarize_profiles,
    validate_primary_result,
    validate_profile,
    validate_result,
)

ROOT = Path(__file__).resolve().parents[1]

RULES = ROOT / "rules/dedale_research_rules.yaml"

CONFIG = ROOT / "configs/dedale_correlation.yaml"

STRICT = GroundTruthProfile.STRICT

EXTENDED = GroundTruthProfile.EXTENDED


def create_unit(
    record_id,
    computer,
    hour,
    cohort=Cohort.ATTACK_PERIOD,
    strict=True,
    extended=True,
    matching=True,
):
    """Construct synthetic telemetry in a selected host-hour stratum."""
    unit = make_unit(
        record_id=record_id,
        cohort=cohort,
        strict=strict,
        extended=extended,
        correlated=False,
        matching=matching,
    )

    original = unit.events[0]

    event = replace(
        original,
        computer=computer,
        timestamp=hour + timedelta(seconds=5),
    )

    strict_keys = frozenset()
    extended_keys = frozenset()

    if cohort == Cohort.ATTACK_PERIOD:
        if strict:
            strict_keys = frozenset({
                event_key(event),
            })

        if extended:
            extended_keys = frozenset({
                event_key(event),
            })

    return replace(
        unit,
        computer=computer,
        source_hour=hour,
        events=(event,),
        strict_label_keys=strict_keys,
        extended_label_keys=extended_keys,
    )


@pytest.fixture
def units():
    """Create six units across hosts, dates, hours and label profiles."""
    tuesday = datetime(
        2025, 1, 7, 8, tzinfo=UTC
    )

    saturday = datetime(
        2025, 1, 11, 15, tzinfo=UTC
    )

    sunday = datetime(
        2025, 1, 12, 11, tzinfo=UTC
    )

    return (
        create_unit(
            1001,
            "HOST-A",
            tuesday,
        ),
        create_unit(
            2001,
            "HOST-B",
            tuesday,
            strict=False,
            extended=True,
        ),
        create_unit(
            3001,
            "HOST-A",
            saturday,
            cohort=Cohort.NEGATIVE_CONTROL,
        ),
        create_unit(
            4001,
            "HOST-B",
            saturday,
            cohort=Cohort.NEGATIVE_CONTROL,
            matching=False,
        ),
        create_unit(
            5001,
            "HOST-A",
            sunday,
            strict=False,
            extended=False,
        ),
        create_unit(
            6001,
            "HOST-B",
            sunday,
            strict=False,
            extended=False,
            matching=False,
        ),
    )


def execute(units, configuration):
    """Generate predictions from synthetic telemetry only."""
    return execute_configuration(
        units=units,
        configuration=configuration,
        rules_path=RULES,
        config_path=CONFIG,
    )


@pytest.fixture
def primary_result(units):
    """Return the primary synthetic paired result."""
    return execute(
        units,
        temporal_configuration(30),
    )


def test_valid_result(primary_result):
    validate_result(primary_result)


def test_invalid_result_rejected():
    with pytest.raises(ScientificAnalysisError):
        validate_result(None)


def test_valid_primary_result(primary_result):
    validate_primary_result(primary_result)


def test_nonprimary_temporal_result_rejected(units):
    result = execute(
        units,
        temporal_configuration(60),
    )

    with pytest.raises(
        ScientificAnalysisError,
        match="requires primary experiment predictions",
    ):
        validate_primary_result(result)


def test_nonprimary_loss_result_rejected(units):
    result = execute(
        units,
        loss_configuration(50, 42),
    )

    with pytest.raises(ScientificAnalysisError):
        analyze_primary_result(result)


@pytest.mark.parametrize(
    "profile",
    [STRICT, EXTENDED],
)
def test_valid_profile(profile):
    validate_profile(profile)


@pytest.mark.parametrize(
    "profile",
    [None, "class_1", "unknown", 1],
)
def test_invalid_profile_rejected(profile):
    with pytest.raises(ScientificAnalysisError):
        validate_profile(profile)


def test_invalid_outcome_rejected():
    with pytest.raises(ScientificAnalysisError):
        stratum_key(
            None,
            StratificationDimension.COMPUTER,
        )


def test_invalid_dimension_rejected(primary_result):
    with pytest.raises(ScientificAnalysisError):
        stratum_key(
            primary_result.outcomes[0],
            "computer",
        )


def test_invalid_stratification_dimension(primary_result):
    with pytest.raises(ScientificAnalysisError):
        stratify_predictions(
            primary_result,
            "computer",
            STRICT,
        )


def test_host_key(primary_result):
    outcome = primary_result.outcomes[0]

    assert stratum_key(
        outcome,
        StratificationDimension.COMPUTER,
    ) == outcome.unit.computer.casefold()


def test_date_key(primary_result):
    assert stratum_key(
        primary_result.outcomes[0],
        StratificationDimension.UTC_DATE,
    ) == "2025-01-07"


def test_hour_key(primary_result):
    assert stratum_key(
        primary_result.outcomes[0],
        StratificationDimension.UTC_HOUR,
    ) == "08"


def test_weekday_key(primary_result):
    assert stratum_key(
        primary_result.outcomes[0],
        StratificationDimension.WEEKDAY_WEEKEND,
    ) == "weekday"


def test_weekend_key(primary_result):
    outcome = next(
        item
        for item in primary_result.outcomes
        if item.unit.source_hour.weekday() == 5
    )

    assert stratum_key(
        outcome,
        StratificationDimension.WEEKDAY_WEEKEND,
    ) == "weekend"


def test_profile_prediction_reuse(primary_result):
    original = primary_result.outcomes

    analysis = summarize_profiles(
        primary_result
    )

    assert primary_result.outcomes == original

    assert analysis["predictions_reused"] is True
    assert analysis["detectors_rerun"] is False

    assert set(analysis["profiles"]) == {
        "class_1",
        "class_1_and_2",
    }


def test_strict_binary_population(primary_result):
    analysis = summarize_profiles(
        primary_result
    )

    strict = analysis["profiles"]["class_1"]

    assert strict["binary_evaluation_units"] == 3


def test_extended_binary_population(primary_result):
    analysis = summarize_profiles(
        primary_result
    )

    extended = analysis["profiles"]["class_1_and_2"]

    assert extended["binary_evaluation_units"] == 4


def test_host_stratification(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.COMPUTER,
        STRICT,
    )

    assert analysis["stratum_count"] == 2

    assert set(analysis["strata"]) == {
        "host-a",
        "host-b",
    }

    assert all(
        item["unit_count"] == 3
        for item in analysis["strata"].values()
    )


def test_date_stratification(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.UTC_DATE,
        STRICT,
    )

    assert set(analysis["strata"]) == {
        "2025-01-07",
        "2025-01-11",
        "2025-01-12",
    }


def test_hour_stratification(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.UTC_HOUR,
        STRICT,
    )

    assert set(analysis["strata"]) == {
        "08",
        "11",
        "15",
    }


def test_weekday_weekend_stratification(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.WEEKDAY_WEEKEND,
        STRICT,
    )

    assert analysis["strata"]["weekday"]["unit_count"] == 2

    assert analysis["strata"]["weekend"]["unit_count"] == 4


@pytest.mark.parametrize(
    "dimension",
    list(StratificationDimension),
)
@pytest.mark.parametrize(
    "profile",
    [STRICT, EXTENDED],
)
def test_stratification_accounting(
    primary_result,
    dimension,
    profile,
):
    analysis = stratify_predictions(
        primary_result,
        dimension,
        profile,
    )

    assert analysis["accounted_units"] == 6

    assert analysis["accounted_original_events"] == 6

    assert sum(
        item["retained_events"]
        for item in analysis["strata"].values()
    ) == 6


def test_cohort_accounting(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.COMPUTER,
        STRICT,
    )

    for item in analysis["strata"].values():
        assert sum(
            item["cohort_counts"].values()
        ) == item["unit_count"]

    assert sum(
        item["cohort_counts"]["attack_period"]
        for item in analysis["strata"].values()
    ) == 4

    assert sum(
        item["cohort_counts"]["negative_control"]
        for item in analysis["strata"].values()
    ) == 2


def test_unknown_only_stratum_preserved(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.UTC_DATE,
        STRICT,
    )

    unknown = analysis["strata"]["2025-01-12"]

    assert unknown["unit_count"] == 2

    assert (
        unknown["summary"]["binary_evaluation_units"]
        == 0
    )


def test_no_synthetic_empty_strata(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.UTC_HOUR,
        STRICT,
    )

    assert analysis["stratum_count"] == 3

    assert (
        analysis["empty_observation_strata_generated"]
        is False
    )


def test_strata_sorted_deterministically(primary_result):
    analysis = stratify_predictions(
        primary_result,
        StratificationDimension.UTC_DATE,
        STRICT,
    )

    keys = list(analysis["strata"])

    assert keys == sorted(keys)


def test_complete_primary_analysis(primary_result):
    analysis = analyze_primary_result(
        primary_result
    )

    assert analysis["evaluation_units"] == 6
    assert analysis["original_events"] == 6
    assert analysis["retained_events"] == 6

    assert set(
        analysis["stratified_analysis"]
    ) == {
        "class_1",
        "class_1_and_2",
    }

    for profile in (STRICT, EXTENDED):
        dimensions = analysis[
            "stratified_analysis"
        ][profile.value]

        assert set(dimensions) == {
            dimension.value
            for dimension in StratificationDimension
        }


def test_analysis_does_not_rerun_detectors(
    monkeypatch,
    primary_result,
):
    from wetd.correlation import CorrelationEngine
    from wetd.detector import BaselineDetector

    def unexpected_execution(*args, **kwargs):
        raise AssertionError(
            "Scientific analysis reran a detector"
        )

    monkeypatch.setattr(
        BaselineDetector,
        "detect",
        unexpected_execution,
    )

    monkeypatch.setattr(
        CorrelationEngine,
        "detect",
        unexpected_execution,
    )

    analysis = analyze_primary_result(
        primary_result
    )

    assert (
        analysis["analysis_policy"]["detectors_rerun"]
        is False
    )


def test_analysis_policy(primary_result):
    policy = analyze_primary_result(
        primary_result
    )["analysis_policy"]

    assert policy["predictions_reused"] is True

    assert policy["precision_is_cohort_conditional"] is True

    assert policy["statistical_independence_assumed"] is False

    assert (
        policy["formal_significance_testing_performed"]
        is False
    )

    assert (
        policy["population_confidence_intervals_computed"]
        is False
    )

    assert (
        policy["empty_host_hours_counted_as_true_negatives"]
        is False
    )
    