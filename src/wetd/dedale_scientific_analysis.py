"""Analyze existing paired DEDALE predictions without rerunning detectors."""

from collections import defaultdict
from enum import StrEnum

from wetd.dedale_evaluation_models import GroundTruthProfile
from wetd.dedale_evaluator import (
    PairedUnitPrediction,
    summarize_predictions,
)
from wetd.dedale_experiment_matrix import ExperimentKind
from wetd.dedale_experiment_runner import ConfigurationResult


class ScientificAnalysisError(ValueError):
    """Indicate an invalid scientific analysis request."""


class StratificationDimension(StrEnum):
    """Represent predefined experimental stratification dimensions."""

    COMPUTER = "computer"
    UTC_DATE = "utc_date"
    UTC_HOUR = "utc_hour"
    WEEKDAY_WEEKEND = "weekday_weekend"


PROFILES = (
    GroundTruthProfile.STRICT,
    GroundTruthProfile.EXTENDED,
)


def validate_result(result: ConfigurationResult) -> None:
    """Require a validated configuration result."""
    if not isinstance(result, ConfigurationResult):
        raise ScientificAnalysisError(
            "Invalid configuration result"
        )


def validate_primary_result(result: ConfigurationResult) -> None:
    """Require the primary full-telemetry experiment."""
    validate_result(result)

    if (
        result.configuration.experiment
        != ExperimentKind.PRIMARY
    ):
        raise ScientificAnalysisError(
            "Analysis requires primary experiment predictions"
        )

    if result.configuration.loss_percentage != 0:
        raise ScientificAnalysisError(
            "Analysis requires complete telemetry"
        )


def validate_profile(profile: GroundTruthProfile) -> None:
    """Require one of the predefined annotation profiles."""
    if not isinstance(profile, GroundTruthProfile):
        raise ScientificAnalysisError(
            "Invalid ground truth profile"
        )


def stratum_key(
    outcome: PairedUnitPrediction,
    dimension: StratificationDimension,
) -> str:
    """Return a deterministic stratum identifier."""
    if not isinstance(outcome, PairedUnitPrediction):
        raise ScientificAnalysisError(
            "Invalid paired outcome"
        )

    if not isinstance(dimension, StratificationDimension):
        raise ScientificAnalysisError(
            "Invalid stratification dimension"
        )

    unit = outcome.unit

    if dimension == StratificationDimension.COMPUTER:
        return unit.computer.casefold()

    if dimension == StratificationDimension.UTC_DATE:
        return unit.source_hour.date().isoformat()

    if dimension == StratificationDimension.UTC_HOUR:
        return f"{unit.source_hour.hour:02d}"

    return (
        "weekday"
        if unit.source_hour.weekday() < 5
        else "weekend"
    )


def summarize_profiles(
    result: ConfigurationResult,
) -> dict:
    """Score identical predictions under both annotation profiles."""
    validate_result(result)

    summaries = {
        profile.value: result.summarize(profile)
        for profile in PROFILES
    }

    return {
        "configuration": result.configuration.to_dict(),
        "predictions_reused": True,
        "detectors_rerun": False,
        "profiles": summaries,
    }


def stratify_predictions(
    result: ConfigurationResult,
    dimension: StratificationDimension,
    profile: GroundTruthProfile,
) -> dict:
    """Summarize existing predictions within observed strata."""
    validate_primary_result(result)

    validate_profile(profile)

    if not isinstance(dimension, StratificationDimension):
        raise ScientificAnalysisError(
            "Invalid stratification dimension"
        )

    grouped = defaultdict(list)

    for outcome in result.outcomes:
        key = stratum_key(
            outcome,
            dimension,
        )

        grouped[key].append(outcome)

    strata = {}

    for key in sorted(grouped):
        outcomes = tuple(grouped[key])

        summary = summarize_predictions(
            outcomes,
            profile,
        )

        strata[key] = {
            "unit_count": len(outcomes),
            "original_events": sum(
                outcome.unit.event_count
                for outcome in outcomes
            ),
            "retained_events": sum(
                outcome.retained_event_count
                for outcome in outcomes
            ),
            "cohort_counts": {
                cohort: sum(
                    outcome.unit.cohort.value == cohort
                    for outcome in outcomes
                )
                for cohort in (
                    "attack_period",
                    "negative_control",
                )
            },
            "summary": summary,
        }

    accounted_units = sum(
        item["unit_count"]
        for item in strata.values()
    )

    accounted_events = sum(
        item["original_events"]
        for item in strata.values()
    )

    if accounted_units != result.unit_count:
        raise ScientificAnalysisError(
            "Stratification unit accounting mismatch"
        )

    if accounted_events != result.original_events:
        raise ScientificAnalysisError(
            "Stratification event accounting mismatch"
        )

    return {
        "dimension": dimension.value,
        "ground_truth_profile": profile.value,
        "stratum_count": len(strata),
        "accounted_units": accounted_units,
        "accounted_original_events": accounted_events,
        "predictions_reused": True,
        "detectors_rerun": False,
        "empty_observation_strata_generated": False,
        "statistical_independence_assumed": False,
        "strata": strata,
    }


def analyze_primary_result(
    result: ConfigurationResult,
) -> dict:
    """Produce predefined label-sensitivity and stratified analyses."""
    validate_primary_result(result)

    profile_analysis = summarize_profiles(result)

    stratified = {
        profile.value: {
            dimension.value: stratify_predictions(
                result,
                dimension,
                profile,
            )
            for dimension in StratificationDimension
        }
        for profile in PROFILES
    }

    return {
        "schema_version": 1,
        "analysis_type": "dedale_primary_scientific_analysis",
        "source_configuration": (
            result.configuration.to_dict()
        ),
        "evaluation_units": result.unit_count,
        "original_events": result.original_events,
        "retained_events": result.retained_events,
        "ground_truth_sensitivity": profile_analysis,
        "stratified_analysis": stratified,
        "analysis_policy": {
            "predictions_reused": True,
            "detectors_rerun": False,
            "unknown_units_in_binary_metrics": False,
            "unknown_units_in_alert_volume_analysis": True,
            "individual_benign_status_verified": False,
            "precision_is_cohort_conditional": True,
            "formal_significance_testing_performed": False,
            "population_confidence_intervals_computed": False,
            "statistical_independence_assumed": False,
            "weekday_weekend_uses_utc": True,
            "empty_host_hours_counted_as_true_negatives": False,
        },
    }