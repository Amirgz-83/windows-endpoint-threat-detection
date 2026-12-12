"""Execute authorized DEDALE research configurations."""

from pathlib import Path
from time import perf_counter

from wetd.dedale_evaluation_models import Cohort
from wetd.dedale_evidence_export import (
    export_configuration,
    verify_evidence,
)
from wetd.dedale_experiment_freeze import (
    PREPARED_DIRECTORY,
    PREREQUISITE_FILES,
    PROTOCOL_ID,
    require_checks,
)
from wetd.dedale_experiment_matrix import (
    get_configuration,
)
from wetd.dedale_experiment_runner import (
    execute_configuration,
    validate_execution_population,
)
from wetd.dedale_freeze_enforcement import (
    verify_research_freeze,
)
from wetd.dedale_prepared_dataset import (
    load_manifest,
    load_prepared_cohort,
    summarize_units,
)
from wetd.experiment_freeze import (
    sha256_file,
    write_json_exclusive,
)


class ResearchExecutionError(ValueError):
    """Indicate an invalid authorized research execution."""


OUTPUT_DIRECTORY = (
    "results/private/dedale_experiments"
)

PRIMARY_CONFIGURATION_ID = "EXP-01-W030-L000"

EXPECTED_UNITS = 11755

EXPECTED_EVENTS = 359599

EXPECTED_STRICT_LABELS = {
    "positive": 94,
    "assumed_negative": 5689,
    "unknown": 5972,
}

EXPECTED_EXTENDED_LABELS = {
    "positive": 131,
    "assumed_negative": 5689,
    "unknown": 5935,
}


def load_research_population(root: Path) -> tuple:
    """Load the two qualified evaluation cohorts."""
    prepared = root / PREPARED_DIRECTORY

    manifest = load_manifest(
        prepared / "manifest.json",
        PREREQUISITE_FILES["prepared_manifest"][1],
    )

    attack = load_prepared_cohort(
        prepared,
        Cohort.ATTACK_PERIOD,
        manifest,
    )

    negative = load_prepared_cohort(
        prepared,
        Cohort.NEGATIVE_CONTROL,
        manifest,
    )

    population = validate_execution_population(
        attack + negative
    )

    summary = summarize_units(population)

    require_checks({
        "attack_unit_count": len(attack) == 6066,
        "negative_unit_count": len(negative) == 5689,
        "total_unit_count": (
            len(population) == EXPECTED_UNITS
        ),
        "total_event_count": (
            summary["unique_events"] == EXPECTED_EVENTS
        ),
        "strict_label_accounting": (
            summary["strict_unit_labels"]
            == EXPECTED_STRICT_LABELS
        ),
        "extended_label_accounting": (
            summary["extended_unit_labels"]
            == EXPECTED_EXTENDED_LABELS
        ),
        "pilot_excluded": all(
            unit.cohort != Cohort.PILOT
            for unit in population
        ),
    })

    return population


def verify_primary_completion(
    root: Path,
    expected_freeze_sha256: str,
) -> dict:
    """Require verified primary evidence before sensitivity experiments."""
    directory = (
        root
        / OUTPUT_DIRECTORY
        / PRIMARY_CONFIGURATION_ID
    )

    receipt_path = (
        root
        / OUTPUT_DIRECTORY
        / f"{PRIMARY_CONFIGURATION_ID}.receipt.json"
    )

    from wetd.experiment_freeze import read_json_object

    receipt = read_json_object(receipt_path)

    manifest = verify_evidence(directory)

    summary = read_json_object(
        directory / "summary.json"
    )

    require_checks({
        "primary_receipt_completed": (
            receipt.get("status") == "completed"
        ),
        "primary_receipt_configuration": (
            receipt.get("configuration_id")
            == PRIMARY_CONFIGURATION_ID
        ),
        "primary_receipt_freeze_matches": (
            receipt.get("freeze_sha256")
            == expected_freeze_sha256
        ),
        "primary_evidence_manifest_matches": (
            receipt.get("evidence_manifest_sha256")
            == sha256_file(
                directory / "evidence_manifest.json"
            )
        ),
        "primary_provenance_matches": (
            summary["provenance"]["freeze_sha256"]
            == expected_freeze_sha256
        ),
        "primary_unit_count": (
            manifest["evaluation_units"]
            == EXPECTED_UNITS
        ),
        "primary_event_count": (
            summary["original_events"] == EXPECTED_EVENTS
        ),
        "primary_full_telemetry": (
            summary["retained_events"] == EXPECTED_EVENTS
        ),
    })

    return receipt


def run_authorized_configuration(
    root: Path,
    configuration_id: str,
    expected_freeze_sha256: str,
) -> dict:
    """Execute one configuration under an unchanged research freeze."""
    root = root.resolve()

    configuration = get_configuration(
        configuration_id
    )

    freeze = verify_research_freeze(
        root,
        expected_freeze_sha256,
    )

    output_root = root / OUTPUT_DIRECTORY

    directory = (
        output_root / configuration.configuration_id
    )

    receipt_path = (
        output_root
        / f"{configuration.configuration_id}.receipt.json"
    )

    if directory.exists() or receipt_path.exists():
        raise ResearchExecutionError(
            "Existing research evidence must not be overwritten"
        )

    if configuration_id != PRIMARY_CONFIGURATION_ID:
        verify_primary_completion(
            root,
            expected_freeze_sha256,
        )

    population = load_research_population(root)

    started = perf_counter()

    result = execute_configuration(
        units=population,
        configuration=configuration,
        rules_path=(
            root / "rules/dedale_research_rules.yaml"
        ),
        config_path=(
            root / "configs/dedale_correlation.yaml"
        ),
    )

    processing_seconds = perf_counter() - started

    expected_removed = (
        EXPECTED_EVENTS
        * configuration.loss_percentage
        // 100
    )

    require_checks({
        "result_unit_count": (
            result.unit_count == EXPECTED_UNITS
        ),
        "result_event_count": (
            result.original_events == EXPECTED_EVENTS
        ),
        "result_removed_event_count": (
            result.removed_events == expected_removed
        ),
        "result_retained_event_count": (
            result.retained_events
            == EXPECTED_EVENTS - expected_removed
        ),
    })

    freeze_after_detection = verify_research_freeze(
        root,
        expected_freeze_sha256,
    )

    if freeze_after_detection != freeze:
        raise ResearchExecutionError(
            "Research freeze changed during detection"
        )

    provenance = {
        "purpose": "held_out_research",
        "protocol_id": PROTOCOL_ID,
        "freeze_id": freeze["freeze_id"],
        "freeze_sha256": expected_freeze_sha256,
        "git_commit": freeze["inputs"]["git_commit"],
        "git_dirty": False,
        "environment": freeze["inputs"]["environment"],
        "configuration_frozen": True,
        "approved_for_final_evaluation": True,
        "processing_seconds": processing_seconds,
        "processing_time_is_benchmark": False,
    }

    exported = export_configuration(
        result,
        output_root,
        provenance,
    )

    manifest = verify_evidence(exported)

    manifest_path = (
        exported / "evidence_manifest.json"
    )

    manifest_sha256 = sha256_file(manifest_path)

    freeze_after_export = verify_research_freeze(
        root,
        expected_freeze_sha256,
    )

    if freeze_after_export != freeze:
        raise ResearchExecutionError(
            "Research freeze changed during evidence export"
        )

    if sha256_file(manifest_path) != manifest_sha256:
        raise ResearchExecutionError(
            "Evidence manifest changed before receipt"
        )

    receipt = {
        "schema_version": 1,
        "project": "WETD",
        "record_type": "dedale_execution_receipt",
        "status": "completed",
        "configuration_id": configuration_id,
        "protocol_id": PROTOCOL_ID,
        "freeze_sha256": expected_freeze_sha256,
        "git_commit": freeze["inputs"]["git_commit"],
        "evaluation_units": result.unit_count,
        "original_events": result.original_events,
        "retained_events": result.retained_events,
        "removed_events": result.removed_events,
        "outcome_rows": manifest["outcome_rows"],
        "evidence_directory": str(
            exported.relative_to(root)
        ),
        "evidence_manifest_sha256": manifest_sha256,
        "configuration_frozen": True,
        "final_experimental_result": True,
    }

    write_json_exclusive(
        receipt_path,
        receipt,
    )

    return receipt