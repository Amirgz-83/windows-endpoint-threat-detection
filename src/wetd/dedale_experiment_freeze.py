"""Verify DEDALE research prerequisites before configuration freeze."""

import json
from pathlib import Path

from wetd.dedale_experiment_matrix import (
    build_experiment_matrix,
    summarize_matrix,
)
from wetd.experiment_freeze import sha256_file


class DedaleFreezeError(ValueError):
    """Indicate a DEDALE research integrity failure."""


PROTOCOL_ID = "WETD-EXP-002"

EXPECTED_PROTOCOL_REVISION = 2

EXPECTED_DATASET_ID = "WETD-DEDALE-OPHU-V1"

EXPECTED_PYTHON_VERSION = "3.12.2"

PRIVATE_DIRECTORY = "results/private/dataset_research"

PREPARED_DIRECTORY = "data/raw/public_datasets/dedale/prepared"

PREREQUISITE_FILES = {
    "draft_protocol": (
        "experiments/dedale_evaluation_protocol.json",
        "f9b84df2ef9600c5bfe7c8387ff144dafc170dbc173b086034de3197ceea4ba1",
    ),
    "final_protocol": (
        "experiments/dedale_evaluation_protocol_final.json",
        "79ec66cc8a7b0950506a1851676a03eaf9796dbe7900660f75c085dbcaedaea8",
    ),
    "experiment_matrix": (
        "experiments/dedale_experiment_matrix.json",
        "a5a9c4fcf82747e8d56ef1587684e21ce0a0fb1978b016076842e89fb9c431a0",
    ),
    "research_rules": (
        "rules/dedale_research_rules.yaml",
        "4443ee9776a0500fc923e1db573bb903bee7d095b27cd56c54678f898aeae170",
    ),
    "correlation_config": (
        "configs/dedale_correlation.yaml",
        "ce29f405282020458076a635463eaf6f9b39a062104b602ba498d61361c7f158",
    ),
    "ruleset_rationale": (
        "experiments/dedale_ruleset_rationale.json",
        "b44b6736286af149e3de2fd53ad1fae3307ce8450e0e74544d3d884e8ea13dd5",
    ),
    "calibration_decision": (
        "experiments/dedale_calibration_decision.json",
        "3e1e59a71ad5fe9cba6e06ec6fbe75ccae9d2f056fcb0536caf5b891864651fa",
    ),
    "dependency_lock": (
        "requirements-lock.txt",
        "8480b3756d3e272018139263187753d647b0977819a40bf0582e6e88b2920e69",
    ),
    "prepared_manifest": (
        f"{PREPARED_DIRECTORY}/manifest.json",
        "52c1b96cb448f787cfc0889342d6241914959d7cd1c5e61c95970c7966650f2c",
    ),
    "preparation_report": (
        f"{PRIVATE_DIRECTORY}/dedale_prepared_dataset_validation.json",
        "925fb4183e006e59e02fe46cb5cf6ac1cc17f49a3fb66ef51f93f8f5e6c6eeb1",
    ),
    "roundtrip_report": (
        f"{PRIVATE_DIRECTORY}/dedale_prepared_dataset_roundtrip.json",
        "ff1b9a8e853ce9376a4d4521ab3b452f45ca0f7fa0cbc95a1941e9f3ec77a9ac",
    ),
    "initial_pilot": (
        f"{PRIVATE_DIRECTORY}/dedale_pilot_initial.json",
        "cd1b7ad9fd752b0ed87ef15fe65eb073671f11830e25b0e2944f09fd9edac248",
    ),
    "reproduced_pilot": (
        f"{PRIVATE_DIRECTORY}/dedale_pilot_reproduction.json",
        "fe9d356ba454992ea2b64649c944be76179c4a6b797767ea7da5c34898471ef2",
    ),
    "pilot_reproduction_validation": (
        f"{PRIVATE_DIRECTORY}/dedale_pilot_reproduction_validation.json",
        "1a80767917b9c3954874a3f7ba6d1f087a2f80127f770d66719e6ae9fc120502",
    ),
    "benchmark_worker_verification": (
        f"{PRIVATE_DIRECTORY}/dedale_benchmark_worker_verification.json",
        "cd391d6a40445f94afe7cb5091b3a75e38e911cab97d30739e2cccf716071137",
    ),
    "pilot_runner": (
        "experiments/run_dedale_pilot.py",
        "c638e7de7fa274a5f67184d25d9c2bf109e9020c9458b07e80190f60384e4e75",
    ),
}


def verified_file(
    root: Path,
    relative_path: str,
    expected_sha256: str,
) -> Path:
    """Resolve and verify a fingerprinted research prerequisite."""
    root = root.resolve()

    candidate = root / relative_path

    if candidate.is_symlink():
        raise DedaleFreezeError(
            f"Symbolic link is not permitted: {relative_path}"
        )

    path = candidate.resolve()

    if not path.is_relative_to(root):
        raise DedaleFreezeError(
            f"Path escapes project root: {relative_path}"
        )

    if not path.is_file():
        raise DedaleFreezeError(
            f"Missing prerequisite file: {relative_path}"
        )

    if sha256_file(path) != expected_sha256:
        raise DedaleFreezeError(
            f"Prerequisite fingerprint mismatch: {relative_path}"
        )

    return path


def verify_prerequisite_files(
    root: Path,
) -> dict[str, str]:
    """Verify all registered historical evidence and configuration files."""
    fingerprints = {}

    for name, (relative_path, expected) in PREREQUISITE_FILES.items():
        verified_file(
            root,
            relative_path,
            expected,
        )

        fingerprints[name] = expected

    return fingerprints


def read_verified_document(
    root: Path,
    name: str,
) -> dict:
    """Read one registered JSON evidence document."""
    if name not in PREREQUISITE_FILES:
        raise DedaleFreezeError(
            f"Unknown prerequisite: {name}"
        )

    relative_path, expected = PREREQUISITE_FILES[name]

    path = verified_file(
        root,
        relative_path,
        expected,
    )

    try:
        document = json.loads(
            path.read_text(
                encoding="utf-8-sig"
            )
        )

    except (OSError, ValueError) as error:
        raise DedaleFreezeError(
            f"Invalid prerequisite document: {name}"
        ) from error

    if not isinstance(document, dict):
        raise DedaleFreezeError(
            f"Expected JSON object: {name}"
        )

    if sha256_file(path) != expected:
        raise DedaleFreezeError(
            f"Prerequisite changed while reading: {name}"
        )

    return document


def require_checks(
    checks: dict[str, bool],
) -> None:
    """Reject failed or malformed integrity checks."""
    if not checks:
        raise DedaleFreezeError(
            "No integrity checks provided"
        )

    failed = [
        name
        for name, passed in checks.items()
        if passed is not True
    ]

    if failed:
        raise DedaleFreezeError(
            "Failed integrity checks: "
            + ", ".join(failed)
        )


def verify_protocol_matrix(
    protocol: dict,
    matrix_document: dict,
) -> dict[str, bool]:
    """Verify consistency between the frozen design candidates."""
    matrix = build_experiment_matrix()

    summary = summarize_matrix(matrix)

    experiments = protocol["experiments"]

    return {
        "correct_protocol_id": (
            protocol["protocol_id"] == PROTOCOL_ID
        ),
        "correct_protocol_revision": (
            protocol["protocol_revision"]
            == EXPECTED_PROTOCOL_REVISION
        ),
        "correct_protocol_status": (
            protocol["protocol_status"]
            == "final_design_pending_freeze"
        ),
        "matrix_summary_matches_implementation": all(
            matrix_document.get(key) == value
            for key, value in summary.items()
        ),
        "matrix_configurations_match_implementation": (
            matrix_document["configurations"]
            == [
                item.to_dict()
                for item in matrix
            ]
        ),
        "matrix_references_final_protocol": (
            matrix_document["protocol_sha256"]
            == PREREQUISITE_FILES["final_protocol"][1]
        ),
        "primary_window_matches": (
            experiments["EXP-01"]["correlation_window_seconds"]
            == summary["primary_window_seconds"]
        ),
        "temporal_windows_match": (
            experiments["EXP-02"]["window_seconds"]
            == summary["temporal_windows"]
        ),
        "loss_percentages_match": (
            experiments["EXP-03"]["loss_percentages"]
            == summary["loss_percentages"]
        ),
        "random_seeds_match": (
            experiments["EXP-03"]["random_seeds"]
            == summary["random_seeds"]
        ),
        "benchmark_worker_count_matches": (
            experiments["EXP-06"]["worker_processes"]
            == summary["benchmark_worker_processes"]
        ),
        "configuration_count_matches": (
            protocol["execution_plan"][
                "distinct_detection_configurations"
            ] == len(matrix)
        ),
    }


def verify_dataset_design(
    protocol: dict,
    manifest: dict,
    roundtrip: dict,
) -> dict[str, bool]:
    """Verify qualified dataset metadata without opening telemetry files."""
    dataset = protocol["dataset"]

    cohorts = manifest["cohorts"]

    attack = cohorts["attack_period"]

    negative = cohorts["negative_control"]

    pilot = cohorts["pilot"]

    return {
        "correct_dataset_id": (
            manifest["dataset_id"] == EXPECTED_DATASET_ID
        ),
        "manifest_references_historical_protocol": (
            manifest["protocol_sha256"]
            == PREREQUISITE_FILES["draft_protocol"][1]
        ),
        "final_protocol_references_prepared_manifest": (
            dataset["prepared_manifest_sha256"]
            == PREREQUISITE_FILES["prepared_manifest"][1]
        ),
        "roundtrip_references_prepared_manifest": (
            roundtrip["manifest_sha256"]
            == PREREQUISITE_FILES["prepared_manifest"][1]
        ),
        "roundtrip_verification_passed": (
            roundtrip["prepared_dataset_roundtrip_verified"]
            is True
        ),
        "expected_cohort_names": (
            set(cohorts)
            == {
                "pilot",
                "attack_period",
                "negative_control",
            }
        ),
        "expected_pilot_units": (
            pilot["observed_process_hours"] == 286
        ),
        "expected_attack_units": (
            attack["observed_process_hours"] == 6066
        ),
        "expected_negative_units": (
            negative["observed_process_hours"] == 5689
        ),
        "expected_held_out_units": (
            attack["observed_process_hours"]
            + negative["observed_process_hours"]
            == 11755
            == dataset["held_out_observed_process_hours"]
        ),
        "expected_held_out_events": (
            attack["unique_events"]
            + negative["unique_events"]
            == 359599
            == dataset["held_out_unique_events"]
        ),
        "expected_strict_positive_units": (
            attack["strict_unit_labels"]["positive"]
            == 94
        ),
        "expected_extended_positive_units": (
            attack["extended_unit_labels"]["positive"]
            == 131
        ),
        "expected_assumed_negative_units": (
            negative["strict_unit_labels"]
            == {"assumed_negative": 5689}
            and negative["extended_unit_labels"]
            == {"assumed_negative": 5689}
        ),
        "expected_strict_binary_population": (
            roundtrip["strict_binary_evaluation_units"]
            == 5783
        ),
        "expected_extended_binary_population": (
            roundtrip["extended_binary_evaluation_units"]
            == 5820
        ),
    }


def verify_calibration(
    initial: dict,
    reproduced: dict,
    reproduction: dict,
    decision: dict,
) -> dict[str, bool]:
    """Verify the preserved calibration decision and pilot repeatability."""
    return {
        "initial_pilot_passed": (
            initial["all_checks_passed"] is True
        ),
        "reproduced_pilot_passed": (
            reproduced["all_checks_passed"] is True
        ),
        "pilot_repeatability_passed": (
            reproduction["pilot_results_reproduced"] is True
            and reproduction["passed_checks"] == 17
            and reproduction["total_checks"] == 17
        ),
        "clean_reproduced_pilot": (
            reproduced["git_dirty"] is False
        ),
        "identical_pilot_results": (
            initial["overall"] == reproduced["overall"]
        ),
        "identical_pilot_input_fingerprints": (
            initial["fingerprint"] == reproduced["fingerprint"]
        ),
        "retained_predefined_ruleset": (
            decision["decision"]
            == "retain_initial_ruleset_without_modification"
        ),
        "pilot_rules_match_current_rules": (
            reproduced["fingerprint"]["rules_sha256"]
            == PREREQUISITE_FILES["research_rules"][1]
        ),
        "pilot_correlation_matches_current_configuration": (
            reproduced["fingerprint"]["correlation_sha256"]
            == PREREQUISITE_FILES["correlation_config"][1]
        ),
        "pilot_dependency_lock_matches": (
            reproduced["fingerprint"]["dependency_lock_sha256"]
            == PREREQUISITE_FILES["dependency_lock"][1]
        ),
        "pilot_held_out_detection_not_executed": (
            initial["held_out_detection_executed"] is False
            and reproduced["held_out_detection_executed"] is False
        ),
    }


def verify_benchmark_prerequisite(
    document: dict,
) -> dict[str, bool]:
    """Verify the synthetic isolated-worker evidence."""
    boundary = document["hour_boundary_verification"]

    benchmark = document["benchmark"]

    return {
        "benchmark_verification_passed": (
            document["all_checks_passed"] is True
            and document["passed_checks"] == 14
            and document["total_checks"] == 14
        ),
        "benchmark_worker_count": (
            benchmark["measurements"] == 20
        ),
        "benchmark_repetition_count": (
            benchmark["paired_repetitions"] == 10
        ),
        "benchmark_cross_hour_isolation": (
            boundary["cross_hour_correlation_prevented"]
            is True
            and boundary["combined_stream_alerts"] == 1
            and boundary["isolated_process_hour_alerts"] == 0
        ),
        "benchmark_used_synthetic_telemetry_only": (
            document["real_dataset_loaded"] is False
            and document["held_out_detection_executed"] is False
            and document["final_experimental_result"] is False
        ),
    }


def verify_research_prerequisites(
    root: Path,
) -> dict:
    """Verify historical prerequisites without authorizing final execution."""
    before = verify_prerequisite_files(root)

    protocol = read_verified_document(
        root,
        "final_protocol",
    )

    matrix = read_verified_document(
        root,
        "experiment_matrix",
    )

    manifest = read_verified_document(
        root,
        "prepared_manifest",
    )

    roundtrip = read_verified_document(
        root,
        "roundtrip_report",
    )

    preparation = read_verified_document(
        root,
        "preparation_report",
    )

    initial = read_verified_document(
        root,
        "initial_pilot",
    )

    reproduced = read_verified_document(
        root,
        "reproduced_pilot",
    )

    reproduction = read_verified_document(
        root,
        "pilot_reproduction_validation",
    )

    decision = read_verified_document(
        root,
        "calibration_decision",
    )

    benchmark = read_verified_document(
        root,
        "benchmark_worker_verification",
    )

    checks = {
        **verify_protocol_matrix(
            protocol,
            matrix,
        ),
        **verify_dataset_design(
            protocol,
            manifest,
            roundtrip,
        ),
        **verify_calibration(
            initial,
            reproduced,
            reproduction,
            decision,
        ),
        **verify_benchmark_prerequisite(
            benchmark,
        ),
        "dataset_preparation_passed": (
            preparation["all_checks_passed"] is True
        ),
        "protocol_design_validation_passed": (
            protocol["design_validation"]["all_checks_passed"]
            is True
        ),
        "literature_review_not_yet_approved": (
            protocol["approval"]["literature_review_complete"]
            is False
        ),
        "historical_protocol_not_frozen": (
            protocol["approval"]["configuration_frozen"]
            is False
        ),
        "historical_protocol_not_authorized": (
            protocol["approval"]["final_evaluation_approved"]
            is False
        ),
        "prerequisite_fingerprints_preserved": (
            verify_prerequisite_files(root) == before
        ),
    }

    require_checks(checks)

    return {
        "schema_version": 1,
        "project": "WETD",
        "protocol_id": PROTOCOL_ID,
        "record_type": "dedale_prerequisite_verification",
        "verified_prerequisite_files": len(before),
        "fingerprints": before,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": True,
        "prepared_telemetry_content_verified_in_this_step": False,
        "held_out_telemetry_loaded": False,
        "held_out_detection_executed": False,
        "configuration_frozen": False,
        "approved_for_final_evaluation": False,
    }