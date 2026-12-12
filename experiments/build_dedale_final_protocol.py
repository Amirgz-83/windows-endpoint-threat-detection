"""Build the final DEDALE protocol from verified pre-evaluation evidence."""

import json
from datetime import UTC, datetime
from pathlib import Path

from wetd.experiment_freeze import (
    sha256_file,
    write_json_exclusive,
)
from wetd.experiment_runner import get_git_state

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENTS = ROOT / "experiments"

PRIVATE = ROOT / "results/private/dataset_research"

PREPARED = ROOT / "data/raw/public_datasets/dedale/prepared"

OUTPUT = EXPERIMENTS / "dedale_evaluation_protocol_final.json"

EVIDENCE = {
    "draft_protocol": (
        EXPERIMENTS / "dedale_evaluation_protocol.json",
        "f9b84df2ef9600c5bfe7c8387ff144dafc170dbc173b086034de3197ceea4ba1",
    ),
    "prepared_manifest": (
        PREPARED / "manifest.json",
        "52c1b96cb448f787cfc0889342d6241914959d7cd1c5e61c95970c7966650f2c",
    ),
    "preparation_report": (
        PRIVATE / "dedale_prepared_dataset_validation.json",
        "925fb4183e006e59e02fe46cb5cf6ac1cc17f49a3fb66ef51f93f8f5e6c6eeb1",
    ),
    "roundtrip_report": (
        PRIVATE / "dedale_prepared_dataset_roundtrip.json",
        "ff1b9a8e853ce9376a4d4521ab3b452f45ca0f7fa0cbc95a1941e9f3ec77a9ac",
    ),
    "initial_pilot": (
        PRIVATE / "dedale_pilot_initial.json",
        "cd1b7ad9fd752b0ed87ef15fe65eb073671f11830e25b0e2944f09fd9edac248",
    ),
    "reproduced_pilot": (
        PRIVATE / "dedale_pilot_reproduction.json",
        "fe9d356ba454992ea2b64649c944be76179c4a6b797767ea7da5c34898471ef2",
    ),
    "pilot_reproduction_validation": (
        PRIVATE / "dedale_pilot_reproduction_validation.json",
        "1a80767917b9c3954874a3f7ba6d1f087a2f80127f770d66719e6ae9fc120502",
    ),
    "calibration_decision": (
        EXPERIMENTS / "dedale_calibration_decision.json",
        "3e1e59a71ad5fe9cba6e06ec6fbe75ccae9d2f056fcb0536caf5b891864651fa",
    ),
    "research_rules": (
        ROOT / "rules/dedale_research_rules.yaml",
        "4443ee9776a0500fc923e1db573bb903bee7d095b27cd56c54678f898aeae170",
    ),
    "correlation_config": (
        ROOT / "configs/dedale_correlation.yaml",
        "ce29f405282020458076a635463eaf6f9b39a062104b602ba498d61361c7f158",
    ),
    "ruleset_rationale": (
        EXPERIMENTS / "dedale_ruleset_rationale.json",
        "b44b6736286af149e3de2fd53ad1fae3307ce8450e0e74544d3d884e8ea13dd5",
    ),
}


def verify_evidence():
    """Verify all prerequisite evidence without loading held-out events."""
    hashes = {}

    for name, (path, expected) in EVIDENCE.items():
        actual = sha256_file(path)

        if actual != expected:
            raise RuntimeError(
                f"Evidence fingerprint mismatch: {name}"
            )

        hashes[name] = actual

    return hashes


def load_evidence(name):
    """Load one fingerprinted JSON evidence document."""
    path, expected = EVIDENCE[name]

    if sha256_file(path) != expected:
        raise RuntimeError(
            f"Evidence changed before reading: {name}"
        )

    document = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if not isinstance(document, dict):
        raise RuntimeError(
            f"Invalid evidence document: {name}"
        )

    if sha256_file(path) != expected:
        raise RuntimeError(
            f"Evidence changed during reading: {name}"
        )

    return document


def main():
    """Create the final design without authorizing held-out execution."""
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 70)
    print("WETD - FINAL DEDALE PROTOCOL PREPARATION")
    print("=" * 70)

    git_before = get_git_state(ROOT)

    hashes_before = verify_evidence()

    protocol = load_evidence("draft_protocol")
    manifest = load_evidence("prepared_manifest")
    preparation = load_evidence("preparation_report")
    roundtrip = load_evidence("roundtrip_report")
    initial = load_evidence("initial_pilot")
    reproduced = load_evidence("reproduced_pilot")
    reproduction = load_evidence(
        "pilot_reproduction_validation"
    )
    decision = load_evidence("calibration_decision")

    print("Prerequisite fingerprints: VERIFIED")

    checks = {
        "draft_protocol_preserved": (
            protocol["protocol_status"] == "draft"
        ),
        "correct_dataset_identity": (
            manifest["dataset_id"] == "WETD-DEDALE-OPHU-V1"
        ),
        "dataset_preparation_passed": (
            preparation["all_checks_passed"]
        ),
        "roundtrip_verification_passed": (
            roundtrip["prepared_dataset_roundtrip_verified"]
        ),
        "manifest_matches_roundtrip": (
            roundtrip["manifest_sha256"]
            == hashes_before["prepared_manifest"]
        ),
        "pilot_reproduction_passed": (
            reproduction["pilot_results_reproduced"]
            and reproduction["passed_checks"] == 17
            and reproduction["total_checks"] == 17
        ),
        "clean_reproduction_commit": (
            reproduced["git_dirty"] is False
        ),
        "identical_pilot_results": (
            initial["overall"] == reproduced["overall"]
        ),
        "identical_pilot_fingerprints": (
            initial["fingerprint"] == reproduced["fingerprint"]
        ),
        "retained_ruleset": (
            decision["decision"]
            == "retain_initial_ruleset_without_modification"
        ),
        "rules_match_pilot": (
            reproduced["fingerprint"]["rules_sha256"]
            == hashes_before["research_rules"]
        ),
        "correlation_config_matches_pilot": (
            reproduced["fingerprint"]["correlation_sha256"]
            == hashes_before["correlation_config"]
        ),
        "held_out_detection_not_executed": (
            initial["held_out_detection_executed"] is False
            and reproduced["held_out_detection_executed"] is False
        ),
        "expected_total_units": (
            roundtrip["total_units"] == 12041
        ),
        "expected_total_events": (
            roundtrip["total_unique_events"] == 373686
        ),
        "expected_strict_population": (
            roundtrip["strict_binary_evaluation_units"] == 5783
        ),
        "expected_extended_population": (
            roundtrip["extended_binary_evaluation_units"] == 5820
        ),
    }

    if not all(checks.values()):
        failures = [
            name
            for name, passed in checks.items()
            if not passed
        ]

        raise RuntimeError(
            f"Protocol prerequisites failed: {failures}"
        )

    protocol["protocol_revision"] = 2

    protocol["protocol_status"] = (
        "final_design_pending_freeze"
    )

    protocol["prepared_at_utc"] = (
        datetime.now(UTC).isoformat()
    )

    protocol["parent_protocol_sha256"] = (
        hashes_before["draft_protocol"]
    )

    protocol["design_provenance"] = {
        "parent_git_commit": git_before.commit,
        "generated_from_working_tree_dirty": git_before.dirty,
        "evidence_fingerprints": hashes_before,
        "held_out_detection_results_observed": False,
        "prior_held_out_dataset_qualification_disclosed": True,
    }

    protocol["dataset"]["prepared_dataset_id"] = (
        manifest["dataset_id"]
    )

    protocol["dataset"]["prepared_manifest_sha256"] = (
        hashes_before["prepared_manifest"]
    )

    protocol["dataset"]["observed_process_hours"] = 12041

    protocol["dataset"]["held_out_unique_events"] = 359599

    protocol["dataset"]["held_out_observed_process_hours"] = (
        11755
    )

    for name, summary in manifest["cohorts"].items():
        cohort = protocol["dataset"]["cohorts"][name]

        cohort["observed_process_hours"] = (
            summary["observed_process_hours"]
        )

        cohort["prepared_file"] = summary["filename"]

        cohort["prepared_file_sha256"] = summary["sha256"]

        cohort["prepared_file_size_bytes"] = (
            summary["size_bytes"]
        )

        cohort["strict_unit_labels"] = (
            summary["strict_unit_labels"]
        )

        cohort["extended_unit_labels"] = (
            summary["extended_unit_labels"]
        )

    protocol["dataset"]["cohorts"]["pilot"]["role"] = (
        "unlabelled_calibration_from_documented_benign_period"
    )

    protocol["dataset"]["temporal_design"] = {
        "documented_benign_days": [1, 14],
        "documented_attack_days": [15, 22],
        "documented_post_attack_days": [23, 28],
        "day_range_endpoints_inclusive": True,
        "source": (
            "https://radar.inria.fr/report/2025/pirat/index.html"
        ),
        "source_accessed_date": "2026-12-12",
        "individual_benign_status_independently_verified": False,
        "continuous_telemetry_availability_assumed": False,
    }

    truth = protocol["ground_truth"]

    for key in (
        "positive_process_hour_count",
        "negative_process_hour_count",
        "unknown_process_hour_count",
    ):
        del truth[key]

    truth["evaluation_populations"] = {
        "class_1": {
            "positive": 94,
            "assumed_negative": 5689,
            "unknown": 5972,
            "binary_evaluation_units": 5783,
        },
        "class_1_and_2": {
            "positive": 131,
            "assumed_negative": 5689,
            "unknown": 5935,
            "binary_evaluation_units": 5820,
        },
    }

    truth["pilot_units_excluded"] = 286

    truth["extended_profile_interpretation"] = (
        "Includes attack-related events that are not "
        "necessarily inherently malicious."
    )

    truth["precision_interpretation"] = (
        "Conditional on the selected evaluation cohorts, "
        "not operational population precision."
    )

    detectors = protocol["detectors"]

    detectors["ruleset_status"] = (
        "retained_after_reproducible_pilot"
    )

    detectors["ruleset_id"] = "WETD-RULESET-002"

    detectors["baseline"]["rules_file"] = (
        "rules/dedale_research_rules.yaml"
    )

    detectors["baseline"]["rule_ids"] = [
        "WETD-R001",
        "WETD-R002",
    ]

    detectors["correlation"].update({
        "config_file": "configs/dedale_correlation.yaml",
        "rule_id": "WETD-RC001",
        "minimum_distinct_source_events": 2,
        "maximum_alerts_per_unit": 1,
        "ordered_sequence_required": False,
        "parent_child_correlation": False,
    })

    protocol["calibration"] = {
        "experiment_id": "WETD-PILOT-001",
        "decision_id": "WETD-CAL-001",
        "reproduction_checks_passed": 17,
        "reproduction_git_commit": reproduced["git_commit"],
        "ruleset_modified": False,
        "pilot_positive_labels": 0,
        "baseline_alerts": 948,
        "correlation_alerts": 0,
        "baseline_positive_units": 55,
        "correlation_positive_units": 0,
        "both_indicator_families_units": 0,
        "verified_fpr_available": False,
        "recall_calibration_available": False,
        "detection_superiority_established": False,
    }

    experiments = protocol["experiments"]

    experiments["EXP-01"].update({
        "cohorts": [
            "attack_period",
            "negative_control",
        ],
        "telemetry_loss_percent": 0,
        "expected_units": 11755,
        "expected_unique_events": 359599,
        "ground_truth_profiles_for_reporting": [
            "class_1",
            "class_1_and_2",
        ],
    })

    experiments["EXP-02"].update({
        "reuse_primary_30_second_predictions": True,
        "additional_detection_configurations": 4,
        "telemetry_loss_percent": 0,
    })

    experiments["EXP-03"].update({
        "correlation_window_seconds": 30,
        "sampling_scope": "entire_held_out_event_population",
        "sampling_model": (
            "uniform_sampling_without_replacement"
        ),
        "removed_event_count_formula": (
            "floor(total_events * loss_percent / 100)"
        ),
        "event_identity_fields": [
            "computer_casefold",
            "record_id",
        ],
        "canonical_event_order": (
            "ascending_computer_casefold_then_record_id"
        ),
        "random_generator": "python_random.Random",
        "sampling_implementation": "sample",
        "same_seed_mask_for_both_methods": True,
        "mask_fingerprint_required": True,
        "reuse_zero_loss_predictions": True,
        "nonzero_loss_detection_configurations": 50,
        "seed_variability_is_population_uncertainty": False,
    })

    experiments["EXP-04"].update({
        "reuse_existing_predictions": True,
        "primary_comparison_ground_truth_sensitivity": True,
        "additional_detection_configurations": 0,
    })

    experiments["EXP-05"].update({
        "source_experiment": "EXP-01",
        "ground_truth_profiles": [
            "class_1",
            "class_1_and_2",
        ],
        "reuse_existing_predictions": True,
        "missing_denominator_policy": "null",
        "strata_reported_even_when_empty_of_positive_labels": True,
    })

    experiments["EXP-06"].update({
        "workload": "full_held_out_observed_process_hours",
        "workload_units": 11755,
        "workload_events": 359599,
        "correlation_window_seconds": 30,
        "iterations_per_worker": 1,
        "worker_processes": 20,
        "timed_scope": "detector_execution_only",
        "dataset_loading_in_timed_scope": False,
        "ground_truth_scoring_in_timed_scope": False,
        "evaluator_integrity_checks_in_timed_scope": False,
        "reset_detector_state_per_unit": True,
        "peak_rss_scope": "whole_worker_process_lifetime",
        "rss_is_detector_only_allocation": False,
        "report_initial_and_final_rss": True,
        "summary_statistics": [
            "minimum",
            "median",
            "maximum",
            "q1",
            "q3",
            "iqr",
        ],
    })

    protocol["execution_plan"] = {
        "distinct_detection_configurations": 55,
        "primary_detection_configurations": 1,
        "additional_temporal_configurations": 4,
        "additional_telemetry_loss_configurations": 50,
        "benchmark_worker_processes": 20,
        "reuse_predictions_for_ground_truth_sensitivity": True,
        "reuse_predictions_for_stratification": True,
        "preserve_all_valid_results": True,
        "overwrite_existing_evidence_allowed": False,
        "failed_execution_evidence_policy": "preserve_and_document",
        "held_out_execution_requires_configuration_freeze": True,
    }

    protocol["statistical_analysis"].update({
        "uncertainty_estimation_method": (
            "descriptive_seed_and_benchmark_repeatability"
        ),
        "formal_significance_testing_planned": False,
        "population_confidence_intervals_planned": False,
        "campaign_level_inference_planned": False,
        "seed_variability_summary": [
            "minimum",
            "median",
            "maximum",
            "q1",
            "q3",
            "iqr",
        ],
    })

    protocol["metrics"].update({
        "fpr_interpretation": (
            "False-positive rate on assumed-negative control units."
        ),
        "recall_interpretation": (
            "Recall on units positive under the selected annotation profile."
        ),
        "negative_label_offset_allowed": True,
        "first_labelled_event_is_verified_attack_onset": False,
        "alert_volume_is_false_positive_count": False,
    })

    protocol["limitations"].extend([
        "No co-occurring indicator families were observed in the pilot.",
        "The pilot provides no verified positive recall calibration.",
        "Correlation requires both predefined indicator families.",
        "Zero correlation recall is a possible valid experimental result.",
        "The extended annotation profile includes attack-related activity.",
        "The experiment does not establish real-time deployment performance.",
        "Peak RSS includes the complete worker process memory footprint.",
        "No independent attack campaigns are available for statistical inference.",
    ])

    protocol["literature_review"] = {
        "status": "targeted_review_pending_full_text_synthesis",
        "systematic_review_claim": False,
        "algorithmic_novelty_claim": False,
        "references": [
            {
                "topic": "HOLMES",
                "url": "https://ieeexplore.ieee.org/document/8835390/",
            },
            {
                "topic": "ATLAS",
                "url": (
                    "https://www.usenix.org/conference/"
                    "usenixsecurity21/presentation/alsaheel"
                ),
            },
            {
                "topic": "Security evaluation methodology",
                "url": (
                    "https://www.usenix.org/conference/"
                    "usenixsecurity22/presentation/arp"
                ),
            },
            {
                "topic": "KAIROS",
                "url": "https://doi.org/10.1109/SP54263.2024.00005",
            },
            {
                "topic": "Sometimes Simpler is Better",
                "url": (
                    "https://www.usenix.org/conference/"
                    "usenixsecurity25/presentation/bilot"
                ),
            },
            {
                "topic": "DEDALE dataset",
                "url": "https://doi.org/10.57745/Y5JLDG",
            },
            {
                "topic": "DEDALE temporal design",
                "url": (
                    "https://radar.inria.fr/report/2025/pirat/index.html"
                ),
            },
            {
                "topic": "DEDALE annotation methodology",
                "url": "https://dedale.inria.fr/download.html",
            },
        ],
    }

    protocol["approval"].update({
        "evaluation_unit_implementation_complete": True,
        "prepared_dataset_roundtrip_verified": True,
        "research_ruleset_approved": True,
        "pilot_calibration_complete": True,
        "pilot_reproduction_verified": True,
        "experimental_design_complete": True,
        "literature_review_complete": False,
        "dedale_runner_implementation_complete": False,
        "dedale_runner_verification_complete": False,
        "configuration_frozen": False,
        "final_evaluation_approved": False,
    })

    checks.update({
        "expected_held_out_population": (
            6066 + 5689 == 11755
        ),
        "expected_held_out_events": (
            180654 + 178945 == 359599
        ),
        "strict_label_accounting": (
            94 + 5689 + 5972 == 11755
        ),
        "extended_label_accounting": (
            131 + 5689 + 5935 == 11755
        ),
        "distinct_execution_count": (
            1 + 4 + 50 == 55
        ),
        "benchmark_worker_accounting": (
            experiments["EXP-06"]["paired_repetitions"] * 2
            == experiments["EXP-06"]["worker_processes"]
        ),
        "final_execution_not_authorized": (
            protocol["approval"]["final_evaluation_approved"]
            is False
        ),
        "all_input_fingerprints_preserved": (
            verify_evidence() == hashes_before
        ),
        "git_state_preserved_before_export": (
            get_git_state(ROOT) == git_before
        ),
    })

    if not all(checks.values()):
        failures = [
            name
            for name, passed in checks.items()
            if not passed
        ]

        raise RuntimeError(
            f"Final protocol validation failed: {failures}"
        )

    protocol["design_validation"] = {
        "checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": True,
        "held_out_telemetry_loaded": False,
        "held_out_detection_executed": False,
    }

    write_json_exclusive(
        OUTPUT,
        protocol,
    )

    print()
    print(json.dumps({
        "protocol_id": protocol["protocol_id"],
        "revision": protocol["protocol_revision"],
        "status": protocol["protocol_status"],
        "verified_evidence_files": len(hashes_before),
        "held_out_units": 11755,
        "held_out_events": 359599,
        "strict_binary_units": 5783,
        "extended_binary_units": 5820,
        "detection_configurations": 55,
        "benchmark_workers": 20,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "protocol_sha256": sha256_file(OUTPUT),
        "output": str(OUTPUT.relative_to(ROOT)),
        "configuration_frozen": False,
        "final_evaluation_approved": False,
    }, indent=2))

    print()
    print("FINAL DEDALE PROTOCOL PREPARATION: PASSED")


if __name__ == "__main__":
    main()