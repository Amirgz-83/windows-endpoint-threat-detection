"""Verify reconstructed DEDALE evaluation telemetry and unit accounting."""

import json
import time
from datetime import UTC, datetime
from pathlib import Path

from wetd.dedale_evaluation_models import Cohort, event_key
from wetd.dedale_prepared_dataset import (
    load_manifest,
    load_prepared_cohort,
    sha256_file,
    summarize_units,
)

ROOT = Path(__file__).resolve().parents[1]

DATA_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale/prepared"
)

MANIFEST = DATA_DIR / "manifest.json"

MANIFEST_SHA256 = (
    "52c1b96cb448f787cfc0889342d624191"
    "4959d7cd1c5e61c95970c7966650f2c"
)

PREPARATION_REPORT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_prepared_dataset_validation.json"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_prepared_dataset_roundtrip.json"
)

EXPECTED = {
    "pilot": {
        "observed_process_hours": 286,
        "unique_events": 14087,
        "unique_process_groups": 286,
        "strict_unit_labels": {
            "unknown": 286,
        },
        "extended_unit_labels": {
            "unknown": 286,
        },
    },
    "attack_period": {
        "observed_process_hours": 6066,
        "unique_events": 180654,
        "unique_process_groups": 5909,
        "strict_unit_labels": {
            "positive": 94,
            "unknown": 5972,
        },
        "extended_unit_labels": {
            "positive": 131,
            "unknown": 5935,
        },
    },
    "negative_control": {
        "observed_process_hours": 5689,
        "unique_events": 178945,
        "unique_process_groups": 5524,
        "strict_unit_labels": {
            "assumed_negative": 5689,
        },
        "extended_unit_labels": {
            "assumed_negative": 5689,
        },
    },
}

TARGET_HOSTS = {
    "client1.breach.local",
    "client2.breach.local",
}


def main():
    """Verify all prepared cohorts without executing detection rules."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 70)
    print("WETD - PREPARED DATASET ROUND-TRIP VERIFICATION")
    print("=" * 70)

    manifest = load_manifest(
        MANIFEST,
        MANIFEST_SHA256,
    )

    preparation_hash = manifest[
        "preparation_report_sha256"
    ]

    if sha256_file(PREPARATION_REPORT) != preparation_hash:
        raise RuntimeError(
            "Preparation report SHA-256 mismatch."
        )

    preparation = json.loads(
        PREPARATION_REPORT.read_text(
            encoding="utf-8-sig"
        )
    )

    if not preparation["all_checks_passed"]:
        raise RuntimeError(
            "Previous dataset preparation failed."
        )

    if not preparation["prepared_dataset_created"]:
        raise RuntimeError(
            "Prepared dataset creation not verified."
        )

    print("Manifest integrity: VERIFIED")
    print("Preparation evidence: VERIFIED")

    summaries = {}

    global_identities = set()
    global_unit_ids = set()
    global_groups = set()

    global_strict_keys = set()
    global_extended_keys = set()

    for cohort in Cohort:
        print(
            f"\nLoading: {cohort.value}",
            flush=True,
        )

        units = load_prepared_cohort(
            DATA_DIR,
            cohort,
            manifest,
        )

        summary = summarize_units(units)

        for key, expected_value in EXPECTED[
            cohort.value
        ].items():
            if summary[key] != expected_value:
                raise RuntimeError(
                    f"Unexpected cohort accounting: {key}"
                )

        for key, value in summary.items():
            if value != preparation["cohorts"][
                cohort.value
            ][key]:
                raise RuntimeError(
                    "Preparation evidence accounting mismatch."
                )

        cohort_groups = set()

        for unit in units:
            if unit.unit_id in global_unit_ids:
                raise RuntimeError(
                    "Repeated global OPHU identifier."
                )

            global_unit_ids.add(unit.unit_id)

            if unit.computer not in TARGET_HOSTS:
                raise RuntimeError(
                    "Unexpected evaluation host."
                )

            cohort_groups.add((
                unit.computer,
                unit.process_guid,
            ))

            if global_strict_keys & unit.strict_label_keys:
                raise RuntimeError(
                    "Repeated strict annotation identity."
                )

            if global_extended_keys & unit.extended_label_keys:
                raise RuntimeError(
                    "Repeated extended annotation identity."
                )

            global_strict_keys.update(
                unit.strict_label_keys
            )

            global_extended_keys.update(
                unit.extended_label_keys
            )

            for event in unit.events:
                identity = event_key(event)

                if identity in global_identities:
                    raise RuntimeError(
                        "Repeated global event identity."
                    )

                global_identities.add(identity)

        if global_groups & cohort_groups:
            raise RuntimeError(
                "Cross-cohort process overlap."
            )

        global_groups.update(cohort_groups)

        summaries[cohort.value] = summary

        print(
            json.dumps(summary, indent=2)
        )

        del units

    checks = {
        "all_cohorts_loaded": (
            len(summaries) == 3
        ),
        "all_units_reconstructed": (
            len(global_unit_ids) == 12041
        ),
        "all_event_identities_preserved": (
            len(global_identities) == 373686
        ),
        "all_process_groups_preserved": (
            len(global_groups) == 11719
        ),
        "strict_annotation_count_preserved": (
            len(global_strict_keys) == 6723
        ),
        "extended_annotation_count_preserved": (
            len(global_extended_keys) == 6760
        ),
        "strict_annotation_subset_preserved": (
            global_strict_keys <= global_extended_keys
        ),
        "strict_positive_units_preserved": (
            summaries["attack_period"][
                "strict_unit_labels"
            ]["positive"] == 94
        ),
        "extended_positive_units_preserved": (
            summaries["attack_period"][
                "extended_unit_labels"
            ]["positive"] == 131
        ),
        "negative_units_preserved": (
            summaries["negative_control"][
                "strict_unit_labels"
            ]["assumed_negative"] == 5689
        ),
        "strict_unknown_units_preserved": (
            summaries["attack_period"][
                "strict_unit_labels"
            ]["unknown"] == 5972
        ),
        "pilot_units_preserved": (
            summaries["pilot"][
                "observed_process_hours"
            ] == 286
        ),
        "manifest_integrity_preserved": (
            sha256_file(MANIFEST)
            == MANIFEST_SHA256
        ),
        "preparation_evidence_preserved": (
            sha256_file(PREPARATION_REPORT)
            == preparation_hash
        ),
        "all_prepared_file_hashes_preserved": all(
            sha256_file(
                DATA_DIR / item["filename"]
            ) == item["sha256"]
            for item in manifest["cohorts"].values()
        ),
    }

    passed = all(checks.values())

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "17.7",
        "dataset_id": manifest["dataset_id"],
        "manifest_sha256": MANIFEST_SHA256,
        "preparation_report_sha256": preparation_hash,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "evaluation_unit": "observed_process_hour",
        "total_units": len(global_unit_ids),
        "total_unique_events": len(global_identities),
        "total_unique_process_groups": len(global_groups),
        "strict_binary_evaluation_units": (
            summaries["attack_period"][
                "strict_unit_labels"
            ]["positive"]
            + summaries["negative_control"][
                "strict_unit_labels"
            ]["assumed_negative"]
        ),
        "extended_binary_evaluation_units": (
            summaries["attack_period"][
                "extended_unit_labels"
            ]["positive"]
            + summaries["negative_control"][
                "extended_unit_labels"
            ]["assumed_negative"]
        ),
        "cohorts": summaries,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "prepared_dataset_roundtrip_verified": passed,
        "raw_archive_reprocessed": False,
        "statistical_independence_assumed": False,
        "negative_individual_benign_status_verified": False,
        "detection_rules_applied": False,
        "configuration_frozen": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
    }

    with OUTPUT.open(
        "x",
        encoding="utf-8",
    ) as file:
        json.dump(
            report,
            file,
            indent=2,
            allow_nan=False,
        )

        file.write("\n")

    print()
    print("=" * 70)
    print("PREPARED DATASET ROUND-TRIP REPORT")
    print("=" * 70)

    print(json.dumps(report, indent=2))

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(
        f"Evidence SHA-256: {sha256_file(OUTPUT)}"
    )

    print(
        f"Evidence file: {OUTPUT.relative_to(ROOT)}"
    )

    if not passed:
        raise SystemExit(
            "Prepared dataset round-trip verification failed."
        )

    print("PREPARED DATASET ROUND-TRIP: PASSED")


if __name__ == "__main__":
    main()