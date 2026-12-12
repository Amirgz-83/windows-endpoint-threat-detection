"""Validate all DEDALE source hours containing in-scope labelled events."""

import json
import time
from collections import Counter
from datetime import UTC, datetime

from validate_dedale_ground_truth_matching import (
    LABEL_DIR,
    LABEL_PROFILES,
    ROOT,
    TARGET_HOSTS,
    sha256_file,
)
from validate_dedale_multifile import (
    evaluate_profile,
    load_all_labels,
    load_evidence,
    read_hour,
    validate_source,
)

SOURCE_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale"
    / "winlogbeat/held_out"
)

EVIDENCE_DIR = ROOT / "results/private/dataset_research"

INITIAL_INVENTORY = (
    EVIDENCE_DIR
    / "dedale_held_out_acquisition_inventory.json"
)

PARTIAL_VALIDATION = (
    EVIDENCE_DIR
    / "dedale_multifile_validation.json"
)

REMOTE_ACQUISITION = (
    EVIDENCE_DIR
    / "dedale_remote_member_acquisition.json"
)

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_complete_dataset_validation.json"
)

EVIDENCE_HASHES = {
    INITIAL_INVENTORY: (
        "35c5f91dddba4b658d8ea618f46405587"
        "74bb89e991fc076f586b4962783dfca"
    ),
    PARTIAL_VALIDATION: (
        "6529e61d16d64d5b1b75204aa729bc14"
        "5892c88b0a12ef335c2b5016cd7e4c34"
    ),
    REMOTE_ACQUISITION: (
        "79cfe240a841dc612c7bf65bfce5683d6"
        "8b41c9ec47d0a0a93ba7755bbaf5aa7"
    ),
}

EXPECTED_FILE_COUNT = 17

EXPECTED_HOURS = {
    "2025-01-06T10",
    "2025-01-06T11",
    "2025-01-07T08",
    "2025-01-07T11",
    "2025-01-08T08",
    "2025-01-08T11",
    "2025-01-08T15",
    "2025-01-09T08",
    "2025-01-09T11",
    "2025-01-10T08",
    "2025-01-10T11",
    "2025-01-11T08",
    "2025-01-11T11",
    "2025-01-12T08",
    "2025-01-12T11",
    "2025-01-13T08",
    "2025-01-13T11",
}

EXPECTED_NEW_HOURS = {
    "2025-01-06T11",
    "2025-01-07T11",
    "2025-01-10T11",
}

EXPECTED_PROFILES = {
    "class_1": {
        "labels": 6723,
        "groups": 85,
        "temporal_candidates": 30,
    },
    "class_1_and_2": {
        "labels": 6760,
        "groups": 122,
        "temporal_candidates": 30,
    },
}


def load_complete_inventory():
    """Merge and verify both acquisition evidence reports."""
    evidence = {
        path: load_evidence(path, digest)
        for path, digest in EVIDENCE_HASHES.items()
    }

    initial = evidence[INITIAL_INVENTORY]
    previous = evidence[PARTIAL_VALIDATION]
    remote = evidence[REMOTE_ACQUISITION]

    if not previous["all_checks_passed"]:
        raise RuntimeError(
            "Previous subset validation was unsuccessful."
        )

    if previous["processed_files"] != 14:
        raise RuntimeError(
            "Unexpected previous validation scope."
        )

    if (
        previous["inventory_sha256"]
        != EVIDENCE_HASHES[INITIAL_INVENTORY]
    ):
        raise RuntimeError(
            "Previous inventory reference mismatch."
        )

    if initial["acquired_file_count"] != 14:
        raise RuntimeError(
            "Unexpected initial acquisition count."
        )

    if not remote["all_selected_members_verified"]:
        raise RuntimeError(
            "Remote member acquisition was unsuccessful."
        )

    if remote["verified_members"] != 3:
        raise RuntimeError(
            "Unexpected remote acquisition count."
        )

    if remote["ssl_verification_disabled"]:
        raise RuntimeError(
            "Remote TLS verification was disabled."
        )

    if not remote["http_range_headers_verified"]:
        raise RuntimeError(
            "Remote HTTP ranges were not verified."
        )

    registered = {}

    for item in initial["files"]:
        if (
            not item["ArchiveTestPassed"]
            or item["ArchiveTestExitCode"] != 0
        ):
            raise RuntimeError(
                "Initial archive validation failed."
            )

        name = item["Filename"]

        if name in registered:
            raise RuntimeError(
                "Duplicate initial inventory entry."
            )

        registered[name] = {
            "size_bytes": item["SizeBytes"],
            "sha256": item["SHA256"].lower(),
            "acquisition_method": "dataverse_preview",
        }

    if len(registered) != 14:
        raise RuntimeError(
            "Unexpected initial inventory membership."
        )

    new_names = set()

    for item in remote["files"]:
        if (
            not item["zip_crc_verified"]
            or not item["bzip2_validation_passed"]
        ):
            raise RuntimeError(
                "Remote archive validation failed."
            )

        name = item["filename"]

        if name in registered:
            raise RuntimeError(
                "Overlapping acquisition inventories."
            )

        registered[name] = {
            "size_bytes": item["size_bytes"],
            "sha256": item["sha256"].lower(),
            "acquisition_method": "http_range_zip",
        }

        new_names.add(name)

    if (
        len(registered) != EXPECTED_FILE_COUNT
        or len(new_names) != 3
    ):
        raise RuntimeError(
            "Incomplete merged acquisition inventory."
        )

    paths = sorted(SOURCE_DIR.glob("*.bz2"))

    if {path.name for path in paths} != set(registered):
        raise RuntimeError(
            "Actual source membership mismatch."
        )

    sources = {}
    hours = set()
    new_hours = set()

    for path in paths:
        config = registered[path.name]

        if path.stat().st_size != config["size_bytes"]:
            raise RuntimeError(
                f"Source size mismatch: {path.name}"
            )

        if sha256_file(path) != config["sha256"]:
            raise RuntimeError(
                f"Source SHA-256 mismatch: {path.name}"
            )

        hour = read_hour(path)

        if hour in hours:
            raise RuntimeError(
                "Duplicate source hour."
            )

        hours.add(hour)

        if path.name in new_names:
            new_hours.add(
                hour.strftime("%Y-%m-%dT%H")
            )

        sources[path] = {
            **config,
            "hour": hour,
        }

    actual_hours = {
        hour.strftime("%Y-%m-%dT%H")
        for hour in hours
    }

    if actual_hours != EXPECTED_HOURS:
        raise RuntimeError(
            "Complete labelled-hour coverage mismatch."
        )

    if new_hours != EXPECTED_NEW_HOURS:
        raise RuntimeError(
            "Unexpected newly acquired hours."
        )

    return sources, hours


def build_profile_checks(name, result):
    """Check complete published-label and process-group coverage."""
    expected = EXPECTED_PROFILES[name]

    labels = expected["labels"]
    groups = expected["groups"]

    return {
        f"{name}_total_labels": (
            result["total_labels"] == labels
        ),
        f"{name}_all_labels_available": (
            result["expected_available_labels"] == labels
            and result["unavailable_hour_labels"] == 0
        ),
        f"{name}_identity_matches": (
            result["identity_matches"] == labels
            and result["missing_available_identities"] == 0
        ),
        f"{name}_exact_json_matches": (
            result["exact_json_matches"] == labels
        ),
        f"{name}_normalized_matches": (
            result["normalized_matches"] == labels
            and result["normalized_mismatches"] == 0
        ),
        f"{name}_all_process_groups": (
            result["total_groups"] == groups
            and result["covered_groups"] == groups
        ),
        f"{name}_complete_label_groups": (
            result["complete_groups"] == groups
        ),
        f"{name}_no_partial_groups": (
            result["partial_groups"] == 0
        ),
        f"{name}_no_missing_groups": (
            result["missing_groups"] == 0
        ),
        f"{name}_temporal_candidates": (
            result["temporal_candidates"]
            == expected["temporal_candidates"]
        ),
        f"{name}_no_unexpected_hour_matches": (
            result["unexpected_matches_from_unavailable_hours"]
            == 0
        ),
    }


def main():
    """Validate the complete set of labelled source hours."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 65)
    print("WETD - COMPLETE LABELLED DATASET VALIDATION")
    print("=" * 65)

    sources, available_hours = load_complete_inventory()

    print(
        f"Complete source inventory: {len(sources)}/17 VERIFIED",
        flush=True,
    )

    profiles = {
        name: load_all_labels(name, config)
        for name, config in LABEL_PROFILES.items()
    }

    strict = profiles["class_1"]
    extended = profiles["class_1_and_2"]

    strict_subset = (
        set(strict) <= set(extended)
        and all(
            item["digest"] == extended[key]["digest"]
            for key, item in strict.items()
        )
    )

    if not strict_subset:
        raise RuntimeError(
            "Strict label subset mismatch."
        )

    label_hours = {
        item["hour"]
        for item in extended.values()
    }

    if label_hours != available_hours:
        raise RuntimeError(
            "Published label hours and source hours differ."
        )

    print("Published ground truth: VERIFIED")

    seen = {}
    matched = {}
    source_groups = set()
    observed_hosts = set()

    file_reports = []

    for index, (path, config) in enumerate(
        sources.items(),
        start=1,
    ):
        print(
            f"[{index}/{len(sources)}] {path.name}",
            flush=True,
        )

        file_report, hosts = validate_source(
            path,
            config,
            set(extended),
            seen,
            matched,
            source_groups,
        )

        file_report["acquisition_method"] = (
            config["acquisition_method"]
        )

        observed_hosts.update(hosts)
        file_reports.append(file_report)

        print(
            "  Normalized records: "
            f"{file_report['normalized_records']:,}",
            flush=True,
        )

    results = {
        name: evaluate_profile(
            labels,
            available_hours,
            matched,
        )
        for name, labels in profiles.items()
    }

    aggregate_fields = (
        "total_records",
        "blank_lines",
        "malformed_records",
        "scoped_records",
        "normalized_records",
        "normalization_errors",
        "duplicate_identities",
        "cross_file_duplicates",
        "conflicting_identities",
        "out_of_hour_records",
    )

    totals = {
        field: sum(
            item[field]
            for item in file_reports
        )
        for field in aggregate_fields
    }

    event_counts = Counter()

    for item in file_reports:
        event_counts.update(
            item["normalized_event_counts"]
        )

    checks = {
        "all_source_files_processed": (
            len(file_reports) == EXPECTED_FILE_COUNT
        ),
        "all_labelled_hours_available": (
            label_hours == available_hours
        ),
        "source_integrity_preserved": all(
            item["source_integrity_preserved"]
            for item in file_reports
        ),
        "source_hashes_reverified": all(
            sha256_file(path) == config["sha256"]
            for path, config in sources.items()
        ),
        "label_integrity_preserved": all(
            sha256_file(LABEL_DIR / config["filename"])
            == config["sha256"]
            for config in LABEL_PROFILES.values()
        ),
        "previous_evidence_preserved": all(
            sha256_file(path) == digest
            for path, digest in EVIDENCE_HASHES.items()
        ),
        "strict_labels_subset_of_extended": strict_subset,
        "both_target_hosts_observed": (
            observed_hosts == TARGET_HOSTS
        ),
        "no_blank_lines": (
            totals["blank_lines"] == 0
        ),
        "no_malformed_records": (
            totals["malformed_records"] == 0
        ),
        "no_normalization_errors": (
            totals["normalization_errors"] == 0
        ),
        "no_duplicate_identities": (
            totals["duplicate_identities"] == 0
        ),
        "no_cross_file_duplicates": (
            totals["cross_file_duplicates"] == 0
        ),
        "no_conflicting_identities": (
            totals["conflicting_identities"] == 0
        ),
        "no_out_of_hour_records": (
            totals["out_of_hour_records"] == 0
        ),
        "record_accounting_matches": all(
            item["record_accounting_matches"]
            for item in file_reports
        ),
        "global_identity_accounting_matches": (
            len(seen) == totals["normalized_records"]
        ),
        "event_count_accounting_matches": (
            sum(event_counts.values())
            == totals["normalized_records"]
        ),
    }

    for name, result in results.items():
        checks.update(
            build_profile_checks(name, result)
        )

    passed = all(checks.values())

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "14.7",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "dataset_doi": "10.57745/Y5JLDG",
        "split": "held_out",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "expected_labelled_hours": EXPECTED_FILE_COUNT,
        "processed_files": len(file_reports),
        "available_hours": sorted(EXPECTED_HOURS),
        "evidence_hashes": {
            path.name: digest
            for path, digest in EVIDENCE_HASHES.items()
        },
        "label_hashes": {
            name: config["sha256"]
            for name, config in LABEL_PROFILES.items()
        },
        "aggregate_counts": totals,
        "normalized_event_counts": dict(
            sorted(event_counts.items())
        ),
        "unique_scoped_hosts": len(observed_hosts),
        "unique_scoped_process_groups": len(source_groups),
        "matching_results": results,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "all_labelled_hours_validated": passed,
        "full_28_day_dataset_validated": False,
        "publisher_full_archive_md5_verified": False,
        "complete_process_history_verified": False,
        "negative_samples_validated": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "file_reports": file_reports,
    }

    with OUTPUT.open(
        "x",
        encoding="utf-8",
    ) as file:
        json.dump(report, file, indent=2)
        file.write("\n")

    summary = {
        key: value
        for key, value in report.items()
        if key != "file_reports"
    }

    print()
    print("=" * 65)
    print("COMPLETE LABELLED DATASET VALIDATION REPORT")
    print("=" * 65)

    print(json.dumps(summary, indent=2))

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(
        f"Evidence file: {OUTPUT.relative_to(ROOT)}"
    )

    if not passed:
        raise SystemExit(
            "Complete dataset validation requires investigation."
        )

    print("COMPLETE LABELLED DATASET VALIDATION: PASSED")


if __name__ == "__main__":
    main()