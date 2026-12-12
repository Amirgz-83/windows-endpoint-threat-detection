"""Validate the label-independent deduplication policy on DEDALE."""

import bz2
import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

from validate_dedale_complete_dataset import (
    EXPECTED_FILE_COUNT,
    build_profile_checks,
    load_complete_inventory,
)
from validate_dedale_ground_truth_matching import (
    LABEL_DIR,
    LABEL_PROFILES,
    ROOT,
    TARGET_HOSTS,
    is_target,
    sha256_file,
)
from validate_dedale_multifile import (
    evaluate_profile,
    load_all_labels,
    load_evidence,
)

from wetd.dedale_adapter import normalize_dedale_event
from wetd.deduplication import (
    EventDeduplicator,
    canonical_digest,
    event_identity,
)

EVIDENCE_DIR = ROOT / "results/private/dataset_research"

PREVIOUS_REPORT = (
    EVIDENCE_DIR
    / "dedale_complete_dataset_validation.json"
)

DUPLICATE_REPORT = (
    EVIDENCE_DIR
    / "dedale_duplicate_analysis.json"
)

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_deduplication_validation.json"
)

PREVIOUS_REPORT_SHA256 = (
    "af5903dec4995e313164f529d6cee"
    "cd72741555449bf086d945af1f59a7375a3"
)

DUPLICATE_REPORT_SHA256 = (
    "87422542f49984fd1870e0db7028a2e"
    "6b048d7da9ea19609820d82d9d8a93daf"
)

POLICY_ID = "WETD-DEDUP-001"

EXPECTED_COUNTS = {
    "total_records": 12086337,
    "scoped_records": 201464,
    "unique_records": 180654,
    "duplicate_records": 20810,
    "conflicting_records": 0,
    "unique_process_groups": 5909,
}

EXPECTED_EVENT_COUNTS = {
    "1": 5807,
    "11": 174847,
}

AFFECTED_FILENAME = (
    "D16_H11_2025-01-07T11_winlogbeat_F372.jsonl.bz2"
)


def validate_previous_evidence():
    """Verify the original validation and duplicate investigation."""
    previous = load_evidence(
        PREVIOUS_REPORT,
        PREVIOUS_REPORT_SHA256,
    )

    duplicates = load_evidence(
        DUPLICATE_REPORT,
        DUPLICATE_REPORT_SHA256,
    )

    failed_checks = {
        name
        for name, passed
        in previous["validation_checks"].items()
        if not passed
    }

    if failed_checks != {"no_duplicate_identities"}:
        raise RuntimeError(
            "Unexpected previous validation failures."
        )

    analysis = duplicates["analysis"]

    if not analysis["all_checks_passed"]:
        raise RuntimeError(
            "Duplicate investigation was unsuccessful."
        )

    if (
        analysis["identical_json_content"]
        != EXPECTED_COUNTS["duplicate_records"]
    ):
        raise RuntimeError(
            "Duplicate investigation count mismatch."
        )

    if (
        analysis["identical_normalized_content"]
        != EXPECTED_COUNTS["duplicate_records"]
    ):
        raise RuntimeError(
            "Normalized duplicate content mismatch."
        )

    if (
        analysis["conflicting_json_content"] != 0
        or analysis["conflicting_normalized_content"] != 0
    ):
        raise RuntimeError(
            "Conflicting duplicate content detected."
        )

    if duplicates["source_filename"] != AFFECTED_FILENAME:
        raise RuntimeError(
            "Unexpected duplicate source file."
        )

    if (
        duplicates["previous_report_sha256"]
        != PREVIOUS_REPORT_SHA256
    ):
        raise RuntimeError(
            "Duplicate evidence reference mismatch."
        )

    return previous, duplicates


def process_source(
    path,
    config,
    deduplicator,
    label_keys,
    matched,
    process_groups,
    observed_hosts,
):
    """Normalize and deduplicate one source archive."""
    start = config["hour"]
    end = start + timedelta(hours=1)

    initial_stat = path.stat()

    before = deduplicator.statistics()

    counts = Counter()
    event_counts = Counter()
    local_groups = set()

    with bz2.open(
        path,
        "rt",
        encoding="utf-8-sig",
    ) as file:
        for line in file:
            if not line.strip():
                raise RuntimeError(
                    f"Unexpected blank line: {path.name}"
                )

            counts["total_records"] += 1

            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError(
                    "Invalid JSON root."
                )

            if not is_target(record):
                continue

            counts["scoped_records"] += 1

            event = normalize_dedale_event(record)

            if not start <= event.timestamp < end:
                raise RuntimeError(
                    f"Out-of-hour event: {path.name}"
                )

            retained = deduplicator.register(record)

            if not retained:
                continue

            counts["unique_records"] += 1

            event_counts[
                str(int(event.event_id))
            ] += 1

            host = event.computer.casefold()

            group = (
                host,
                event.process_guid,
            )

            observed_hosts.add(host)
            process_groups.add(group)
            local_groups.add(group)

            identity = event_identity(record)

            if identity in label_keys:
                matched[identity] = {
                    "digest": canonical_digest(record),
                    "event": event,
                }

    after = deduplicator.statistics()

    delta = {
        key: after[key] - before[key]
        for key in after
    }

    final_stat = path.stat()

    unchanged = (
        final_stat.st_size == initial_stat.st_size
        and final_stat.st_mtime_ns
        == initial_stat.st_mtime_ns
        and sha256_file(path) == config["sha256"]
    )

    accounting_matches = (
        counts["scoped_records"]
        == delta["total_records"]
        and counts["unique_records"]
        == delta["unique_records"]
        and delta["total_records"]
        == delta["unique_records"]
        + delta["duplicate_records"]
        + delta["conflicting_records"]
    )

    return {
        "filename": path.name,
        "sha256": config["sha256"],
        "hour_utc": start.isoformat(),
        "total_source_records": counts["total_records"],
        "scoped_records": counts["scoped_records"],
        "unique_records": delta["unique_records"],
        "duplicate_records": delta["duplicate_records"],
        "conflicting_records": delta["conflicting_records"],
        "unique_process_groups": len(local_groups),
        "normalized_event_counts": dict(
            sorted(event_counts.items())
        ),
        "source_integrity_preserved": unchanged,
        "record_accounting_matches": accounting_matches,
    }


def compare_previous_file_results(
    current_reports,
    previous,
):
    """Compare actual deduplication against earlier source statistics."""
    previous_files = {
        item["filename"]: item
        for item in previous["file_reports"]
    }

    if len(previous_files) != EXPECTED_FILE_COUNT:
        return False

    current_names = {
        item["filename"]
        for item in current_reports
    }

    if current_names != set(previous_files):
        return False

    for item in current_reports:
        old = previous_files[item["filename"]]

        comparisons = (
            item["total_source_records"]
            == old["total_records"],
            item["scoped_records"]
            == old["scoped_records"],
            item["unique_records"]
            == old["normalized_records"],
            item["duplicate_records"]
            == old["duplicate_identities"],
            item["conflicting_records"]
            == old["conflicting_identities"],
            item["unique_process_groups"]
            == old["unique_process_groups"],
            item["normalized_event_counts"]
            == old["normalized_event_counts"],
            item["sha256"] == old["sha256"],
        )

        if not all(comparisons):
            return False

    return True


def main():
    """Validate the deduplication policy on all labelled source hours."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 70)
    print("WETD - DEDUPLICATION POLICY VALIDATION")
    print("=" * 70)

    previous, duplicate_analysis = (
        validate_previous_evidence()
    )

    sources, available_hours = (
        load_complete_inventory()
    )

    print("Previous evidence: VERIFIED")
    print("Complete source inventory: VERIFIED")
    print(f"Deduplication policy: {POLICY_ID}")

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
            "Ground truth subset mismatch."
        )

    label_keys = set(extended)

    deduplicator = EventDeduplicator()

    matched = {}
    process_groups = set()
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

        result = process_source(
            path,
            config,
            deduplicator,
            label_keys,
            matched,
            process_groups,
            observed_hosts,
        )

        file_reports.append(result)

        print(
            f"  Unique: {result['unique_records']:,}"
            f" | Duplicates: {result['duplicate_records']:,}",
            flush=True,
        )

    statistics = deduplicator.statistics()

    total_source_records = sum(
        item["total_source_records"]
        for item in file_reports
    )

    event_counts = Counter()

    for item in file_reports:
        event_counts.update(
            item["normalized_event_counts"]
        )

    affected_files = [
        item["filename"]
        for item in file_reports
        if item["duplicate_records"]
    ]

    results = {
        name: evaluate_profile(
            labels,
            available_hours,
            matched,
        )
        for name, labels in profiles.items()
    }

    checks = {
        "all_source_files_processed": (
            len(file_reports) == EXPECTED_FILE_COUNT
        ),
        "source_integrity_preserved": all(
            item["source_integrity_preserved"]
            for item in file_reports
        ),
        "source_hashes_reverified": all(
            sha256_file(path) == config["sha256"]
            for path, config in sources.items()
        ),
        "previous_evidence_preserved": (
            sha256_file(PREVIOUS_REPORT)
            == PREVIOUS_REPORT_SHA256
        ),
        "duplicate_evidence_preserved": (
            sha256_file(DUPLICATE_REPORT)
            == DUPLICATE_REPORT_SHA256
        ),
        "label_integrity_preserved": all(
            sha256_file(
                LABEL_DIR / config["filename"]
            ) == config["sha256"]
            for config in LABEL_PROFILES.values()
        ),
        "strict_labels_subset_of_extended": strict_subset,
        "expected_total_source_records": (
            total_source_records
            == EXPECTED_COUNTS["total_records"]
        ),
        "expected_scoped_records": (
            statistics["total_records"]
            == EXPECTED_COUNTS["scoped_records"]
        ),
        "all_unique_records_preserved": (
            statistics["unique_records"]
            == EXPECTED_COUNTS["unique_records"]
        ),
        "expected_duplicate_records_removed": (
            statistics["duplicate_records"]
            == EXPECTED_COUNTS["duplicate_records"]
        ),
        "no_conflicting_identities": (
            statistics["conflicting_records"] == 0
        ),
        "expected_process_groups_preserved": (
            len(process_groups)
            == EXPECTED_COUNTS["unique_process_groups"]
        ),
        "both_target_hosts_preserved": (
            observed_hosts == TARGET_HOSTS
        ),
        "expected_event_counts_preserved": (
            dict(event_counts) == EXPECTED_EVENT_COUNTS
        ),
        "duplicate_location_matches": (
            affected_files == [AFFECTED_FILENAME]
        ),
        "per_file_record_accounting_matches": all(
            item["record_accounting_matches"]
            for item in file_reports
        ),
        "global_record_accounting_matches": (
            statistics["total_records"]
            == statistics["unique_records"]
            + statistics["duplicate_records"]
            + statistics["conflicting_records"]
        ),
        "previous_file_statistics_reproduced": (
            compare_previous_file_results(
                file_reports,
                previous,
            )
        ),
        "duplicate_analysis_reproduced": (
            statistics["duplicate_records"]
            == duplicate_analysis["analysis"][
                "additional_duplicate_records"
            ]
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
        "phase": "14.8.6",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "dataset_doi": "10.57745/Y5JLDG",
        "split": "held_out",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "policy_id": POLICY_ID,
        "policy": {
            "identity_key": [
                "computer_name",
                "channel",
                "record_id",
            ],
            "content_fingerprint": (
                "canonical_json_sha256"
            ),
            "identical_duplicate_action": (
                "retain_first_occurrence"
            ),
            "conflicting_duplicate_action": (
                "raise_error_and_abort"
            ),
            "label_independent": True,
        },
        "previous_report_sha256": (
            PREVIOUS_REPORT_SHA256
        ),
        "duplicate_analysis_sha256": (
            DUPLICATE_REPORT_SHA256
        ),
        "processed_files": len(file_reports),
        "total_source_records": total_source_records,
        "deduplication_statistics": statistics,
        "unique_process_groups": len(process_groups),
        "unique_scoped_hosts": len(observed_hosts),
        "normalized_event_counts": dict(
            sorted(event_counts.items())
        ),
        "affected_source_files": affected_files,
        "matching_results": results,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "deduplication_validated_for_labelled_hours": (
            passed
        ),
        "all_target_labels_preserved": all(
            result["normalized_matches"]
            == result["total_labels"]
            for result in results.values()
        ),
        "raw_source_integrity_preserved": (
            checks["source_integrity_preserved"]
            and checks["source_hashes_reverified"]
        ),
        "duplicate_origin_confirmed": False,
        "full_28_day_dataset_validated": False,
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
    print("=" * 70)
    print("DEDUPLICATION POLICY VALIDATION REPORT")
    print("=" * 70)

    print(json.dumps(summary, indent=2))

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(
        f"Evidence file: "
        f"{OUTPUT.relative_to(ROOT)}"
    )

    if not passed:
        raise SystemExit(
            "Deduplication validation requires investigation."
        )

    print("DEDUPLICATION POLICY VALIDATION: PASSED")


if __name__ == "__main__":
    main()