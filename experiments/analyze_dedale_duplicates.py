"""Investigate duplicate event identities in DEDALE source telemetry."""

import bz2
import hashlib
import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

from validate_dedale_ground_truth_matching import (
    LABEL_DIR,
    LABEL_PROFILES,
    ROOT,
    canonical_digest,
    event_identity,
    is_target,
    sha256_file,
)

from wetd.dedale_adapter import normalize_dedale_event

SOURCE = (
    ROOT
    / "data/raw/public_datasets/dedale"
    / "winlogbeat/held_out"
    / "D16_H11_2025-01-07T11_winlogbeat_F372.jsonl.bz2"
)

EVIDENCE_DIR = ROOT / "results/private/dataset_research"

PREVIOUS_REPORT = (
    EVIDENCE_DIR
    / "dedale_complete_dataset_validation.json"
)

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_duplicate_analysis.json"
)

SOURCE_SHA256 = (
    "8a2772385fef1a6177341755392ff9548"
    "032bf6f918f6f2ed7624db88ebaa270"
)

PREVIOUS_REPORT_SHA256 = (
    "af5903dec4995e313164f529d6cee"
    "cd72741555449bf086d945af1f59a7375a3"
)

START = datetime(2025, 1, 7, 11, tzinfo=UTC)
END = START + timedelta(hours=1)

EXPECTED_SCOPED_RECORDS = 43512
EXPECTED_UNIQUE_RECORDS = 22702
EXPECTED_DUPLICATES = 20810


def line_digest(line):
    """Hash the original JSON line without its line terminator."""
    return hashlib.sha256(
        line.rstrip("\r\n").encode("utf-8")
    ).hexdigest()


def percentage(numerator, denominator):
    """Calculate a percentage with explicit zero handling."""
    if denominator == 0:
        return None

    return round(
        100 * numerator / denominator,
        6,
    )


def load_label_identities():
    """Load published label identities for the selected hour."""
    profiles = {}

    for name, config in LABEL_PROFILES.items():
        path = LABEL_DIR / config["filename"]

        if sha256_file(path) != config["sha256"]:
            raise RuntimeError(
                "Ground truth hash mismatch."
            )

        identities = {}

        with path.open(
            encoding="utf-8-sig",
        ) as file:
            for line in file:
                if not line.strip():
                    continue

                record = json.loads(line)

                if not is_target(record):
                    continue

                event = normalize_dedale_event(
                    record
                )

                if not START <= event.timestamp < END:
                    continue

                identity = event_identity(record)

                if identity in identities:
                    raise RuntimeError(
                        "Duplicate ground truth identity."
                    )

                identities[identity] = (
                    canonical_digest(record)
                )

        profiles[name] = identities

    if not set(profiles["class_1"]) <= set(
        profiles["class_1_and_2"]
    ):
        raise RuntimeError(
            "Strict label subset mismatch."
        )

    return profiles


def analyze_source(label_profiles):
    """Measure multiplicity, content equality and label preservation."""
    counts = Counter()

    seen = {}
    multiplicities = Counter()

    additional_by_event = Counter()
    additional_by_host = Counter()
    additional_by_minute = Counter()

    duplicate_groups = set()

    initial_stat = SOURCE.stat()

    with bz2.open(
        SOURCE,
        "rt",
        encoding="utf-8-sig",
        newline="",
    ) as file:
        for line in file:
            if not line.strip():
                counts["blank_lines"] += 1
                continue

            counts["total_records"] += 1

            if counts["total_records"] % 250000 == 0:
                print(
                    "Processed source records: "
                    f"{counts['total_records']:,}",
                    flush=True,
                )

            try:
                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError(
                        "Invalid JSON root."
                    )

            except (ValueError, TypeError):
                counts["malformed_records"] += 1
                continue

            if not is_target(record):
                continue

            counts["scoped_records"] += 1

            identity = event_identity(record)

            event = normalize_dedale_event(
                record
            )

            if not START <= event.timestamp < END:
                counts["out_of_hour_records"] += 1

            raw_digest = line_digest(line)
            json_digest = canonical_digest(record)

            normalized_digest = canonical_digest(
                event.to_dict()
            )

            multiplicities[identity] += 1

            if identity not in seen:
                seen[identity] = {
                    "line_digest": raw_digest,
                    "json_digest": json_digest,
                    "normalized_digest": normalized_digest,
                    "event_id": int(event.event_id),
                    "host": event.computer.casefold(),
                    "process_guid": str(
                        event.process_guid
                    ),
                }

                counts["unique_records"] += 1

                continue

            counts["duplicate_records"] += 1

            first = seen[identity]

            if raw_digest == first["line_digest"]:
                counts["identical_json_lines"] += 1

            if json_digest == first["json_digest"]:
                counts["identical_json_content"] += 1

            else:
                counts["conflicting_json_content"] += 1

            if (
                normalized_digest
                == first["normalized_digest"]
            ):
                counts[
                    "identical_normalized_content"
                ] += 1

            else:
                counts[
                    "conflicting_normalized_content"
                ] += 1

            additional_by_event[
                str(int(event.event_id))
            ] += 1

            additional_by_host[
                event.computer.casefold()
            ] += 1

            additional_by_minute[
                event.timestamp.strftime(
                    "%Y-%m-%dT%H:%M"
                )
            ] += 1

            duplicate_groups.add((
                event.computer.casefold(),
                str(event.process_guid),
            ))

    final_stat = SOURCE.stat()

    source_unchanged = (
        final_stat.st_size == initial_stat.st_size
        and final_stat.st_mtime_ns
        == initial_stat.st_mtime_ns
        and sha256_file(SOURCE) == SOURCE_SHA256
    )

    histogram = Counter(
        multiplicities.values()
    )

    repeated_identities = {
        identity
        for identity, count in multiplicities.items()
        if count > 1
    }

    label_results = {}

    for name, labels in label_profiles.items():
        matched = {
            identity
            for identity, digest in labels.items()
            if identity in seen
            and seen[identity]["json_digest"] == digest
        }

        repeated_labels = (
            set(labels) & repeated_identities
        )

        additional_label_records = sum(
            multiplicities[identity] - 1
            for identity in repeated_labels
        )

        label_results[name] = {
            "expected_labelled_identities": len(labels),
            "exact_label_matches_after_deduplication": (
                len(matched)
            ),
            "missing_or_conflicting_labels": (
                len(labels) - len(matched)
            ),
            "labelled_identities_with_duplicates": (
                len(repeated_labels)
            ),
            "additional_labelled_records": (
                additional_label_records
            ),
            "additional_records_without_profile_label": (
                counts["duplicate_records"]
                - additional_label_records
            ),
            "label_preservation_percentage": percentage(
                len(matched),
                len(labels),
            ),
        }

    labels_unchanged = all(
        sha256_file(
            LABEL_DIR / config["filename"]
        ) == config["sha256"]
        for config in LABEL_PROFILES.values()
    )

    checks = {
        "source_integrity_preserved": source_unchanged,
        "previous_evidence_preserved": (
            sha256_file(PREVIOUS_REPORT)
            == PREVIOUS_REPORT_SHA256
        ),
        "label_integrity_preserved": labels_unchanged,
        "expected_scoped_record_count": (
            counts["scoped_records"]
            == EXPECTED_SCOPED_RECORDS
        ),
        "expected_unique_record_count": (
            counts["unique_records"]
            == EXPECTED_UNIQUE_RECORDS
        ),
        "expected_duplicate_record_count": (
            counts["duplicate_records"]
            == EXPECTED_DUPLICATES
        ),
        "record_accounting_matches": (
            counts["scoped_records"]
            == counts["unique_records"]
            + counts["duplicate_records"]
        ),
        "multiplicity_identity_accounting_matches": (
            sum(histogram.values())
            == counts["unique_records"]
        ),
        "multiplicity_record_accounting_matches": (
            sum(
                multiplicity * identities
                for multiplicity, identities
                in histogram.items()
            )
            == counts["scoped_records"]
        ),
        "multiplicity_duplicate_accounting_matches": (
            sum(
                (multiplicity - 1) * identities
                for multiplicity, identities
                in histogram.items()
            )
            == counts["duplicate_records"]
        ),
        "no_blank_lines": (
            counts["blank_lines"] == 0
        ),
        "no_malformed_records": (
            counts["malformed_records"] == 0
        ),
        "no_out_of_hour_records": (
            counts["out_of_hour_records"] == 0
        ),
        "all_duplicate_json_content_identical": (
            counts["identical_json_content"]
            == counts["duplicate_records"]
        ),
        "no_conflicting_json_content": (
            counts["conflicting_json_content"] == 0
        ),
        "all_duplicate_normalized_content_identical": (
            counts["identical_normalized_content"]
            == counts["duplicate_records"]
        ),
        "no_conflicting_normalized_content": (
            counts["conflicting_normalized_content"]
            == 0
        ),
        "all_strict_labels_preserved": (
            label_results["class_1"][
                "expected_labelled_identities"
            ] == 1
            and label_results["class_1"][
                "exact_label_matches_after_deduplication"
            ] == 1
        ),
        "all_extended_labels_preserved": (
            label_results["class_1_and_2"][
                "expected_labelled_identities"
            ] == 1
            and label_results["class_1_and_2"][
                "exact_label_matches_after_deduplication"
            ] == 1
        ),
    }

    return {
        "total_source_records": counts["total_records"],
        "scoped_records": counts["scoped_records"],
        "unique_records": counts["unique_records"],
        "additional_duplicate_records": (
            counts["duplicate_records"]
        ),
        "duplicate_record_percentage": percentage(
            counts["duplicate_records"],
            counts["scoped_records"],
        ),
        "identities_with_duplicates": (
            len(repeated_identities)
        ),
        "identities_without_duplicates": (
            len(seen) - len(repeated_identities)
        ),
        "maximum_identity_multiplicity": max(
            multiplicities.values()
        ),
        "multiplicity_histogram": {
            str(key): value
            for key, value in sorted(
                histogram.items()
            )
        },
        "identical_json_lines": (
            counts["identical_json_lines"]
        ),
        "identical_json_content": (
            counts["identical_json_content"]
        ),
        "conflicting_json_content": (
            counts["conflicting_json_content"]
        ),
        "identical_normalized_content": (
            counts["identical_normalized_content"]
        ),
        "conflicting_normalized_content": (
            counts["conflicting_normalized_content"]
        ),
        "duplicate_affected_process_groups": (
            len(duplicate_groups)
        ),
        "additional_duplicates_by_event_id": dict(
            sorted(additional_by_event.items())
        ),
        "additional_duplicates_by_host": dict(
            sorted(additional_by_host.items())
        ),
        "additional_duplicates_by_utc_minute": dict(
            sorted(additional_by_minute.items())
        ),
        "ground_truth_duplication_analysis": (
            label_results
        ),
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": all(checks.values()),
    }


def main():
    """Run the targeted duplicate investigation."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    if sha256_file(SOURCE) != SOURCE_SHA256:
        raise RuntimeError(
            "Source SHA-256 mismatch."
        )

    if (
        sha256_file(PREVIOUS_REPORT)
        != PREVIOUS_REPORT_SHA256
    ):
        raise RuntimeError(
            "Previous evidence hash mismatch."
        )

    print("=" * 70)
    print("WETD - DEDALE DUPLICATE CONTENT ANALYSIS")
    print("=" * 70)

    print("Source integrity: VERIFIED")
    print("Previous evidence integrity: VERIFIED")

    profiles = load_label_identities()

    print("Ground truth integrity: VERIFIED")

    analysis = analyze_source(profiles)

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "14.8.2-14.8.3",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "recorded_at_utc": datetime.now(
            UTC
        ).isoformat(),
        "source_filename": SOURCE.name,
        "source_sha256": SOURCE_SHA256,
        "previous_report_sha256": (
            PREVIOUS_REPORT_SHA256
        ),
        "start_utc": START.isoformat(),
        "end_utc_exclusive": END.isoformat(),
        "analysis": analysis,
        "duplicate_origin_confirmed": False,
        "deduplication_policy_approved": False,
        "raw_source_data_modified": not analysis[
            "validation_checks"
        ]["source_integrity_preserved"],
        "detection_rules_applied": False,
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
        json.dump(report, file, indent=2)
        file.write("\n")

    print()
    print("=" * 70)
    print("DUPLICATE CONTENT ANALYSIS REPORT")
    print("=" * 70)

    print(json.dumps(report, indent=2))

    print(
        f"\nValidation checks: "
        f"{analysis['passed_checks']}/"
        f"{analysis['total_checks']}"
    )

    print(
        f"Evidence file: "
        f"{OUTPUT.relative_to(ROOT)}"
    )

    if not analysis["all_checks_passed"]:
        raise SystemExit(
            "Duplicate analysis requires investigation."
        )

    print("DUPLICATE CONTENT ANALYSIS: PASSED")


if __name__ == "__main__":
    main()