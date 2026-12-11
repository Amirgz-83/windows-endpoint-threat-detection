"""Validate the DEDALE normalization adapter against real pilot telemetry."""

import bz2
import hashlib
import json
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path

from wetd.dedale_adapter import normalize_dedale_event
from wetd.exceptions import EventParseError

ROOT = Path(__file__).resolve().parents[1]

DATASET = (
    ROOT
    / "data/raw/public_datasets/dedale/winlogbeat"
    / "D3_H15_2024-12-25T15_winlogbeat_F64.jsonl.bz2"
)

EVIDENCE_DIR = (
    ROOT / "results/private/dataset_research"
)

SOURCE_PROFILE = (
    EVIDENCE_DIR
    / "dedale_day03_hour15_source_profile.json"
)

TIMESTAMP_PROFILE = (
    EVIDENCE_DIR
    / "dedale_timestamp_validation.json"
)

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_adapter_validation.json"
)

EXPECTED_SHA256 = (
    "51a6bc7640d035f0daa598190692e8143"
    "c1b86f1bbbfe8f9b37980ce29ae43c6"
)

TARGET_EVENTS = {1, 11}

SYSMON_PROVIDER = "microsoft-windows-sysmon"


def calculate_sha256(path: Path) -> str:
    """Calculate the file digest using bounded reads."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()


def load_report(path: Path) -> dict:
    """Load a previously generated validation report."""
    with path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    if not isinstance(report, dict):
        raise ValueError("Invalid evidence report.")

    if report.get("sha256") != EXPECTED_SHA256:
        raise ValueError("Evidence dataset hash mismatch.")

    return report


def main() -> None:
    """Validate normalization against prior dataset evidence."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    initial_stat = DATASET.stat()

    dataset_hash = calculate_sha256(DATASET)

    if dataset_hash != EXPECTED_SHA256:
        raise ValueError("Dataset SHA-256 mismatch.")

    source = load_report(SOURCE_PROFILE)
    timestamps = load_report(TIMESTAMP_PROFILE)

    if not timestamps.get(
        "all_target_timestamps_exactly_match"
    ):
        raise ValueError(
            "Previous timestamp validation was unsuccessful."
        )

    print("=" * 65)
    print("WETD - DEDALE REAL DATASET ADAPTER VALIDATION")
    print("=" * 65)
    print("Dataset integrity verification: PASSED")
    print("Previous evidence verification: PASSED")

    total_records = 0
    blank_lines = 0
    malformed_records = 0
    target_records = 0
    normalized_records = 0
    rejected_records = 0
    duplicate_records = 0

    event_counts = Counter()
    rejected_event_counts = Counter()
    error_counts = Counter()

    seen_identities = set()
    hosts = set()

    process_events = defaultdict(list)

    earliest = None
    latest = None

    with bz2.open(
        DATASET,
        "rt",
        encoding="utf-8-sig",
    ) as file:
        for line in file:
            if not line.strip():
                blank_lines += 1
                continue

            total_records += 1

            if total_records % 100_000 == 0:
                print(
                    f"Processed records: {total_records:,}"
                )

            try:
                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError("Invalid JSON root.")

            except (ValueError, TypeError):
                malformed_records += 1
                continue

            winlog = record.get("winlog")

            if not isinstance(winlog, dict):
                continue

            provider = winlog.get("provider_name")

            if (
                not isinstance(provider, str)
                or provider.casefold() != SYSMON_PROVIDER
            ):
                continue

            event_id = winlog.get("event_id")

            if (
                type(event_id) is not int
                or event_id not in TARGET_EVENTS
            ):
                continue

            target_records += 1

            try:
                event = normalize_dedale_event(record)

            except EventParseError as exc:
                rejected_records += 1
                rejected_event_counts[str(event_id)] += 1
                error_counts[type(exc).__name__] += 1
                continue

            host = event.computer.casefold()

            identity = (
                host,
                event.record_id,
            )

            if identity in seen_identities:
                duplicate_records += 1
                continue

            seen_identities.add(identity)

            normalized_records += 1
            event_counts[str(int(event.event_id))] += 1

            hosts.add(host)

            process_key = (
                host,
                event.process_guid,
            )

            process_events[process_key].append(
                (
                    event.timestamp,
                    int(event.event_id),
                )
            )

            if earliest is None or event.timestamp < earliest:
                earliest = event.timestamp

            if latest is None or event.timestamp > latest:
                latest = event.timestamp

    combinations = Counter()

    multi_event_groups = 0
    temporal_groups = 0

    for events in process_events.values():
        event_types = {
            event_id
            for _, event_id in events
        }

        combination = "+".join(
            str(event_id)
            for event_id in sorted(event_types)
        )

        combinations[combination] += 1

        if len(event_types) < 2:
            continue

        multi_event_groups += 1

        events.sort()

        for previous, current in pairwise(events):
            difference = (
                current[0] - previous[0]
            ).total_seconds()

            if (
                previous[1] != current[1]
                and 0 <= difference <= 30
            ):
                temporal_groups += 1
                break

    final_stat = DATASET.stat()
    final_hash = calculate_sha256(DATASET)

    source_unchanged = (
        final_stat.st_size == initial_stat.st_size
        and final_stat.st_mtime_ns == initial_stat.st_mtime_ns
        and final_hash == dataset_hash
    )

    earliest_text = (
        earliest.isoformat() if earliest else None
    )

    latest_text = (
        latest.isoformat() if latest else None
    )

    normalized_event_counts = {
        str(event_id): event_counts[str(event_id)]
        for event_id in sorted(TARGET_EVENTS)
    }

    expected_event_counts = {
        str(event_id): source["valid_event_counts"][
            str(event_id)
        ]
        for event_id in sorted(TARGET_EVENTS)
    }

    checks = {
        "source_integrity_preserved": source_unchanged,

        "total_record_count_matches": (
            total_records == source["total_records"]
        ),

        "target_record_count_matches": (
            target_records == source["target_records"]
        ),

        "normalized_record_count_matches": (
            normalized_records
            == source[
                "provisionally_valid_unique_target_records"
            ]
        ),

        "timestamp_evidence_count_matches": (
            normalized_records == timestamps["exact_matches"]
        ),

        "event_distribution_matches": (
            normalized_event_counts == expected_event_counts
        ),

        "no_blank_lines": blank_lines == 0,

        "no_malformed_records": malformed_records == 0,

        "no_rejected_target_records": rejected_records == 0,

        "no_duplicate_identities": duplicate_records == 0,

        "event_accounting_matches": (
            target_records
            == normalized_records
            + rejected_records
            + duplicate_records
        ),

        "host_count_matches": (
            len(hosts) == source["unique_target_hosts"]
        ),

        "process_group_count_matches": (
            len(process_events)
            == source["unique_process_groups"]
        ),

        "event_combinations_match": (
            dict(combinations)
            == source["event_type_combinations"]
        ),

        "multi_event_group_count_matches": (
            multi_event_groups
            == source["multi_event_type_process_groups"]
        ),

        "temporal_group_count_matches": (
            temporal_groups
            == source[
                "groups_with_distinct_event_types_within_30_seconds"
            ]
        ),

        "earliest_timestamp_matches": (
            earliest_text
            == source["earliest_target_timestamp"]
        ),

        "latest_timestamp_matches": (
            latest_text
            == source["latest_target_timestamp"]
        ),
    }

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "13.3",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "split": "pilot",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "filename": DATASET.name,
        "sha256": dataset_hash,
        "source_profile_sha256": calculate_sha256(
            SOURCE_PROFILE
        ),
        "timestamp_profile_sha256": calculate_sha256(
            TIMESTAMP_PROFILE
        ),
        "target_event_ids": sorted(TARGET_EVENTS),
        "total_records": total_records,
        "blank_lines": blank_lines,
        "malformed_records": malformed_records,
        "target_records": target_records,
        "normalized_records": normalized_records,
        "rejected_records": rejected_records,
        "duplicate_records": duplicate_records,
        "normalized_event_counts": normalized_event_counts,
        "rejected_event_counts": dict(
            sorted(rejected_event_counts.items())
        ),
        "normalization_error_counts": dict(
            sorted(error_counts.items())
        ),
        "normalization_success_percentage": (
            round(
                100 * normalized_records / target_records,
                6,
            )
            if target_records
            else None
        ),
        "unique_hosts": len(hosts),
        "unique_process_groups": len(process_events),
        "event_type_combinations": dict(
            sorted(combinations.items())
        ),
        "multi_event_type_process_groups": multi_event_groups,
        "groups_with_distinct_event_types_within_30_seconds": (
            temporal_groups
        ),
        "earliest_timestamp": earliest_text,
        "latest_timestamp": latest_text,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": all(checks.values()),
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "source_data_modified": not source_unchanged,
        "ground_truth_loaded": False,
        "ground_truth_matching_validated": False,
        "negative_samples_validated": False,
        "detection_rules_applied": False,
        "normalized_events_exported": False,
        "approved_for_final_evaluation": False,
    }

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=2,
            ensure_ascii=True,
        )
        file.write("\n")

    print()
    print("=" * 65)
    print("DEDALE ADAPTER VALIDATION REPORT")
    print("=" * 65)
    print(json.dumps(report, indent=2))

    print()
    print(
        f"Validation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(
        f"Evidence file: {OUTPUT.relative_to(ROOT)}"
    )

    if not all(checks.values()):
        raise SystemExit(
            "Adapter validation failed. Review the evidence report."
        )

    print("Real dataset adapter validation: PASSED")


if __name__ == "__main__":
    main()