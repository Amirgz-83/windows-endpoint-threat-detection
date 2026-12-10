"""Perform streaming structural profiling of the LMD-2023 dataset."""

import csv
import hashlib
import json
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]

DATASET = (
    ROOT
    / "data/raw/public_datasets/lmd_2023/extracted/labelled"
    / "LMD-2023 [1.75M Elements][Labelled]checked.csv"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "lmd_2023_quality_profile.json"
)

EXPECTED_SHA256 = (
    "1476624ca72ea68efacb7f177eeb50d40710822952d824e9542bc060a93eeef3"
)

TARGET_EVENT_IDS = {"1", "3", "11"}

MISSING_VALUES = {
    "",
    "-",
    "null",
    "none",
    "nan",
    "n/a",
}

COMMON_FIELDS = (
    "EventRecordID",
    "Computer",
    "UtcTime",
    "ProcessGuid",
    "ProcessId",
    "Image",
    "Label",
)

EVENT_FIELDS = {
    "1": (
        "CommandLine",
        "ParentProcessGuid",
    ),
    "3": (
        "Protocol",
        "DestinationIp",
        "DestinationPort",
    ),
    "11": (
        "TargetFilename",
    ),
}


def calculate_sha256(path: Path) -> str:
    """Calculate a file hash without loading the complete file into memory."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def is_missing(value: str) -> bool:
    """Identify candidate missing-value representations."""
    return value.strip().casefold() in MISSING_VALUES


def is_valid_guid(value: str) -> bool:
    """Check whether a value contains a nonzero UUID."""
    try:
        return UUID(value.strip()).int != 0
    except (ValueError, AttributeError):
        return False


def main() -> None:
    """Profile dataset structure and field availability."""
    started = time.perf_counter()

    if not DATASET.is_file():
        raise FileNotFoundError(DATASET)

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 65)
    print("WETD - LMD-2023 Dataset Quality Profiling")
    print("=" * 65)

    initial_stat = DATASET.stat()

    print("Verifying dataset SHA-256...")

    dataset_hash = calculate_sha256(DATASET)

    if dataset_hash != EXPECTED_SHA256:
        raise ValueError("Dataset SHA-256 mismatch.")

    print("Dataset integrity verification: PASSED")

    event_counts = Counter()
    label_counts = Counter()
    host_counts = Counter()

    missing_fields = {
        event_id: Counter()
        for event_id in sorted(TARGET_EVENT_IDS)
    }

    invalid_guid_counts = Counter()

    total_rows = 0
    malformed_rows = 0
    target_rows = 0

    csv.field_size_limit(16 * 1024 * 1024)

    with DATASET.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:
        reader = csv.reader(file, strict=True)
        columns = next(reader)

        if len(columns) != len(set(columns)):
            raise ValueError("Duplicate CSV column names.")

        required_columns = {
            "EventID",
            *COMMON_FIELDS,
        }

        for fields in EVENT_FIELDS.values():
            required_columns.update(fields)

        missing_columns = required_columns.difference(columns)

        if missing_columns:
            raise ValueError(
                f"Required columns missing: {sorted(missing_columns)}"
            )

        indices = {
            column: columns.index(column)
            for column in required_columns
        }

        for row in reader:
            total_rows += 1

            if total_rows % 250_000 == 0:
                print(f"Processed rows: {total_rows:,}")

            if len(row) != len(columns):
                malformed_rows += 1
                continue

            event_id = row[indices["EventID"]].strip()
            label = row[indices["Label"]].strip()
            computer = row[indices["Computer"]].strip()

            event_counts[event_id] += 1
            label_counts[label] += 1

            if not is_missing(computer):
                host_counts[computer.casefold()] += 1

            if event_id not in TARGET_EVENT_IDS:
                continue

            target_rows += 1

            fields = (
                *COMMON_FIELDS,
                *EVENT_FIELDS[event_id],
            )

            for field in fields:
                if is_missing(row[indices[field]]):
                    missing_fields[event_id][field] += 1

            guid = row[indices["ProcessGuid"]]

            if not is_missing(guid) and not is_valid_guid(guid):
                invalid_guid_counts[event_id] += 1

    final_stat = DATASET.stat()

    if (
        final_stat.st_size != initial_stat.st_size
        or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
    ):
        raise RuntimeError("Dataset changed during profiling.")

    target_event_counts = {
        event_id: event_counts[event_id]
        for event_id in sorted(TARGET_EVENT_IDS)
    }

    missing_field_report = {}

    for event_id in sorted(TARGET_EVENT_IDS):
        event_total = event_counts[event_id]

        missing_field_report[event_id] = {}

        for field in (*COMMON_FIELDS, *EVENT_FIELDS[event_id]):
            missing_count = missing_fields[event_id][field]

            missing_field_report[event_id][field] = {
                "missing_count": missing_count,
                "missing_percentage": (
                    round(100 * missing_count / event_total, 6)
                    if event_total
                    else None
                ),
            }

    elapsed = time.perf_counter() - started

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "12.8",
        "dataset": "LMD-2023",
        "variant": "1.75M Elements",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "filename": DATASET.name,
        "sha256": dataset_hash,
        "size_bytes": initial_stat.st_size,
        "column_count": len(columns),
        "columns": columns,
        "total_rows": total_rows,
        "well_formed_rows": total_rows - malformed_rows,
        "malformed_rows": malformed_rows,
        "event_id_counts": dict(sorted(event_counts.items())),
        "observed_label_counts": dict(sorted(label_counts.items())),
        "unique_host_count": len(host_counts),
        "target_event_counts": target_event_counts,
        "target_event_rows": target_rows,
        "target_event_percentage": (
            round(100 * target_rows / total_rows, 6)
            if total_rows
            else None
        ),
        "candidate_missing_value_tokens": sorted(MISSING_VALUES),
        "missing_fields_by_event_id": missing_field_report,
        "invalid_nonmissing_process_guid_counts": {
            event_id: invalid_guid_counts[event_id]
            for event_id in sorted(TARGET_EVENT_IDS)
        },
        "processing_seconds": round(elapsed, 6),
        "ground_truth_validated": False,
        "data_independence_validated": False,
        "approved_for_final_evaluation": False,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=True)
        file.write("\n")

    print()
    print("=" * 65)
    print("DATASET PROFILE SUMMARY")
    print("=" * 65)
    print(f"Total rows: {total_rows:,}")
    print(f"Malformed rows: {malformed_rows:,}")
    print(f"Columns: {len(columns)}")
    print(f"Unique hosts: {len(host_counts):,}")
    print(f"Target event rows: {target_rows:,}")

    print()
    print("Event ID distribution:")

    for event_id, count in sorted(event_counts.items()):
        print(f"Event ID {event_id!r}: {count:,}")

    print()
    print("Observed label distribution:")

    for label, count in sorted(label_counts.items()):
        print(f"{label!r}: {count:,}")

    print()
    print("Target event distribution:")

    for event_id, count in target_event_counts.items():
        print(f"Event ID {event_id}: {count:,}")

    print()
    print("Field completeness by event ID:")

    for event_id, fields in missing_field_report.items():
        print(f"\nEvent ID {event_id}")

        for field, metrics in fields.items():
            count = metrics["missing_count"]
            percentage = metrics["missing_percentage"]

            print(
                f"  {field}: missing={count:,}, "
                f"percentage={percentage}"
            )

    print()
    print("Invalid nonmissing ProcessGuid values:")

    for event_id in sorted(TARGET_EVENT_IDS):
        print(f"Event ID {event_id}: {invalid_guid_counts[event_id]:,}")

    print()
    print(f"Processing time: {elapsed:.3f} seconds")
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")
    print("Dataset profiling completed successfully.")


if __name__ == "__main__":
    main()