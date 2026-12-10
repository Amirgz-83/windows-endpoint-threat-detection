"""Investigate timestamp formats and repeated event identities."""

import csv
import hashlib
import json
import re
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DATASET = (
    ROOT
    / "data/raw/public_datasets/lmd_2023/extracted/labelled"
    / "LMD-2023 [1.75M Elements][Labelled]checked.csv"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "lmd_2023_timestamp_analysis.json"
)

EXPECTED_SHA256 = (
    "1476624ca72ea68efacb7f177eeb50d40710822952d824e9542bc060a93eeef3"
)

TARGET_EVENTS = {"1", "3", "11"}

PARTIAL_TIME_PATTERN = re.compile(
    r"^[0-5]\d:[0-5]\d(?:\.\d+)?$"
)

FULL_TIME_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
)


def calculate_sha256(path: Path) -> str:
    """Calculate SHA-256 using bounded reads."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def classify_timestamp(value: str) -> str:
    """Classify a timestamp without reconstructing missing information."""
    value = value.strip()

    if value.casefold() in {"", "0", "-", "null", "nan", "none"}:
        return "missing_or_placeholder"

    if PARTIAL_TIME_PATTERN.fullmatch(value):
        return "partial_minute_second"

    if FULL_TIME_PATTERN.match(value):
        try:
            datetime.fromisoformat(value)
        except ValueError:
            return "invalid_full_timestamp"

        return "full_timestamp"

    return "other_format"


def main() -> None:
    """Analyze timestamp formats and repeated host-record identities."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    initial_stat = DATASET.stat()

    dataset_hash = calculate_sha256(DATASET)

    if dataset_hash != EXPECTED_SHA256:
        raise ValueError("Dataset SHA-256 mismatch.")

    print("Dataset integrity verification: PASSED")

    system_time_formats = Counter()
    utc_time_formats = Counter()
    timezone_formats = Counter()

    first_seen = {}

    repeated_keys = set()

    repeated_rows = 0
    repeated_with_changed_system_time = 0
    repeated_with_changed_utc_time = 0
    repeated_with_changed_event_id = 0
    repeated_with_changed_process_guid = 0
    repeated_with_changed_label = 0

    timestamp_difference_buckets = Counter()
    system_time_backward_steps = 0

    total_rows = 0
    target_rows = 0
    malformed_rows = 0
    invalid_record_keys = 0

    previous_time_by_host = {}

    earliest = None
    latest = None

    csv.field_size_limit(16 * 1024 * 1024)

    required_fields = {
        "SystemTime",
        "UtcTime",
        "Computer",
        "EventRecordID",
        "EventID",
        "ProcessGuid",
        "Label",
    }

    with DATASET.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:
        reader = csv.reader(file, strict=True)
        columns = next(reader)

        if len(columns) != len(set(columns)):
            raise ValueError("Duplicate CSV column names.")

        missing = required_fields.difference(columns)

        if missing:
            raise ValueError(f"Missing columns: {sorted(missing)}")

        indices = {
            field: columns.index(field)
            for field in required_fields
        }

        for values in reader:
            total_rows += 1

            if total_rows % 250_000 == 0:
                print(f"Processed rows: {total_rows:,}")

            if len(values) != len(columns):
                malformed_rows += 1
                continue

            event_id = values[indices["EventID"]].strip()

            if event_id not in TARGET_EVENTS:
                continue

            target_rows += 1

            system_value = values[indices["SystemTime"]].strip()
            utc_value = values[indices["UtcTime"]].strip()

            system_format = classify_timestamp(system_value)
            utc_format = classify_timestamp(utc_value)

            system_time_formats[system_format] += 1
            utc_time_formats[utc_format] += 1

            computer = values[indices["Computer"]].strip().casefold()

            if not computer or computer in {"0", "-", "nan", "null"}:
                invalid_record_keys += 1
                continue

            timestamp = None

            if system_format == "full_timestamp":
                timestamp = datetime.fromisoformat(system_value)

                if timestamp.tzinfo is None:
                    timezone_formats["timezone_unspecified"] += 1

                    # Used only as a numeric comparison coordinate.
                    # This does not establish UTC provenance.
                    timestamp = timestamp.replace(tzinfo=UTC)
                else:
                    timezone_formats["timezone_explicit"] += 1
                    timestamp = timestamp.astimezone(UTC)

                if earliest is None or timestamp < earliest:
                    earliest = timestamp

                if latest is None or timestamp > latest:
                    latest = timestamp

                previous = previous_time_by_host.get(computer)

                if previous is not None and timestamp < previous:
                    system_time_backward_steps += 1

                previous_time_by_host[computer] = timestamp

            try:
                record_id = int(values[indices["EventRecordID"]])

                if record_id <= 0:
                    raise ValueError("Nonpositive record ID.")

            except ValueError:
                invalid_record_keys += 1
                continue

            process_guid = values[indices["ProcessGuid"]].strip().casefold()
            label = values[indices["Label"]].strip()

            key = (computer, record_id)

            current = (
                system_value,
                utc_value,
                event_id,
                process_guid,
                label,
                timestamp,
            )

            if key not in first_seen:
                first_seen[key] = current
                continue

            repeated_rows += 1
            repeated_keys.add(key)

            original = first_seen[key]

            if original[0] != system_value:
                repeated_with_changed_system_time += 1

            if original[1] != utc_value:
                repeated_with_changed_utc_time += 1

            if original[2] != event_id:
                repeated_with_changed_event_id += 1

            if original[3] != process_guid:
                repeated_with_changed_process_guid += 1

            if original[4] != label:
                repeated_with_changed_label += 1

            original_time = original[5]

            if timestamp is not None and original_time is not None:
                difference = abs(
                    (timestamp - original_time).total_seconds()
                )

                if difference == 0:
                    bucket = "0_seconds"
                elif difference <= 1:
                    bucket = "over_0_to_1_second"
                elif difference <= 30:
                    bucket = "over_1_to_30_seconds"
                elif difference <= 60:
                    bucket = "over_30_to_60_seconds"
                elif difference <= 3600:
                    bucket = "over_60_to_3600_seconds"
                else:
                    bucket = "over_3600_seconds"

                timestamp_difference_buckets[bucket] += 1

    final_stat = DATASET.stat()

    if (
        final_stat.st_size != initial_stat.st_size
        or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
    ):
        raise RuntimeError("Dataset changed during analysis.")

    elapsed = time.perf_counter() - started

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "12.9.2",
        "dataset": "LMD-2023",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "sha256": dataset_hash,
        "total_rows": total_rows,
        "target_rows": target_rows,
        "malformed_rows": malformed_rows,
        "invalid_record_keys": invalid_record_keys,
        "system_time_formats": dict(sorted(system_time_formats.items())),
        "utc_time_formats": dict(sorted(utc_time_formats.items())),
        "system_time_timezone_formats": dict(sorted(timezone_formats.items())),
        "unique_host_record_keys": len(first_seen),
        "repeated_host_record_keys": len(repeated_keys),
        "additional_rows_with_repeated_keys": repeated_rows,
        "repeated_rows_with_changed_system_time": (
            repeated_with_changed_system_time
        ),
        "repeated_rows_with_changed_utc_time": (
            repeated_with_changed_utc_time
        ),
        "repeated_rows_with_changed_event_id": (
            repeated_with_changed_event_id
        ),
        "repeated_rows_with_changed_process_guid": (
            repeated_with_changed_process_guid
        ),
        "repeated_rows_with_changed_label": (
            repeated_with_changed_label
        ),
        "system_time_difference_buckets": dict(
            sorted(timestamp_difference_buckets.items())
        ),
        "system_time_backward_steps_by_host": (
            system_time_backward_steps
        ),
        "earliest_system_time_comparison_coordinate": (
            earliest.isoformat() if earliest else None
        ),
        "latest_system_time_comparison_coordinate": (
            latest.isoformat() if latest else None
        ),
        "comparison_note": (
            "Repeated records are compared with the first encountered "
            "row sharing the same host and record ID."
        ),
        "timezone_note": (
            "Timezone-unspecified timestamps are provisionally assigned "
            "UTC only for numeric comparisons. Actual timezone and "
            "timestamp provenance remain unverified."
        ),
        "processing_seconds": round(elapsed, 6),
        "timestamp_provenance_verified": False,
        "system_time_approved_for_correlation": False,
        "duplicate_resolution_completed": False,
        "source_dataset_modified": False,
        "approved_for_final_evaluation": False,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=True)
        file.write("\n")

    print()
    print("=" * 65)
    print("WETD - TIMESTAMP PROVENANCE ANALYSIS")
    print("=" * 65)
    print(json.dumps(report, indent=2, ensure_ascii=True))
    print()
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")
    print("Timestamp analysis completed successfully.")


if __name__ == "__main__":
    main()