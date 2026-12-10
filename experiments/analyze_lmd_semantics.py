"""Validate LMD-2023 event semantics and correlation feasibility."""

import csv
import hashlib
import json
import time
from collections import Counter
from datetime import UTC, datetime
from ipaddress import ip_address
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
    / "lmd_2023_semantic_profile.json"
)

EXPECTED_SHA256 = (
    "1476624ca72ea68efacb7f177eeb50d40710822952d824e9542bc060a93eeef3"
)

TARGET_EVENTS = {"1", "3", "11"}
VALID_LABELS = {"0", "1", "2"}

EVENT_BITS = {
    "1": 1,
    "3": 2,
    "11": 4,
}

LABEL_BITS = {
    "0": 1,
    "1": 2,
    "2": 4,
}

REQUIRED_COLUMNS = {
    "EventID",
    "EventRecordID",
    "Computer",
    "UtcTime",
    "ProcessGuid",
    "ProcessId",
    "Image",
    "Label",
    "ParentProcessGuid",
    "CommandLine",
    "DestinationIp",
    "DestinationPort",
    "Protocol",
    "TargetFilename",
}

MISSING_VALUES = {
    "",
    "-",
    "null",
    "none",
    "nan",
    "n/a",
}


def calculate_sha256(path: Path) -> str:
    """Calculate SHA-256 using bounded reads."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def is_missing(value: str) -> bool:
    """Check preliminary missing-value tokens."""
    return value.strip().casefold() in MISSING_VALUES


def parse_guid(value: str) -> UUID:
    """Parse a nonzero process UUID."""
    guid = UUID(value.strip())

    if guid.int == 0:
        raise ValueError("Zero UUID.")

    return guid


def parse_timestamp(value: str) -> datetime:
    """Parse a timestamp from the Sysmon UtcTime column."""
    timestamp = datetime.fromisoformat(value.strip())

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)

    return timestamp.astimezone(UTC)


def parse_integer(
    value: str,
    minimum: int,
    maximum: int | None = None,
) -> int:
    """Parse an integer within the permitted range."""
    number = int(value.strip())

    if number < minimum:
        raise ValueError("Integer below minimum.")

    if maximum is not None and number > maximum:
        raise ValueError("Integer above maximum.")

    return number


def validate_row(
    row: dict[str, str],
) -> tuple[list[str], UUID | None, datetime | None]:
    """Collect semantic validation errors for one target event."""
    errors = []

    guid = None
    timestamp = None

    try:
        guid = parse_guid(row["ProcessGuid"])
    except ValueError:
        errors.append("invalid_process_guid")

    try:
        timestamp = parse_timestamp(row["UtcTime"])
    except (ValueError, OverflowError):
        errors.append("invalid_timestamp")

    try:
        parse_integer(row["ProcessId"], 0)
    except ValueError:
        errors.append("invalid_process_id")

    try:
        parse_integer(row["EventRecordID"], 1)
    except ValueError:
        errors.append("invalid_record_id")

    if is_missing(row["Computer"]):
        errors.append("missing_computer")

    if is_missing(row["Image"]):
        errors.append("missing_image")

    if row["Label"].strip() not in VALID_LABELS:
        errors.append("unknown_label")

    event_id = row["EventID"].strip()

    if event_id == "1":
        try:
            UUID(row["ParentProcessGuid"].strip())
        except ValueError:
            errors.append("invalid_parent_process_guid")

        if is_missing(row["CommandLine"]):
            errors.append("missing_command_line")

    elif event_id == "3":
        try:
            ip_address(row["DestinationIp"].strip())
        except ValueError:
            errors.append("invalid_destination_ip")

        try:
            parse_integer(row["DestinationPort"], 0, 65535)
        except ValueError:
            errors.append("invalid_destination_port")

        protocol = row["Protocol"].strip().casefold()

        if protocol not in {"tcp", "udp"}:
            errors.append("unexpected_network_protocol")

    elif event_id == "11" and is_missing(row["TargetFilename"]):
        errors.append("missing_target_filename")

    return errors, guid, timestamp


def main() -> None:
    """Profile target event semantics and process-level grouping."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    initial_stat = DATASET.stat()

    dataset_hash = calculate_sha256(DATASET)

    if dataset_hash != EXPECTED_SHA256:
        raise ValueError("Dataset SHA-256 mismatch.")

    print("Dataset integrity verification: PASSED")

    error_counts = Counter()
    rejected_by_event = Counter()
    rejected_by_label = Counter()
    valid_by_event = Counter()
    valid_by_label = Counter()
    valid_event_label_counts = Counter()

    process_event_masks = {}
    process_label_masks = {}
    process_event_counts = Counter()

    seen_records = set()

    total_rows = 0
    target_rows = 0
    valid_rows = 0
    rejected_rows = 0
    duplicate_record_keys = 0
    malformed_rows = 0

    earliest = None
    latest = None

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

        missing_columns = REQUIRED_COLUMNS.difference(columns)

        if missing_columns:
            raise ValueError(
                f"Missing required columns: {sorted(missing_columns)}"
            )

        indices = {
            field: columns.index(field)
            for field in REQUIRED_COLUMNS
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

            row = {
                field: values[index]
                for field, index in indices.items()
            }

            label = row["Label"].strip()

            errors, guid, timestamp = validate_row(row)

            if errors:
                rejected_rows += 1
                rejected_by_event[event_id] += 1
                rejected_by_label[label] += 1
                error_counts.update(errors)
                continue

            if guid is None or timestamp is None:
                raise RuntimeError("Validated row is incomplete.")

            computer = row["Computer"].strip().casefold()

            record_key = (
                computer,
                int(row["EventRecordID"]),
            )

            if record_key in seen_records:
                duplicate_record_keys += 1

            seen_records.add(record_key)

            valid_rows += 1

            valid_by_event[event_id] += 1
            valid_by_label[label] += 1
            valid_event_label_counts[(event_id, label)] += 1

            process_key = (computer, guid)

            process_event_masks[process_key] = (
                process_event_masks.get(process_key, 0)
                | EVENT_BITS[event_id]
            )

            process_label_masks[process_key] = (
                process_label_masks.get(process_key, 0)
                | LABEL_BITS[label]
            )

            process_event_counts[process_key] += 1

            if earliest is None or timestamp < earliest:
                earliest = timestamp

            if latest is None or timestamp > latest:
                latest = timestamp

    final_stat = DATASET.stat()

    if (
        final_stat.st_size != initial_stat.st_size
        or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
    ):
        raise RuntimeError("Dataset changed during analysis.")

    event_combination_counts = Counter()

    for mask in process_event_masks.values():
        combination = "+".join(
            event_id
            for event_id in ("1", "3", "11")
            if mask & EVENT_BITS[event_id]
        )

        event_combination_counts[combination] += 1

    mixed_label_groups = sum(
        mask.bit_count() > 1
        for mask in process_label_masks.values()
    )

    multi_event_groups = sum(
        mask.bit_count() >= 2
        for mask in process_event_masks.values()
    )

    all_three_event_groups = sum(
        mask == 7
        for mask in process_event_masks.values()
    )

    label_combination_counts = Counter()

    for mask in process_label_masks.values():
        combination = "+".join(
            label
            for label in ("0", "1", "2")
            if mask & LABEL_BITS[label]
        )

        label_combination_counts[combination] += 1

    elapsed = time.perf_counter() - started

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "12.9",
        "dataset": "LMD-2023",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "sha256": dataset_hash,
        "total_rows": total_rows,
        "malformed_rows": malformed_rows,
        "target_rows": target_rows,
        "provisionally_valid_target_rows": valid_rows,
        "rejected_target_rows": rejected_rows,
        "semantic_error_counts": dict(sorted(error_counts.items())),
        "rejected_by_event": dict(sorted(rejected_by_event.items())),
        "rejected_by_label": dict(sorted(rejected_by_label.items())),
        "valid_by_event": dict(sorted(valid_by_event.items())),
        "valid_by_label": dict(sorted(valid_by_label.items())),
        "valid_event_label_counts": {
            event_id: {
                label: valid_event_label_counts[(event_id, label)]
                for label in sorted(VALID_LABELS)
            }
            for event_id in ("1", "3", "11")
        },
        "unique_host_record_keys": len(seen_records),
        "repeated_host_record_key_rows": duplicate_record_keys,
        "unique_process_groups": len(process_event_masks),
        "multi_event_type_process_groups": multi_event_groups,
        "all_three_event_type_process_groups": all_three_event_groups,
        "mixed_label_process_groups": mixed_label_groups,
        "event_combination_counts": dict(
            sorted(event_combination_counts.items())
        ),
        "label_combination_counts": dict(
            sorted(label_combination_counts.items())
        ),
        "largest_process_group_event_count": max(
            process_event_counts.values(),
            default=0,
        ),
        "earliest_timestamp_utc": (
            earliest.isoformat() if earliest else None
        ),
        "latest_timestamp_utc": (
            latest.isoformat() if latest else None
        ),
        "processing_seconds": round(elapsed, 6),
        "duplicate_resolution_completed": False,
        "temporal_correlation_feasibility_validated": False,
        "ground_truth_independently_validated": False,
        "data_independence_validated": False,
        "approved_for_final_evaluation": False,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=True)
        file.write("\n")

    print()
    print("=" * 65)
    print("WETD - SEMANTIC PROFILE SUMMARY")
    print("=" * 65)
    print(json.dumps(report, indent=2, ensure_ascii=True))
    print()
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")
    print("Semantic profiling completed successfully.")


if __name__ == "__main__":
    main()