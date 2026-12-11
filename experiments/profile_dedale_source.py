"""Profile compressed DEDALE Winlogbeat source logs."""

import bz2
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
    / "data/raw/public_datasets/dedale/winlogbeat"
    / "D3_H15_2024-12-25T15_winlogbeat_F64.jsonl.bz2"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_day03_hour15_source_profile.json"
)

EXPECTED_SHA256 = (
    "51a6bc7640d035f0daa598190692e8143"
    "c1b86f1bbbfe8f9b37980ce29ae43c6"
)

SYSMON_PROVIDER = "microsoft-windows-sysmon"
SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"

TARGET_EVENTS = {1, 3, 11}

COMMON_FIELDS = (
    "@timestamp",
    "winlog.computer_name",
    "winlog.record_id",
    "process.entity_id",
    "process.pid",
    "process.executable",
)

EVENT_FIELDS = {
    1: (
        "process.command_line",
        "process.parent.entity_id",
    ),
    3: (
        "destination.ip",
        "destination.port",
        "network.transport",
    ),
    11: (
        "file.path",
    ),
}

EVENT_BITS = {
    1: 1,
    3: 2,
    11: 4,
}


def calculate_sha256(path: Path) -> str:
    """Calculate SHA-256 without loading the entire file."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def get_field(record: dict, path: str):
    """Retrieve a nested ECS field."""
    value = record

    for part in path.split("."):
        if not isinstance(value, dict):
            return None

        value = value.get(part)

    return value


def is_present(value) -> bool:
    """Check preliminary field availability."""
    if value is None:
        return False

    if isinstance(value, str):
        return value.strip().casefold() not in {
            "",
            "-",
            "null",
            "none",
            "nan",
            "n/a",
        }

    return True


def parse_guid(value) -> UUID:
    """Parse a nonzero process UUID."""
    if not isinstance(value, str):
        raise ValueError("UUID must be a string.")

    guid = UUID(value.strip())

    if guid.int == 0:
        raise ValueError("Zero process UUID.")

    return guid


def parse_timestamp(value) -> datetime:
    """Parse a timezone-aware ECS timestamp."""
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string.")

    timestamp = datetime.fromisoformat(value.strip())

    if timestamp.tzinfo is None:
        raise ValueError("Timestamp timezone is missing.")

    return timestamp.astimezone(UTC)


def record_digest(record: dict) -> bytes:
    """Calculate a deterministic digest of a JSON object."""
    canonical = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).digest()


def main() -> None:
    """Profile compressed source telemetry."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    initial_stat = DATASET.stat()

    dataset_hash = calculate_sha256(DATASET)

    if dataset_hash != EXPECTED_SHA256:
        raise ValueError("Dataset SHA-256 mismatch.")

    print("=" * 65)
    print("WETD - DEDALE SOURCE LOG QUALIFICATION")
    print("=" * 65)
    print("Dataset integrity verification: PASSED")

    provider_counts = Counter()
    event_counts = Counter()
    error_counts = Counter()
    valid_event_counts = Counter()
    rejected_event_counts = Counter()

    missing_fields = {
        event_id: Counter()
        for event_id in sorted(TARGET_EVENTS)
    }

    seen_records = {}
    process_masks = {}
    process_times = {}

    hosts = set()

    total_records = 0
    blank_lines = 0
    malformed_records = 0
    sysmon_records = 0
    target_records = 0
    rejected_records = 0
    valid_records = 0
    duplicate_records = 0
    conflicting_records = 0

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

            provider = get_field(
                record,
                "winlog.provider_name",
            )

            if not isinstance(provider, str):
                provider_counts["non_winlog_or_missing"] += 1
                continue

            provider_counts[provider] += 1

            if provider.casefold() != SYSMON_PROVIDER:
                continue

            sysmon_records += 1

            event_id = get_field(
                record,
                "winlog.event_id",
            )

            event_counts[str(event_id)] += 1

            if (
                type(event_id) is not int
                or event_id not in TARGET_EVENTS
            ):
                continue

            target_records += 1

            errors = []

            for field in (
                *COMMON_FIELDS,
                *EVENT_FIELDS[event_id],
            ):
                if not is_present(get_field(record, field)):
                    missing_fields[event_id][field] += 1
                    errors.append(f"missing:{field}")

            guid = None
            timestamp = None

            try:
                guid = parse_guid(
                    get_field(record, "process.entity_id")
                )
            except ValueError:
                errors.append("invalid_process_guid")

            try:
                timestamp = parse_timestamp(
                    record.get("@timestamp")
                )
            except (ValueError, OverflowError):
                errors.append("invalid_timestamp")

            computer = get_field(
                record,
                "winlog.computer_name",
            )

            if (
                not isinstance(computer, str)
                or not computer.strip()
            ):
                errors.append("invalid_computer")

            channel = get_field(
                record,
                "winlog.channel",
            )

            if (
                not isinstance(channel, str)
                or channel.casefold() != SYSMON_CHANNEL
            ):
                errors.append("invalid_channel")

            record_id = get_field(
                record,
                "winlog.record_id",
            )

            if (
                type(record_id) is not int
                or record_id <= 0
            ):
                errors.append("invalid_record_id")

            pid = get_field(record, "process.pid")

            if type(pid) is not int or pid < 0:
                errors.append("invalid_process_id")

            image = get_field(
                record,
                "process.executable",
            )

            if not isinstance(image, str) or not image.strip():
                errors.append("invalid_process_image")

            if event_id == 1:
                parent = get_field(
                    record,
                    "process.parent.entity_id",
                )

                try:
                    if not isinstance(parent, str):
                        raise ValueError("Invalid parent UUID.")

                    UUID(parent.strip())

                except ValueError:
                    errors.append("invalid_parent_guid")

                command = get_field(
                    record,
                    "process.command_line",
                )

                if not isinstance(command, str):
                    errors.append("invalid_command_line_type")

            elif event_id == 3:
                destination = get_field(
                    record,
                    "destination.ip",
                )

                try:
                    if not isinstance(destination, str):
                        raise ValueError("Invalid IP type.")

                    ip_address(destination)

                except ValueError:
                    errors.append("invalid_destination_ip")

                port = get_field(
                    record,
                    "destination.port",
                )

                if (
                    type(port) is not int
                    or not 0 <= port <= 65535
                ):
                    errors.append("invalid_destination_port")

                protocol = get_field(
                    record,
                    "network.transport",
                )

                if (
                    not isinstance(protocol, str)
                    or protocol.casefold() not in {"tcp", "udp"}
                ):
                    errors.append("invalid_network_protocol")

            elif event_id == 11:
                filename = get_field(record, "file.path")

                if (
                    not isinstance(filename, str)
                    or not filename.strip()
                ):
                    errors.append("invalid_target_filename")

            if errors:
                rejected_records += 1
                rejected_event_counts[str(event_id)] += 1
                error_counts.update(set(errors))
                continue

            if guid is None or timestamp is None:
                raise RuntimeError("Validated event is incomplete.")

            host = computer.strip().casefold()

            identity = (
                host,
                channel.casefold(),
                record_id,
            )

            digest = record_digest(record)

            if identity in seen_records:
                duplicate_records += 1

                if seen_records[identity] != digest:
                    conflicting_records += 1

                continue

            seen_records[identity] = digest

            valid_records += 1
            valid_event_counts[str(event_id)] += 1

            hosts.add(host)

            process_key = (host, guid)

            process_masks[process_key] = (
                process_masks.get(process_key, 0)
                | EVENT_BITS[event_id]
            )

            process_times.setdefault(
                process_key,
                [],
            ).append((timestamp, event_id))

            if earliest is None or timestamp < earliest:
                earliest = timestamp

            if latest is None or timestamp > latest:
                latest = timestamp

    combinations = Counter()

    for mask in process_masks.values():
        combination = "+".join(
            str(event_id)
            for event_id in (1, 3, 11)
            if mask & EVENT_BITS[event_id]
        )

        combinations[combination] += 1

    groups_with_temporal_overlap = 0

    for events in process_times.values():
        events.sort()

        for previous, current in zip(events, events[1:], strict=False):
            difference = (
                current[0] - previous[0]
            ).total_seconds()

            if (
                previous[1] != current[1]
                and 0 <= difference <= 30
            ):
                groups_with_temporal_overlap += 1
                break

    final_stat = DATASET.stat()

    if (
        final_stat.st_size != initial_stat.st_size
        or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
    ):
        raise RuntimeError("Dataset changed during profiling.")

    if target_records != (
        valid_records + rejected_records + duplicate_records
    ):
        raise RuntimeError("Target event accounting mismatch.")

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "12.16",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "split": "pilot",
        "day": 3,
        "hour": 15,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "filename": DATASET.name,
        "sha256": dataset_hash,
        "compressed_size_bytes": initial_stat.st_size,
        "streaming_decompression": True,
        "total_records": total_records,
        "blank_lines": blank_lines,
        "malformed_records": malformed_records,
        "provider_counts": dict(sorted(provider_counts.items())),
        "sysmon_records": sysmon_records,
        "sysmon_event_counts": dict(sorted(event_counts.items())),
        "target_records": target_records,
        "provisionally_valid_unique_target_records": valid_records,
        "rejected_target_records": rejected_records,
        "additional_repeated_identity_records": duplicate_records,
        "conflicting_identity_records": conflicting_records,
        "valid_event_counts": {
            str(event_id): valid_event_counts[str(event_id)]
            for event_id in sorted(TARGET_EVENTS)
        },
        "rejected_event_counts": {
            str(event_id): rejected_event_counts[str(event_id)]
            for event_id in sorted(TARGET_EVENTS)
        },
        "validation_error_counts": dict(
            sorted(error_counts.items())
        ),
        "missing_fields_by_event_id": {
            str(event_id): {
                field: missing_fields[event_id][field]
                for field in (
                    *COMMON_FIELDS,
                    *EVENT_FIELDS[event_id],
                )
            }
            for event_id in sorted(TARGET_EVENTS)
        },
        "unique_target_hosts": len(hosts),
        "unique_process_groups": len(process_masks),
        "event_type_combinations": dict(
            sorted(combinations.items())
        ),
        "multi_event_type_process_groups": sum(
            mask.bit_count() >= 2
            for mask in process_masks.values()
        ),
        "groups_with_distinct_event_types_within_30_seconds": (
            groups_with_temporal_overlap
        ),
        "earliest_target_timestamp": (
            earliest.isoformat() if earliest else None
        ),
        "latest_target_timestamp": (
            latest.isoformat() if latest else None
        ),
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "timestamp_provenance_validated": False,
        "duplicate_resolution_completed": False,
        "ground_truth_matching_validated": False,
        "negative_samples_validated": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
        "source_data_modified": False,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=True)
        file.write("\n")

    print()
    print("=" * 65)
    print("DEDALE SOURCE LOG PROFILE")
    print("=" * 65)
    print(json.dumps(report, indent=2, ensure_ascii=True))
    print()
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")
    print("Source log profiling completed successfully.")


if __name__ == "__main__":
    main()