"""Qualify DEDALE ground truth for offline Sysmon evaluation."""

import hashlib
import json
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]

DATASET_ROOT = (
    ROOT
    / "data/raw/public_datasets/dedale/extracted/system_labels"
)

CLIENTS_ROOT = DATASET_ROOT / "clients_1_and_2"

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_ground_truth_profile.json"
)

FILES = {
    "class_1": "malicious_events_class_1.jsonl",
    "class_1_and_2": "malicious_events_class_1_and_2.jsonl",
}

EXPECTED_MD5 = {
    "class_1": "832a8690ae6d085e913fbf838aaef343",
    "class_1_and_2": "779ac20a1e20027cd2f132f4f97b3936",
}

TARGET_EVENTS = {1, 3, 11}

SYSMON_PROVIDER = "microsoft-windows-sysmon"

COMMON_FIELDS = (
    "ProcessGuid",
    "ProcessId",
    "Image",
    "UtcTime",
)

EVENT_FIELDS = {
    1: (
        "CommandLine",
        "ParentProcessGuid",
    ),
    3: (
        "DestinationIp",
        "DestinationPort",
        "Protocol",
    ),
    11: (
        "TargetFilename",
    ),
}


def calculate_hash(path: Path, algorithm: str) -> str:
    """Calculate a file checksum using bounded reads."""
    digest = hashlib.new(algorithm)

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def record_digest(record: dict) -> str:
    """Calculate a deterministic digest of a JSON record."""
    content = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )

    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()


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


def valid_guid(value) -> bool:
    """Validate a nonzero process UUID."""
    if not isinstance(value, str):
        return False

    try:
        return UUID(value.strip()).int != 0
    except ValueError:
        return False


def timestamp_kind(value) -> str:
    """Classify timestamps without assuming timezone provenance."""
    if not isinstance(value, str):
        return "missing_or_invalid"

    try:
        timestamp = datetime.fromisoformat(value.strip())
    except (ValueError, OverflowError):
        return "missing_or_invalid"

    if timestamp.tzinfo is None:
        return "timezone_unspecified"

    return "timezone_explicit"


def profile_file(
    path: Path,
    expected_md5: str,
) -> tuple[dict, Counter]:
    """Profile one labelled JSONL file."""
    started = time.perf_counter()

    actual_md5 = calculate_hash(path, "md5")

    if actual_md5 != expected_md5:
        raise ValueError(f"MD5 mismatch: {path.name}")

    initial_stat = path.stat()

    provider_counts = Counter()
    channel_counts = Counter()
    sysmon_event_counts = Counter()
    timestamp_formats = Counter()
    utc_time_formats = Counter()

    missing_fields = {
        event_id: Counter()
        for event_id in sorted(TARGET_EVENTS)
    }

    invalid_guid_counts = Counter()
    event_data_fields = Counter()

    hosts = set()
    process_groups = set()

    seen_records = {}
    seen_digests = Counter()

    total_records = 0
    blank_lines = 0
    malformed_records = 0
    sysmon_records = 0
    target_records = 0
    invalid_identity_records = 0
    repeated_identity_records = 0
    conflicting_identity_records = 0

    with path.open(
        "r",
        encoding="utf-8-sig",
    ) as file:
        for line in file:
            if not line.strip():
                blank_lines += 1
                continue

            total_records += 1

            try:
                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError("JSON root is not an object.")

            except (ValueError, TypeError):
                malformed_records += 1
                continue

            digest = record_digest(record)
            seen_digests[digest] += 1

            winlog = record.get("winlog")

            if not isinstance(winlog, dict):
                provider_counts["non_winlog_record"] += 1
                continue

            provider = str(
                winlog.get("provider_name", "")
            ).strip()

            channel = str(
                winlog.get("channel", "")
            ).strip()

            provider_counts[provider or "missing"] += 1
            channel_counts[channel or "missing"] += 1

            if provider.casefold() != SYSMON_PROVIDER:
                continue

            sysmon_records += 1

            event_id = winlog.get("event_id")

            sysmon_event_counts[str(event_id)] += 1

            if event_id not in TARGET_EVENTS:
                continue

            target_records += 1

            computer = winlog.get("computer_name")
            record_id = winlog.get("record_id")

            if isinstance(computer, str) and computer.strip():
                host = computer.strip().casefold()
                hosts.add(host)
            else:
                host = None

            if (
                host is not None
                and channel
                and type(record_id) is int
                and record_id > 0
            ):
                identity = (
                    host,
                    channel.casefold(),
                    record_id,
                )

                if identity in seen_records:
                    repeated_identity_records += 1

                    if seen_records[identity] != digest:
                        conflicting_identity_records += 1
                else:
                    seen_records[identity] = digest
            else:
                invalid_identity_records += 1

            timestamp_formats[
                timestamp_kind(record.get("@timestamp"))
            ] += 1

            event_data = winlog.get("event_data")

            if not isinstance(event_data, dict):
                event_data = {}

            event_data_fields.update(event_data.keys())

            for field in (
                *COMMON_FIELDS,
                *EVENT_FIELDS[event_id],
            ):
                if not is_present(event_data.get(field)):
                    missing_fields[event_id][field] += 1

            guid = event_data.get("ProcessGuid")

            if valid_guid(guid):
                if host is not None:
                    process_groups.add(
                        (host, UUID(guid.strip()))
                    )
            else:
                invalid_guid_counts[event_id] += 1

            utc_time_formats[
                timestamp_kind(event_data.get("UtcTime"))
            ] += 1

    final_stat = path.stat()

    if (
        final_stat.st_size != initial_stat.st_size
        or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
    ):
        raise RuntimeError("Dataset changed during profiling.")

    report = {
        "filename": path.name,
        "size_bytes": initial_stat.st_size,
        "md5": actual_md5,
        "md5_match": True,
        "sha256": calculate_hash(path, "sha256"),
        "total_records": total_records,
        "malformed_records": malformed_records,
        "blank_lines": blank_lines,
        "provider_counts": dict(sorted(provider_counts.items())),
        "channel_counts": dict(sorted(channel_counts.items())),
        "sysmon_records": sysmon_records,
        "sysmon_event_counts": dict(
            sorted(sysmon_event_counts.items())
        ),
        "target_sysmon_records": target_records,
        "target_event_counts": {
            str(event_id): sysmon_event_counts[str(event_id)]
            for event_id in sorted(TARGET_EVENTS)
        },
        "unique_target_hosts": len(hosts),
        "unique_target_process_groups": len(process_groups),
        "unique_target_identity_keys": len(seen_records),
        "invalid_target_identity_records": invalid_identity_records,
        "repeated_target_identity_records": repeated_identity_records,
        "conflicting_target_identity_records": (
            conflicting_identity_records
        ),
        "target_timestamp_formats": dict(timestamp_formats),
        "target_sysmon_utc_time_formats": dict(utc_time_formats),
        "missing_event_data_fields": {
            str(event_id): {
                field: missing_fields[event_id][field]
                for field in (
                    *COMMON_FIELDS,
                    *EVENT_FIELDS[event_id],
                )
            }
            for event_id in sorted(TARGET_EVENTS)
        },
        "invalid_process_guid_counts": {
            str(event_id): invalid_guid_counts[event_id]
            for event_id in sorted(TARGET_EVENTS)
        },
        "observed_event_data_fields": dict(
            sorted(event_data_fields.items())
        ),
        "unique_json_record_digests": len(seen_digests),
        "additional_exact_record_occurrences": (
            sum(seen_digests.values()) - len(seen_digests)
        ),
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
    }

    return report, seen_digests


def main() -> None:
    """Validate label files and compare class membership."""
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 65)
    print("WETD - DEDALE Ground Truth Qualification")
    print("=" * 65)

    profiles = {}
    digests = {}

    for name, filename in FILES.items():
        path = CLIENTS_ROOT / filename

        print(f"Profiling {name}: {filename}")

        profile, record_digests = profile_file(
            path,
            EXPECTED_MD5[name],
        )

        profiles[name] = profile
        digests[name] = record_digests

        print(f"Records: {profile['total_records']:,}")
        print(f"Sysmon records: {profile['sysmon_records']:,}")
        print(
            "Target Sysmon records: "
            f"{profile['target_sysmon_records']:,}"
        )

    strict = digests["class_1"]
    extended = digests["class_1_and_2"]

    intersection = strict & extended
    strict_only = strict - extended
    extended_only = extended - strict

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "12.13",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "scope": "clients_1_and_2",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "target_event_ids": sorted(TARGET_EVENTS),
        "profiles": profiles,
        "class_membership_comparison": {
            "comparison_method": "canonical_json_sha256_multiset",
            "shared_record_occurrences": sum(
                intersection.values()
            ),
            "class_1_only_occurrences": sum(
                strict_only.values()
            ),
            "class_1_and_2_only_occurrences": sum(
                extended_only.values()
            ),
            "class_1_is_exact_multiset_subset": not strict_only,
        },
        "source_logs_available": False,
        "ground_truth_matching_validated": False,
        "timestamp_provenance_validated": False,
        "negative_samples_validated": False,
        "approved_for_final_evaluation": False,
        "source_data_modified": False,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=True)
        file.write("\n")

    print()
    print("=" * 65)
    print("DEDALE GROUND TRUTH PROFILE")
    print("=" * 65)
    print(json.dumps(report, indent=2, ensure_ascii=True))
    print()
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")
    print("Ground truth profiling completed successfully.")


if __name__ == "__main__":
    main()
    