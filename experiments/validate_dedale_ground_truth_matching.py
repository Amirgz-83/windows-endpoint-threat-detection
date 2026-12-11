"""Validate DEDALE ground truth against the original hourly source logs."""

import bz2
import hashlib
import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from wetd.dedale_adapter import normalize_dedale_event
from wetd.exceptions import EventParseError

ROOT = Path(__file__).resolve().parents[1]

DATA_ROOT = ROOT / "data/raw/public_datasets/dedale"

SOURCE = (
    DATA_ROOT
    / "winlogbeat/held_out"
    / "D15_H10_2025-01-06T10_winlogbeat_F347.jsonl.bz2"
)

LABEL_DIR = (
    DATA_ROOT
    / "extracted/system_labels/clients_1_and_2"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_ground_truth_matching_day15_hour10.json"
)

SOURCE_SHA256 = (
    "4da564a65a6d0ad498afc8f2441cefc1"
    "d4f8282c3a15ef48b493ef8cbe3ddae0"
)

LABEL_PROFILES = {
    "class_1": {
        "filename": "malicious_events_class_1.jsonl",
        "sha256": (
            "5cf5bb782f2d6304752f6b03d19e8544e"
            "1e4b21ba91372c7e15067553f1e01a6"
        ),
    },
    "class_1_and_2": {
        "filename": "malicious_events_class_1_and_2.jsonl",
        "sha256": (
            "2e74057014bf62a9b1d055d70fab03d5"
            "931b41a2600eab6fead3916c780b2a52"
        ),
    },
}

START = datetime(2025, 1, 6, 10, tzinfo=UTC)
END = START + timedelta(hours=1)

TARGET_EVENTS = {1, 11}

TARGET_HOSTS = {
    "client1.breach.local",
    "client2.breach.local",
}

SYSMON_PROVIDER = "microsoft-windows-sysmon"
SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"

EXPECTED_LABEL_COUNT = 117


def sha256_file(path: Path) -> str:
    """Calculate a file SHA-256 digest."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()


def canonical_digest(record: dict) -> str:
    """Hash JSON content independently of property order."""
    canonical = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def parse_timestamp(value: str) -> datetime:
    """Parse an explicitly timezone-aware timestamp."""
    timestamp = datetime.fromisoformat(value)

    if timestamp.utcoffset() is None:
        raise ValueError("Missing timestamp timezone.")

    return timestamp.astimezone(UTC)


def event_identity(record: dict) -> tuple:
    """Return the original Windows event identity."""
    winlog = record["winlog"]

    host = winlog["computer_name"]
    channel = winlog["channel"]
    record_id = winlog["record_id"]

    if not isinstance(host, str) or not host.strip():
        raise ValueError("Invalid computer name.")

    if not isinstance(channel, str) or not channel.strip():
        raise ValueError("Invalid channel.")

    if type(record_id) is not int or record_id <= 0:
        raise ValueError("Invalid record ID.")

    return (
        host.strip().casefold(),
        channel.casefold(),
        record_id,
    )


def is_target(record: dict) -> bool:
    """Select relevant Sysmon records from the labelled hosts."""
    winlog = record.get("winlog")

    if not isinstance(winlog, dict):
        return False

    provider = winlog.get("provider_name")
    channel = winlog.get("channel")
    event_id = winlog.get("event_id")
    host = winlog.get("computer_name")

    return (
        isinstance(provider, str)
        and provider.casefold() == SYSMON_PROVIDER
        and isinstance(channel, str)
        and channel.casefold() == SYSMON_CHANNEL
        and type(event_id) is int
        and event_id in TARGET_EVENTS
        and isinstance(host, str)
        and host.strip().casefold() in TARGET_HOSTS
    )


def load_labels(config: dict) -> dict:
    """Load labelled target records for the selected UTC hour."""
    path = LABEL_DIR / config["filename"]

    if sha256_file(path) != config["sha256"]:
        raise ValueError("Ground truth SHA-256 mismatch.")

    records = {}

    with path.open("r", encoding="utf-8-sig") as file:
        for line in file:
            if not line.strip():
                continue

            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError("Invalid ground truth record.")

            if not is_target(record):
                continue

            timestamp = parse_timestamp(record["@timestamp"])

            if not START <= timestamp < END:
                continue

            identity = event_identity(record)

            if identity in records:
                raise ValueError("Duplicate ground truth identity.")

            records[identity] = {
                "raw_digest": canonical_digest(record),
                "normalized": normalize_dedale_event(record),
            }

    if len(records) != EXPECTED_LABEL_COUNT:
        raise RuntimeError("Unexpected hourly ground truth count.")

    if sha256_file(path) != config["sha256"]:
        raise RuntimeError("Ground truth changed during loading.")

    return records


def normalized_differences(expected, actual) -> set:
    """Identify differing normalized attributes without exposing values."""
    expected_dict = expected.to_dict()
    actual_dict = actual.to_dict()

    differences = set()

    for field in expected_dict:
        if expected_dict[field] != actual_dict.get(field):
            differences.add(field)

    return differences


def main() -> None:
    """Compare original source records with published annotations."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    initial_stat = SOURCE.stat()

    if sha256_file(SOURCE) != SOURCE_SHA256:
        raise ValueError("Source SHA-256 mismatch.")

    profiles = {
        name: load_labels(config)
        for name, config in LABEL_PROFILES.items()
    }

    strict_keys = set(profiles["class_1"])
    extended_keys = set(profiles["class_1_and_2"])

    if not strict_keys <= extended_keys:
        raise RuntimeError("Strict labels are not a subset.")

    all_label_keys = strict_keys | extended_keys

    print("=" * 65)
    print("WETD - DEDALE GROUND TRUTH SOURCE MATCHING")
    print("=" * 65)
    print("Source SHA-256 verification: PASSED")
    print("Ground truth SHA-256 verification: PASSED")
    print(f"Expected labelled identities: {len(all_label_keys)}")

    total_records = 0
    blank_lines = 0
    malformed_records = 0
    scoped_records = 0
    normalization_errors = 0
    duplicate_identities = 0
    conflicting_identities = 0
    out_of_hour_records = 0

    seen_identities = {}
    matched_source = {}
    scoped_event_counts = Counter()
    normalized_event_counts = Counter()
    process_groups = set()
    observed_hosts = set()

    with bz2.open(
        SOURCE,
        "rt",
        encoding="utf-8-sig",
    ) as file:
        for line in file:
            if not line.strip():
                blank_lines += 1
                continue

            total_records += 1

            if total_records % 100_000 == 0:
                print(f"Processed records: {total_records:,}")

            try:
                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError("Invalid JSON root.")

            except (ValueError, TypeError):
                malformed_records += 1
                continue

            if not is_target(record):
                continue

            scoped_records += 1

            event_id = record["winlog"]["event_id"]
            scoped_event_counts[str(event_id)] += 1

            identity = event_identity(record)
            raw_digest = canonical_digest(record)

            if identity in seen_identities:
                duplicate_identities += 1

                if seen_identities[identity] != raw_digest:
                    conflicting_identities += 1

                continue

            seen_identities[identity] = raw_digest

            try:
                event = normalize_dedale_event(record)

            except EventParseError:
                normalization_errors += 1
                continue

            if not START <= event.timestamp < END:
                out_of_hour_records += 1

            host = event.computer.casefold()

            observed_hosts.add(host)

            process_groups.add(
                (host, event.process_guid)
            )

            normalized_event_counts[str(event_id)] += 1

            if identity in all_label_keys:
                matched_source[identity] = {
                    "raw_digest": raw_digest,
                    "normalized": event,
                }

    results = {}

    for name, labels in profiles.items():
        identity_matches = 0
        exact_json_matches = 0
        normalized_matches = 0
        difference_counts = Counter()

        labelled_process_groups = set()

        for identity, expected in labels.items():
            actual = matched_source.get(identity)

            if actual is None:
                continue

            identity_matches += 1

            if actual["raw_digest"] == expected["raw_digest"]:
                exact_json_matches += 1

            differences = normalized_differences(
                expected["normalized"],
                actual["normalized"],
            )

            if not differences:
                normalized_matches += 1

            difference_counts.update(differences)

            event = expected["normalized"]

            labelled_process_groups.add(
                (
                    event.computer.casefold(),
                    event.process_guid,
                )
            )

        results[name] = {
            "expected_labels": len(labels),
            "identity_matches": identity_matches,
            "missing_identities": (
                len(labels) - identity_matches
            ),
            "exact_json_matches": exact_json_matches,
            "normalized_matches": normalized_matches,
            "normalized_mismatches": (
                identity_matches - normalized_matches
            ),
            "normalized_difference_counts": dict(
                sorted(difference_counts.items())
            ),
            "matched_labelled_process_groups": len(
                labelled_process_groups
            ),
            "identity_match_percentage": round(
                100 * identity_matches / len(labels),
                6,
            ),
            "normalized_match_percentage": round(
                100 * normalized_matches / len(labels),
                6,
            ),
        }

    final_stat = SOURCE.stat()

    source_unchanged = (
        final_stat.st_size == initial_stat.st_size
        and final_stat.st_mtime_ns == initial_stat.st_mtime_ns
        and sha256_file(SOURCE) == SOURCE_SHA256
    )

    labels_unchanged = all(
        sha256_file(LABEL_DIR / config["filename"])
        == config["sha256"]
        for config in LABEL_PROFILES.values()
    )

    normalized_total = sum(
        normalized_event_counts.values()
    )

    checks = {
        "source_integrity_preserved": source_unchanged,
        "label_integrity_preserved": labels_unchanged,
        "no_blank_lines": blank_lines == 0,
        "no_malformed_records": malformed_records == 0,
        "no_duplicate_identities": duplicate_identities == 0,
        "no_conflicting_identities": conflicting_identities == 0,
        "no_normalization_errors": normalization_errors == 0,
        "no_out_of_hour_records": out_of_hour_records == 0,
        "both_labelled_hosts_observed": (
            observed_hosts == TARGET_HOSTS
        ),
        "record_accounting_matches": (
            scoped_records
            == normalized_total
            + duplicate_identities
            + normalization_errors
        ),
        "strict_labels_fully_matched": (
            results["class_1"]["normalized_matches"]
            == EXPECTED_LABEL_COUNT
        ),
        "extended_labels_fully_matched": (
            results["class_1_and_2"]["normalized_matches"]
            == EXPECTED_LABEL_COUNT
        ),
    }

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "14.3",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "split": "held_out",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "source_filename": SOURCE.name,
        "source_sha256": SOURCE_SHA256,
        "label_file_hashes": {
            name: config["sha256"]
            for name, config in LABEL_PROFILES.items()
        },
        "start_utc": START.isoformat(),
        "end_utc_exclusive": END.isoformat(),
        "total_source_records": total_records,
        "blank_lines": blank_lines,
        "malformed_records": malformed_records,
        "scoped_target_records": scoped_records,
        "normalized_target_records": normalized_total,
        "scoped_event_counts": dict(
            sorted(scoped_event_counts.items())
        ),
        "normalized_event_counts": dict(
            sorted(normalized_event_counts.items())
        ),
        "unique_scoped_hosts": len(observed_hosts),
        "unique_scoped_process_groups": len(process_groups),
        "duplicate_identities": duplicate_identities,
        "conflicting_identities": conflicting_identities,
        "normalization_errors": normalization_errors,
        "out_of_hour_records": out_of_hour_records,
        "strict_label_keys_subset_of_extended": (
            strict_keys <= extended_keys
        ),
        "matching_results": results,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": all(checks.values()),
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "source_data_modified": not source_unchanged,
        "ground_truth_matching_validated_for_selected_hour": (
            all(checks.values())
        ),
        "all_labelled_hours_validated": False,
        "negative_samples_validated": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
    }

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")

    print()
    print("=" * 65)
    print("DEDALE GROUND TRUTH MATCHING REPORT")
    print("=" * 65)
    print(json.dumps(report, indent=2))
    print()
    print(
        f"Validation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")

    if not all(checks.values()):
        raise SystemExit(
            "Ground truth matching requires further investigation."
        )

    print("Selected-hour ground truth matching: PASSED")


if __name__ == "__main__":
    main()