"""Inventory DEDALE labelled event hours for dataset acquisition."""

import hashlib
import json
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

LABEL_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale/extracted"
    / "system_labels/clients_1_and_2"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_label_hour_inventory.json"
)

DATASET_START_DATE = date(2024, 12, 23)

TARGET_EVENTS = {1, 11}

SYSMON_PROVIDER = "microsoft-windows-sysmon"
SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"

PROFILES = {
    "class_1": {
        "filename": "malicious_events_class_1.jsonl",
        "sha256": (
            "5cf5bb782f2d6304752f6b03d19e8544e"
            "1e4b21ba91372c7e15067553f1e01a6"
        ),
        "expected_target_records": 6723,
    },
    "class_1_and_2": {
        "filename": "malicious_events_class_1_and_2.jsonl",
        "sha256": (
            "2e74057014bf62a9b1d055d70fab03d5"
            "931b41a2600eab6fead3916c780b2a52"
        ),
        "expected_target_records": 6760,
    },
}


def calculate_sha256(path: Path) -> str:
    """Calculate the SHA-256 digest using bounded reads."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()


def profile_labels(config: dict) -> dict:
    """Inventory labelled records by UTC event hour."""
    path = LABEL_DIR / config["filename"]

    source_hash = calculate_sha256(path)

    if source_hash != config["sha256"]:
        raise ValueError("Ground truth SHA-256 mismatch.")

    hours = Counter()
    days = Counter()
    hosts = set()
    event_counts = Counter()
    split_counts = Counter()

    target_records = 0

    with path.open("r", encoding="utf-8-sig") as file:
        for line in file:
            if not line.strip():
                continue

            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError("Invalid JSON record.")

            winlog = record.get("winlog", {})

            if not isinstance(winlog, dict):
                continue

            provider = winlog.get("provider_name", "")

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

            channel = winlog.get("channel")

            if (
                not isinstance(channel, str)
                or channel.casefold() != SYSMON_CHANNEL
            ):
                raise ValueError("Unexpected Sysmon channel.")

            timestamp = datetime.fromisoformat(
                record["@timestamp"]
            )

            if timestamp.utcoffset() is None:
                raise ValueError("Missing timestamp timezone.")

            timestamp = timestamp.astimezone(UTC)

            host = winlog.get("computer_name")

            if not isinstance(host, str) or not host.strip():
                raise ValueError("Invalid ground truth host.")

            day = (
                timestamp.date() - DATASET_START_DATE
            ).days + 1

            hour = timestamp.hour

            if not 1 <= day <= 28:
                raise ValueError(
                    "Label outside expected dataset period."
                )

            split = "pilot" if day <= 14 else "held_out"

            hour_key = timestamp.strftime("%Y-%m-%dT%H")

            hours[hour_key] += 1
            days[day] += 1
            hosts.add(host.strip().casefold())
            event_counts[str(event_id)] += 1
            split_counts[split] += 1

            target_records += 1

    if calculate_sha256(path) != source_hash:
        raise RuntimeError("Ground truth file changed.")

    if target_records != config["expected_target_records"]:
        raise RuntimeError("Target record count mismatch.")

    hour_inventory = []

    for hour_key in sorted(hours):
        hour_timestamp = datetime.fromisoformat(hour_key)

        day = (
            hour_timestamp.date() - DATASET_START_DATE
        ).days + 1

        hour = hour_timestamp.hour

        archive_prefix = (
            f"D{day}_H{hour}_{hour_key}_winlogbeat_"
        )

        hour_inventory.append(
            {
                "day": day,
                "hour_utc": hour,
                "datetime_hour_utc": hour_key,
                "archive_filename_prefix": archive_prefix,
                "labelled_target_records": hours[hour_key],
            }
        )

    return {
        "filename": path.name,
        "sha256": source_hash,
        "target_records": target_records,
        "target_event_counts": dict(
            sorted(event_counts.items())
        ),
        "unique_labelled_hosts": len(hosts),
        "labelled_hosts": sorted(hosts),
        "unique_labelled_days": len(days),
        "unique_labelled_hours": len(hours),
        "labelled_day_counts": {
            str(day): days[day]
            for day in sorted(days)
        },
        "split_counts": {
            split: split_counts[split]
            for split in ("pilot", "held_out")
        },
        "hour_inventory": hour_inventory,
    }


def main() -> None:
    """Create private acquisition planning evidence."""
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 65)
    print("WETD - DEDALE LABEL HOUR INVENTORY")
    print("=" * 65)

    profiles = {}

    for name, config in PROFILES.items():
        profiles[name] = profile_labels(config)

    strict_hours = {
        item["datetime_hour_utc"]
        for item in profiles["class_1"]["hour_inventory"]
    }

    extended_hours = {
        item["datetime_hour_utc"]
        for item in profiles["class_1_and_2"]["hour_inventory"]
    }

    all_hours = strict_hours | extended_hours

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "14.1",
        "dataset": "DEDALE",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "dataset_start_date": DATASET_START_DATE.isoformat(),
        "target_event_ids": sorted(TARGET_EVENTS),
        "profiles": profiles,
        "strict_hours_subset_of_extended": (
            strict_hours <= extended_hours
        ),
        "total_distinct_labelled_hours": len(all_hours),
        "additional_extended_hours": len(
            extended_hours - strict_hours
        ),
        "pilot_labelled_records_found": any(
            profile["split_counts"]["pilot"] > 0
            for profile in profiles.values()
        ),
        "purpose": "Source archive acquisition planning only",
        "archive_member_availability_verified": False,
        "source_log_matching_validated": False,
        "negative_samples_validated": False,
        "detection_rules_applied": False,
        "final_sample_selection_completed": False,
        "approved_for_final_evaluation": False,
    }

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")

    print(json.dumps(report, indent=2))

    print()
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")
    print("Label hour inventory completed.")


if __name__ == "__main__":
    main()