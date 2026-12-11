"""Cross-check DEDALE ECS timestamps against rendered Sysmon timestamps."""

import bz2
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
    / "data/raw/public_datasets/dedale/winlogbeat"
    / "D3_H15_2024-12-25T15_winlogbeat_F64.jsonl.bz2"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_timestamp_validation.json"
)

EXPECTED_SHA256 = (
    "51a6bc7640d035f0daa598190692e8143"
    "c1b86f1bbbfe8f9b37980ce29ae43c6"
)

SYSMON_PROVIDER = "microsoft-windows-sysmon"
TARGET_EVENTS = {1, 11}

UTC_PATTERN = re.compile(
    r"(?m)^UtcTime:[ \t]*([^\r\n]+)"
)


def calculate_sha256(path: Path) -> str:
    """Calculate SHA-256 using bounded reads."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def parse_ecs_timestamp(value: str) -> datetime:
    """Parse an explicitly timezone-aware ECS timestamp."""
    if not isinstance(value, str):
        raise ValueError("Invalid timestamp type.")

    timestamp = datetime.fromisoformat(value.strip())

    if timestamp.tzinfo is None:
        raise ValueError("Missing ECS timezone.")

    return timestamp.astimezone(UTC)


def parse_sysmon_timestamp(value: str) -> datetime:
    """Parse the explicitly UTC-labelled Sysmon field."""
    timestamp = datetime.fromisoformat(value.strip())

    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)

    return timestamp.astimezone(UTC)


def main() -> None:
    """Compare ECS timestamps with original rendered Sysmon values."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    initial_stat = DATASET.stat()
    dataset_hash = calculate_sha256(DATASET)

    if dataset_hash != EXPECTED_SHA256:
        raise ValueError("Dataset SHA-256 mismatch.")

    print("Dataset integrity verification: PASSED")

    total_records = 0
    target_records = 0

    event_counts = Counter()
    comparison_counts = Counter()

    results_by_event = {
        str(event_id): Counter()
        for event_id in sorted(TARGET_EVENTS)
    }

    maximum_difference_ms = None

    with bz2.open(
        DATASET,
        "rt",
        encoding="utf-8-sig",
    ) as file:
        for line in file:
            if not line.strip():
                continue

            total_records += 1
            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError("Unexpected JSON root.")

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

            target_records += 1
            event_key = str(event_id)

            event_counts[event_key] += 1

            message = record.get("message")

            if not isinstance(message, str):
                status = "missing_message"

            else:
                matches = UTC_PATTERN.findall(message)

                if not matches:
                    status = "missing_original_utc_time"

                elif len(matches) != 1:
                    status = "ambiguous_original_utc_time"

                else:
                    try:
                        ecs_timestamp = parse_ecs_timestamp(
                            record.get("@timestamp")
                        )

                        sysmon_timestamp = parse_sysmon_timestamp(
                            matches[0]
                        )

                    except (ValueError, TypeError, OverflowError):
                        status = "invalid_timestamp"

                    else:
                        difference_ms = abs(
                            (
                                ecs_timestamp - sysmon_timestamp
                            ).total_seconds()
                        ) * 1000

                        if maximum_difference_ms is None:
                            maximum_difference_ms = difference_ms
                        else:
                            maximum_difference_ms = max(
                                maximum_difference_ms,
                                difference_ms,
                            )

                        if difference_ms == 0:
                            status = "exact_match"

                        elif difference_ms <= 1:
                            status = "difference_up_to_1ms"

                        elif difference_ms <= 1000:
                            status = "difference_up_to_1s"

                        elif difference_ms <= 30000:
                            status = "difference_up_to_30s"

                        else:
                            status = "difference_over_30s"

            comparison_counts[status] += 1
            results_by_event[event_key][status] += 1

    final_stat = DATASET.stat()

    if (
        final_stat.st_size != initial_stat.st_size
        or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
    ):
        raise RuntimeError("Dataset changed during analysis.")

    if sum(comparison_counts.values()) != target_records:
        raise RuntimeError("Timestamp accounting mismatch.")

    exact_matches = comparison_counts["exact_match"]

    comparable_records = sum(
        count
        for status, count in comparison_counts.items()
        if status == "exact_match"
        or status.startswith("difference_")
    )

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "12.17",
        "dataset": "DEDALE",
        "split": "pilot",
        "filename": DATASET.name,
        "sha256": dataset_hash,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "target_event_ids": sorted(TARGET_EVENTS),
        "total_records": total_records,
        "target_records": target_records,
        "target_event_counts": dict(
            sorted(event_counts.items())
        ),
        "comparison_counts": dict(
            sorted(comparison_counts.items())
        ),
        "comparison_results_by_event": {
            event_id: dict(sorted(counts.items()))
            for event_id, counts in results_by_event.items()
        },
        "comparable_records": comparable_records,
        "exact_matches": exact_matches,
        "exact_match_percentage": (
            round(100 * exact_matches / target_records, 6)
            if target_records
            else None
        ),
        "maximum_absolute_difference_ms": (
            maximum_difference_ms
        ),
        "all_target_timestamps_exactly_match": (
            target_records > 0
            and exact_matches == target_records
        ),
        "comparison_scope": (
            "ECS timestamp versus rendered Sysmon UtcTime "
            "in the selected pilot source file."
        ),
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "original_evtx_independently_verified": False,
        "held_out_timestamps_validated": False,
        "ground_truth_matching_validated": False,
        "approved_for_final_evaluation": False,
        "source_data_modified": False,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=True)
        file.write("\n")

    print()
    print("=" * 65)
    print("WETD - DEDALE TIMESTAMP VALIDATION")
    print("=" * 65)
    print(json.dumps(report, indent=2))
    print()
    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")
    print("Timestamp validation completed successfully.")


if __name__ == "__main__":
    main()