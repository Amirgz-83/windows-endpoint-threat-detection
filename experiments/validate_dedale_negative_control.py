"""Qualify frozen DEDALE negative control telemetry for research."""

import bz2
import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

from acquire_dedale_negative_control import (
    BATCHES,
    DIRECTORY_REPORT,
    DIRECTORY_SHA256,
    OUTPUT_DIR,
    load_directory_evidence,
    verify_committed_plan,
)
from inspect_dedale_negative_control import (
    PLAN,
    PLAN_SHA256,
    load_sampling_plan,
)
from validate_dedale_ground_truth_matching import (
    LABEL_DIR,
    LABEL_PROFILES,
    ROOT,
    TARGET_HOSTS,
    is_target,
    sha256_file,
)

from wetd.dedale_adapter import normalize_dedale_event
from wetd.deduplication import (
    EventDeduplicator,
    event_identity,
)

EVIDENCE_DIR = ROOT / "results/private/dataset_research"

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_negative_control_validation.json"
)

BATCH_HASHES = {
    1: (
        "329466d3709509604160988d180c90214"
        "937762375ca3c14f1c762b31052740b"
    ),
    2: (
        "45226c1e470c972001326e57d134c9db"
        "937141dff6a269372244e78a3d861a55"
    ),
    3: (
        "b38d6b019cc09a2d2414711fced6038c"
        "c5c953fee29dcb882e8e1d8e16717878"
    ),
}

EXPECTED_FILE_COUNT = 18
EXPECTED_TOTAL_BYTES = 1630343526


def batch_report_path(batch_id):
    """Return the acquisition evidence path."""
    return (
        EVIDENCE_DIR
        / (
            "dedale_negative_control_acquisition"
            f"_batch_{batch_id:02d}.json"
        )
    )


def load_inventory(plan):
    """Verify all acquisition reports and local source files."""
    directory_members = load_directory_evidence(plan)

    expected = {
        item["filename"]: item
        for item in directory_members
    }

    inventory = {}

    for batch_id, digest in BATCH_HASHES.items():
        path = batch_report_path(batch_id)

        if sha256_file(path) != digest:
            raise RuntimeError(
                f"Batch {batch_id} evidence hash mismatch."
            )

        report = json.loads(
            path.read_text(encoding="utf-8-sig")
        )

        if (
            report["batch_id"] != batch_id
            or report["plan_sha256"] != PLAN_SHA256
            or report["directory_report_sha256"]
            != DIRECTORY_SHA256
            or not report["all_checks_passed"]
            or report["verified_members"] != 6
            or report["selected_days"]
            != list(BATCHES[batch_id])
            or report["ssl_verification_disabled"]
        ):
            raise RuntimeError(
                f"Invalid acquisition evidence: {batch_id}"
            )

        if len(report["files"]) != 6:
            raise RuntimeError(
                "Unexpected batch file count."
            )

        for item in report["files"]:
            name = item["filename"]

            if name in inventory:
                raise RuntimeError(
                    "Duplicate acquisition inventory entry."
                )

            if name not in expected:
                raise RuntimeError(
                    "Unexpected acquired source file."
                )

            reference = expected[name]

            if item["day"] not in BATCHES[batch_id]:
                raise RuntimeError(
                    "Unexpected acquisition batch membership."
                )

            for field in (
                "archive_member",
                "size_bytes",
                "zip_compressed_size",
                "zip_crc32",
                "day",
                "date",
                "hour_utc",
            ):
                if item[field] != reference[field]:
                    raise RuntimeError(
                        f"Source metadata mismatch: {name}"
                    )

            if (
                not item["zip_crc_verified"]
                or not item["bzip2_validation_passed"]
            ):
                raise RuntimeError(
                    "Source integrity verification failed."
                )

            inventory[name] = item

    if set(inventory) != set(expected):
        raise RuntimeError(
            "Frozen sampling grid is incomplete."
        )

    if len(inventory) != EXPECTED_FILE_COUNT:
        raise RuntimeError(
            "Unexpected source inventory count."
        )

    actual_files = {
        path.name
        for path in OUTPUT_DIR.glob("*.bz2")
        if path.is_file()
    }

    if actual_files != set(inventory):
        raise RuntimeError(
            "Local source membership mismatch."
        )

    if list(OUTPUT_DIR.glob("*.part")):
        raise RuntimeError(
            "Partial acquisition files detected."
        )

    for name, item in inventory.items():
        path = OUTPUT_DIR / name

        if path.stat().st_size != item["size_bytes"]:
            raise RuntimeError(
                f"Source size mismatch: {name}"
            )

        if sha256_file(path) != item["sha256"]:
            raise RuntimeError(
                f"Source SHA-256 mismatch: {name}"
            )

    if sum(
        item["size_bytes"]
        for item in inventory.values()
    ) != EXPECTED_TOTAL_BYTES:
        raise RuntimeError(
            "Total acquisition size mismatch."
        )

    return inventory


def load_published_labels():
    """Load target label identities for overlap verification."""
    profiles = {}

    for name, config in LABEL_PROFILES.items():
        path = LABEL_DIR / config["filename"]

        if sha256_file(path) != config["sha256"]:
            raise RuntimeError(
                "Published label integrity mismatch."
            )

        identities = set()
        groups = set()
        negative_period_labels = 0

        start = datetime(2025, 1, 14, tzinfo=UTC)
        end = datetime(2025, 1, 20, tzinfo=UTC)

        with path.open(
            encoding="utf-8-sig",
        ) as file:
            for line in file:
                record = json.loads(line)

                if not is_target(record):
                    continue

                event = normalize_dedale_event(record)

                identity = event_identity(record)

                if identity in identities:
                    raise RuntimeError(
                        "Duplicate published label identity."
                    )

                identities.add(identity)

                groups.add((
                    event.computer.casefold(),
                    event.process_guid,
                ))

                if start <= event.timestamp < end:
                    negative_period_labels += 1

        profiles[name] = {
            "identities": identities,
            "groups": groups,
            "negative_period_labels": (
                negative_period_labels
            ),
        }

    if not profiles["class_1"]["identities"] <= (
        profiles["class_1_and_2"]["identities"]
    ):
        raise RuntimeError(
            "Published label subset mismatch."
        )

    return profiles


def process_source(
    item,
    deduplicator,
    global_groups,
    global_identities,
    identity_overlaps,
):
    """Stream, normalize and deduplicate one hourly file."""
    path = OUTPUT_DIR / item["filename"]

    start = datetime.fromisoformat(
        f"{item['date']}T{item['hour_utc']:02d}:00:00+00:00"
    )

    end = start + timedelta(hours=1)

    counts = Counter()
    event_counts = Counter()
    host_counts = Counter()
    host_event_counts = {
        host: Counter()
        for host in TARGET_HOSTS
    }

    host_minutes = {
        host: set()
        for host in TARGET_HOSTS
    }

    first_timestamp = {}
    last_timestamp = {}

    local_groups = set()
    local_identities = set()

    initial_stat = path.stat()

    before = deduplicator.statistics()

    with bz2.open(
        path,
        "rt",
        encoding="utf-8-sig",
    ) as file:
        for line in file:
            if not line.strip():
                counts["blank_lines"] += 1
                continue

            counts["total_records"] += 1

            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError(
                    "Invalid JSON record root."
                )

            if not is_target(record):
                continue

            counts["scoped_records"] += 1

            event = normalize_dedale_event(record)

            if not start <= event.timestamp < end:
                raise RuntimeError(
                    f"Out-of-hour event: {path.name}"
                )

            identity = event_identity(record)

            if identity in global_identities:
                if identity not in local_identities:
                    identity_overlaps.add(identity)

            retained = deduplicator.register(record)

            local_identities.add(identity)
            global_identities.add(identity)

            if not retained:
                continue

            counts["unique_records"] += 1

            host = event.computer.casefold()
            event_id = str(int(event.event_id))

            if host not in TARGET_HOSTS:
                raise RuntimeError(
                    "Unexpected normalized host."
                )

            event_counts[event_id] += 1
            host_counts[host] += 1
            host_event_counts[host][event_id] += 1

            host_minutes[host].add(
                event.timestamp.minute
            )

            timestamp = event.timestamp

            if (
                host not in first_timestamp
                or timestamp < first_timestamp[host]
            ):
                first_timestamp[host] = timestamp

            if (
                host not in last_timestamp
                or timestamp > last_timestamp[host]
            ):
                last_timestamp[host] = timestamp

            group = (
                host,
                event.process_guid,
            )

            local_groups.add(group)
            global_groups.add(group)

    after = deduplicator.statistics()

    delta = {
        key: after[key] - before[key]
        for key in after
    }

    final_stat = path.stat()

    unchanged = (
        final_stat.st_size == initial_stat.st_size
        and final_stat.st_mtime_ns
        == initial_stat.st_mtime_ns
        and sha256_file(path) == item["sha256"]
    )

    host_coverage = {}

    for host in sorted(TARGET_HOSTS):
        host_coverage[host] = {
            "unique_target_events": host_counts[host],
            "event_counts": dict(
                sorted(host_event_counts[host].items())
            ),
            "minutes_with_target_events": (
                len(host_minutes[host])
            ),
            "first_target_timestamp": (
                first_timestamp[host].isoformat()
                if host in first_timestamp
                else None
            ),
            "last_target_timestamp": (
                last_timestamp[host].isoformat()
                if host in last_timestamp
                else None
            ),
            "target_telemetry_observed": (
                host_counts[host] > 0
            ),
            "continuous_host_activity_verified": False,
        }

    accounting = (
        counts["scoped_records"]
        == delta["total_records"]
        and counts["unique_records"]
        == delta["unique_records"]
        and delta["total_records"]
        == delta["unique_records"]
        + delta["duplicate_records"]
        + delta["conflicting_records"]
        and sum(event_counts.values())
        == delta["unique_records"]
        and sum(host_counts.values())
        == delta["unique_records"]
    )

    return {
        "filename": path.name,
        "sha256": item["sha256"],
        "day": item["day"],
        "hour_utc": item["hour_utc"],
        "total_source_records": counts["total_records"],
        "blank_lines": counts["blank_lines"],
        "scoped_records": counts["scoped_records"],
        "unique_records": delta["unique_records"],
        "duplicate_records": delta["duplicate_records"],
        "conflicting_records": delta["conflicting_records"],
        "unique_process_groups": len(local_groups),
        "normalized_event_counts": dict(
            sorted(event_counts.items())
        ),
        "host_coverage": host_coverage,
        "source_integrity_preserved": unchanged,
        "record_accounting_matches": accounting,
    }


def main():
    """Validate acquisition integrity and negative telemetry quality."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 70)
    print("WETD - NEGATIVE CONTROL QUALIFICATION")
    print("=" * 70)

    plan = load_sampling_plan()

    commit = verify_committed_plan()

    inventory = load_inventory(plan)

    profiles = load_published_labels()

    print("Sampling plan: VERIFIED")
    print("Acquisition reports: VERIFIED")
    print("Source file hashes: VERIFIED")
    print("Published labels: VERIFIED")

    deduplicator = EventDeduplicator()

    global_groups = set()
    global_identities = set()
    identity_overlaps = set()

    file_reports = []

    sources = sorted(
        inventory.values(),
        key=lambda item: (
            item["day"],
            item["hour_utc"],
        ),
    )

    for index, item in enumerate(
        sources,
        start=1,
    ):
        print(
            f"[{index}/{len(sources)}] {item['filename']}",
            flush=True,
        )

        result = process_source(
            item,
            deduplicator,
            global_groups,
            global_identities,
            identity_overlaps,
        )

        file_reports.append(result)

        print(
            f"  Unique events: {result['unique_records']:,}"
            f" | Duplicates: {result['duplicate_records']:,}"
            f" | Groups: {result['unique_process_groups']:,}",
            flush=True,
        )

    statistics = deduplicator.statistics()

    event_counts = Counter()
    daily_counts = Counter()
    hourly_counts = Counter()

    observed_host_hours = 0
    observed_host_minutes = 0

    empty_host_hours = []

    for item in file_reports:
        event_counts.update(
            item["normalized_event_counts"]
        )

        daily_counts[str(item["day"])] += (
            item["unique_records"]
        )

        hourly_counts[str(item["hour_utc"])] += (
            item["unique_records"]
        )

        for host, coverage in item["host_coverage"].items():
            observed_host_minutes += coverage[
                "minutes_with_target_events"
            ]

            if coverage["target_telemetry_observed"]:
                observed_host_hours += 1

            else:
                empty_host_hours.append({
                    "filename": item["filename"],
                    "host": host,
                })

    overlaps = {}

    for name, profile in profiles.items():
        overlaps[name] = {
            "published_target_labels": (
                len(profile["identities"])
            ),
            "published_target_process_groups": (
                len(profile["groups"])
            ),
            "published_labels_in_negative_period": (
                profile["negative_period_labels"]
            ),
            "overlapping_event_identities": len(
                global_identities & profile["identities"]
            ),
            "overlapping_process_groups": len(
                global_groups & profile["groups"]
            ),
        }

    total_source_records = sum(
        item["total_source_records"]
        for item in file_reports
    )

    total_blank_lines = sum(
        item["blank_lines"]
        for item in file_reports
    )

    checks = {
        "all_source_files_processed": (
            len(file_reports) == EXPECTED_FILE_COUNT
        ),
        "sampling_plan_integrity_preserved": (
            sha256_file(PLAN) == PLAN_SHA256
        ),
        "directory_evidence_preserved": (
            sha256_file(DIRECTORY_REPORT)
            == DIRECTORY_SHA256
        ),
        "acquisition_evidence_preserved": all(
            sha256_file(batch_report_path(batch_id))
            == digest
            for batch_id, digest in BATCH_HASHES.items()
        ),
        "published_label_integrity_preserved": all(
            sha256_file(
                LABEL_DIR / config["filename"]
            ) == config["sha256"]
            for config in LABEL_PROFILES.values()
        ),
        "source_integrity_preserved": all(
            item["source_integrity_preserved"]
            for item in file_reports
        ),
        "all_file_record_accounting_matches": all(
            item["record_accounting_matches"]
            for item in file_reports
        ),
        "global_record_accounting_matches": (
            statistics["total_records"]
            == statistics["unique_records"]
            + statistics["duplicate_records"]
            + statistics["conflicting_records"]
        ),
        "global_identity_accounting_matches": (
            len(global_identities)
            == statistics["unique_records"]
        ),
        "event_count_accounting_matches": (
            sum(event_counts.values())
            == statistics["unique_records"]
        ),
        "no_blank_lines": (
            total_blank_lines == 0
        ),
        "no_conflicting_identities": (
            statistics["conflicting_records"] == 0
        ),
        "no_cross_file_duplicate_identities": (
            len(identity_overlaps) == 0
        ),
        "both_target_event_types_observed": (
            set(event_counts) == {"1", "11"}
        ),
        "both_target_hosts_observed": (
            {
                host
                for host, _ in global_groups
            }
            == TARGET_HOSTS
        ),
        "expected_published_label_counts": (
            len(profiles["class_1"]["identities"])
            == 6723
            and len(
                profiles["class_1_and_2"]["identities"]
            ) == 6760
        ),
    }

    passed = all(checks.values())

    label_overlap_checks = {
        "no_published_target_labels_in_control_period": all(
            item["published_labels_in_negative_period"]
            == 0
            for item in overlaps.values()
        ),
        "no_published_label_identity_overlap": all(
            item["overlapping_event_identities"] == 0
            for item in overlaps.values()
        ),
        "no_published_label_process_group_overlap": all(
            item["overlapping_process_groups"] == 0
            for item in overlaps.values()
        ),
    }

    overlap_passed = all(
        label_overlap_checks.values()
    )

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "15.4",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "dataset_doi": "10.57745/Y5JLDG",
        "plan_id": plan["plan_id"],
        "plan_sha256": PLAN_SHA256,
        "directory_report_sha256": DIRECTORY_SHA256,
        "git_commit": commit,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "split": "negative_control",
        "deduplication_policy": "WETD-DEDUP-001",
        "acquisition_report_hashes": {
            str(batch_id): digest
            for batch_id, digest in BATCH_HASHES.items()
        },
        "processed_files": len(file_reports),
        "total_source_records": total_source_records,
        "blank_lines": total_blank_lines,
        "deduplication_statistics": statistics,
        "unique_process_groups": len(global_groups),
        "normalized_event_counts": dict(
            sorted(event_counts.items())
        ),
        "unique_events_by_day": dict(
            sorted(daily_counts.items())
        ),
        "unique_events_by_hour": dict(
            sorted(hourly_counts.items())
        ),
        "planned_host_hours": (
            EXPECTED_FILE_COUNT * len(TARGET_HOSTS)
        ),
        "host_hours_with_target_events": (
            observed_host_hours
        ),
        "host_minutes_with_target_events": (
            observed_host_minutes
        ),
        "host_hours_without_target_events": (
            empty_host_hours
        ),
        "cross_file_duplicate_identities": (
            len(identity_overlaps)
        ),
        "published_label_overlap": overlaps,
        "label_overlap_checks": label_overlap_checks,
        "label_overlap_checks_passed": overlap_passed,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "technical_qualification_passed": passed,
        "negative_label_basis": (
            "documented_attack_free_period"
        ),
        "individual_benign_status_verified": False,
        "continuous_host_activity_verified": False,
        "complete_process_history_verified": False,
        "full_positive_negative_identity_disjointness_verified": False,
        "negative_samples_validated": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "file_reports": file_reports,
    }

    with OUTPUT.open(
        "x",
        encoding="utf-8",
    ) as file:
        json.dump(report, file, indent=2)
        file.write("\n")

    summary = {
        key: value
        for key, value in report.items()
        if key != "file_reports"
    }

    print()
    print("=" * 70)
    print("NEGATIVE CONTROL QUALIFICATION REPORT")
    print("=" * 70)

    print(json.dumps(summary, indent=2))

    print(
        f"\nTechnical checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(
        "Label overlap checks: "
        f"{sum(label_overlap_checks.values())}/"
        f"{len(label_overlap_checks)}"
    )

    print(
        f"Evidence file: {OUTPUT.relative_to(ROOT)}"
    )

    if not passed or not overlap_passed:
        raise SystemExit(
            "Negative control qualification "
            "requires investigation."
        )

    print(
        "NEGATIVE CONTROL TECHNICAL QUALIFICATION: PASSED"
    )


if __name__ == "__main__":
    main()