"""Validate event identity isolation across DEDALE research cohorts."""

import bz2
import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from itertools import combinations

from validate_dedale_ground_truth_matching import (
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

DATA_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale/winlogbeat"
)

POSITIVE_REPORT = (
    EVIDENCE_DIR
    / "dedale_deduplication_validation.json"
)

NEGATIVE_REPORT = (
    EVIDENCE_DIR
    / "dedale_negative_control_validation.json"
)

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_cohort_isolation.json"
)

POSITIVE_SHA256 = (
    "03b623e9f31ac21ef2d2d493a6432a23"
    "93c571c193bc4de149fc9aecbb338dc7"
)

NEGATIVE_SHA256 = (
    "6f64ebc675aaea1904db54fe1de39b3"
    "f0717b67006e846aec989f10dc82224b4"
)

PILOT_SHA256 = (
    "51a6bc7640d035f0daa598190692e814"
    "3c1b86f1bbbfe8f9b37980ce29ae43c6"
)

PILOT_FILENAME = (
    "D3_H15_2024-12-25T15_winlogbeat_F64.jsonl.bz2"
)

EXPECTED_COUNTS = {
    "attack_period": {
        "files": 17,
        "unique_events": 180654,
        "duplicates": 20810,
        "process_groups": 5909,
    },
    "negative_control": {
        "files": 18,
        "unique_events": 178945,
        "duplicates": 0,
        "process_groups": 5524,
    },
}

COHORT_PERIODS = {
    "pilot": (
        datetime(2024, 12, 23, tzinfo=UTC),
        datetime(2025, 1, 6, tzinfo=UTC),
    ),
    "attack_period": (
        datetime(2025, 1, 6, tzinfo=UTC),
        datetime(2025, 1, 14, tzinfo=UTC),
    ),
    "negative_control": (
        datetime(2025, 1, 14, tzinfo=UTC),
        datetime(2025, 1, 20, tzinfo=UTC),
    ),
}


def load_report(path, expected_hash):
    """Read an immutable previous research report."""
    if sha256_file(path) != expected_hash:
        raise RuntimeError(
            f"Evidence SHA-256 mismatch: {path.name}"
        )

    report = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if not report["all_checks_passed"]:
        raise RuntimeError(
            f"Previous validation failed: {path.name}"
        )

    return report


def source_hour(filename):
    """Extract the UTC source hour from the archive member name."""
    parts = filename.split("_")

    return datetime.fromisoformat(
        parts[2]
    ).replace(tzinfo=UTC)


def build_inventory():
    """Build the exact previously validated cohort inventory."""
    positive = load_report(
        POSITIVE_REPORT,
        POSITIVE_SHA256,
    )

    negative = load_report(
        NEGATIVE_REPORT,
        NEGATIVE_SHA256,
    )

    if not positive[
        "deduplication_validated_for_labelled_hours"
    ]:
        raise RuntimeError(
            "Attack-period deduplication not validated."
        )

    if not negative[
        "technical_qualification_passed"
    ]:
        raise RuntimeError(
            "Negative technical qualification failed."
        )

    if not negative[
        "label_overlap_checks_passed"
    ]:
        raise RuntimeError(
            "Negative label overlap checks failed."
        )

    inventory = {
        "pilot": [{
            "path": DATA_DIR / PILOT_FILENAME,
            "sha256": PILOT_SHA256,
        }],
        "attack_period": [],
        "negative_control": [],
    }

    configurations = (
        (
            "attack_period",
            "held_out",
            positive,
        ),
        (
            "negative_control",
            "negative_control",
            negative,
        ),
    )

    for cohort, directory, report in configurations:
        expected_names = set()

        for item in report["file_reports"]:
            name = item["filename"]

            if name in expected_names:
                raise RuntimeError(
                    "Duplicate inventory filename."
                )

            expected_names.add(name)

            inventory[cohort].append({
                "path": DATA_DIR / directory / name,
                "sha256": item["sha256"],
                "expected_unique_records": (
                    item["unique_records"]
                ),
                "expected_duplicate_records": (
                    item["duplicate_records"]
                ),
            })

        expected_count = EXPECTED_COUNTS[
            cohort
        ]["files"]

        if len(inventory[cohort]) != expected_count:
            raise RuntimeError(
                "Unexpected cohort inventory size."
            )

        actual_names = {
            path.name
            for path in (
                DATA_DIR / directory
            ).glob("*.bz2")
        }

        if actual_names != expected_names:
            raise RuntimeError(
                f"Unexpected cohort membership: {cohort}"
            )

    paths = [
        item["path"].resolve()
        for sources in inventory.values()
        for item in sources
    ]

    if len(paths) != len(set(paths)):
        raise RuntimeError(
            "Source path shared between cohorts."
        )

    hashes = [
        item["sha256"]
        for sources in inventory.values()
        for item in sources
    ]

    if len(hashes) != len(set(hashes)):
        raise RuntimeError(
            "Source archive content shared between cohorts."
        )

    return inventory


def scan_cohort(name, sources):
    """Collect validated event identities and process groups."""
    deduplicator = EventDeduplicator()

    identities = set()
    groups = set()
    counts = Counter()

    first_timestamp = None
    last_timestamp = None

    period_start, period_end = COHORT_PERIODS[name]

    files = sorted(
        sources,
        key=lambda item: source_hour(
            item["path"].name
        ),
    )

    file_reports = []

    for index, item in enumerate(files, start=1):
        path = item["path"]

        print(
            f"[{name} {index}/{len(files)}] {path.name}",
            flush=True,
        )

        if sha256_file(path) != item["sha256"]:
            raise RuntimeError(
                f"Source hash mismatch: {path.name}"
            )

        start = source_hour(path.name)
        end = start + timedelta(hours=1)

        if not (
            period_start <= start
            and end <= period_end
        ):
            raise RuntimeError(
                "Source hour outside cohort period."
            )

        before = deduplicator.statistics()
        initial_stat = path.stat()

        file_total = 0

        with bz2.open(
            path,
            "rt",
            encoding="utf-8-sig",
        ) as file:
            for line in file:
                if not line.strip():
                    raise RuntimeError(
                        "Unexpected blank source line."
                    )

                file_total += 1

                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError(
                        "Invalid JSON record."
                    )

                if not is_target(record):
                    continue

                event = normalize_dedale_event(record)

                host = event.computer.casefold()

                if host not in TARGET_HOSTS:
                    raise RuntimeError(
                        "Unexpected normalized host."
                    )

                if not start <= event.timestamp < end:
                    raise RuntimeError(
                        "Event outside source-hour boundary."
                    )

                if not deduplicator.register(record):
                    continue

                identity = event_identity(record)

                identities.add(identity)

                groups.add((
                    host,
                    str(event.process_guid),
                ))

                counts[str(int(event.event_id))] += 1

                timestamp = event.timestamp

                if (
                    first_timestamp is None
                    or timestamp < first_timestamp
                ):
                    first_timestamp = timestamp

                if (
                    last_timestamp is None
                    or timestamp > last_timestamp
                ):
                    last_timestamp = timestamp

        after = deduplicator.statistics()

        unique_count = (
            after["unique_records"]
            - before["unique_records"]
        )

        duplicate_count = (
            after["duplicate_records"]
            - before["duplicate_records"]
        )

        if "expected_unique_records" in item:
            if (
                unique_count
                != item["expected_unique_records"]
            ):
                raise RuntimeError(
                    f"Unique event count changed: {path.name}"
                )

            if (
                duplicate_count
                != item["expected_duplicate_records"]
            ):
                raise RuntimeError(
                    f"Duplicate count changed: {path.name}"
                )

        final_stat = path.stat()

        if (
            final_stat.st_size != initial_stat.st_size
            or final_stat.st_mtime_ns
            != initial_stat.st_mtime_ns
            or sha256_file(path) != item["sha256"]
        ):
            raise RuntimeError(
                "Source integrity changed during processing."
            )

        file_reports.append({
            "filename": path.name,
            "sha256": item["sha256"],
            "total_source_records": file_total,
            "unique_records": unique_count,
            "duplicate_records": duplicate_count,
        })

        print(
            f"  Unique: {unique_count:,}"
            f" | Duplicates: {duplicate_count:,}",
            flush=True,
        )

    statistics = deduplicator.statistics()

    if statistics["unique_records"] != len(identities):
        raise RuntimeError(
            "Event identity accounting mismatch."
        )

    if statistics["unique_records"] != sum(counts.values()):
        raise RuntimeError(
            "Event type accounting mismatch."
        )

    if statistics["total_records"] != (
        statistics["unique_records"]
        + statistics["duplicate_records"]
        + statistics["conflicting_records"]
    ):
        raise RuntimeError(
            "Deduplication accounting mismatch."
        )

    summary = {
        "processed_files": len(files),
        "total_source_records": sum(
            item["total_source_records"]
            for item in file_reports
        ),
        "deduplication_statistics": statistics,
        "unique_process_groups": len(groups),
        "event_counts": dict(sorted(counts.items())),
        "first_timestamp_utc": (
            first_timestamp.isoformat()
            if first_timestamp is not None
            else None
        ),
        "last_timestamp_utc": (
            last_timestamp.isoformat()
            if last_timestamp is not None
            else None
        ),
        "source_integrity_preserved": True,
        "file_reports": file_reports,
    }

    return summary, identities, groups


def compare_cohorts(identity_sets, group_sets):
    """Measure exact identity and process-group intersections."""
    results = []

    for first, second in combinations(
        identity_sets,
        2,
    ):
        event_overlap = (
            identity_sets[first]
            & identity_sets[second]
        )

        group_overlap = (
            group_sets[first]
            & group_sets[second]
        )

        results.append({
            "first_cohort": first,
            "second_cohort": second,
            "overlapping_event_identities": (
                len(event_overlap)
            ),
            "overlapping_process_groups": (
                len(group_overlap)
            ),
            "event_identity_disjoint": (
                not event_overlap
            ),
            "process_group_disjoint": (
                not group_overlap
            ),
        })

    return results


def main():
    """Validate cohort isolation without executing detection rules."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 70)
    print("WETD - DEDALE COHORT ISOLATION")
    print("=" * 70)

    inventory = build_inventory()

    print("Previous evidence: VERIFIED")
    print("Source inventory: VERIFIED")

    summaries = {}
    identity_sets = {}
    group_sets = {}

    for name, sources in inventory.items():
        summary, identities, groups = scan_cohort(
            name,
            sources,
        )

        summaries[name] = summary
        identity_sets[name] = identities
        group_sets[name] = groups

    comparisons = compare_cohorts(
        identity_sets,
        group_sets,
    )

    checks = {
        "all_36_source_files_processed": (
            sum(
                item["processed_files"]
                for item in summaries.values()
            ) == 36
        ),
        "positive_evidence_preserved": (
            sha256_file(POSITIVE_REPORT)
            == POSITIVE_SHA256
        ),
        "negative_evidence_preserved": (
            sha256_file(NEGATIVE_REPORT)
            == NEGATIVE_SHA256
        ),
        "all_source_integrity_preserved": all(
            item["source_integrity_preserved"]
            for item in summaries.values()
        ),
        "all_cohorts_nonempty": all(
            bool(identities)
            for identities in identity_sets.values()
        ),
        "no_conflicting_identities_within_cohorts": all(
            item["deduplication_statistics"][
                "conflicting_records"
            ] == 0
            for item in summaries.values()
        ),
        "all_cohort_event_identities_disjoint": all(
            item["event_identity_disjoint"]
            for item in comparisons
        ),
        "all_three_cohort_pairs_compared": (
            len(comparisons) == 3
        ),
    }

    for name, expected in EXPECTED_COUNTS.items():
        summary = summaries[name]
        stats = summary["deduplication_statistics"]

        checks[f"{name}_unique_events_preserved"] = (
            stats["unique_records"]
            == expected["unique_events"]
        )

        checks[f"{name}_duplicate_count_preserved"] = (
            stats["duplicate_records"]
            == expected["duplicates"]
        )

        checks[f"{name}_process_groups_preserved"] = (
            summary["unique_process_groups"]
            == expected["process_groups"]
        )

    passed = all(checks.values())

    group_disjointness = all(
        item["process_group_disjoint"]
        for item in comparisons
    )

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "15.5",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "deduplication_policy": "WETD-DEDUP-001",
        "positive_validation_sha256": POSITIVE_SHA256,
        "negative_validation_sha256": NEGATIVE_SHA256,
        "pilot_source_sha256": PILOT_SHA256,
        "pilot_scope": (
            "same_two_target_hosts_and_event_ids_as_evaluation"
        ),
        "cohorts": summaries,
        "pairwise_comparisons": comparisons,
        "global_unique_event_identities": len(
            set().union(*identity_sets.values())
        ),
        "global_unique_process_groups": len(
            set().union(*group_sets.values())
        ),
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "event_identity_isolation_verified": (
            checks[
                "all_cohort_event_identities_disjoint"
            ]
        ),
        "process_group_isolation_verified": (
            group_disjointness
        ),
        "process_group_overlap_requires_review": (
            not group_disjointness
        ),
        "all_possible_data_leakage_excluded": False,
        "complete_process_history_verified": False,
        "negative_individual_benign_status_verified": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
    }

    with OUTPUT.open(
        "x",
        encoding="utf-8",
    ) as file:
        json.dump(report, file, indent=2)
        file.write("\n")

    output_summary = dict(report)

    output_summary["cohorts"] = {
        name: {
            key: value
            for key, value in summary.items()
            if key != "file_reports"
        }
        for name, summary in summaries.items()
    }

    print()
    print("=" * 70)
    print("COHORT ISOLATION REPORT")
    print("=" * 70)

    print(json.dumps(output_summary, indent=2))

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(
        f"Evidence file: {OUTPUT.relative_to(ROOT)}"
    )

    if not passed:
        raise SystemExit(
            "Cohort identity isolation requires investigation."
        )

    if not group_disjointness:
        print(
            "PROCESS GROUP OVERLAP: REVIEW REQUIRED"
        )

    print("COHORT EVENT IDENTITY ISOLATION: PASSED")


if __name__ == "__main__":
    main()