"""Validate acquired DEDALE source files against published ground truth."""

import bz2
import json
import re
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path

from validate_dedale_ground_truth_matching import (
    LABEL_DIR,
    LABEL_PROFILES,
    ROOT,
    TARGET_HOSTS,
    canonical_digest,
    event_identity,
    is_target,
    sha256_file,
)

from wetd.dedale_adapter import normalize_dedale_event
from wetd.exceptions import EventParseError

SOURCE_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale"
    / "winlogbeat/held_out"
)

EVIDENCE_DIR = ROOT / "results/private/dataset_research"

INVENTORY = (
    EVIDENCE_DIR
    / "dedale_held_out_acquisition_inventory.json"
)

COVERAGE = (
    EVIDENCE_DIR
    / "dedale_partial_coverage_final.json"
)

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_multifile_validation.json"
)

INVENTORY_SHA256 = (
    "35c5f91dddba4b658d8ea618f46405587"
    "74bb89e991fc076f586b4962783dfca"
)

COVERAGE_SHA256 = (
    "8d56eab50140a0cfa5ac8ab55b1bbf9f"
    "dcdbbab4400c9e86ef1e433f29344df9"
)

FILENAME_PATTERN = re.compile(
    r"^D\d+_H\d+_(\d{4}-\d{2}-\d{2}T\d{2})"
    r"_winlogbeat_F\d+\.jsonl\.bz2$"
)

EXPECTED_FILES = 14

EXPECTED_RESULTS = {
    "class_1": {
        "total_labels": 6723,
        "covered_labels": 6690,
        "total_groups": 85,
        "covered_groups": 67,
        "complete_groups": 64,
        "partial_groups": 3,
        "missing_groups": 18,
        "temporal_candidates": 27,
    },
    "class_1_and_2": {
        "total_labels": 6760,
        "covered_labels": 6718,
        "total_groups": 122,
        "covered_groups": 95,
        "complete_groups": 92,
        "partial_groups": 3,
        "missing_groups": 27,
        "temporal_candidates": 27,
    },
}


def load_evidence(path: Path, expected_hash: str) -> dict:
    """Load a hash-verified evidence report."""
    if sha256_file(path) != expected_hash:
        raise ValueError(f"Evidence hash mismatch: {path.name}")

    report = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if not isinstance(report, dict):
        raise ValueError("Invalid evidence report.")

    return report


def read_hour(path: Path) -> datetime:
    """Extract the UTC hour from an acquired archive name."""
    match = FILENAME_PATTERN.fullmatch(path.name)

    if match is None:
        raise ValueError(f"Unexpected filename: {path.name}")

    return datetime.fromisoformat(
        match.group(1)
    ).replace(tzinfo=UTC)


def process_key(event) -> tuple:
    """Return the normalized process identity."""
    return (
        event.computer.casefold(),
        event.process_guid,
    )


def temporal_candidate(events) -> bool:
    """Check whether distinct event types occur within 30 seconds."""
    ordered = sorted(
        (event.timestamp, int(event.event_id))
        for event in events
    )

    return any(
        previous[1] != current[1]
        and 0 <= (
            current[0] - previous[0]
        ).total_seconds() <= 30
        for previous, current in pairwise(ordered)
    )


def load_inventory() -> tuple:
    """Verify source membership, integrity and hourly coverage."""
    inventory = load_evidence(
        INVENTORY,
        INVENTORY_SHA256,
    )

    coverage = load_evidence(
        COVERAGE,
        COVERAGE_SHA256,
    )

    if coverage["inventory_sha256"] != INVENTORY_SHA256:
        raise ValueError("Coverage inventory reference mismatch.")

    registered = {
        item["Filename"]: item
        for item in inventory["files"]
    }

    paths = sorted(SOURCE_DIR.glob("*.bz2"))

    if (
        len(paths) != EXPECTED_FILES
        or len(registered) != EXPECTED_FILES
    ):
        raise ValueError("Unexpected acquired file count.")

    if {path.name for path in paths} != set(registered):
        raise ValueError("Acquisition inventory mismatch.")

    sources = {}
    available_hours = set()

    for path in paths:
        item = registered[path.name]

        if not item["ArchiveTestPassed"]:
            raise ValueError("Previous archive test failed.")

        if item["ArchiveTestExitCode"] != 0:
            raise ValueError("Invalid archive test exit code.")

        if path.stat().st_size != item["SizeBytes"]:
            raise ValueError("Source size mismatch.")

        if sha256_file(path) != item["SHA256"].lower():
            raise ValueError("Source hash mismatch.")

        hour = read_hour(path)

        if hour in available_hours:
            raise ValueError("Duplicate source hour.")

        available_hours.add(hour)

        sources[path] = {
            "sha256": item["SHA256"].lower(),
            "hour": hour,
        }

    actual_hours = {
        hour.strftime("%Y-%m-%dT%H")
        for hour in available_hours
    }

    if actual_hours != set(coverage["available_hours"]):
        raise ValueError("Available hour coverage mismatch.")

    return sources, available_hours


def load_all_labels(name: str, config: dict) -> dict:
    """Load all in-scope labels, including unavailable hours."""
    path = LABEL_DIR / config["filename"]

    if sha256_file(path) != config["sha256"]:
        raise ValueError("Ground truth hash mismatch.")

    records = {}

    with path.open(encoding="utf-8-sig") as file:
        for line in file:
            if not line.strip():
                continue

            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError("Invalid ground truth record.")

            if not is_target(record):
                continue

            identity = event_identity(record)

            if identity in records:
                raise ValueError("Duplicate label identity.")

            event = normalize_dedale_event(record)

            records[identity] = {
                "digest": canonical_digest(record),
                "event": event,
                "hour": event.timestamp.replace(
                    minute=0,
                    second=0,
                    microsecond=0,
                ),
            }

    expected = EXPECTED_RESULTS[name]["total_labels"]

    if len(records) != expected:
        raise ValueError("Unexpected ground truth count.")

    if sha256_file(path) != config["sha256"]:
        raise RuntimeError("Ground truth changed during loading.")

    return records


def validate_source(
    path,
    config,
    label_keys,
    seen,
    matched,
    source_groups,
):
    """Stream one source archive and collect validation statistics."""
    initial_stat = path.stat()

    start = config["hour"]
    end = start + timedelta(hours=1)

    counts = Counter()
    event_counts = Counter()
    observed_hosts = set()
    local_groups = set()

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

            try:
                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError("Invalid JSON root.")

            except (ValueError, TypeError):
                counts["malformed_records"] += 1
                continue

            if not is_target(record):
                continue

            counts["scoped_records"] += 1

            try:
                identity = event_identity(record)
                event = normalize_dedale_event(record)

            except (EventParseError, ValueError):
                counts["normalization_errors"] += 1
                continue

            digest = canonical_digest(record)

            if identity in seen:
                counts["duplicate_identities"] += 1

                previous_digest, previous_file = seen[identity]

                if previous_file != path.name:
                    counts["cross_file_duplicates"] += 1

                if previous_digest != digest:
                    counts["conflicting_identities"] += 1

                continue

            seen[identity] = (digest, path.name)

            counts["normalized_records"] += 1

            if not start <= event.timestamp < end:
                counts["out_of_hour_records"] += 1

            event_counts[str(int(event.event_id))] += 1

            observed_hosts.add(
                event.computer.casefold()
            )

            group = process_key(event)

            local_groups.add(group)
            source_groups.add(group)

            if identity in label_keys:
                matched[identity] = {
                    "digest": digest,
                    "event": event,
                }

    final_stat = path.stat()

    unchanged = (
        final_stat.st_size == initial_stat.st_size
        and final_stat.st_mtime_ns == initial_stat.st_mtime_ns
        and sha256_file(path) == config["sha256"]
    )

    accounting_matches = (
        counts["scoped_records"]
        == counts["normalized_records"]
        + counts["duplicate_identities"]
        + counts["normalization_errors"]
    )

    report = {
        "filename": path.name,
        "sha256": config["sha256"],
        "hour_utc": start.isoformat(),
        "source_integrity_preserved": unchanged,
        "total_records": counts["total_records"],
        "blank_lines": counts["blank_lines"],
        "malformed_records": counts["malformed_records"],
        "scoped_records": counts["scoped_records"],
        "normalized_records": counts["normalized_records"],
        "normalization_errors": counts["normalization_errors"],
        "duplicate_identities": counts["duplicate_identities"],
        "cross_file_duplicates": counts["cross_file_duplicates"],
        "conflicting_identities": counts["conflicting_identities"],
        "out_of_hour_records": counts["out_of_hour_records"],
        "unique_hosts": len(observed_hosts),
        "unique_process_groups": len(local_groups),
        "normalized_event_counts": dict(
            sorted(event_counts.items())
        ),
        "record_accounting_matches": accounting_matches,
    }

    return report, observed_hosts


def evaluate_profile(labels, available_hours, matched):
    """Measure actual label matching and process coverage."""
    all_groups = defaultdict(list)
    verified_groups = defaultdict(list)

    expected_available = {
        identity
        for identity, item in labels.items()
        if item["hour"] in available_hours
    }

    exact_json_matches = 0
    normalized_matches = 0
    identity_matches = 0
    unexpected_matches = 0
    difference_counts = Counter()

    for identity, expected in labels.items():
        expected_event = expected["event"]
        group = process_key(expected_event)

        all_groups[group].append(expected_event)

        actual = matched.get(identity)

        if identity not in expected_available:
            if actual is not None:
                unexpected_matches += 1

            continue

        if actual is None:
            continue

        identity_matches += 1

        raw_equal = (
            expected["digest"] == actual["digest"]
        )

        if raw_equal:
            exact_json_matches += 1

        expected_dict = expected_event.to_dict()
        actual_dict = actual["event"].to_dict()

        differences = {
            field
            for field in expected_dict
            if expected_dict[field] != actual_dict.get(field)
        }

        difference_counts.update(differences)

        if not differences:
            normalized_matches += 1

            if raw_equal:
                verified_groups[group].append(
                    actual["event"]
                )

    complete_groups = sum(
        len(verified_groups.get(group, [])) == len(events)
        for group, events in all_groups.items()
    )

    covered_groups = len(verified_groups)

    partial_groups = covered_groups - complete_groups

    missing_groups = len(all_groups) - covered_groups

    temporal_groups = sum(
        temporal_candidate(events)
        for events in verified_groups.values()
    )

    return {
        "total_labels": len(labels),
        "expected_available_labels": len(expected_available),
        "unavailable_hour_labels": (
            len(labels) - len(expected_available)
        ),
        "identity_matches": identity_matches,
        "exact_json_matches": exact_json_matches,
        "normalized_matches": normalized_matches,
        "missing_available_identities": (
            len(expected_available) - identity_matches
        ),
        "normalized_mismatches": (
            identity_matches - normalized_matches
        ),
        "normalized_difference_counts": dict(
            sorted(difference_counts.items())
        ),
        "unexpected_matches_from_unavailable_hours": (
            unexpected_matches
        ),
        "total_groups": len(all_groups),
        "covered_groups": covered_groups,
        "complete_groups": complete_groups,
        "partial_groups": partial_groups,
        "missing_groups": missing_groups,
        "temporal_candidates": temporal_groups,
        "event_coverage_percentage": round(
            100 * normalized_matches / len(labels),
            6,
        ),
        "process_group_coverage_percentage": round(
            100 * covered_groups / len(all_groups),
            6,
        ),
    }


def main() -> None:
    """Validate every registered source archive and label profile."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 65)
    print("WETD - DEDALE MULTI-FILE GROUND TRUTH VALIDATION")
    print("=" * 65)

    sources, available_hours = load_inventory()

    print("Source inventory and hashes: VERIFIED")

    labels = {
        name: load_all_labels(name, config)
        for name, config in LABEL_PROFILES.items()
    }

    strict = labels["class_1"]
    extended = labels["class_1_and_2"]

    strict_subset = (
        set(strict) <= set(extended)
        and all(
            item["digest"] == extended[key]["digest"]
            for key, item in strict.items()
        )
    )

    if not strict_subset:
        raise ValueError("Strict label subset mismatch.")

    label_keys = set(extended)

    seen = {}
    matched = {}
    source_groups = set()
    observed_hosts = set()

    file_reports = []

    print("Ground truth integrity: VERIFIED")

    for index, (path, config) in enumerate(
        sources.items(),
        start=1,
    ):
        print(
            f"[{index}/{len(sources)}] Processing: {path.name}",
            flush=True,
        )

        file_report, hosts = validate_source(
            path,
            config,
            label_keys,
            seen,
            matched,
            source_groups,
        )

        observed_hosts.update(hosts)
        file_reports.append(file_report)

        print(
            "  Normalized records: "
            f"{file_report['normalized_records']:,}",
            flush=True,
        )

    results = {
        name: evaluate_profile(
            records,
            available_hours,
            matched,
        )
        for name, records in labels.items()
    }

    aggregate_fields = (
        "total_records",
        "blank_lines",
        "malformed_records",
        "scoped_records",
        "normalized_records",
        "normalization_errors",
        "duplicate_identities",
        "cross_file_duplicates",
        "conflicting_identities",
        "out_of_hour_records",
    )

    totals = {
        field: sum(
            item[field] for item in file_reports
        )
        for field in aggregate_fields
    }

    labels_unchanged = all(
        sha256_file(LABEL_DIR / config["filename"])
        == config["sha256"]
        for config in LABEL_PROFILES.values()
    )

    checks = {
        "all_registered_files_processed": (
            len(file_reports) == EXPECTED_FILES
        ),
        "source_integrity_preserved": all(
            item["source_integrity_preserved"]
            for item in file_reports
        ),
        "label_integrity_preserved": labels_unchanged,
        "inventory_integrity_preserved": (
            sha256_file(INVENTORY) == INVENTORY_SHA256
        ),
        "coverage_evidence_preserved": (
            sha256_file(COVERAGE) == COVERAGE_SHA256
        ),
        "strict_labels_subset_of_extended": strict_subset,
        "both_labelled_hosts_observed": (
            observed_hosts == TARGET_HOSTS
        ),
        "no_blank_lines": totals["blank_lines"] == 0,
        "no_malformed_records": (
            totals["malformed_records"] == 0
        ),
        "no_normalization_errors": (
            totals["normalization_errors"] == 0
        ),
        "no_duplicate_identities": (
            totals["duplicate_identities"] == 0
        ),
        "no_cross_file_duplicates": (
            totals["cross_file_duplicates"] == 0
        ),
        "no_conflicting_identities": (
            totals["conflicting_identities"] == 0
        ),
        "no_out_of_hour_records": (
            totals["out_of_hour_records"] == 0
        ),
        "record_accounting_matches": all(
            item["record_accounting_matches"]
            for item in file_reports
        ),
        "global_identity_accounting_matches": (
            len(seen) == totals["normalized_records"]
        ),
    }

    for name, result in results.items():
        expected = EXPECTED_RESULTS[name]

        checks[f"{name}_available_labels_match"] = (
            result["expected_available_labels"]
            == expected["covered_labels"]
        )

        checks[f"{name}_identity_matches"] = (
            result["identity_matches"]
            == expected["covered_labels"]
        )

        checks[f"{name}_exact_json_matches"] = (
            result["exact_json_matches"]
            == expected["covered_labels"]
        )

        checks[f"{name}_normalized_matches"] = (
            result["normalized_matches"]
            == expected["covered_labels"]
        )

        checks[f"{name}_no_unexpected_hour_matches"] = (
            result["unexpected_matches_from_unavailable_hours"]
            == 0
        )

        for field in (
            "total_labels",
            "total_groups",
            "covered_groups",
            "complete_groups",
            "partial_groups",
            "missing_groups",
            "temporal_candidates",
        ):
            checks[f"{name}_{field}_matches"] = (
                result[field] == expected[field]
            )

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "14.5",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "split": "held_out",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "expected_labelled_hours": 17,
        "acquired_hours": len(sources),
        "processed_files": len(file_reports),
        "inventory_sha256": INVENTORY_SHA256,
        "coverage_sha256": COVERAGE_SHA256,
        "label_hashes": {
            name: config["sha256"]
            for name, config in LABEL_PROFILES.items()
        },
        "aggregate_counts": totals,
        "unique_scoped_hosts": len(observed_hosts),
        "unique_scoped_process_groups": len(source_groups),
        "matching_results": results,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": all(checks.values()),
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "acquired_subset_matching_validated": (
            all(checks.values())
        ),
        "all_labelled_hours_validated": False,
        "complete_process_history_verified": False,
        "negative_samples_validated": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
        "file_reports": file_reports,
    }

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")

    summary = {
        key: value
        for key, value in report.items()
        if key != "file_reports"
    }

    print()
    print("=" * 65)
    print("DEDALE MULTI-FILE VALIDATION REPORT")
    print("=" * 65)
    print(json.dumps(summary, indent=2))

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")

    if not all(checks.values()):
        raise SystemExit(
            "Multi-file validation requires investigation."
        )

    print("Acquired-subset ground truth validation: PASSED")


if __name__ == "__main__":
    main()