"""Prepare reproducible observed process-hour datasets from DEDALE."""

import bz2
import json
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from validate_dedale_cohort_isolation import (
    build_inventory,
    source_hour,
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
from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    build_process_hour_units,
    event_key,
)
from wetd.deduplication import (
    EventDeduplicator,
    canonical_digest,
)

PROTOCOL = ROOT / "experiments/dedale_evaluation_protocol.json"

PROTOCOL_SHA256 = (
    "f9b84df2ef9600c5bfe7c8387ff144da"
    "fc170dbc173b086034de3197ceea4ba1"
)

ISOLATION_REPORT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_cohort_isolation.json"
)

ISOLATION_SHA256 = (
    "63c2ebebc119c941f1850594f156c46f"
    "9e7475a6e802f9590cd30bebc0718494"
)

OUTPUT_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale/prepared"
)

EVIDENCE_DIR = ROOT / "results/private/dataset_research"

REPORT_PATH = (
    EVIDENCE_DIR
    / "dedale_prepared_dataset_validation.json"
)

EXPECTED = {
    "pilot": {
        "files": 1,
        "unique_events": 14087,
        "duplicates": 0,
        "process_groups": 286,
        "source_records": 733833,
    },
    "attack_period": {
        "files": 17,
        "unique_events": 180654,
        "duplicates": 20810,
        "process_groups": 5909,
        "source_records": 12086337,
    },
    "negative_control": {
        "files": 18,
        "unique_events": 178945,
        "duplicates": 0,
        "process_groups": 5524,
        "source_records": 10703045,
    },
}

EXPECTED_LABELS = {
    "class_1": 6723,
    "class_1_and_2": 6760,
}


def verify_evidence():
    """Verify the protocol draft and previous isolation evidence."""
    if sha256_file(PROTOCOL) != PROTOCOL_SHA256:
        raise RuntimeError("Protocol SHA-256 mismatch.")

    if sha256_file(ISOLATION_REPORT) != ISOLATION_SHA256:
        raise RuntimeError("Isolation evidence SHA-256 mismatch.")

    protocol = json.loads(
        PROTOCOL.read_text(encoding="utf-8-sig")
    )

    if protocol["protocol_id"] != "WETD-EXP-002":
        raise RuntimeError("Unexpected protocol identity.")

    isolation = json.loads(
        ISOLATION_REPORT.read_text(encoding="utf-8-sig")
    )

    if not isolation["all_checks_passed"]:
        raise RuntimeError("Previous isolation checks failed.")

    if not isolation["event_identity_isolation_verified"]:
        raise RuntimeError("Event identity isolation not verified.")

    if not isolation["process_group_isolation_verified"]:
        raise RuntimeError("Process group isolation not verified.")


def load_annotations():
    """Load published annotation fingerprints grouped by UTC hour."""
    profiles = {}

    for name, config in LABEL_PROFILES.items():
        path = LABEL_DIR / config["filename"]

        if sha256_file(path) != config["sha256"]:
            raise RuntimeError("Published label hash mismatch.")

        labels = {}

        with path.open(encoding="utf-8-sig") as file:
            for line in file:
                record = json.loads(line)

                if not is_target(record):
                    continue

                event = normalize_dedale_event(record)

                key = event_key(event)

                if key in labels:
                    raise RuntimeError(
                        "Duplicate published annotation identity."
                    )

                hour = event.timestamp.replace(
                    minute=0,
                    second=0,
                    microsecond=0,
                )

                labels[key] = {
                    "hour": hour,
                    "digest": canonical_digest(record),
                }

        if len(labels) != EXPECTED_LABELS[name]:
            raise RuntimeError(
                f"Unexpected annotation count: {name}"
            )

        profiles[name] = labels

    strict = profiles["class_1"]
    extended = profiles["class_1_and_2"]

    if not set(strict) <= set(extended):
        raise RuntimeError("Invalid annotation subset.")

    if any(
        item != extended[key]
        for key, item in strict.items()
    ):
        raise RuntimeError("Annotation content mismatch.")

    hourly = {}

    for name, labels in profiles.items():
        groups = defaultdict(dict)

        for key, item in labels.items():
            groups[item["hour"]][key] = item["digest"]

        hourly[name] = dict(groups)

    return profiles, hourly


def read_source(item, deduplicator, expected_labels):
    """Stream and normalize one immutable source archive."""
    path = item["path"]

    if sha256_file(path) != item["sha256"]:
        raise RuntimeError(f"Source hash mismatch: {path.name}")

    initial_stat = path.stat()

    start = source_hour(path.name)
    end = start + timedelta(hours=1)

    events = []
    matched_labels = set()

    total_records = 0

    before = deduplicator.statistics()

    with bz2.open(
        path,
        "rt",
        encoding="utf-8-sig",
    ) as file:
        for line in file:
            if not line.strip():
                raise RuntimeError("Unexpected blank source line.")

            total_records += 1

            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError("Invalid JSON record.")

            if not is_target(record):
                continue

            event = normalize_dedale_event(record)

            if event.computer.casefold() not in TARGET_HOSTS:
                raise RuntimeError("Unexpected target host.")

            if not start <= event.timestamp < end:
                raise RuntimeError("Event outside source hour.")

            if not deduplicator.register(record):
                continue

            key = event_key(event)

            if key in expected_labels:
                if canonical_digest(record) != expected_labels[key]:
                    raise RuntimeError(
                        "Published annotation content mismatch."
                    )

                matched_labels.add(key)

            events.append(event)

    if matched_labels != set(expected_labels):
        raise RuntimeError("Published annotations missing from source.")

    after = deduplicator.statistics()

    unique_records = (
        after["unique_records"]
        - before["unique_records"]
    )

    duplicate_records = (
        after["duplicate_records"]
        - before["duplicate_records"]
    )

    if unique_records != len(events):
        raise RuntimeError("Source event accounting mismatch.")

    if "expected_unique_records" in item:
        if unique_records != item["expected_unique_records"]:
            raise RuntimeError("Unexpected unique event count.")

        if duplicate_records != item["expected_duplicate_records"]:
            raise RuntimeError("Unexpected duplicate count.")

    final_stat = path.stat()

    if (
        final_stat.st_size != initial_stat.st_size
        or final_stat.st_mtime_ns != initial_stat.st_mtime_ns
        or sha256_file(path) != item["sha256"]
    ):
        raise RuntimeError("Source integrity changed.")

    return events, {
        "filename": path.name,
        "source_sha256": item["sha256"],
        "source_hour_utc": start.isoformat(),
        "total_source_records": total_records,
        "unique_records": unique_records,
        "duplicate_records": duplicate_records,
        "matched_extended_labels": len(matched_labels),
    }


def serialize_unit(unit):
    """Serialize a unit and its original immutable annotation keys."""
    return {
        "metadata": unit.to_metadata(),
        "strict_label_keys": [
            list(key)
            for key in sorted(unit.strict_label_keys)
        ],
        "extended_label_keys": [
            list(key)
            for key in sorted(unit.extended_label_keys)
        ],
        "events": [
            event.to_dict()
            for event in unit.events
        ],
    }


def prepare_cohort(
    name,
    sources,
    hourly_labels,
    global_identities,
    global_process_groups,
):
    """Create one private prepared cohort with deterministic ordering."""
    cohort = Cohort(name)

    deduplicator = EventDeduplicator()

    output_path = OUTPUT_DIR / f"{name}.jsonl"

    unit_ids = set()
    process_groups = set()

    strict_counts = Counter()
    extended_counts = Counter()

    event_counts = Counter()

    strict_label_keys = set()
    extended_label_keys = set()

    total_unit_events = 0

    file_reports = []

    sources = sorted(
        sources,
        key=lambda item: source_hour(item["path"].name),
    )

    with output_path.open(
        "x",
        encoding="utf-8",
        newline="\n",
    ) as output:
        for index, item in enumerate(sources, start=1):
            path = item["path"]

            hour = source_hour(path.name)

            print(
                f"[{name} {index}/{len(sources)}] {path.name}",
                flush=True,
            )

            strict = hourly_labels["class_1"].get(hour, {})
            extended = hourly_labels["class_1_and_2"].get(hour, {})

            if cohort != Cohort.ATTACK_PERIOD:
                if strict or extended:
                    raise RuntimeError(
                        "Unexpected published labels outside attack cohort."
                    )

            events, report = read_source(
                item,
                deduplicator,
                extended,
            )

            units = build_process_hour_units(
                cohort=cohort,
                source_hour=hour,
                events=events,
                strict_label_keys=strict,
                extended_label_keys=extended,
            )

            file_unit_events = 0

            for unit in units:
                if unit.unit_id in unit_ids:
                    raise RuntimeError("Duplicate OPHU identifier.")

                unit_ids.add(unit.unit_id)

                process_groups.add((
                    unit.computer,
                    str(unit.process_guid),
                ))

                strict_counts[
                    unit.label(GroundTruthProfile.STRICT).value
                ] += 1

                extended_counts[
                    unit.label(GroundTruthProfile.EXTENDED).value
                ] += 1

                if strict_label_keys & unit.strict_label_keys:
                    raise RuntimeError("Repeated strict annotation.")

                if extended_label_keys & unit.extended_label_keys:
                    raise RuntimeError("Repeated extended annotation.")

                strict_label_keys.update(unit.strict_label_keys)

                extended_label_keys.update(unit.extended_label_keys)

                for event in unit.events:
                    key = event_key(event)

                    if key in global_identities:
                        raise RuntimeError(
                            "Repeated prepared event identity."
                        )

                    global_identities.add(key)

                    event_counts[str(int(event.event_id))] += 1

                file_unit_events += unit.event_count

                output.write(
                    json.dumps(
                        serialize_unit(unit),
                        sort_keys=True,
                        ensure_ascii=True,
                        allow_nan=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                )

            if file_unit_events != len(events):
                raise RuntimeError(
                    "OPHU construction lost or duplicated events."
                )

            total_unit_events += file_unit_events

            report.update({
                "observed_process_hours": len(units),
                "unit_event_count": file_unit_events,
            })

            file_reports.append(report)

            print(
                f"  Events: {file_unit_events:,}"
                f" | OPHU: {len(units):,}",
                flush=True,
            )

    if global_process_groups & process_groups:
        raise RuntimeError("Cross-cohort process overlap.")

    global_process_groups.update(process_groups)

    statistics = deduplicator.statistics()

    expected = EXPECTED[name]

    total_source_records = sum(
        item["total_source_records"]
        for item in file_reports
    )

    checks = {
        "source_file_count_preserved": (
            len(file_reports) == expected["files"]
        ),
        "source_record_count_preserved": (
            total_source_records == expected["source_records"]
        ),
        "unique_event_count_preserved": (
            statistics["unique_records"]
            == total_unit_events
            == expected["unique_events"]
        ),
        "duplicate_count_preserved": (
            statistics["duplicate_records"]
            == expected["duplicates"]
        ),
        "no_conflicting_identities": (
            statistics["conflicting_records"] == 0
        ),
        "process_groups_preserved": (
            len(process_groups) == expected["process_groups"]
        ),
        "event_type_accounting": (
            sum(event_counts.values()) == total_unit_events
        ),
        "strict_unit_accounting": (
            sum(strict_counts.values()) == len(unit_ids)
        ),
        "extended_unit_accounting": (
            sum(extended_counts.values()) == len(unit_ids)
        ),
        "strict_positive_subset_count": (
            strict_counts["positive"]
            <= extended_counts["positive"]
        ),
        "no_empty_prepared_cohort": bool(unit_ids),
    }

    if not all(checks.values()):
        raise RuntimeError(
            f"Prepared cohort validation failed: {name}"
        )

    return {
        "cohort": name,
        "filename": output_path.name,
        "sha256": sha256_file(output_path),
        "size_bytes": output_path.stat().st_size,
        "processed_source_files": len(file_reports),
        "total_source_records": total_source_records,
        "unique_events": total_unit_events,
        "unique_process_groups": len(process_groups),
        "observed_process_hours": len(unit_ids),
        "event_counts": dict(sorted(event_counts.items())),
        "deduplication_statistics": statistics,
        "strict_unit_labels": dict(sorted(strict_counts.items())),
        "extended_unit_labels": dict(sorted(extended_counts.items())),
        "strict_labelled_events": len(strict_label_keys),
        "extended_labelled_events": len(extended_label_keys),
        "validation_checks": checks,
        "file_reports": file_reports,
    }, strict_label_keys, extended_label_keys


def main():
    """Prepare all validated cohorts without invoking detectors."""
    started = time.perf_counter()

    if OUTPUT_DIR.exists():
        raise FileExistsError(OUTPUT_DIR)

    if REPORT_PATH.exists():
        raise FileExistsError(REPORT_PATH)

    print("=" * 70)
    print("WETD - DEDALE EVALUATION DATASET PREPARATION")
    print("=" * 70)

    verify_evidence()

    inventory = build_inventory()

    profiles, hourly_labels = load_annotations()

    print("Protocol draft: VERIFIED")
    print("Previous evidence: VERIFIED")
    print("Published annotations: VERIFIED")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=False)

    summaries = {}

    global_identities = set()
    global_process_groups = set()

    all_strict = set()
    all_extended = set()

    for name, sources in inventory.items():
        summary, strict, extended = prepare_cohort(
            name,
            sources,
            hourly_labels,
            global_identities,
            global_process_groups,
        )

        summaries[name] = summary

        all_strict.update(strict)
        all_extended.update(extended)

    checks = {
        "all_source_files_processed": (
            sum(
                item["processed_source_files"]
                for item in summaries.values()
            ) == 36
        ),
        "all_source_records_accounted_for": (
            sum(
                item["total_source_records"]
                for item in summaries.values()
            ) == 23523215
        ),
        "all_unique_events_preserved": (
            len(global_identities) == 373686
            and sum(
                item["unique_events"]
                for item in summaries.values()
            ) == 373686
        ),
        "all_process_groups_preserved": (
            len(global_process_groups) == 11719
        ),
        "all_strict_annotations_preserved": (
            all_strict == set(profiles["class_1"])
        ),
        "all_extended_annotations_preserved": (
            all_extended == set(profiles["class_1_and_2"])
        ),
        "strict_annotations_subset_preserved": (
            all_strict <= all_extended
        ),
        "pilot_excluded_from_final_binary_labels": (
            summaries["pilot"]["strict_unit_labels"]
            == {
                "unknown": summaries["pilot"][
                    "observed_process_hours"
                ],
            }
        ),
        "control_units_are_assumed_negative": (
            summaries["negative_control"]["strict_unit_labels"]
            == {
                "assumed_negative": summaries["negative_control"][
                    "observed_process_hours"
                ],
            }
        ),
        "positive_units_exist": (
            summaries["attack_period"]["strict_unit_labels"].get(
                "positive", 0
            ) > 0
        ),
        "protocol_integrity_preserved": (
            sha256_file(PROTOCOL) == PROTOCOL_SHA256
        ),
        "isolation_evidence_preserved": (
            sha256_file(ISOLATION_REPORT) == ISOLATION_SHA256
        ),
        "published_label_integrity_preserved": all(
            sha256_file(LABEL_DIR / config["filename"])
            == config["sha256"]
            for config in LABEL_PROFILES.values()
        ),
        "prepared_file_integrity_verified": all(
            sha256_file(OUTPUT_DIR / item["filename"])
            == item["sha256"]
            for item in summaries.values()
        ),
        "all_cohort_checks_passed": all(
            all(item["validation_checks"].values())
            for item in summaries.values()
        ),
    }

    passed = all(checks.values())

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "17.4",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "protocol_id": "WETD-EXP-002",
        "protocol_sha256": PROTOCOL_SHA256,
        "isolation_report_sha256": ISOLATION_SHA256,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "evaluation_unit": "observed_process_hour",
        "deduplication_policy": "WETD-DEDUP-001",
        "total_unique_events": len(global_identities),
        "total_unique_process_groups": len(global_process_groups),
        "total_observed_process_hours": sum(
            item["observed_process_hours"]
            for item in summaries.values()
        ),
        "strict_labels_preserved": len(all_strict),
        "extended_labels_preserved": len(all_extended),
        "cohorts": summaries,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "prepared_dataset_created": passed,
        "prepared_dataset_roundtrip_verified": False,
        "statistical_independence_assumed": False,
        "complete_process_history_verified": False,
        "detection_rules_applied": False,
        "configuration_frozen": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
    }

    with REPORT_PATH.open(
        "x",
        encoding="utf-8",
    ) as file:
        json.dump(report, file, indent=2, allow_nan=False)
        file.write("\n")

    if not passed:
        raise SystemExit("Prepared dataset validation failed.")

    manifest = {
        "schema_version": 1,
        "dataset_id": "WETD-DEDALE-OPHU-V1",
        "protocol_sha256": PROTOCOL_SHA256,
        "preparation_report_sha256": sha256_file(REPORT_PATH),
        "evaluation_unit": "observed_process_hour",
        "cohorts": {
            name: {
                key: value
                for key, value in item.items()
                if key not in (
                    "file_reports",
                    "validation_checks",
                )
            }
            for name, item in summaries.items()
        },
        "approved_for_final_evaluation": False,
    }

    manifest_path = OUTPUT_DIR / "manifest.json"

    with manifest_path.open(
        "x",
        encoding="utf-8",
    ) as file:
        json.dump(manifest, file, indent=2, allow_nan=False)
        file.write("\n")

    summary = dict(report)

    summary["cohorts"] = manifest["cohorts"]

    print()
    print("=" * 70)
    print("PREPARED DATASET VALIDATION REPORT")
    print("=" * 70)

    print(json.dumps(summary, indent=2))

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(f"Manifest SHA-256: {sha256_file(manifest_path)}")
    print(f"Evidence file: {REPORT_PATH.relative_to(ROOT)}")

    print("DEDALE DATASET PREPARATION: PASSED")


if __name__ == "__main__":
    main()