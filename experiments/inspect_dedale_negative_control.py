"""Inspect DEDALE negative control members before telemetry acquisition."""

import json
import time
import zipfile
from datetime import UTC, date, datetime, timedelta

from acquire_dedale_remote_members import (
    ARCHIVE_SIZE,
    CURL,
    EVIDENCE_DIR,
    PUBLISHER_MD5,
    ROOT,
    RemoteZipReader,
    sha256_file,
)

PLAN = ROOT / "experiments/dedale_negative_control_plan.json"

OUTPUT = (
    EVIDENCE_DIR
    / "dedale_negative_control_directory.json"
)

PLAN_SHA256 = (
    "c01c9edd1a9352c51506e18e155295c6e"
    "0920587808899b1b96b69acae2ce7d3"
)

DATASET_START = date(2024, 12, 23)

EXPECTED_DAYS = list(range(23, 29))
EXPECTED_HOURS = [8, 11, 15]

EXPECTED_FILE_COUNT = 18


def load_sampling_plan():
    """Load the previously validated sampling plan."""
    if sha256_file(PLAN) != PLAN_SHA256:
        raise RuntimeError(
            "Sampling plan SHA-256 mismatch."
        )

    plan = json.loads(
        PLAN.read_text(encoding="utf-8-sig")
    )

    if plan["plan_id"] != "WETD-NEG-001":
        raise RuntimeError(
            "Unexpected sampling plan identity."
        )

    dataset = plan["dataset"]

    if (
        dataset["name"] != "DEDALE"
        or dataset["version"] != "3.0"
        or dataset["dataverse_file_id"] != 717892
        or dataset["archive_size_bytes"] != ARCHIVE_SIZE
        or dataset["publisher_archive_md5"] != PUBLISHER_MD5
    ):
        raise RuntimeError(
            "Dataset metadata mismatch."
        )

    period = plan["negative_control_period"]

    if period["selected_days"] != EXPECTED_DAYS:
        raise RuntimeError(
            "Unexpected selected days."
        )

    if period["selected_hours"] != EXPECTED_HOURS:
        raise RuntimeError(
            "Unexpected selected hours."
        )

    if period["timezone"] != "UTC":
        raise RuntimeError(
            "Unexpected sampling timezone."
        )

    if period["expected_source_files"] != EXPECTED_FILE_COUNT:
        raise RuntimeError(
            "Unexpected expected file count."
        )

    methodology = plan["methodology"]

    if methodology["replacement_hours_allowed"]:
        raise RuntimeError(
            "Unexpected replacement policy."
        )

    return plan


def build_expected_members(plan):
    """Generate exact expected archive member names."""
    period = plan["negative_control_period"]

    members = []

    for day in period["selected_days"]:
        current_date = DATASET_START + timedelta(
            days=day - 1
        )

        for hour in period["selected_hours"]:
            file_index = (
                (day - 1) * 24 + hour + 1
            )

            filename = (
                f"D{day}_H{hour}_"
                f"{current_date.isoformat()}T{hour:02d}"
                f"_winlogbeat_F{file_index}.jsonl.bz2"
            )

            members.append({
                "day": day,
                "date": current_date.isoformat(),
                "hour_utc": hour,
                "weekday": current_date.strftime("%A"),
                "filename": filename,
                "archive_member": (
                    f"daily_winlogbeat/{filename}"
                ),
            })

    if len(members) != EXPECTED_FILE_COUNT:
        raise RuntimeError(
            "Unexpected member count."
        )

    if len({
        item["archive_member"]
        for item in members
    }) != EXPECTED_FILE_COUNT:
        raise RuntimeError(
            "Duplicate expected archive members."
        )

    return members


def inspect_members(archive, expected_members):
    """Inspect archive metadata without opening telemetry members."""
    index = {}

    for info in archive.infolist():
        index.setdefault(
            info.filename,
            [],
        ).append(info)

    results = []

    for expected in expected_members:
        member_name = expected["archive_member"]

        matches = index.get(
            member_name,
            [],
        )

        result = dict(expected)

        if not matches:
            result.update({
                "status": "missing",
                "remote_member_verified": False,
            })

        elif len(matches) != 1:
            result.update({
                "status": "ambiguous",
                "remote_member_verified": False,
                "matching_entries": len(matches),
            })

        else:
            info = matches[0]

            encrypted = bool(
                info.flag_bits & 1
            )

            supported_compression = (
                info.compress_type
                in {
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED,
                    zipfile.ZIP_BZIP2,
                    zipfile.ZIP_LZMA,
                }
            )

            valid = (
                not info.is_dir()
                and not encrypted
                and supported_compression
                and info.file_size >= 0
                and info.compress_size >= 0
            )

            result.update({
                "status": (
                    "available"
                    if valid
                    else "unsupported"
                ),
                "remote_member_verified": valid,
                "size_bytes": info.file_size,
                "zip_compressed_size": (
                    info.compress_size
                ),
                "zip_crc32": f"{info.CRC:08x}",
                "zip_compression_type": (
                    info.compress_type
                ),
                "encrypted": encrypted,
                "potential_empty_member": (
                    info.file_size <= 14
                ),
                "member_content_read": False,
                "bzip2_integrity_verified": False,
                "target_telemetry_presence_verified": False,
            })

        results.append(result)

        print(
            json.dumps(result, indent=2),
            flush=True,
        )

    return results


def main():
    """Inspect the frozen negative control sampling grid."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    if not CURL.is_file():
        raise FileNotFoundError(CURL)

    plan = load_sampling_plan()

    expected_members = build_expected_members(
        plan
    )

    print("=" * 70)
    print("WETD - NEGATIVE CONTROL REMOTE DIRECTORY INSPECTION")
    print("=" * 70)

    print("Sampling plan integrity: VERIFIED")

    with (
        RemoteZipReader() as reader,
        zipfile.ZipFile(reader, "r") as archive,
    ):
        archive_member_count = len(
            archive.infolist()
        )

        print(
            f"Remote ZIP members: "
            f"{archive_member_count:,}"
        )

        results = inspect_members(
            archive,
            expected_members,
        )

        range_requests = reader.request_count
        response_bytes = reader.downloaded_bytes

    available = [
        item
        for item in results
        if item["remote_member_verified"]
    ]

    missing = [
        item
        for item in results
        if item["status"] == "missing"
    ]

    ambiguous = [
        item
        for item in results
        if item["status"] == "ambiguous"
    ]

    unsupported = [
        item
        for item in results
        if item["status"] == "unsupported"
    ]

    potential_empty = [
        item["filename"]
        for item in available
        if item["potential_empty_member"]
    ]

    total_member_bytes = sum(
        item["size_bytes"]
        for item in available
    )

    total_zip_compressed_bytes = sum(
        item["zip_compressed_size"]
        for item in available
    )

    plan_unchanged = (
        sha256_file(PLAN) == PLAN_SHA256
    )

    checks = {
        "sampling_plan_integrity_preserved": (
            plan_unchanged
        ),
        "expected_members_inspected": (
            len(results) == EXPECTED_FILE_COUNT
        ),
        "all_expected_members_available": (
            len(available) == EXPECTED_FILE_COUNT
        ),
        "no_missing_members": (
            len(missing) == 0
        ),
        "no_ambiguous_members": (
            len(ambiguous) == 0
        ),
        "no_unsupported_members": (
            len(unsupported) == 0
        ),
    }

    passed = all(
        checks.values()
    )

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "15.2",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "plan_id": plan["plan_id"],
        "plan_sha256": PLAN_SHA256,
        "recorded_at_utc": datetime.now(
            UTC
        ).isoformat(),
        "dataverse_file_id": 717892,
        "remote_archive_size_bytes": ARCHIVE_SIZE,
        "remote_archive_member_count": (
            archive_member_count
        ),
        "expected_members": EXPECTED_FILE_COUNT,
        "available_members": len(available),
        "missing_members": len(missing),
        "ambiguous_members": len(ambiguous),
        "unsupported_members": len(unsupported),
        "potential_empty_members": potential_empty,
        "total_member_size_bytes": (
            total_member_bytes
        ),
        "total_member_size_gib": round(
            total_member_bytes / 1024**3,
            6,
        ),
        "total_zip_compressed_size_bytes": (
            total_zip_compressed_bytes
        ),
        "range_requests": range_requests,
        "response_bytes_read": response_bytes,
        "validation_checks": checks,
        "passed_checks": sum(
            checks.values()
        ),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "remote_directory_verified": passed,
        "telemetry_members_opened": False,
        "telemetry_members_saved": False,
        "negative_control_telemetry_inspected": False,
        "negative_samples_validated": False,
        "replacement_hours_selected": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "members": results,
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
        if key != "members"
    }

    print()
    print("=" * 70)
    print("NEGATIVE CONTROL DIRECTORY INSPECTION REPORT")
    print("=" * 70)

    print(
        json.dumps(summary, indent=2)
    )

    print(
        f"\nEvidence file: "
        f"{OUTPUT.relative_to(ROOT)}"
    )

    if not passed:
        raise SystemExit(
            "Remote directory requires investigation."
        )

    print("REMOTE DIRECTORY INSPECTION: PASSED")


if __name__ == "__main__":
    main()