"""Acquire frozen DEDALE negative control samples in bounded batches."""

import argparse
import json
import shutil
import subprocess
import time
import zipfile
from datetime import UTC, datetime

import acquire_dedale_remote_members as remote
from inspect_dedale_negative_control import (
    EXPECTED_FILE_COUNT,
    PLAN,
    PLAN_SHA256,
    build_expected_members,
    load_sampling_plan,
)

ROOT = remote.ROOT

OUTPUT_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale"
    / "winlogbeat/negative_control"
)

EVIDENCE_DIR = remote.EVIDENCE_DIR

DIRECTORY_REPORT = (
    EVIDENCE_DIR
    / "dedale_negative_control_directory.json"
)

DIRECTORY_SHA256 = (
    "2e2b07dc06378556c66522b5a4cf9620"
    "b886dd756ea29dd1c14dea99d85e569b"
)

BATCHES = {
    1: (23, 24),
    2: (25, 26),
    3: (27, 28),
}

MINIMUM_FREE_SPACE = 2 * 1024**3


def verify_committed_plan():
    """Require the frozen sampling plan to be present in HEAD."""
    relative_path = PLAN.relative_to(
        ROOT
    ).as_posix()

    committed = subprocess.run(
        [
            "git",
            "show",
            f"HEAD:{relative_path}",
        ],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout

    current = PLAN.read_bytes()

    # Git may normalize Windows line endings.
    if committed.replace(
        b"\r\n", b"\n"
    ) != current.replace(
        b"\r\n", b"\n"
    ):
        raise RuntimeError(
            "Committed sampling plan differs from local plan."
        )

    if remote.sha256_file(PLAN) != PLAN_SHA256:
        raise RuntimeError(
            "Sampling plan SHA-256 mismatch."
        )

    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        text=True,
    ).strip()


def load_directory_evidence(plan):
    """Verify the archive directory evidence and frozen membership."""
    if (
        remote.sha256_file(DIRECTORY_REPORT)
        != DIRECTORY_SHA256
    ):
        raise RuntimeError(
            "Directory evidence SHA-256 mismatch."
        )

    report = json.loads(
        DIRECTORY_REPORT.read_text(
            encoding="utf-8-sig"
        )
    )

    if not report["all_checks_passed"]:
        raise RuntimeError(
            "Previous directory inspection failed."
        )

    if not report["remote_directory_verified"]:
        raise RuntimeError(
            "Remote directory not verified."
        )

    if report["plan_sha256"] != PLAN_SHA256:
        raise RuntimeError(
            "Directory evidence references another plan."
        )

    if (
        report["dataverse_file_id"] != 717892
        or report["remote_archive_size_bytes"]
        != remote.ARCHIVE_SIZE
        or report["dataset_version"] != "3.0"
    ):
        raise RuntimeError(
            "Unexpected archive metadata."
        )

    members = report["members"]

    if len(members) != EXPECTED_FILE_COUNT:
        raise RuntimeError(
            "Unexpected directory member count."
        )

    expected = build_expected_members(plan)

    expected_names = {
        item["archive_member"]
        for item in expected
    }

    actual_names = {
        item["archive_member"]
        for item in members
    }

    if actual_names != expected_names:
        raise RuntimeError(
            "Frozen member selection mismatch."
        )

    if len(actual_names) != EXPECTED_FILE_COUNT:
        raise RuntimeError(
            "Duplicate directory entries."
        )

    expected_by_name = {
        item["archive_member"]: item
        for item in expected
    }

    for member in members:
        if not member["remote_member_verified"]:
            raise RuntimeError(
                "Unverified archive member."
            )

        if member["status"] != "available":
            raise RuntimeError(
                "Unavailable archive member."
            )

        reference = expected_by_name[
            member["archive_member"]
        ]

        for field in (
            "day",
            "date",
            "hour_utc",
            "filename",
        ):
            if member[field] != reference[field]:
                raise RuntimeError(
                    "Directory member metadata mismatch."
                )

    return members


def resolve_batch(members, batch_id):
    """Select the fixed members belonging to one acquisition batch."""
    days = BATCHES[batch_id]

    selected = [
        item
        for item in members
        if item["day"] in days
    ]

    selected.sort(
        key=lambda item: (
            item["day"],
            item["hour_utc"],
        )
    )

    expected_grid = {
        (day, hour)
        for day in days
        for hour in (8, 11, 15)
    }

    actual_grid = {
        (
            item["day"],
            item["hour_utc"],
        )
        for item in selected
    }

    if len(selected) != 6:
        raise RuntimeError(
            "Unexpected batch member count."
        )

    if actual_grid != expected_grid:
        raise RuntimeError(
            "Unexpected batch sampling grid."
        )

    return selected


def verify_zip_members(archive, selected):
    """Revalidate selected member metadata before acquisition."""
    index = {}

    for info in archive.infolist():
        index.setdefault(
            info.filename,
            [],
        ).append(info)

    verified = []

    for member in selected:
        matches = index.get(
            member["archive_member"],
            [],
        )

        if len(matches) != 1:
            raise RuntimeError(
                "Missing or ambiguous archive member."
            )

        info = matches[0]

        if info.is_dir():
            raise RuntimeError(
                "Unexpected directory member."
            )

        if info.flag_bits & 1:
            raise RuntimeError(
                "Encrypted archive member."
            )

        if (
            info.file_size
            != member["size_bytes"]
            or info.compress_size
            != member["zip_compressed_size"]
            or f"{info.CRC:08x}"
            != member["zip_crc32"]
            or info.compress_type
            != member["zip_compression_type"]
        ):
            raise RuntimeError(
                "Archive member metadata changed."
            )

        if not (
            0 < info.file_size
            <= remote.MAX_MEMBER_SIZE
        ):
            raise RuntimeError(
                "Member size exceeds acquisition limit."
            )

        if not (
            0 < info.compress_size
            <= remote.MAX_MEMBER_SIZE
        ):
            raise RuntimeError(
                "Compressed size exceeds acquisition limit."
            )

        verified.append(
            (member, info)
        )

    return verified


def verify_storage(selected, all_members):
    """Check storage capacity and prevent unrelated file mixing."""
    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    expected_names = {
        item["filename"]
        for item in all_members
    }

    existing_names = {
        path.name
        for path in OUTPUT_DIR.glob("*.bz2")
    }

    if not existing_names <= expected_names:
        raise RuntimeError(
            "Unexpected negative control files."
        )

    if list(OUTPUT_DIR.glob("*.part")):
        raise RuntimeError(
            "Existing partial file requires investigation."
        )

    required_bytes = sum(
        item["size_bytes"]
        for item in selected
        if not (
            OUTPUT_DIR / item["filename"]
        ).exists()
    )

    free_bytes = shutil.disk_usage(
        OUTPUT_DIR
    ).free

    if (
        free_bytes
        < required_bytes + MINIMUM_FREE_SPACE
    ):
        raise RuntimeError(
            "Insufficient free storage on destination drive."
        )

    return {
        "required_member_bytes": required_bytes,
        "free_bytes_before_acquisition": free_bytes,
    }


def acquire_batch(batch_id):
    """Acquire one predetermined negative control batch."""
    started = time.perf_counter()

    report_path = (
        EVIDENCE_DIR
        / (
            "dedale_negative_control_acquisition"
            f"_batch_{batch_id:02d}.json"
        )
    )

    if report_path.exists():
        raise FileExistsError(report_path)

    if not remote.CURL.is_file():
        raise FileNotFoundError(remote.CURL)

    plan = load_sampling_plan()

    commit = verify_committed_plan()

    members = load_directory_evidence(plan)

    selected = resolve_batch(
        members,
        batch_id,
    )

    storage = verify_storage(
        selected,
        members,
    )

    print("=" * 70)
    print("WETD - NEGATIVE CONTROL ACQUISITION")
    print("=" * 70)

    print(f"Batch: {batch_id}/3")
    print(f"Days: {BATCHES[batch_id]}")
    print("Sampling plan: VERIFIED")
    print("Committed plan: VERIFIED")
    print("Directory evidence: VERIFIED")
    print("Destination storage: VERIFIED")
    print(f"Destination: {OUTPUT_DIR}")

    print(
        f"Expected members: {len(selected)}"
    )

    # Reuse the previously validated acquisition implementation.
    # Redirect its destination only for this process.
    original_output_dir = remote.OUTPUT_DIR
    remote.OUTPUT_DIR = OUTPUT_DIR

    results = []

    try:
        with (
            remote.RemoteZipReader() as reader,
            zipfile.ZipFile(reader, "r") as archive,
        ):
            verified = verify_zip_members(
                archive,
                selected,
            )

            print(
                "Remote member metadata: VERIFIED",
                flush=True,
            )

            for index, (member, info) in enumerate(
                verified,
                start=1,
            ):
                print(
                    f"\n[{index}/{len(verified)}] "
                    f"{member['filename']}",
                    flush=True,
                )

                result = remote.acquire_member(
                    archive,
                    info,
                )

                result.update({
                    "day": member["day"],
                    "date": member["date"],
                    "hour_utc": member["hour_utc"],
                })

                results.append(result)

            request_count = reader.request_count
            response_bytes = reader.downloaded_bytes

    finally:
        remote.OUTPUT_DIR = original_output_dir

    checks = {
        "sampling_plan_integrity_preserved": (
            remote.sha256_file(PLAN)
            == PLAN_SHA256
        ),
        "directory_evidence_integrity_preserved": (
            remote.sha256_file(DIRECTORY_REPORT)
            == DIRECTORY_SHA256
        ),
        "all_batch_members_acquired": (
            len(results) == 6
        ),
        "exact_batch_members_preserved": (
            {
                item["filename"]
                for item in results
            }
            == {
                item["filename"]
                for item in selected
            }
        ),
        "all_zip_crc_checks_passed": all(
            item["zip_crc_verified"]
            for item in results
        ),
        "all_bzip2_checks_passed": all(
            item["bzip2_validation_passed"]
            for item in results
        ),
        "all_member_hashes_reverified": all(
            remote.sha256_file(
                OUTPUT_DIR / item["filename"]
            ) == item["sha256"]
            for item in results
        ),
        "all_member_sizes_verified": all(
            (
                OUTPUT_DIR / item["filename"]
            ).stat().st_size == item["size_bytes"]
            for item in results
        ),
        "no_remaining_partial_files": (
            not list(OUTPUT_DIR.glob("*.part"))
        ),
        "response_read_budget_respected": (
            response_bytes
            <= remote.MAX_TRANSFER_BYTES
        ),
    }

    passed = all(checks.values())

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "15.3",
        "dataset": "DEDALE",
        "dataset_version": "3.0",
        "dataset_doi": "10.57745/Y5JLDG",
        "plan_id": plan["plan_id"],
        "plan_sha256": PLAN_SHA256,
        "directory_report_sha256": DIRECTORY_SHA256,
        "git_commit": commit,
        "recorded_at_utc": datetime.now(
            UTC
        ).isoformat(),
        "split": "negative_control",
        "batch_id": batch_id,
        "selected_days": list(
            BATCHES[batch_id]
        ),
        "expected_members": 6,
        "verified_members": len(results),
        "destination": OUTPUT_DIR.relative_to(
            ROOT
        ).as_posix(),
        "storage": storage,
        "range_requests": request_count,
        "response_bytes_read": response_bytes,
        "total_member_size_bytes": sum(
            item["size_bytes"]
            for item in results
        ),
        "total_decompressed_size_bytes": sum(
            item["decompressed_size_bytes"]
            for item in results
        ),
        "ssl_verification_disabled": False,
        "full_archive_downloaded": False,
        "publisher_full_archive_md5_verified": False,
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "negative_control_json_records_profiled": False,
        "negative_samples_validated": False,
        "replacement_hours_selected": False,
        "detection_rules_applied": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
        "files": results,
    }

    with report_path.open(
        "x",
        encoding="utf-8",
    ) as file:
        json.dump(report, file, indent=2)
        file.write("\n")

    print()
    print("=" * 70)
    print("NEGATIVE CONTROL BATCH ACQUISITION REPORT")
    print("=" * 70)

    print(
        json.dumps(report, indent=2)
    )

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(
        f"Evidence file: "
        f"{report_path.relative_to(ROOT)}"
    )

    if not passed:
        raise SystemExit(
            "Batch validation requires investigation."
        )

    print(
        f"NEGATIVE CONTROL BATCH {batch_id}: PASSED"
    )


def main():
    """Run one explicitly selected acquisition batch."""
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--batch",
        type=int,
        required=True,
        choices=sorted(BATCHES),
        help="Select a fixed acquisition batch.",
    )

    args = parser.parse_args()

    acquire_batch(args.batch)


if __name__ == "__main__":
    main()