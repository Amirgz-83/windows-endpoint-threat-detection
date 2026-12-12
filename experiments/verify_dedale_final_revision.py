"""Verify the final authorized DEDALE execution revision."""

import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from wetd.dedale_approval_evidence import (
    FINAL_REVISION_REPORT_PATH,
    MINIMUM_COVERAGE,
    verify_bound_approval_evidence,
    verify_final_revision_report,
)
from wetd.dedale_experiment_freeze import (
    PROTOCOL_ID,
    read_verified_document,
    require_checks,
    verify_research_prerequisites,
)
from wetd.dedale_freeze_enforcement import (
    APPROVAL_PATH,
    FREEZE_PATH,
    validate_environment,
    verify_historical_preflight,
    verify_prepared_files,
    verify_research_approval,
)
from wetd.dedale_research_execution import OUTPUT_DIRECTORY
from wetd.experiment_freeze import (
    sha256_file,
    write_json_exclusive,
)
from wetd.experiment_runner import (
    environment_metadata,
    get_git_state,
)

ROOT = Path(__file__).resolve().parents[1]

OUTPUT = ROOT / FINAL_REVISION_REPORT_PATH

EXPECTED_TEST_COUNT = 1246


def run_command(arguments):
    """Execute a verification command using the current interpreter."""
    completed = subprocess.run(
        [sys.executable, *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=600,
        check=False,
    )

    print(completed.stdout, end="")

    if completed.stderr:
        print(
            completed.stderr,
            end="",
            file=sys.stderr,
        )

    if completed.returncode != 0:
        raise RuntimeError(
            f"Verification command failed: {arguments}"
        )

    return completed


def parse_test_results(output):
    """Extract the test count and total coverage."""
    test_match = re.search(
        r"(\d+)\s+passed\b",
        output,
    )

    coverage_match = re.search(
        r"^TOTAL\s+.*?\s+(\d+)%",
        output,
        flags=re.MULTILINE,
    )

    if test_match is None:
        raise RuntimeError(
            "Unable to determine passed test count."
        )

    if coverage_match is None:
        raise RuntimeError(
            "Unable to determine overall coverage."
        )

    return (
        int(test_match.group(1)),
        int(coverage_match.group(1)),
    )


def main():
    """Verify the exact final revision without running held-out detection."""
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    forbidden_paths = (
        ROOT / FREEZE_PATH,
        ROOT / OUTPUT_DIRECTORY,
    )

    require_checks({
        "final_execution_not_started": all(
            not path.exists()
            for path in forbidden_paths
        ),
    })

    git_before = get_git_state(ROOT)

    if git_before.dirty:
        raise RuntimeError(
            "Final revision verification requires a clean working tree."
        )

    environment = environment_metadata()

    validate_environment(environment)

    prerequisites = verify_research_prerequisites(
        ROOT
    )

    verify_historical_preflight(ROOT)

    approval = verify_research_approval(ROOT)

    approval_evidence = verify_bound_approval_evidence(
        ROOT,
        approval["record"],
    )

    manifest = read_verified_document(
        ROOT,
        "prepared_manifest",
    )

    prepared = verify_prepared_files(
        ROOT,
        manifest,
    )

    lint = run_command([
        "-m",
        "ruff",
        "check",
        ".",
    ])

    timestamp = datetime.now(UTC).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    temporary_directory = (
        ROOT
        / "results/private"
        / f"pytest_revision_{timestamp}"
    )

    tests = run_command([
        "-m",
        "pytest",
        "--cov=wetd",
        "--cov-branch",
        "--cov-report=term-missing",
        f"--basetemp={temporary_directory}",
        "-q",
    ])

    passed_tests, coverage_percent = (
        parse_test_results(tests.stdout)
    )

    checks = {
        "initial_git_state_clean": (
            git_before.dirty is False
        ),
        "runtime_environment_verified": True,
        "historical_prerequisites_verified": (
            prerequisites["all_checks_passed"] is True
            and prerequisites["total_checks"] == 50
        ),
        "historical_preflight_verified": True,
        "research_approval_verified": (
            approval["record"][
                "approved_for_final_evaluation"
            ] is True
        ),
        "approval_evidence_verified": True,
        "prepared_dataset_files_verified": (
            len(prepared) == 3
        ),
        "ruff_passed": (
            lint.returncode == 0
        ),
        "pytest_passed": (
            tests.returncode == 0
        ),
        "exact_expected_test_count": (
            passed_tests == EXPECTED_TEST_COUNT
        ),
        "minimum_coverage_satisfied": (
            coverage_percent >= MINIMUM_COVERAGE
        ),
        "git_state_preserved": (
            get_git_state(ROOT) == git_before
        ),
        "runtime_environment_preserved": (
            environment_metadata() == environment
        ),
        "approval_fingerprint_preserved": (
            sha256_file(ROOT / APPROVAL_PATH)
            == approval["sha256"]
        ),
        "approval_evidence_preserved": (
            verify_bound_approval_evidence(
                ROOT,
                approval["record"],
            ) == approval_evidence
        ),
        "prepared_dataset_preserved": (
            verify_prepared_files(
                ROOT,
                manifest,
            ) == prepared
        ),
        "historical_prerequisites_preserved": (
            verify_research_prerequisites(
                ROOT
            )["fingerprints"]
            == prerequisites["fingerprints"]
        ),
        "final_execution_not_started": all(
            not path.exists()
            for path in forbidden_paths
        ),
    }

    require_checks(checks)

    report = {
        "schema_version": 1,
        "project": "WETD",
        "record_type": "dedale_final_revision_verification",
        "record_id": "WETD-SW-REVISION-001",
        "protocol_id": PROTOCOL_ID,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "git_commit": git_before.commit,
        "git_dirty": False,
        "environment": environment,
        "approval_sha256": approval["sha256"],
        "approval_evidence": approval_evidence,
        "prepared_files": prepared,
        "historical_prerequisite_fingerprints": (
            prerequisites["fingerprints"]
        ),
        "software_validation": {
            "ruff_returncode": lint.returncode,
            "pytest_returncode": tests.returncode,
            "passed_tests": passed_tests,
            "coverage_percent": coverage_percent,
            "minimum_required_coverage": MINIMUM_COVERAGE,
            "ruff_output": lint.stdout,
            "pytest_output": tests.stdout,
        },
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": True,
        "held_out_detection_executed": False,
        "configuration_frozen": False,
    }

    if get_git_state(ROOT) != git_before:
        raise RuntimeError(
            "Git state changed before evidence creation."
        )

    write_json_exclusive(
        OUTPUT,
        report,
    )

    verified = verify_final_revision_report(
        root=ROOT,
        approval_sha256=approval["sha256"],
        git_commit=git_before.commit,
        environment=environment,
    )

    print()

    print(json.dumps({
        "record_id": report["record_id"],
        "git_commit": git_before.commit,
        "git_dirty": False,
        "passed_tests": passed_tests,
        "coverage_percent": coverage_percent,
        "approval_sha256": approval["sha256"],
        "approval_evidence_verified": True,
        "prepared_files_verified": len(prepared),
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": True,
        "final_revision_report_verified": True,
        "evidence_sha256": verified["sha256"],
        "evidence_file": str(
            OUTPUT.relative_to(ROOT)
        ),
        "configuration_frozen": False,
        "held_out_detection_executed": False,
    }, indent=2))

    print()
    print("FINAL EXECUTION REVISION VERIFICATION: PASSED")


if __name__ == "__main__":
    main()