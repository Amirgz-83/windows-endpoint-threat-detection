"""Record final pre-evaluation software verification for WETD."""

import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from wetd.dedale_experiment_freeze import (
    require_checks,
    verify_research_prerequisites,
)
from wetd.dedale_freeze_enforcement import (
    validate_environment,
    verify_historical_preflight,
    verify_prepared_files,
)
from wetd.experiment_freeze import (
    read_json_object,
    sha256_file,
    write_json_exclusive,
)
from wetd.experiment_runner import (
    environment_metadata,
    get_git_state,
)

ROOT = Path(__file__).resolve().parents[1]

PRIVATE = ROOT / "results/private/dataset_research"

OUTPUT = (
    PRIVATE / "dedale_final_software_verification.json"
)

EXPECTED_TEST_COUNT = 1217

MINIMUM_COVERAGE = 90

LITERATURE_FILES = {
    "experiments/dedale_literature_review.md": (
        "0b101ee25dd56f60ab1821c047d6cad6d"
        "6637343fa1e08487ee6596b95b2dab7"
    ),
    "experiments/dedale_literature_verification.json": (
        "096e8226fd076a80a489ace5a68bcbf2fc"
        "937298b67373e3c5ee0bbf749656cc"
    ),
}


def run_command(arguments):
    """Run a local verification command and preserve its output."""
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

    return completed


def literature_fingerprints():
    """Verify both registered academic evidence documents."""
    fingerprints = {}

    for relative_path, expected in LITERATURE_FILES.items():
        actual = sha256_file(
            ROOT / relative_path
        )

        if actual != expected:
            raise RuntimeError(
                f"Literature fingerprint mismatch: {relative_path}"
            )

        fingerprints[relative_path] = actual

    return fingerprints


def main():
    """Verify readiness without executing held-out detection."""
    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    forbidden_paths = (
        ROOT / "experiments/dedale_research_approval.json",
        ROOT / "results/private/dedale_configuration_freeze.json",
        ROOT / "results/private/dedale_experiments",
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
            "Final verification requires a clean working tree."
        )

    environment = environment_metadata()

    validate_environment(environment)

    literature = literature_fingerprints()

    review = (
        ROOT / "experiments/dedale_literature_review.md"
    ).read_text(encoding="utf-8-sig")

    verification = read_json_object(
        ROOT / "experiments/dedale_literature_verification.json"
    )

    references = verification["references"]

    require_checks({
        "publication_year_corrected": (
            "Lecture Notes in Computer Science, Springer, 2026."
            in review
        ),
        "eleven_references": (
            len(references) == 11
        ),
        "unique_reference_identifiers": (
            {item["reference_id"] for item in references}
            == {
                f"REF-{index:02d}"
                for index in range(1, 12)
            }
        ),
        "literature_review_scope_preserved": (
            verification["review_limitations"][
                "all_academic_full_texts_reviewed"
            ] is False
        ),
    })

    prerequisites = verify_research_prerequisites(
        ROOT
    )

    verify_historical_preflight(ROOT)

    manifest = read_json_object(
        ROOT
        / "data/raw/public_datasets/dedale/prepared/manifest.json"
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

    if lint.returncode != 0:
        raise RuntimeError("Ruff verification failed.")

    timestamp = datetime.now(UTC).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    temporary_directory = (
        PRIVATE / f"pytest_final_{timestamp}"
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

    if tests.returncode != 0:
        raise RuntimeError("Final test suite failed.")

    test_match = re.search(
        r"(\d+)\s+passed\b",
        tests.stdout,
    )

    coverage_match = re.search(
        r"^TOTAL\s+.*?\s+(\d+)%",
        tests.stdout,
        flags=re.MULTILINE,
    )

    if test_match is None:
        raise RuntimeError(
            "Unable to determine passed test count."
        )

    if coverage_match is None:
        raise RuntimeError(
            "Unable to determine total coverage."
        )

    passed_tests = int(test_match.group(1))

    coverage_percent = int(
        coverage_match.group(1)
    )

    checks = {
        "clean_initial_git_state": (
            git_before.dirty is False
        ),
        "runtime_environment_verified": True,
        "literature_fingerprints_verified": (
            literature == LITERATURE_FILES
        ),
        "literature_reference_count": (
            len(references) == 11
        ),
        "historical_prerequisites_verified": (
            prerequisites["all_checks_passed"] is True
            and prerequisites["total_checks"] == 50
        ),
        "historical_preflight_verified": True,
        "prepared_dataset_files_verified": (
            len(prepared) == 3
        ),
        "ruff_passed": (
            lint.returncode == 0
        ),
        "pytest_passed": (
            tests.returncode == 0
        ),
        "expected_test_count": (
            passed_tests == EXPECTED_TEST_COUNT
        ),
        "minimum_coverage_satisfied": (
            coverage_percent >= MINIMUM_COVERAGE
        ),
        "git_state_preserved": (
            get_git_state(ROOT) == git_before
        ),
        "environment_preserved": (
            environment_metadata() == environment
        ),
        "literature_fingerprints_preserved": (
            literature_fingerprints() == literature
        ),
        "no_final_execution_artifacts": all(
            not path.exists()
            for path in forbidden_paths
        ),
    }

    require_checks(checks)

    report = {
        "schema_version": 1,
        "project": "WETD",
        "record_type": "dedale_final_software_verification",
        "record_id": "WETD-SW-VERIFY-001",
        "protocol_id": "WETD-EXP-002",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "git_commit": git_before.commit,
        "git_dirty": False,
        "environment": environment,
        "literature_fingerprints": literature,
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
        "approved_for_final_evaluation": False,
    }

    write_json_exclusive(
        OUTPUT,
        report,
    )

    print()

    print(json.dumps({
        "record_id": report["record_id"],
        "git_commit": git_before.commit,
        "git_dirty": False,
        "passed_tests": passed_tests,
        "coverage_percent": coverage_percent,
        "literature_files_verified": len(literature),
        "prepared_files_verified": len(prepared),
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": True,
        "evidence_sha256": sha256_file(OUTPUT),
        "evidence_file": str(
            OUTPUT.relative_to(ROOT)
        ),
        "held_out_detection_executed": False,
        "configuration_frozen": False,
        "approved_for_final_evaluation": False,
    }, indent=2))

    print()
    print("FINAL SOFTWARE VERIFICATION: PASSED")


if __name__ == "__main__":
    main()