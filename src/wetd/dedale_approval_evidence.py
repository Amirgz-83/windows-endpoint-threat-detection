"""Bind academic and software verification evidence to DEDALE approval."""

from pathlib import Path

from wetd.dedale_experiment_freeze import (
    PREREQUISITE_FILES,
    PROTOCOL_ID,
    require_checks,
    verified_file,
)
from wetd.experiment_freeze import (
    read_json_object,
    sha256_file,
)

HISTORICAL_SOFTWARE_COMMIT = (
    "b8d53ba7b00f8f735a57c05a98e564b04bf7123a"
)

MINIMUM_PASSED_TESTS = 1217

MINIMUM_COVERAGE = 90

LITERATURE_FINGERPRINTS = {
    "experiments/dedale_literature_review.md": (
        "0b101ee25dd56f60ab1821c047d6cad6d"
        "6637343fa1e08487ee6596b95b2dab7"
    ),
    "experiments/dedale_literature_verification.json": (
        "096e8226fd076a80a489ace5a68bcbf2fc"
        "937298b67373e3c5ee0bbf749656cc"
    ),
}

SOFTWARE_REPORT_PATH = (
    "results/private/dataset_research/"
    "dedale_final_software_verification.json"
)

SOFTWARE_REPORT_SHA256 = (
    "9df8cd363ca7aa77ff97741650c1c561"
    "554d36a9720eb42a60b1589caf40546c"
)

FINAL_REVISION_REPORT_PATH = (
    "results/private/dataset_research/"
    "dedale_final_revision_verification.json"
)


def expected_approval_evidence() -> dict:
    """Return the predefined academic and software evidence references."""
    return {
        "literature_fingerprints": dict(
            LITERATURE_FINGERPRINTS
        ),
        "software_report_sha256": SOFTWARE_REPORT_SHA256,
        "software_verified_git_commit": (
            HISTORICAL_SOFTWARE_COMMIT
        ),
        "literature_review_scope": (
            "targeted_narrative_review"
        ),
        "independent_peer_review_completed": False,
    }


def verify_bound_approval_evidence(
    root: Path,
    approval: dict,
) -> dict:
    """Verify approval references against preserved research evidence."""
    expected = expected_approval_evidence()

    require_checks({
        "approval_evidence_binding_matches": (
            approval.get("evidence") == expected
        ),
    })

    for relative_path, fingerprint in (
        LITERATURE_FINGERPRINTS.items()
    ):
        verified_file(
            root,
            relative_path,
            fingerprint,
        )

    report_path = verified_file(
        root,
        SOFTWARE_REPORT_PATH,
        SOFTWARE_REPORT_SHA256,
    )

    report = read_json_object(report_path)

    software = report["software_validation"]

    checks = report["validation_checks"]

    require_checks(checks)

    require_checks({
        "software_report_identity": (
            report.get("record_id")
            == "WETD-SW-VERIFY-001"
        ),
        "software_report_protocol": (
            report.get("protocol_id") == PROTOCOL_ID
        ),
        "software_report_git_commit": (
            report.get("git_commit")
            == HISTORICAL_SOFTWARE_COMMIT
        ),
        "software_report_clean_git_state": (
            report.get("git_dirty") is False
        ),
        "software_report_all_checks_passed": (
            report.get("all_checks_passed") is True
            and report.get("passed_checks") == 15
            and report.get("total_checks") == 15
            and len(checks) == 15
        ),
        "software_report_literature_matches": (
            report.get("literature_fingerprints")
            == LITERATURE_FINGERPRINTS
        ),
        "software_report_prerequisites_match": (
            report.get("historical_prerequisite_fingerprints")
            == {
                name: fingerprint
                for name, (_, fingerprint)
                in PREREQUISITE_FILES.items()
            }
        ),
        "historical_ruff_passed": (
            software["ruff_returncode"] == 0
        ),
        "historical_pytest_passed": (
            software["pytest_returncode"] == 0
        ),
        "historical_test_count_matches": (
            software["passed_tests"] == MINIMUM_PASSED_TESTS
        ),
        "historical_coverage_satisfied": (
            software["coverage_percent"] >= MINIMUM_COVERAGE
        ),
        "historical_held_out_not_executed": (
            report.get("held_out_detection_executed") is False
        ),
        "historical_report_not_authorization": (
            report.get("configuration_frozen") is False
            and report.get("approved_for_final_evaluation") is False
        ),
        "historical_report_preserved": (
            sha256_file(report_path)
            == SOFTWARE_REPORT_SHA256
        ),
    })

    return expected


def verify_final_revision_report(
    root: Path,
    approval_sha256: str,
    git_commit: str,
    environment: dict,
) -> dict:
    """Require successful verification of the actual execution revision."""
    path = root / FINAL_REVISION_REPORT_PATH

    require_checks({
        "final_revision_report_exists": (
            path.is_file()
        ),
    })

    fingerprint = sha256_file(path)

    verified_file(
        root,
        FINAL_REVISION_REPORT_PATH,
        fingerprint,
    )

    report = read_json_object(path)

    software = report["software_validation"]

    checks = report["validation_checks"]

    require_checks(checks)

    require_checks({
        "final_revision_report_identity": (
            report.get("record_id")
            == "WETD-SW-REVISION-001"
        ),
        "final_revision_report_protocol": (
            report.get("protocol_id") == PROTOCOL_ID
        ),
        "final_revision_matches_current_commit": (
            report.get("git_commit") == git_commit
        ),
        "final_revision_clean_git_state": (
            report.get("git_dirty") is False
        ),
        "final_revision_environment_matches": (
            report.get("environment") == environment
        ),
        "final_revision_approval_matches": (
            report.get("approval_sha256")
            == approval_sha256
        ),
        "final_revision_historical_evidence_matches": (
            report.get("approval_evidence")
            == expected_approval_evidence()
        ),
        "final_revision_ruff_passed": (
            software["ruff_returncode"] == 0
        ),
        "final_revision_pytest_passed": (
            software["pytest_returncode"] == 0
        ),
        "final_revision_test_count_satisfied": (
            type(software["passed_tests"]) is int
            and software["passed_tests"] >= MINIMUM_PASSED_TESTS
        ),
        "final_revision_coverage_satisfied": (
            software["coverage_percent"] >= MINIMUM_COVERAGE
        ),
        "final_revision_all_checks_passed": (
            report.get("all_checks_passed") is True
            and report.get("passed_checks") == len(checks)
            and report.get("total_checks") == len(checks)
        ),
        "final_revision_held_out_not_executed": (
            report.get("held_out_detection_executed") is False
        ),
        "final_revision_not_previously_frozen": (
            report.get("configuration_frozen") is False
        ),
        "final_revision_report_preserved": (
            sha256_file(path) == fingerprint
        ),
    })

    return {
        "sha256": fingerprint,
        "git_commit": git_commit,
        "passed_tests": software["passed_tests"],
        "coverage_percent": software["coverage_percent"],
    }