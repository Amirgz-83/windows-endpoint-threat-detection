"""Verify approval evidence binding without accessing private datasets."""

import hashlib
import json
from copy import deepcopy

import pytest

from wetd import dedale_approval_evidence as evidence
from wetd.dedale_experiment_freeze import DedaleFreezeError

GIT_COMMIT = "a" * 40

APPROVAL_SHA256 = "b" * 64

ENVIRONMENT = {
    "python_version": "3.12.2",
    "architecture": "AMD64",
}


def digest(payload):
    """Return a SHA-256 fingerprint."""
    return hashlib.sha256(payload).hexdigest()


def write_document(path, document):
    """Create a synthetic JSON evidence document."""
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        json.dumps(document),
        encoding="utf-8",
    )


def test_expected_approval_evidence():
    result = evidence.expected_approval_evidence()

    assert len(result["literature_fingerprints"]) == 2

    assert len(result["software_report_sha256"]) == 64

    assert len(result["software_verified_git_commit"]) == 40

    assert (
        result["independent_peer_review_completed"]
        is False
    )


def test_missing_evidence_binding_rejected(tmp_path):
    with pytest.raises(
        DedaleFreezeError,
        match="approval_evidence_binding_matches",
    ):
        evidence.verify_bound_approval_evidence(
            tmp_path,
            {},
        )


@pytest.mark.parametrize(
    "field",
    [
        "literature_fingerprints",
        "software_report_sha256",
        "software_verified_git_commit",
        "literature_review_scope",
        "independent_peer_review_completed",
    ],
)
def test_modified_approval_binding_rejected(
    tmp_path,
    field,
):
    binding = evidence.expected_approval_evidence()

    binding[field] = "modified"

    with pytest.raises(
        DedaleFreezeError,
        match="approval_evidence_binding_matches",
    ):
        evidence.verify_bound_approval_evidence(
            tmp_path,
            {"evidence": binding},
        )


@pytest.fixture
def historical_evidence(
    tmp_path,
    monkeypatch,
):
    literature = {
        "review.md": b"synthetic literature review",
        "verification.json": b'{"verified": true}',
    }

    fingerprints = {}

    for name, payload in literature.items():
        (tmp_path / name).write_bytes(payload)

        fingerprints[name] = digest(payload)

    monkeypatch.setattr(
        evidence,
        "LITERATURE_FINGERPRINTS",
        fingerprints,
    )

    report = {
        "record_id": "WETD-SW-VERIFY-001",
        "protocol_id": evidence.PROTOCOL_ID,
        "git_commit": evidence.HISTORICAL_SOFTWARE_COMMIT,
        "git_dirty": False,
        "all_checks_passed": True,
        "passed_checks": 15,
        "total_checks": 15,
        "validation_checks": {
            f"check_{index}": True
            for index in range(15)
        },
        "literature_fingerprints": fingerprints,
        "historical_prerequisite_fingerprints": {
            name: fingerprint
            for name, (_, fingerprint)
            in evidence.PREREQUISITE_FILES.items()
        },
        "software_validation": {
            "ruff_returncode": 0,
            "pytest_returncode": 0,
            "passed_tests": 1217,
            "coverage_percent": 95,
        },
        "held_out_detection_executed": False,
        "configuration_frozen": False,
        "approved_for_final_evaluation": False,
    }

    path = tmp_path / evidence.SOFTWARE_REPORT_PATH

    write_document(path, report)

    monkeypatch.setattr(
        evidence,
        "SOFTWARE_REPORT_SHA256",
        digest(path.read_bytes()),
    )

    return {
        "evidence": evidence.expected_approval_evidence(),
    }


def test_valid_historical_evidence(
    tmp_path,
    historical_evidence,
):
    result = evidence.verify_bound_approval_evidence(
        tmp_path,
        historical_evidence,
    )

    assert result == historical_evidence["evidence"]


def test_modified_literature_rejected(
    tmp_path,
    historical_evidence,
):
    (tmp_path / "review.md").write_bytes(
        b"modified literature"
    )

    with pytest.raises(
        DedaleFreezeError,
        match="fingerprint mismatch",
    ):
        evidence.verify_bound_approval_evidence(
            tmp_path,
            historical_evidence,
        )


def test_modified_software_report_rejected(
    tmp_path,
    historical_evidence,
):
    path = tmp_path / evidence.SOFTWARE_REPORT_PATH

    path.write_bytes(b"modified report")

    with pytest.raises(
        DedaleFreezeError,
        match="fingerprint mismatch",
    ):
        evidence.verify_bound_approval_evidence(
            tmp_path,
            historical_evidence,
        )


@pytest.fixture
def final_report(tmp_path):
    document = {
        "record_id": "WETD-SW-REVISION-001",
        "protocol_id": evidence.PROTOCOL_ID,
        "git_commit": GIT_COMMIT,
        "git_dirty": False,
        "environment": deepcopy(ENVIRONMENT),
        "approval_sha256": APPROVAL_SHA256,
        "approval_evidence": (
            evidence.expected_approval_evidence()
        ),
        "software_validation": {
            "ruff_returncode": 0,
            "pytest_returncode": 0,
            "passed_tests": 1250,
            "coverage_percent": 95,
        },
        "validation_checks": {
            "first_check": True,
            "second_check": True,
        },
        "passed_checks": 2,
        "total_checks": 2,
        "all_checks_passed": True,
        "held_out_detection_executed": False,
        "configuration_frozen": False,
    }

    path = tmp_path / evidence.FINAL_REVISION_REPORT_PATH

    write_document(path, document)

    return path, document


def verify_revision(root):
    """Verify a synthetic final revision report."""
    return evidence.verify_final_revision_report(
        root,
        APPROVAL_SHA256,
        GIT_COMMIT,
        ENVIRONMENT,
    )


def test_final_revision_report_required(tmp_path):
    with pytest.raises(
        DedaleFreezeError,
        match="final_revision_report_exists",
    ):
        verify_revision(tmp_path)


def test_valid_final_revision_report(
    tmp_path,
    final_report,
):
    path, _ = final_report

    result = verify_revision(tmp_path)

    assert result["git_commit"] == GIT_COMMIT

    assert result["passed_tests"] == 1250

    assert result["coverage_percent"] == 95

    assert result["sha256"] == digest(path.read_bytes())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("record_id", "unknown"),
        ("protocol_id", "unknown"),
        ("git_commit", "f" * 40),
        ("git_dirty", True),
        ("environment", {}),
        ("approval_sha256", "0" * 64),
        ("approval_evidence", {}),
        ("all_checks_passed", False),
        ("passed_checks", 1),
        ("total_checks", 3),
        ("held_out_detection_executed", True),
        ("configuration_frozen", True),
    ],
)
def test_invalid_final_revision_metadata(
    tmp_path,
    final_report,
    field,
    value,
):
    path, document = final_report

    document[field] = value

    write_document(path, document)

    with pytest.raises(DedaleFreezeError):
        verify_revision(tmp_path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ruff_returncode", 1),
        ("pytest_returncode", 1),
        ("passed_tests", 100),
        ("coverage_percent", 89),
    ],
)
def test_invalid_final_software_validation(
    tmp_path,
    final_report,
    field,
    value,
):
    path, document = final_report

    document["software_validation"][field] = value

    write_document(path, document)

    with pytest.raises(DedaleFreezeError):
        verify_revision(tmp_path)


def test_failed_final_validation_check(
    tmp_path,
    final_report,
):
    path, document = final_report

    document["validation_checks"]["first_check"] = False

    write_document(path, document)

    with pytest.raises(
        DedaleFreezeError,
        match="first_check",
    ):
        verify_revision(tmp_path)