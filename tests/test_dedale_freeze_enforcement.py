"""Verify DEDALE freeze enforcement using synthetic evidence."""

import hashlib
import json
from copy import deepcopy

import pytest

from wetd import dedale_freeze_enforcement as enforcement
from wetd.experiment_runner import GitState

VALID_ENVIRONMENT = {
    "python_version": "3.12.2",
    "architecture": "AMD64",
    "wetd_version": "0.1.0",
    "dependencies": {
        "pywin32": "312",
        "PyYAML": "6.0.4",
        "psutil": "7.2.2",
    },
}

SYNTHETIC_INPUTS = {
    "git_commit": "a" * 40,
    "git_dirty": False,
    "environment": VALID_ENVIRONMENT,
    "prerequisite_fingerprints": {
        "protocol": "b" * 64,
    },
    "historical_preflight_sha256": "c" * 64,
    "prepared_files": {
        "pilot": {
            "filename": "pilot.jsonl",
            "size_bytes": 100,
            "sha256": "e" * 64,
        },
    },
    "research_approval_sha256": "d" * 64,
    "approval_evidence": {
        "literature_review_scope": "targeted_narrative_review",
    },
    "final_revision_verification": {
        "sha256": "f" * 64,
        "git_commit": "a" * 40,
        "passed_tests": 1246,
        "coverage_percent": 95,
    },
}


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def write_document(path, document):
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        json.dumps(document),
        encoding="utf-8",
    )


def test_valid_sha256():
    enforcement.validate_sha256("a" * 64)


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "z" * 64,
    ],
)
def test_invalid_sha256(value):
    with pytest.raises(
        enforcement.DedaleFreezeError
    ):
        enforcement.validate_sha256(value)


def test_valid_environment():
    enforcement.validate_environment(
        VALID_ENVIRONMENT
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("python_version", "3.13.0"),
        ("architecture", "ARM64"),
        ("wetd_version", "0.2.0"),
        ("dependencies", {}),
    ],
)
def test_environment_mismatch_rejected(
    field,
    value,
):
    environment = deepcopy(
        VALID_ENVIRONMENT
    )

    environment[field] = value

    with pytest.raises(
        enforcement.DedaleFreezeError
    ):
        enforcement.validate_environment(
            environment
        )


def test_invalid_environment_type():
    with pytest.raises(
        enforcement.DedaleFreezeError
    ):
        enforcement.validate_environment(None)


def test_prepared_inventory_has_three_files():
    assert set(
        enforcement.EXPECTED_DATASET_FILES
    ) == {
        "pilot",
        "attack_period",
        "negative_control",
    }


def test_prepared_fingerprint_format():
    for metadata in (
        enforcement.EXPECTED_DATASET_FILES.values()
    ):
        enforcement.validate_sha256(
            metadata["sha256"]
        )


@pytest.fixture
def prepared_manifest(
    tmp_path,
    monkeypatch,
):
    payload = b"synthetic telemetry"

    metadata = {
        "filename": "pilot.jsonl",
        "size_bytes": len(payload),
        "sha256": digest(payload),
    }

    monkeypatch.setattr(
        enforcement,
        "EXPECTED_DATASET_FILES",
        {
            "pilot": metadata,
        },
    )

    directory = (
        tmp_path
        / enforcement.PREPARED_DIRECTORY
    )

    directory.mkdir(
        parents=True
    )

    (directory / "pilot.jsonl").write_bytes(
        payload
    )

    return {
        "cohorts": {
            "pilot": dict(metadata),
        },
    }


def test_prepared_file_verified(
    tmp_path,
    prepared_manifest,
):
    result = enforcement.verify_prepared_files(
        tmp_path,
        prepared_manifest,
    )

    assert result == prepared_manifest["cohorts"]


def test_prepared_file_mutation_rejected(
    tmp_path,
    prepared_manifest,
):
    path = (
        tmp_path
        / enforcement.PREPARED_DIRECTORY
        / "pilot.jsonl"
    )

    path.write_bytes(
        b"modified telemetry"
    )

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="fingerprint mismatch",
    ):
        enforcement.verify_prepared_files(
            tmp_path,
            prepared_manifest,
        )


def test_prepared_metadata_mismatch(
    tmp_path,
    prepared_manifest,
):
    prepared_manifest[
        "cohorts"
    ]["pilot"]["sha256"] = "0" * 64

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="metadata mismatch",
    ):
        enforcement.verify_prepared_files(
            tmp_path,
            prepared_manifest,
        )


def test_prepared_inventory_mismatch(tmp_path):
    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="inventory",
    ):
        enforcement.verify_prepared_files(
            tmp_path,
            {"cohorts": {}},
        )


def test_missing_research_approval(tmp_path):
    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="approval document is missing",
    ):
        enforcement.verify_research_approval(
            tmp_path
        )


@pytest.fixture
def approval_document():
    return {
        "schema_version": 1,
        "record_type": "dedale_research_approval",
        "protocol_id": enforcement.PROTOCOL_ID,
        "protocol_sha256": (
            enforcement.PREREQUISITE_FILES[
                "final_protocol"
            ][1]
        ),
        "matrix_sha256": (
            enforcement.PREREQUISITE_FILES[
                "experiment_matrix"
            ][1]
        ),
        "literature_review_complete": True,
        "runner_verification_complete": True,
        "held_out_detection_executed": False,
        "approved_for_final_evaluation": True,
    }


def test_valid_research_approval(
    tmp_path,
    approval_document,
):
    write_document(
        tmp_path / enforcement.APPROVAL_PATH,
        approval_document,
    )

    result = enforcement.verify_research_approval(
        tmp_path
    )

    assert result["record"] == approval_document

    enforcement.validate_sha256(
        result["sha256"]
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", True),
        ("record_type", "unknown"),
        ("protocol_id", "WETD-EXP-999"),
        ("protocol_sha256", "0" * 64),
        ("matrix_sha256", "0" * 64),
        ("literature_review_complete", False),
        ("runner_verification_complete", False),
        ("held_out_detection_executed", True),
        ("approved_for_final_evaluation", False),
    ],
)
def test_invalid_research_approval(
    tmp_path,
    approval_document,
    field,
    value,
):
    approval_document[field] = value

    write_document(
        tmp_path / enforcement.APPROVAL_PATH,
        approval_document,
    )

    with pytest.raises(
        enforcement.DedaleFreezeError
    ):
        enforcement.verify_research_approval(
            tmp_path
        )


def test_dirty_working_tree_rejected(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        enforcement,
        "get_git_state",
        lambda root: GitState(
            commit="a" * 40,
            dirty=True,
        ),
    )

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="clean working tree",
    ):
        enforcement.collect_freeze_inputs(
            tmp_path
        )


@pytest.fixture
def synthetic_freeze(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        enforcement,
        "collect_freeze_inputs",
        lambda root: deepcopy(
            SYNTHETIC_INPUTS
        ),
    )

    record = enforcement.create_research_freeze(
        tmp_path
    )

    path = tmp_path / enforcement.FREEZE_PATH

    return (
        path,
        record,
        digest(path.read_bytes()),
    )


def test_freeze_creation(synthetic_freeze):
    path, record, fingerprint = synthetic_freeze

    assert path.is_file()

    assert record[
        "configuration_frozen"
    ] is True

    assert record[
        "approved_for_final_evaluation"
    ] is True

    assert record[
        "held_out_detection_executed_during_freeze"
    ] is False

    enforcement.validate_sha256(
        fingerprint
    )


def test_valid_freeze_verification(
    tmp_path,
    synthetic_freeze,
):
    _, record, fingerprint = synthetic_freeze

    assert enforcement.verify_research_freeze(
        tmp_path,
        fingerprint,
    ) == record


def test_existing_freeze_not_overwritten(
    tmp_path,
    synthetic_freeze,
):
    path, _, _ = synthetic_freeze

    before = path.read_bytes()

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="already exists",
    ):
        enforcement.create_research_freeze(
            tmp_path
        )

    assert path.read_bytes() == before


def test_wrong_freeze_hash_rejected(
    tmp_path,
    synthetic_freeze,
):
    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="fingerprint mismatch",
    ):
        enforcement.verify_research_freeze(
            tmp_path,
            "0" * 64,
        )


def test_missing_freeze_rejected(tmp_path):
    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Missing prerequisite",
    ):
        enforcement.verify_research_freeze(
            tmp_path,
            "a" * 64,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("git_commit", "f" * 40),
        ("git_dirty", True),
        ("environment", {}),
        ("prerequisite_fingerprints", {}),
        ("prepared_files", {"modified": True}),
        ("research_approval_sha256", "0" * 64),
    ],
)
def test_changed_frozen_inputs_rejected(
    tmp_path,
    monkeypatch,
    synthetic_freeze,
    field,
    value,
):
    _, _, fingerprint = synthetic_freeze

    modified = deepcopy(
        SYNTHETIC_INPUTS
    )

    modified[field] = value

    monkeypatch.setattr(
        enforcement,
        "collect_freeze_inputs",
        lambda root: modified,
    )

    with pytest.raises(
        enforcement.DedaleFreezeError
    ):
        enforcement.verify_research_freeze(
            tmp_path,
            fingerprint,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("record_type", "unknown"),
        ("freeze_id", "unknown"),
        ("protocol_id", "unknown"),
        ("configuration_frozen", False),
        ("approved_for_final_evaluation", False),
    ],
)
def test_invalid_freeze_metadata(
    tmp_path,
    synthetic_freeze,
    field,
    value,
):
    path, record, _ = synthetic_freeze

    record[field] = value

    write_document(
        path,
        record,
    )

    fingerprint = digest(
        path.read_bytes()
    )

    with pytest.raises(
        enforcement.DedaleFreezeError
    ):
        enforcement.verify_research_freeze(
            tmp_path,
            fingerprint,
        )