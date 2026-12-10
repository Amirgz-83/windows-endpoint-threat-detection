"""Test experiment configuration freezing and integrity guards."""

import hashlib
import json

import pytest

from wetd.experiment_freeze import (
    REQUIRED_HASH_KEYS,
    ExperimentIntegrityError,
    configuration_fingerprint,
    create_freeze,
    read_json_object,
    sha256_file,
    validate_fingerprint,
    verify_freeze,
    write_json_exclusive,
)

COMMIT = "a" * 40


@pytest.fixture
def fingerprint():
    return {
        key: "b" * 64
        for key in REQUIRED_HASH_KEYS
    }


@pytest.fixture
def pilot_report(tmp_path, fingerprint):
    path = tmp_path / "pilot.json"

    payload = {
        "status": "completed",
        "split": "pilot",
        "purpose": "verification",
        "git_commit": COMMIT,
        "git_dirty": False,
        "fingerprint": fingerprint,
        "dataset": {
            "total_runs": 1,
            "benign_runs": 1,
            "suspicious_runs": 0,
        },
    }

    write_json_exclusive(
        path,
        payload,
    )

    return path


@pytest.fixture
def frozen_record(
    tmp_path,
    fingerprint,
    pilot_report,
):
    path = tmp_path / "freeze.json"

    create_freeze(
        fingerprint=fingerprint,
        git_commit=COMMIT,
        git_dirty=False,
        pilot_report_path=pilot_report,
        output_path=path,
        purpose="verification",
    )

    return path


def test_sha256_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_bytes(b"abc")

    assert sha256_file(path) == hashlib.sha256(
        b"abc"
    ).hexdigest()


def test_configuration_fingerprint(tmp_path):
    paths = []

    for index in range(5):
        path = tmp_path / f"input-{index}.txt"
        path.write_text(str(index), encoding="utf-8")
        paths.append(path)

    result = configuration_fingerprint(*paths)

    assert set(result) == set(REQUIRED_HASH_KEYS)
    assert len(set(result.values())) == 5


def test_valid_fingerprint(fingerprint):
    validate_fingerprint(fingerprint)


@pytest.mark.parametrize(
    "fingerprint",
    [
        [],
        {},
        {"unexpected": "a" * 64},
    ],
)
def test_invalid_fingerprint_structure(fingerprint):
    with pytest.raises(ExperimentIntegrityError):
        validate_fingerprint(fingerprint)


@pytest.mark.parametrize(
    "value",
    [
        "short",
        "g" * 64,
        None,
    ],
)
def test_invalid_fingerprint_digest(fingerprint, value):
    fingerprint["baseline_rules_sha256"] = value

    with pytest.raises(
        ExperimentIntegrityError,
        match="Invalid SHA-256",
    ):
        validate_fingerprint(fingerprint)


def test_json_round_trip(tmp_path):
    path = tmp_path / "sample.json"

    write_json_exclusive(
        path,
        {"value": 10},
    )

    assert read_json_object(path) == {"value": 10}


def test_json_overwrite_rejected(tmp_path):
    path = tmp_path / "sample.json"

    write_json_exclusive(path, {"original": True})

    with pytest.raises(FileExistsError):
        write_json_exclusive(path, {"original": False})

    assert read_json_object(path)["original"] is True


def test_missing_json_rejected(tmp_path):
    with pytest.raises(ExperimentIntegrityError):
        read_json_object(tmp_path / "missing.json")


def test_invalid_json_rejected(tmp_path):
    path = tmp_path / "sample.json"
    path.write_text("invalid", encoding="utf-8")

    with pytest.raises(ExperimentIntegrityError):
        read_json_object(path)


def test_non_object_json_rejected(tmp_path):
    path = tmp_path / "sample.json"
    path.write_text("[]", encoding="utf-8")

    with pytest.raises(
        ExperimentIntegrityError,
        match="JSON object",
    ):
        read_json_object(path)


def test_freeze_record_created(frozen_record):
    record = read_json_object(frozen_record)

    assert record["record_type"] == "configuration_freeze"
    assert record["schema_version"] == 1
    assert record["git_commit"] == COMMIT
    assert record["git_dirty"] is False
    assert record["purpose"] == "verification"


def test_dirty_git_freeze_rejected(
    tmp_path,
    fingerprint,
    pilot_report,
):
    with pytest.raises(
        ExperimentIntegrityError,
        match="clean Git",
    ):
        create_freeze(
            fingerprint,
            COMMIT,
            True,
            pilot_report,
            tmp_path / "freeze.json",
            "verification",
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("status", "failed"),
        ("split", "held_out"),
        ("purpose", "research"),
        ("fingerprint", {}),
        ("git_commit", "c" * 40),
        ("git_dirty", True),
    ],
)
def test_invalid_pilot_report_rejected(
    tmp_path,
    fingerprint,
    pilot_report,
    field,
    value,
):
    report = read_json_object(pilot_report)
    report[field] = value

    pilot_report.write_text(
        json.dumps(report),
        encoding="utf-8",
    )

    with pytest.raises(ExperimentIntegrityError):
        create_freeze(
            fingerprint,
            COMMIT,
            False,
            pilot_report,
            tmp_path / "freeze.json",
            "verification",
        )


def test_research_freeze_requires_full_pilot(
    tmp_path,
    fingerprint,
    pilot_report,
):
    report = read_json_object(pilot_report)
    report["purpose"] = "research"

    pilot_report.write_text(
        json.dumps(report),
        encoding="utf-8",
    )

    with pytest.raises(
        ExperimentIntegrityError,
        match="30 balanced pilot runs",
    ):
        create_freeze(
            fingerprint,
            COMMIT,
            False,
            pilot_report,
            tmp_path / "freeze.json",
            "research",
        )


def test_valid_freeze_verification(
    frozen_record,
    fingerprint,
    pilot_report,
):
    result = verify_freeze(
        frozen_record,
        fingerprint,
        COMMIT,
        False,
        pilot_report,
        "verification",
    )

    assert result["git_commit"] == COMMIT


def test_modified_configuration_rejected(
    frozen_record,
    fingerprint,
    pilot_report,
):
    fingerprint["correlation_config_sha256"] = "c" * 64

    with pytest.raises(
        ExperimentIntegrityError,
        match="fingerprint mismatch",
    ):
        verify_freeze(
            frozen_record,
            fingerprint,
            COMMIT,
            False,
            pilot_report,
            "verification",
        )


def test_changed_git_commit_rejected(
    frozen_record,
    fingerprint,
    pilot_report,
):
    with pytest.raises(
        ExperimentIntegrityError,
        match="Git revision differs",
    ):
        verify_freeze(
            frozen_record,
            fingerprint,
            "c" * 40,
            False,
            pilot_report,
            "verification",
        )


def test_dirty_held_out_rejected(
    frozen_record,
    fingerprint,
    pilot_report,
):
    with pytest.raises(
        ExperimentIntegrityError,
        match="clean Git",
    ):
        verify_freeze(
            frozen_record,
            fingerprint,
            COMMIT,
            True,
            pilot_report,
            "verification",
        )


def test_changed_pilot_report_rejected(
    frozen_record,
    fingerprint,
    pilot_report,
):
    with pilot_report.open("a", encoding="utf-8") as file:
        file.write("\n")

    with pytest.raises(
        ExperimentIntegrityError,
        match="pilot report SHA-256 mismatch",
    ):
        verify_freeze(
            frozen_record,
            fingerprint,
            COMMIT,
            False,
            pilot_report,
            "verification",
        )


def test_verification_freeze_cannot_be_used_for_research(
    frozen_record,
    fingerprint,
    pilot_report,
):
    with pytest.raises(
        ExperimentIntegrityError,
        match="purpose does not match",
    ):
        verify_freeze(
            frozen_record,
            fingerprint,
            COMMIT,
            False,
            pilot_report,
            "research",
        )


def test_invalid_freeze_schema(
    frozen_record,
    fingerprint,
    pilot_report,
):
    record = read_json_object(frozen_record)
    record["schema_version"] = 2

    frozen_record.write_text(
        json.dumps(record),
        encoding="utf-8",
    )

    with pytest.raises(
        ExperimentIntegrityError,
        match="Invalid configuration freeze record",
    ):
        verify_freeze(
            frozen_record,
            fingerprint,
            COMMIT,
            False,
            pilot_report,
            "verification",
        )