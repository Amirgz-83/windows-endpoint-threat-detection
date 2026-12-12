"""Verify DEDALE prerequisite integrity using temporary synthetic files."""

import hashlib

import pytest

from wetd import dedale_experiment_freeze as freeze


def digest(payload):
    """Return a SHA-256 digest for synthetic evidence."""
    return hashlib.sha256(payload).hexdigest()


def test_valid_prerequisite_file(tmp_path):
    payload = b"synthetic evidence"

    path = tmp_path / "evidence.json"

    path.write_bytes(payload)

    verified = freeze.verified_file(
        tmp_path,
        "evidence.json",
        digest(payload),
    )

    assert verified == path.resolve()


def test_missing_prerequisite_rejected(tmp_path):
    with pytest.raises(
        freeze.DedaleFreezeError,
        match="Missing prerequisite",
    ):
        freeze.verified_file(
            tmp_path,
            "missing.json",
            digest(b"missing"),
        )


def test_modified_prerequisite_rejected(tmp_path):
    path = tmp_path / "evidence.json"

    path.write_bytes(b"modified evidence")

    with pytest.raises(
        freeze.DedaleFreezeError,
        match="fingerprint mismatch",
    ):
        freeze.verified_file(
            tmp_path,
            "evidence.json",
            digest(b"original evidence"),
        )


def test_path_escape_rejected(tmp_path):
    with pytest.raises(
        freeze.DedaleFreezeError,
        match="escapes project root",
    ):
        freeze.verified_file(
            tmp_path,
            "../outside.json",
            digest(b"outside"),
        )


def test_all_registered_files_verified(
    tmp_path,
    monkeypatch,
):
    payload = b'{"verified": true}'

    path = tmp_path / "evidence.json"

    path.write_bytes(payload)

    monkeypatch.setattr(
        freeze,
        "PREREQUISITE_FILES",
        {
            "test_evidence": (
                "evidence.json",
                digest(payload),
            ),
        },
    )

    assert freeze.verify_prerequisite_files(
        tmp_path
    ) == {
        "test_evidence": digest(payload),
    }


@pytest.mark.parametrize(
    ("payload", "expected_error"),
    [
        (b"not valid JSON", "Invalid prerequisite document"),
        (b"[]", "Expected JSON object"),
        (b"null", "Expected JSON object"),
        (b"123", "Expected JSON object"),
    ],
)
def test_invalid_document_rejected(
    tmp_path,
    monkeypatch,
    payload,
    expected_error,
):
    path = tmp_path / "evidence.json"

    path.write_bytes(payload)

    monkeypatch.setattr(
        freeze,
        "PREREQUISITE_FILES",
        {
            "test_evidence": (
                "evidence.json",
                digest(payload),
            ),
        },
    )

    with pytest.raises(
        freeze.DedaleFreezeError,
        match=expected_error,
    ):
        freeze.read_verified_document(
            tmp_path,
            "test_evidence",
        )


def test_valid_document_read(
    tmp_path,
    monkeypatch,
):
    payload = b'{"verified": true}'

    (tmp_path / "evidence.json").write_bytes(
        payload
    )

    monkeypatch.setattr(
        freeze,
        "PREREQUISITE_FILES",
        {
            "test_evidence": (
                "evidence.json",
                digest(payload),
            ),
        },
    )

    assert freeze.read_verified_document(
        tmp_path,
        "test_evidence",
    ) == {
        "verified": True,
    }


def test_unknown_document_rejected(tmp_path):
    with pytest.raises(
        freeze.DedaleFreezeError,
        match="Unknown prerequisite",
    ):
        freeze.read_verified_document(
            tmp_path,
            "unknown_evidence",
        )


def test_all_checks_pass():
    freeze.require_checks({
        "first": True,
        "second": True,
    })


def test_empty_checks_rejected():
    with pytest.raises(
        freeze.DedaleFreezeError,
        match="No integrity checks",
    ):
        freeze.require_checks({})


@pytest.mark.parametrize(
    "value",
    [False, None, 0, 1, "true"],
)
def test_failed_or_malformed_check_rejected(value):
    with pytest.raises(
        freeze.DedaleFreezeError,
        match="second",
    ):
        freeze.require_checks({
            "first": True,
            "second": value,
        })


def test_prerequisite_inventory_size():
    assert len(freeze.PREREQUISITE_FILES) == 16


def test_prerequisite_hash_format():
    for _, fingerprint in freeze.PREREQUISITE_FILES.values():
        assert len(fingerprint) == 64

        assert all(
            character in "0123456789abcdef"
            for character in fingerprint
        )


def test_prerequisite_paths_unique():
    paths = [
        path
        for path, _ in freeze.PREREQUISITE_FILES.values()
    ]

    assert len(paths) == len(set(paths))