"""Prevent incomplete DEDALE freeze records from being accepted."""

from copy import deepcopy
from unittest.mock import Mock

import pytest

from tests.test_dedale_freeze_enforcement import (
    SYNTHETIC_INPUTS,
    digest,
    write_document,
)
from wetd import dedale_freeze_enforcement as enforcement
from wetd.experiment_runner import GitState


@pytest.fixture
def verified_dependencies(monkeypatch):
    """Provide valid dependencies while exercising the real collector."""
    inputs = deepcopy(SYNTHETIC_INPUTS)

    inputs["historical_preflight_sha256"] = (
        enforcement.PREFLIGHT_SHA256
    )

    state = GitState(
        commit=inputs["git_commit"],
        dirty=False,
    )

    dependencies = {
        "get_git_state": Mock(
            return_value=state
        ),
        "environment_metadata": Mock(
            return_value=inputs["environment"]
        ),
        "verify_research_prerequisites": Mock(
            return_value={
                "fingerprints": inputs[
                    "prerequisite_fingerprints"
                ],
            }
        ),
        "verify_historical_preflight": Mock(),
        "verify_research_approval": Mock(
            return_value={
                "sha256": inputs[
                    "research_approval_sha256"
                ],
                "record": {},
            }
        ),
        "verify_bound_approval_evidence": Mock(
            return_value=inputs["approval_evidence"]
        ),
        "verify_final_revision_report": Mock(
            return_value=inputs[
                "final_revision_verification"
            ]
        ),
        "read_verified_document": Mock(
            return_value={}
        ),
        "verify_prepared_files": Mock(
            return_value=inputs["prepared_files"]
        ),
    }

    for name, dependency in dependencies.items():
        monkeypatch.setattr(
            enforcement,
            name,
            dependency,
        )

    return inputs, dependencies


def test_collect_returns_complete_inputs(
    tmp_path,
    verified_dependencies,
):
    expected, dependencies = verified_dependencies

    actual = enforcement.collect_freeze_inputs(
        tmp_path
    )

    assert isinstance(actual, dict)

    assert actual == expected

    enforcement.validate_freeze_inputs(actual)

    dependencies[
        "verify_final_revision_report"
    ].assert_called_once()

    dependencies[
        "verify_prepared_files"
    ].assert_called_once()


def test_environment_change_rejected(
    tmp_path,
    verified_dependencies,
):
    expected, dependencies = verified_dependencies

    dependencies[
        "environment_metadata"
    ].side_effect = [
        expected["environment"],
        {
            **expected["environment"],
            "python_version": "3.13.0",
        },
    ]

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Execution environment changed",
    ):
        enforcement.collect_freeze_inputs(
            tmp_path
        )


def test_git_state_change_rejected(
    tmp_path,
    verified_dependencies,
):
    expected, dependencies = verified_dependencies

    dependencies[
        "get_git_state"
    ].side_effect = [
        GitState(
            commit=expected["git_commit"],
            dirty=False,
        ),
        GitState(
            commit="f" * 40,
            dirty=False,
        ),
    ]

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Git state changed",
    ):
        enforcement.collect_freeze_inputs(
            tmp_path
        )


@pytest.mark.parametrize(
    "invalid_inputs",
    [
        None,
        [],
        {},
        "invalid",
        123,
    ],
)
def test_invalid_inputs_rejected(
    invalid_inputs,
):
    with pytest.raises(
        enforcement.DedaleFreezeError
    ):
        enforcement.validate_freeze_inputs(
            invalid_inputs
        )


@pytest.mark.parametrize(
    "missing_key",
    list(SYNTHETIC_INPUTS),
)
def test_missing_input_key_rejected(
    missing_key,
):
    inputs = deepcopy(SYNTHETIC_INPUTS)

    del inputs[missing_key]

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Invalid freeze input inventory",
    ):
        enforcement.validate_freeze_inputs(
            inputs
        )


def test_unexpected_input_key_rejected():
    inputs = deepcopy(SYNTHETIC_INPUTS)

    inputs["unexpected"] = True

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Invalid freeze input inventory",
    ):
        enforcement.validate_freeze_inputs(
            inputs
        )


def test_incomplete_collector_cannot_create_freeze(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        enforcement,
        "collect_freeze_inputs",
        Mock(return_value=None),
    )

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Freeze inputs must be a dictionary",
    ):
        enforcement.create_research_freeze(
            tmp_path
        )

    assert not (
        tmp_path / enforcement.FREEZE_PATH
    ).exists()


def test_null_freeze_rejected_before_collection(
    tmp_path,
    monkeypatch,
):
    record = {
        "schema_version": 1,
        "project": "WETD",
        "record_type": "dedale_configuration_freeze",
        "freeze_id": enforcement.FREEZE_ID,
        "protocol_id": enforcement.PROTOCOL_ID,
        "inputs": None,
        "configuration_frozen": True,
        "approved_for_final_evaluation": True,
    }

    path = (
        tmp_path / enforcement.FREEZE_PATH
    )

    write_document(
        path,
        record,
    )

    collector = Mock(return_value=None)

    monkeypatch.setattr(
        enforcement,
        "collect_freeze_inputs",
        collector,
    )

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Freeze inputs must be a dictionary",
    ):
        enforcement.verify_research_freeze(
            tmp_path,
            digest(path.read_bytes()),
        )

    collector.assert_not_called()


def test_valid_freeze_rejects_null_current_inputs(
    tmp_path,
    verified_dependencies,
    monkeypatch,
):
    enforcement.create_research_freeze(
        tmp_path
    )

    path = (
        tmp_path / enforcement.FREEZE_PATH
    )

    monkeypatch.setattr(
        enforcement,
        "collect_freeze_inputs",
        Mock(return_value=None),
    )

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="Freeze inputs must be a dictionary",
    ):
        enforcement.verify_research_freeze(
            tmp_path,
            digest(path.read_bytes()),
        )


def test_complete_freeze_lifecycle(
    tmp_path,
    verified_dependencies,
):
    expected, _ = verified_dependencies

    record = enforcement.create_research_freeze(
        tmp_path
    )

    assert record["inputs"] == expected

    path = (
        tmp_path / enforcement.FREEZE_PATH
    )

    fingerprint = digest(
        path.read_bytes()
    )

    verified = enforcement.verify_research_freeze(
        tmp_path,
        fingerprint,
    )

    assert verified == record


def test_revision_commit_mismatch_rejected():
    inputs = deepcopy(SYNTHETIC_INPUTS)

    inputs[
        "final_revision_verification"
    ]["git_commit"] = "0" * 40

    with pytest.raises(
        enforcement.DedaleFreezeError,
        match="final_revision_commit_matches",
    ):
        enforcement.validate_freeze_inputs(
            inputs
        )