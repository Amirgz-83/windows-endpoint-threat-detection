"""Verify the complete pilot, freeze, and held-out evaluation lifecycle."""

import json
import shutil
from pathlib import Path

import pytest

from wetd.dataset_loader import DatasetSplit, sha256_bytes
from wetd.experiment_freeze import (
    ExperimentIntegrityError,
    configuration_fingerprint,
    create_freeze,
    sha256_file,
    verify_freeze,
)
from wetd.experiment_runner import (
    GitState,
    export_report,
    run_evaluation,
)
from wetd.parser import parse_event

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"

COMMIT = "a" * 40


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """Create an isolated synthetic experimental workspace."""
    root = tmp_path / "workspace"
    root.mkdir()

    configs = root / "configs"
    configs.mkdir()

    rules = root / "rules"
    rules.mkdir()

    rules_path = rules / "baseline_rules.yaml"
    config_path = configs / "correlation.yaml"
    sysmon_path = configs / "sysmon.xml"
    lock_path = root / "requirements-lock.txt"

    shutil.copyfile(
        ROOT / "rules" / "baseline_rules.yaml",
        rules_path,
    )

    shutil.copyfile(
        ROOT / "configs" / "correlation.yaml",
        config_path,
    )

    shutil.copyfile(
        ROOT / "configs" / "sysmon.xml",
        sysmon_path,
    )

    shutil.copyfile(
        ROOT / "requirements-lock.txt",
        lock_path,
    )

    dataset_root = root / "dataset"
    dataset_root.mkdir()

    runs = []

    for index, split in enumerate(
        ("pilot", "held_out"),
        start=1,
    ):
        run_id = f"RUN-{index:03d}"

        directory = dataset_root / split / run_id
        directory.mkdir(parents=True)

        telemetry_files = []
        events = []

        for source in sorted(FIXTURES.glob("*.xml")):
            xml = source.read_text(
                encoding="utf-8-sig"
            )

            if split == "held_out":
                xml = xml.replace(
                    "11111111-2222-3333-4444-555555555555",
                    "22222222-3333-4444-5555-666666666666",
                )

            content = xml.encode("utf-8")

            destination = directory / source.name
            destination.write_bytes(content)

            telemetry_files.append(
                {
                    "path": destination.relative_to(
                        dataset_root
                    ).as_posix(),
                    "sha256": sha256_bytes(content),
                }
            )

            events.append(parse_event(xml))

        events.sort(
            key=lambda event: event.timestamp
        )

        runs.append(
            {
                "run_id": run_id,
                "scenario_id": "TEST-BENIGN",
                "split": split,
                "label": "benign",
                "computer": events[0].computer,
                "process_guid": str(
                    events[0].process_guid
                ),
                "started_at": (
                    events[0].timestamp.isoformat()
                ),
                "ended_at": (
                    events[-1].timestamp.isoformat()
                ),
                "ground_truth_source": (
                    "Synthetic integration testing"
                ),
                "telemetry_files": telemetry_files,
            }
        )

    manifest_path = dataset_root / "manifest.json"

    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "dataset_id": "WETD-INTEGRATION-TEST",
                "runs": runs,
            },
            indent=4,
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "wetd.experiment_runner.get_git_state",
        lambda root: GitState(
            commit=COMMIT,
            dirty=False,
        ),
    )

    return {
        "root": root,
        "manifest_path": manifest_path,
        "rules_path": rules_path,
        "config_path": config_path,
        "lock_path": lock_path,
        "sysmon_path": sysmon_path,
    }


def evaluate(
    workspace,
    split=DatasetSplit.PILOT,
    purpose="verification",
    freeze_path=None,
    pilot_report_path=None,
):
    """Execute an evaluation in the synthetic workspace."""
    return run_evaluation(
        root=workspace["root"],
        manifest_path=workspace["manifest_path"],
        split=split,
        purpose=purpose,
        rules_path=workspace["rules_path"],
        config_path=workspace["config_path"],
        freeze_path=freeze_path,
        pilot_report_path=pilot_report_path,
    )


def fingerprint(workspace):
    """Calculate the workspace configuration fingerprint."""
    return configuration_fingerprint(
        workspace["rules_path"],
        workspace["config_path"],
        workspace["manifest_path"],
        workspace["lock_path"],
        workspace["sysmon_path"],
    )


@pytest.fixture
def frozen_workspace(workspace):
    """Create matching pilot evidence and a verification freeze."""
    pilot = evaluate(workspace)

    pilot_path, _ = export_report(
        pilot,
        workspace["root"] / "pilot_results",
    )

    freeze_path = (
        workspace["root"] / "freeze.json"
    )

    create_freeze(
        fingerprint=fingerprint(workspace),
        git_commit=COMMIT,
        git_dirty=False,
        pilot_report_path=pilot_path,
        output_path=freeze_path,
        purpose="verification",
    )

    return workspace, pilot_path, freeze_path


def test_complete_pilot_evaluation(workspace):
    """Verify actual detector evaluation on validated telemetry."""
    report = evaluate(workspace)

    assert report["status"] == "completed"
    assert report["purpose"] == "verification"
    assert report["split"] == "pilot"
    assert report["git_commit"] == COMMIT
    assert report["git_dirty"] is False
    assert report["final_experimental_result"] is False
    assert report["dataset"]["total_runs"] == 1
    assert report["dataset"]["total_events"] == 3

    assert (
        report["evaluation"]["baseline"]["metrics"]["fp"]
        == 1
    )

    assert (
        report["evaluation"]["correlation"]["metrics"]["tn"]
        == 1
    )

    assert report["fingerprint"] == fingerprint(
        workspace
    )

    assert (
        report["configuration_freeze_sha256"]
        is None
    )


def test_complete_held_out_evaluation(frozen_workspace):
    """Verify the complete pilot-to-held-out lifecycle."""
    workspace, pilot_path, freeze_path = frozen_workspace

    report = evaluate(
        workspace,
        split=DatasetSplit.HELD_OUT,
        freeze_path=freeze_path,
        pilot_report_path=pilot_path,
    )

    assert report["status"] == "completed"
    assert report["split"] == "held_out"
    assert report["purpose"] == "verification"
    assert report["final_experimental_result"] is False

    assert (
        report["configuration_freeze_sha256"]
        == sha256_file(freeze_path)
    )

    outcomes = report["evaluation"]["outcomes"]

    assert len(outcomes) == 1
    assert outcomes[0]["run_id"] == "RUN-002"

    assert (
        outcomes[0]["baseline"]["classification"]
        == "FP"
    )

    assert (
        outcomes[0]["correlation"]["classification"]
        == "TN"
    )


def test_dirty_research_evaluation_rejected(
    workspace,
    monkeypatch,
):
    """Reject research execution with uncommitted changes."""
    monkeypatch.setattr(
        "wetd.experiment_runner.get_git_state",
        lambda root: GitState(
            commit=COMMIT,
            dirty=True,
        ),
    )

    with pytest.raises(
        ExperimentIntegrityError,
        match="clean Git working tree",
    ):
        evaluate(
            workspace,
            purpose="research",
        )


def test_incomplete_research_dataset_rejected(workspace):
    """Do not treat the synthetic demonstration as research data."""
    with pytest.raises(
        ExperimentIntegrityError,
        match="research dataset run count",
    ):
        evaluate(
            workspace,
            purpose="research",
        )


def test_modified_rules_after_freeze(frozen_workspace):
    """Reject rules changed after configuration freezing."""
    workspace, pilot_path, freeze_path = frozen_workspace

    with workspace["rules_path"].open(
        "a",
        encoding="utf-8",
    ) as file:
        file.write("\n# Test modification\n")

    with pytest.raises(
        ExperimentIntegrityError,
        match="fingerprint mismatch",
    ):
        evaluate(
            workspace,
            split=DatasetSplit.HELD_OUT,
            freeze_path=freeze_path,
            pilot_report_path=pilot_path,
        )


def test_modified_config_after_freeze(frozen_workspace):
    """Reject changed correlation settings."""
    workspace, pilot_path, freeze_path = frozen_workspace

    with workspace["config_path"].open(
        "a",
        encoding="utf-8",
    ) as file:
        file.write("\n# Test modification\n")

    with pytest.raises(
        ExperimentIntegrityError,
        match="fingerprint mismatch",
    ):
        evaluate(
            workspace,
            split=DatasetSplit.HELD_OUT,
            freeze_path=freeze_path,
            pilot_report_path=pilot_path,
        )


def test_modified_manifest_after_freeze(frozen_workspace):
    """Reject changes to the frozen manifest."""
    workspace, pilot_path, freeze_path = frozen_workspace

    with workspace["manifest_path"].open(
        "a",
        encoding="utf-8",
    ) as file:
        file.write("\n")

    with pytest.raises(
        ExperimentIntegrityError,
        match="fingerprint mismatch",
    ):
        evaluate(
            workspace,
            split=DatasetSplit.HELD_OUT,
            freeze_path=freeze_path,
            pilot_report_path=pilot_path,
        )


def test_git_state_changed_during_evaluation(
    workspace,
    monkeypatch,
):
    """Detect revision or working tree changes during evaluation."""
    states = iter(
        [
            GitState(
                commit=COMMIT,
                dirty=False,
            ),
            GitState(
                commit=COMMIT,
                dirty=True,
            ),
        ]
    )

    monkeypatch.setattr(
        "wetd.experiment_runner.get_git_state",
        lambda root: next(states),
    )

    with pytest.raises(
        ExperimentIntegrityError,
        match="Git working tree changed",
    ):
        evaluate(workspace)


def test_invalid_freeze_purpose(workspace):
    """Reject unsupported freeze purposes."""
    pilot = evaluate(workspace)

    pilot_path, _ = export_report(
        pilot,
        workspace["root"] / "pilot_results",
    )

    with pytest.raises(
        ExperimentIntegrityError,
        match="Invalid experiment purpose",
    ):
        create_freeze(
            fingerprint=fingerprint(workspace),
            git_commit=COMMIT,
            git_dirty=False,
            pilot_report_path=pilot_path,
            output_path=(
                workspace["root"] / "freeze.json"
            ),
            purpose="unknown",
        )


def test_dirty_freeze_record_rejected(frozen_workspace):
    """Reject a freeze record claiming a dirty source revision."""
    workspace, pilot_path, freeze_path = frozen_workspace

    record = json.loads(
        freeze_path.read_text(
            encoding="utf-8"
        )
    )

    record["git_dirty"] = True

    freeze_path.write_text(
        json.dumps(record),
        encoding="utf-8",
    )

    with pytest.raises(
        ExperimentIntegrityError,
        match="Frozen Git working tree was not clean",
    ):
        verify_freeze(
            freeze_path=freeze_path,
            fingerprint=fingerprint(workspace),
            git_commit=COMMIT,
            git_dirty=False,
            pilot_report_path=pilot_path,
            purpose="verification",
        )


def test_repeated_evaluation_metrics(workspace):
    """Ensure identical inputs reproduce classification results."""
    first = evaluate(workspace)
    second = evaluate(workspace)

    assert (
        first["evaluation"]
        == second["evaluation"]
    )

    assert (
        first["fingerprint"]
        == second["fingerprint"]
    )


def test_full_report_export(frozen_workspace):
    """Verify export of a completed held-out evaluation."""
    workspace, pilot_path, freeze_path = frozen_workspace

    report = evaluate(
        workspace,
        split=DatasetSplit.HELD_OUT,
        freeze_path=freeze_path,
        pilot_report_path=pilot_path,
    )

    json_path, csv_path = export_report(
        report,
        workspace["root"] / "held_out_results",
    )

    assert json_path.is_file()
    assert csv_path.is_file()

    loaded = json.loads(
        json_path.read_text(
            encoding="utf-8"
        )
    )

    assert loaded == report
    assert loaded["final_experimental_result"] is False