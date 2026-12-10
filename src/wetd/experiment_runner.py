"""Execute reproducible paired endpoint detection evaluations."""

import csv
import platform
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

from wetd import __version__
from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.dataset_loader import DatasetSplit, load_dataset
from wetd.detector import BaselineDetector
from wetd.evaluator import ComparativeEvaluator
from wetd.experiment_freeze import (
    ExperimentIntegrityError,
    configuration_fingerprint,
    sha256_file,
    verify_freeze,
    write_json_exclusive,
)
from wetd.rule_loader import load_rules


@dataclass(frozen=True, slots=True)
class GitState:
    """Record the source revision and working tree status."""

    commit: str
    dirty: bool


def get_git_state(root: Path) -> GitState:
    """Read the repository revision and working tree status."""
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout.strip()

    status = subprocess.run(
        [
            "git",
            "status",
            "--porcelain",
            "--untracked-files=all",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout.strip()

    return GitState(
        commit=commit,
        dirty=bool(status),
    )


def environment_metadata() -> dict:
    """Record execution environment information."""
    return {
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "architecture": platform.machine(),
        "wetd_version": __version__,
        "dependencies": {
            name: version(name)
            for name in (
                "pywin32",
                "PyYAML",
                "psutil",
            )
        },
    }


def validate_research_dataset(
    dataset,
    split: DatasetSplit,
) -> None:
    """Enforce the planned research sample structure."""
    expected_per_family = (
        5 if split == DatasetSplit.PILOT else 10
    )

    expected_total = expected_per_family * 6

    if dataset.total_runs != expected_total:
        raise ExperimentIntegrityError(
            "Unexpected research dataset run count"
        )

    if (
        dataset.benign_runs != expected_total // 2
        or dataset.suspicious_runs != expected_total // 2
    ):
        raise ExperimentIntegrityError(
            "Research dataset must contain balanced classes"
        )

    families = {}

    for run in dataset.runs:
        key = run.scenario_id.casefold()

        labels = families.setdefault(
            key,
            [],
        )

        labels.append(run.actual_positive)

    if len(families) != 6:
        raise ExperimentIntegrityError(
            "Research dataset must contain six scenario families"
        )

    positive_families = 0

    for labels in families.values():
        if (
            len(labels) != expected_per_family
            or len(set(labels)) != 1
        ):
            raise ExperimentIntegrityError(
                "Invalid scenario family composition"
            )

        positive_families += int(labels[0])

    if positive_families != 3:
        raise ExperimentIntegrityError(
            "Expected three benign and three suspicious families"
        )


def run_evaluation(
    root: Path,
    manifest_path: Path,
    split: DatasetSplit,
    purpose: str,
    rules_path: Path,
    config_path: Path,
    freeze_path: Path | None = None,
    pilot_report_path: Path | None = None,
) -> dict:
    """Evaluate both detectors using identical validated telemetry."""
    if purpose not in ("verification", "research"):
        raise ExperimentIntegrityError(
            "Invalid experiment purpose"
        )

    if not isinstance(split, DatasetSplit):
        raise ExperimentIntegrityError(
            "Invalid experiment split"
        )

    root = root.resolve()

    git_state = get_git_state(root)

    if purpose == "research" and git_state.dirty:
        raise ExperimentIntegrityError(
            "Research evaluation requires a clean Git working tree"
        )

    lock_path = root / "requirements-lock.txt"
    sysmon_path = root / "configs" / "sysmon.xml"

    fingerprint = configuration_fingerprint(
        rules_path,
        config_path,
        manifest_path,
        lock_path,
        sysmon_path,
    )

    freeze_hash = None

    if split == DatasetSplit.HELD_OUT:
        if freeze_path is None or pilot_report_path is None:
            raise ExperimentIntegrityError(
                "Held-out evaluation requires freeze and pilot evidence"
            )

        freeze_hash = sha256_file(freeze_path)

        verify_freeze(
            freeze_path=freeze_path,
            fingerprint=fingerprint,
            git_commit=git_state.commit,
            git_dirty=git_state.dirty,
            pilot_report_path=pilot_report_path,
            purpose=purpose,
        )

        if sha256_file(freeze_path) != freeze_hash:
            raise ExperimentIntegrityError(
                "Freeze record changed during verification"
            )

    dataset = load_dataset(
        manifest_path,
        split,
    )

    if (
        dataset.manifest_sha256
        != fingerprint["dataset_manifest_sha256"]
    ):
        raise ExperimentIntegrityError(
            "Dataset manifest changed during loading"
        )

    if purpose == "research":
        validate_research_dataset(
            dataset,
            split,
        )

    baseline = BaselineDetector(
        load_rules(rules_path)
    )

    correlation = CorrelationEngine(
        baseline,
        load_correlation_config(config_path),
    )

    evaluator = ComparativeEvaluator(
        baseline,
        correlation,
    )

    started_at = datetime.now(UTC)

    evaluation = evaluator.evaluate(
        dataset.runs
    )

    ended_at = datetime.now(UTC)

    final_fingerprint = configuration_fingerprint(
        rules_path,
        config_path,
        manifest_path,
        lock_path,
        sysmon_path,
    )

    if final_fingerprint != fingerprint:
        raise ExperimentIntegrityError(
            "Research configuration changed during evaluation"
        )

    if get_git_state(root) != git_state:
        raise ExperimentIntegrityError(
            "Git working tree changed during evaluation"
        )

    if freeze_path is not None and freeze_hash is not None:
        if sha256_file(freeze_path) != freeze_hash:
            raise ExperimentIntegrityError(
                "Freeze record changed during evaluation"
            )

    return {
        "schema_version": 1,
        "experiment_type": "paired_detector_evaluation",
        "status": "completed",
        "purpose": purpose,
        "split": split.value,
        "final_experimental_result": (
            purpose == "research"
            and split == DatasetSplit.HELD_OUT
        ),
        "started_at": started_at.isoformat(),
        "ended_at": ended_at.isoformat(),
        "git_commit": git_state.commit,
        "git_dirty": git_state.dirty,
        "environment": environment_metadata(),
        "fingerprint": fingerprint,
        "configuration_freeze_sha256": freeze_hash,
        "dataset": dataset.summary(),
        "evaluation": evaluation.to_dict(),
        "performance_measurement_included": False,
    }


CSV_FIELDS = (
    "run_id",
    "scenario_id",
    "method",
    "actual_positive",
    "predicted_positive",
    "classification",
    "alerts_generated",
    "attributed_alerts",
    "background_alerts",
    "first_detection_at",
    "detection_delay_seconds",
)


def outcome_rows(report: dict) -> list[dict]:
    """Flatten paired results into individual detector rows."""
    rows = []

    for outcome in report["evaluation"]["outcomes"]:
        for method in ("baseline", "correlation"):
            result = outcome[method]

            rows.append(
                {
                    key: result[key]
                    for key in CSV_FIELDS
                }
            )

    return rows


def export_report(
    report: dict,
    output_directory: Path,
) -> tuple[Path, Path]:
    """Export a new report directory without overwriting evidence."""
    rows = outcome_rows(report)

    output_directory.mkdir(
        parents=True,
        exist_ok=False,
    )

    json_path = output_directory / "evaluation.json"
    csv_path = output_directory / "outcomes.csv"

    write_json_exclusive(
        json_path,
        report,
    )

    with csv_path.open(
        "x",
        encoding="utf-8",
        newline="",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=CSV_FIELDS,
        )

        writer.writeheader()
        writer.writerows(rows)

    return json_path, csv_path