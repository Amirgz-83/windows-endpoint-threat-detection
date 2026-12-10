"""Run WETD evaluations and create configuration freeze records."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from wetd.dataset_loader import DatasetSplit
from wetd.exceptions import WETDError
from wetd.experiment_freeze import (
    configuration_fingerprint,
    create_freeze,
)
from wetd.experiment_runner import (
    export_report,
    get_git_state,
    run_evaluation,
)

ROOT = Path(__file__).resolve().parents[1]


def add_common_arguments(parser) -> None:
    """Register arguments shared by experiment commands."""
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--rules",
        type=Path,
        default=ROOT / "rules" / "baseline_rules.yaml",
    )

    parser.add_argument(
        "--config",
        type=Path,
        default=ROOT / "configs" / "correlation.yaml",
    )

    parser.add_argument(
        "--purpose",
        choices=("verification", "research"),
        required=True,
    )


def main() -> int:
    """Execute an evaluation or create a freeze record."""
    parser = argparse.ArgumentParser(
        description="WETD reproducible experiment runner"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    evaluate = commands.add_parser(
        "evaluate",
        help="Evaluate a labeled dataset split",
    )

    add_common_arguments(evaluate)

    evaluate.add_argument(
        "--split",
        choices=("pilot", "held_out"),
        required=True,
    )

    evaluate.add_argument(
        "--freeze",
        type=Path,
    )

    evaluate.add_argument(
        "--pilot-report",
        type=Path,
    )

    evaluate.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    freeze = commands.add_parser(
        "freeze",
        help="Freeze configuration after pilot evaluation",
    )

    add_common_arguments(freeze)

    freeze.add_argument(
        "--pilot-report",
        type=Path,
        required=True,
    )

    freeze.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    args = parser.parse_args()

    try:
        if args.command == "freeze":
            state = get_git_state(ROOT)

            fingerprint = configuration_fingerprint(
                args.rules,
                args.config,
                args.manifest,
                ROOT / "requirements-lock.txt",
                ROOT / "configs" / "sysmon.xml",
            )

            record = create_freeze(
                fingerprint=fingerprint,
                git_commit=state.commit,
                git_dirty=state.dirty,
                pilot_report_path=args.pilot_report,
                output_path=args.output,
                purpose=args.purpose,
            )

            print(
                json.dumps(
                    record,
                    indent=4,
                )
            )

            return 0

        report = run_evaluation(
            root=ROOT,
            manifest_path=args.manifest,
            split=DatasetSplit(args.split),
            purpose=args.purpose,
            rules_path=args.rules,
            config_path=args.config,
            freeze_path=args.freeze,
            pilot_report_path=args.pilot_report,
        )

        json_path, csv_path = export_report(
            report,
            args.output,
        )

        summary = {
            "status": report["status"],
            "purpose": report["purpose"],
            "split": report["split"],
            "git_commit": report["git_commit"],
            "git_dirty": report["git_dirty"],
            "final_experimental_result": (
                report["final_experimental_result"]
            ),
            "dataset": report["dataset"],
            "baseline": report["evaluation"]["baseline"],
            "correlation": report["evaluation"]["correlation"],
            "json_report": str(json_path),
            "csv_report": str(csv_path),
        }

        print(
            json.dumps(
                summary,
                indent=4,
            )
        )

        return 0

    except (
        WETDError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
    ) as error:
        print(
            f"Experiment failed: {error}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())