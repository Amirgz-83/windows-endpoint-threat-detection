"""Command-line interface for controlled DEDALE research execution."""

import argparse
import json
from pathlib import Path

from wetd.dedale_experiment_freeze import (
    verify_research_prerequisites,
)
from wetd.dedale_experiment_matrix import (
    build_experiment_matrix,
    summarize_matrix,
)
from wetd.dedale_freeze_enforcement import (
    FREEZE_PATH,
    create_research_freeze,
    verify_research_freeze,
)
from wetd.dedale_research_execution import (
    run_authorized_configuration,
)
from wetd.experiment_freeze import sha256_file

ROOT = Path(__file__).resolve().parents[1]


def build_parser():
    """Define supported research commands."""
    parser = argparse.ArgumentParser(
        description=__doc__
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    commands.add_parser(
        "plan",
        help="Display the predefined experimental matrix.",
    )

    commands.add_parser(
        "preflight",
        help="Verify historical research prerequisites.",
    )

    commands.add_parser(
        "freeze",
        help="Create the approved research freeze.",
    )

    verify = commands.add_parser(
        "verify",
        help="Verify an existing research freeze.",
    )

    verify.add_argument(
        "--freeze-sha256",
        required=True,
    )

    run = commands.add_parser(
        "run",
        help="Execute one authorized research configuration.",
    )

    run.add_argument(
        "--configuration",
        required=True,
    )

    run.add_argument(
        "--freeze-sha256",
        required=True,
    )

    return parser


def dispatch(args):
    """Dispatch an explicit research command."""
    if args.command == "plan":
        matrix = build_experiment_matrix()

        return {
            **summarize_matrix(matrix),
            "configurations": [
                item.to_dict()
                for item in matrix
            ],
            "held_out_detection_executed": False,
        }

    if args.command == "preflight":
        return verify_research_prerequisites(ROOT)

    if args.command == "freeze":
        record = create_research_freeze(ROOT)

        return {
            "freeze": record,
            "freeze_sha256": sha256_file(
                ROOT / FREEZE_PATH
            ),
        }

    if args.command == "verify":
        record = verify_research_freeze(
            ROOT,
            args.freeze_sha256,
        )

        return {
            "freeze_verified": True,
            "freeze_id": record["freeze_id"],
            "freeze_sha256": args.freeze_sha256,
            "git_commit": record["inputs"]["git_commit"],
        }

    if args.command == "run":
        return run_authorized_configuration(
            ROOT,
            args.configuration,
            args.freeze_sha256,
        )

    raise ValueError("Unsupported research command")


def main():
    """Execute one explicitly selected command."""
    parser = build_parser()

    args = parser.parse_args()

    report = dispatch(args)

    print(
        json.dumps(
            report,
            indent=2,
            allow_nan=False,
        )
    )


if __name__ == "__main__":
    main()