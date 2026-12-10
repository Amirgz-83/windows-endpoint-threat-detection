"""Command-line interface for the WETD research system."""

import argparse
import json
import sys
from pathlib import Path

from wetd import __version__
from wetd.collector import collect_events
from wetd.exceptions import WETDError
from wetd.replay import replay_directory


def main() -> int:
    """Run the WETD command-line interface."""
    parser = argparse.ArgumentParser(
        prog="wetd",
        description="Windows Endpoint Threat Detection",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=__version__,
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    replay_parser = commands.add_parser(
        "replay",
        help="Replay offline XML telemetry",
    )

    replay_parser.add_argument(
        "directory",
        type=Path,
    )

    collect_parser = commands.add_parser(
        "collect",
        help="Read existing Sysmon events",
    )

    collect_parser.add_argument(
        "--max-events",
        type=int,
        default=1000,
    )

    args = parser.parse_args()

    try:
        if args.command == "replay":
            result = replay_directory(args.directory)
        else:
            result = collect_events(args.max_events)

    except (WETDError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result.summary(), indent=4))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())