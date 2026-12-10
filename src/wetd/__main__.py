"""Command-line interface for the WETD research system."""

import argparse
import json
import sys
from pathlib import Path

from wetd import __version__
from wetd.collector import collect_events
from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.detector import BaselineDetector
from wetd.exceptions import WETDError
from wetd.replay import replay_directory
from wetd.rule_loader import load_rules


def run_detection(args: argparse.Namespace) -> dict:
    """Execute the selected detection method."""

    collection = replay_directory(args.directory)

    rules = load_rules(args.rules)

    baseline = BaselineDetector(rules)

    output = {
        "collection": collection.summary(),
        "rules_loaded": len(rules),
    }

    if args.mode == "baseline":
        alerts = baseline.detect(collection.events)

        output.update({
            "detection_method": "single_event",
            "alerts_generated": len(alerts),
            "alerts": [
                alert.to_dict()
                for alert in alerts
            ],
        })

        return output

    config = load_correlation_config(args.config)

    correlation = CorrelationEngine(
        baseline,
        config,
    )

    correlated_alerts = correlation.detect(
        collection.events
    )

    if args.mode == "correlation":
        output.update({
            "detection_method": "multi_event",
            "correlation_window_seconds": (
                config.window_seconds
            ),
            "minimum_distinct_indicators": (
                config.minimum_distinct_indicators
            ),
            "alerts_generated": len(correlated_alerts),
            "alerts": [
                alert.to_dict()
                for alert in correlated_alerts
            ],
        })

        return output

    baseline_alerts = baseline.detect(
        collection.events
    )

    baseline_count = len(baseline_alerts)
    correlation_count = len(correlated_alerts)

    reduction = (
        (baseline_count - correlation_count)
        / baseline_count
        * 100
        if baseline_count
        else None
    )

    output.update({
        "detection_method": "comparison",
        "correlation_window_seconds": (
            config.window_seconds
        ),
        "minimum_distinct_indicators": (
            config.minimum_distinct_indicators
        ),
        "baseline_alerts_generated": baseline_count,
        "correlation_alerts_generated": correlation_count,
        "alert_volume_reduction_percent": (
            round(reduction, 2)
            if reduction is not None
            else None
        ),
        "baseline_alerts": [
            alert.to_dict()
            for alert in baseline_alerts
        ],
        "correlation_alerts": [
            alert.to_dict()
            for alert in correlated_alerts
        ],
    })

    return output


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

    detect_parser = commands.add_parser(
        "detect",
        help="Analyze offline endpoint telemetry",
    )

    detect_parser.add_argument(
        "directory",
        type=Path,
    )

    detect_parser.add_argument(
        "--mode",
        choices=[
            "baseline",
            "correlation",
            "compare",
        ],
        default="baseline",
        help="Select the detection method",
    )

    detect_parser.add_argument(
        "--rules",
        type=Path,
        default=Path("rules/baseline_rules.yaml"),
        help="Path to baseline detection rules",
    )

    detect_parser.add_argument(
        "--config",
        type=Path,
        default=Path("configs/correlation.yaml"),
        help="Path to correlation configuration",
    )

    detect_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional JSON output file",
    )

    args = parser.parse_args()

    try:
        if args.command == "replay":
            result = replay_directory(args.directory)
            output = result.summary()

        elif args.command == "collect":
            result = collect_events(args.max_events)
            output = result.summary()

        else:
            output = run_detection(args)

        serialized = json.dumps(
            output,
            indent=4,
        )

        output_path = getattr(
            args,
            "output",
            None,
        )

        if output_path is not None:
            output_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            with output_path.open(
                "x",
                encoding="utf-8",
            ) as file:
                file.write(serialized + "\n")

        print(serialized)

        return 0

    except (WETDError, ValueError, OSError) as exc:
        print(
            f"Error: {exc}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())