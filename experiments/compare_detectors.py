"""Demonstrate both detection methods using synthetic telemetry."""

import json
from dataclasses import replace
from pathlib import Path

from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.detector import BaselineDetector
from wetd.replay import replay_directory
from wetd.rule_loader import load_rules


ROOT = Path(__file__).resolve().parents[1]

FIXTURE_DIRECTORY = ROOT / "tests" / "fixtures"

BASELINE_RULES = ROOT / "rules" / "baseline_rules.yaml"

CORRELATION_CONFIG = ROOT / "configs" / "correlation.yaml"


def build_synthetic_events():
    """Prepare a synthetic multi-indicator event sequence."""
    collection = replay_directory(FIXTURE_DIRECTORY)

    events = list(collection.events)

    if len(events) != 3:
        raise RuntimeError(
            "Expected exactly three synthetic events"
        )

    if collection.rejected or collection.unsupported:
        raise RuntimeError(
            "Synthetic fixture validation failed"
        )

    events[0] = replace(
        events[0],
        image=r"C:\Windows\System32\cmd.exe",
    )

    fields = dict(events[2].fields)

    fields["TargetFilename"] = (
        r"C:\WETD-Lab\sample.exe"
    )

    events[2] = replace(
        events[2],
        fields=fields,
    )

    return events


def main():
    """Compare baseline and correlation detection outputs."""
    events = build_synthetic_events()

    rules = load_rules(BASELINE_RULES)

    config = load_correlation_config(
        CORRELATION_CONFIG
    )

    baseline = BaselineDetector(rules)

    correlation = CorrelationEngine(
        baseline,
        config,
    )

    baseline_alerts = baseline.detect(events)

    correlation_alerts = correlation.detect(events)

    baseline_count = len(baseline_alerts)

    correlation_count = len(correlation_alerts)

    reduction = (
        (baseline_count - correlation_count)
        / baseline_count
        * 100
        if baseline_count
        else None
    )

    output = {
        "experiment_type": "functional_demonstration",
        "dataset_type": "synthetic",
        "events_processed": len(events),
        "baseline_rules_loaded": len(rules),
        "correlation_window_seconds": config.window_seconds,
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
            for alert in correlation_alerts
        ],
    }

    print(json.dumps(output, indent=4))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())