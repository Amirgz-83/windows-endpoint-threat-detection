"""Run the initial DEDALE pilot without accessing held-out telemetry."""

import json
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from statistics import median

from wetd.correlation import (
    CorrelationEngine,
    load_correlation_config,
)
from wetd.dedale_evaluation_models import Cohort
from wetd.dedale_evaluator import (
    DedaleComparativeEvaluator,
    relative_reduction,
)
from wetd.dedale_prepared_dataset import (
    load_manifest,
    load_prepared_cohort,
    sha256_file,
    summarize_units,
)
from wetd.detector import BaselineDetector
from wetd.experiment_runner import (
    environment_metadata,
    get_git_state,
)
from wetd.rule_loader import load_rules

ROOT = Path(__file__).resolve().parents[1]

DATA_DIR = ROOT / "data/raw/public_datasets/dedale/prepared"

RULES_PATH = ROOT / "rules/dedale_research_rules.yaml"

CONFIG_PATH = ROOT / "configs/dedale_correlation.yaml"

RATIONALE_PATH = ROOT / "experiments/dedale_ruleset_rationale.json"

PROTOCOL_PATH = ROOT / "experiments/dedale_evaluation_protocol.json"

MANIFEST_PATH = DATA_DIR / "manifest.json"

PILOT_PATH = DATA_DIR / "pilot.jsonl"

ROUNDTRIP_PATH = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_prepared_dataset_roundtrip.json"
)

OUTPUT = (
    ROOT
    / "results/private/dataset_research"
    / "dedale_pilot_initial.json"
)

EXPECTED_MANIFEST_SHA256 = (
    "52c1b96cb448f787cfc0889342d624191"
    "4959d7cd1c5e61c95970c7966650f2c"
)

EXPECTED_RULES_SHA256 = (
    "4443ee9776a0500fc923e1db573bb903"
    "bee7d095b27cd56c54678f898aeae170"
)

EXPECTED_CONFIG_SHA256 = (
    "ce29f405282020458076a635463eaf6f"
    "9b39a062104b602ba498d61361c7f158"
)

EXPECTED_RATIONALE_SHA256 = (
    "b44b6736286af149e3de2fd53ad1fae3"
    "307ce8450e0e74544d3d884e8ea13dd5"
)

EXPECTED_PROTOCOL_SHA256 = (
    "f9b84df2ef9600c5bfe7c8387ff144da"
    "fc170dbc173b086034de3197ceea4ba1"
)

EXPECTED_ROUNDTRIP_SHA256 = (
    "ff1b9a8e853ce9376a4d4521ab3b452f"
    "45ca0f7fa0cbc95a1941e9f3ec77a9ac"
)

EXPECTED_PILOT_SHA256 = (
    "d62acdb6cebca45261bbbc89e87bbb453"
    "4f176a25116719b1e04b8e1bf21ee30"
)

PROCESS_RULE = "WETD-R001"

FILE_RULE = "WETD-R002"

TARGET_HOSTS = {
    "client1.breach.local",
    "client2.breach.local",
}


def fingerprint():
    """Fingerprint configuration and pilot inputs only."""
    return {
        "rules_sha256": sha256_file(RULES_PATH),
        "correlation_sha256": sha256_file(CONFIG_PATH),
        "rationale_sha256": sha256_file(RATIONALE_PATH),
        "protocol_sha256": sha256_file(PROTOCOL_PATH),
        "manifest_sha256": sha256_file(MANIFEST_PATH),
        "roundtrip_sha256": sha256_file(ROUNDTRIP_PATH),
        "pilot_sha256": sha256_file(PILOT_PATH),
        "runner_sha256": sha256_file(Path(__file__)),
        "dependency_lock_sha256": sha256_file(
            ROOT / "requirements-lock.txt"
        ),
    }


def verify_inputs():
    """Verify the original ruleset and qualified pilot evidence."""
    hashes = fingerprint()

    expected = {
        "rules_sha256": EXPECTED_RULES_SHA256,
        "correlation_sha256": EXPECTED_CONFIG_SHA256,
        "rationale_sha256": EXPECTED_RATIONALE_SHA256,
        "protocol_sha256": EXPECTED_PROTOCOL_SHA256,
        "manifest_sha256": EXPECTED_MANIFEST_SHA256,
        "roundtrip_sha256": EXPECTED_ROUNDTRIP_SHA256,
        "pilot_sha256": EXPECTED_PILOT_SHA256,
    }

    for key, value in expected.items():
        if hashes[key] != value:
            raise RuntimeError(
                f"Input fingerprint mismatch: {key}"
            )

    roundtrip = json.loads(
        ROUNDTRIP_PATH.read_text(
            encoding="utf-8-sig"
        )
    )

    if not roundtrip["prepared_dataset_roundtrip_verified"]:
        raise RuntimeError(
            "Prepared dataset round-trip not verified."
        )

    if roundtrip["manifest_sha256"] != EXPECTED_MANIFEST_SHA256:
        raise RuntimeError(
            "Round-trip manifest fingerprint mismatch."
        )

    return hashes


def new_counts():
    """Initialize paired pilot observation counters."""
    return {
        "units": 0,
        "events": 0,
        "baseline_alerts": 0,
        "correlation_alerts": 0,
        "baseline_positive_units": 0,
        "correlation_positive_units": 0,
        "baseline_only_units": 0,
        "both_positive_units": 0,
        "both_negative_units": 0,
        "both_indicator_families_units": 0,
    }


def update_counts(counts, unit, outcome, rule_ids):
    """Update paired decision and alert-volume counters."""
    baseline_positive = outcome.baseline.predicted_positive
    correlation_positive = outcome.correlation.predicted_positive

    counts["units"] += 1
    counts["events"] += unit.event_count

    counts["baseline_alerts"] += (
        outcome.baseline.alert_count
    )

    counts["correlation_alerts"] += (
        outcome.correlation.alert_count
    )

    counts["baseline_positive_units"] += int(
        baseline_positive
    )

    counts["correlation_positive_units"] += int(
        correlation_positive
    )

    if baseline_positive and correlation_positive:
        counts["both_positive_units"] += 1

    elif baseline_positive:
        counts["baseline_only_units"] += 1

    elif correlation_positive:
        raise RuntimeError(
            "Unexpected correlation-only decision."
        )

    else:
        counts["both_negative_units"] += 1

    if {PROCESS_RULE, FILE_RULE} <= rule_ids:
        counts["both_indicator_families_units"] += 1


def finalize_counts(counts):
    """Calculate descriptive pilot alerting rates."""
    units = counts["units"]

    return {
        **counts,
        "baseline_unit_alert_rate_percent": (
            counts["baseline_positive_units"] / units * 100
            if units
            else None
        ),
        "correlation_unit_alert_rate_percent": (
            counts["correlation_positive_units"] / units * 100
            if units
            else None
        ),
        "alert_volume_reduction_percent": relative_reduction(
            counts["baseline_alerts"],
            counts["correlation_alerts"],
        ),
        "positive_unit_reduction_percent": relative_reduction(
            counts["baseline_positive_units"],
            counts["correlation_positive_units"],
        ),
    }


def main():
    """Execute the predefined research rules on the pilot cohort."""
    started = time.perf_counter()

    if OUTPUT.exists():
        raise FileExistsError(OUTPUT)

    print("=" * 70)
    print("WETD - INITIAL DEDALE PILOT EXPERIMENT")
    print("=" * 70)

    git_before = get_git_state(ROOT)

    hashes_before = verify_inputs()

    print("Research configuration: VERIFIED")
    print("Prepared dataset evidence: VERIFIED")
    print("Evaluation scope: PILOT ONLY")

    manifest = load_manifest(
        MANIFEST_PATH,
        EXPECTED_MANIFEST_SHA256,
    )

    units = load_prepared_cohort(
        DATA_DIR,
        Cohort.PILOT,
        manifest,
    )

    dataset_summary = summarize_units(units)

    if dataset_summary["observed_process_hours"] != 286:
        raise RuntimeError(
            "Unexpected pilot evaluation unit count."
        )

    if dataset_summary["unique_events"] != 14087:
        raise RuntimeError(
            "Unexpected pilot telemetry count."
        )

    if dataset_summary["event_counts"] != {
        "1": 268,
        "11": 13819,
    }:
        raise RuntimeError(
            "Unexpected pilot event distribution."
        )

    if dataset_summary["strict_labelled_events"]:
        raise RuntimeError(
            "Unexpected positive pilot annotations."
        )

    if dataset_summary["extended_labelled_events"]:
        raise RuntimeError(
            "Unexpected extended pilot annotations."
        )

    if {unit.computer for unit in units} != TARGET_HOSTS:
        raise RuntimeError(
            "Unexpected pilot host scope."
        )

    rules = load_rules(RULES_PATH)

    config = load_correlation_config(CONFIG_PATH)

    rule_scope = {
        rule.rule_id: int(rule.event_id)
        for rule in rules
    }

    if rule_scope != {
        PROCESS_RULE: 1,
        FILE_RULE: 11,
    }:
        raise RuntimeError(
            "Unexpected research rule structure."
        )

    if (
        config.window_seconds != 30
        or config.minimum_distinct_indicators != 2
        or set(config.indicator_ids) != set(rule_scope)
    ):
        raise RuntimeError(
            "Unexpected correlation configuration."
        )

    baseline = BaselineDetector(rules)

    correlation = CorrelationEngine(
        baseline,
        config,
    )

    evaluator = DedaleComparativeEvaluator(
        baseline,
        correlation,
    )

    total = new_counts()

    host_counts = {
        host: new_counts()
        for host in sorted(TARGET_HOSTS)
    }

    rule_alert_counts = Counter({
        PROCESS_RULE: 0,
        FILE_RULE: 0,
    })

    rule_unit_counts = Counter({
        PROCESS_RULE: 0,
        FILE_RULE: 0,
    })

    event_type_counts = Counter()

    pattern_counts = Counter({
        "no_indicator": 0,
        "process_indicator_only": 0,
        "file_indicator_only": 0,
        "both_indicator_families": 0,
    })

    correlation_delays = []

    for unit in units:
        outcome = evaluator.evaluate_unit(unit)

        alerts = baseline.detect(unit.events)

        if len(alerts) != outcome.baseline.alert_count:
            raise RuntimeError(
                "Repeated baseline evaluation mismatch."
            )

        rule_ids = {
            alert.rule_id
            for alert in alerts
        }

        if not rule_ids <= set(rule_scope):
            raise RuntimeError(
                "Unexpected baseline rule identifier."
            )

        if len(alerts) != len({
            alert.record_id
            for alert in alerts
        }):
            raise RuntimeError(
                "Multiple rules matched one source event."
            )

        for alert in alerts:
            rule_alert_counts[alert.rule_id] += 1

        for rule_id in rule_ids:
            rule_unit_counts[rule_id] += 1

        if not rule_ids:
            pattern_counts["no_indicator"] += 1

        elif rule_ids == {PROCESS_RULE}:
            pattern_counts["process_indicator_only"] += 1

        elif rule_ids == {FILE_RULE}:
            pattern_counts["file_indicator_only"] += 1

        else:
            pattern_counts["both_indicator_families"] += 1

        for event in unit.events:
            event_type_counts[
                str(int(event.event_id))
            ] += 1

        update_counts(
            total,
            unit,
            outcome,
            rule_ids,
        )

        update_counts(
            host_counts[unit.computer],
            unit,
            outcome,
            rule_ids,
        )

        if outcome.correlation.predicted_positive:
            delay = (
                outcome.correlation.first_detection_at
                - outcome.baseline.first_detection_at
            ).total_seconds()

            correlation_delays.append(delay)

    hashes_after = fingerprint()

    git_after = get_git_state(ROOT)

    checks = {
        "all_pilot_units_evaluated": (
            total["units"] == 286
        ),
        "all_pilot_events_evaluated": (
            total["events"] == 14087
        ),
        "event_type_accounting": (
            dict(event_type_counts)
            == {"1": 268, "11": 13819}
        ),
        "rule_alert_accounting": (
            sum(rule_alert_counts.values())
            == total["baseline_alerts"]
        ),
        "indicator_pattern_accounting": (
            sum(pattern_counts.values())
            == total["units"]
        ),
        "baseline_positive_accounting": (
            total["baseline_positive_units"]
            == total["baseline_only_units"]
            + total["both_positive_units"]
        ),
        "correlation_positive_accounting": (
            total["correlation_positive_units"]
            == total["both_positive_units"]
        ),
        "paired_decision_accounting": (
            total["both_positive_units"]
            + total["baseline_only_units"]
            + total["both_negative_units"]
            == total["units"]
        ),
        "correlation_subset_preserved": (
            total["correlation_positive_units"]
            <= total["baseline_positive_units"]
        ),
        "two_indicator_families_required": (
            total["correlation_positive_units"]
            <= total["both_indicator_families_units"]
        ),
        "correlation_alert_count_preserved": (
            total["correlation_alerts"]
            == total["correlation_positive_units"]
        ),
        "latency_accounting": (
            len(correlation_delays)
            == total["correlation_positive_units"]
            and all(delay >= 0 for delay in correlation_delays)
        ),
        "host_accounting": all(
            sum(
                counts[key]
                for counts in host_counts.values()
            ) == total[key]
            for key in total
        ),
        "input_fingerprints_preserved": (
            hashes_before == hashes_after
        ),
        "git_state_preserved": (
            git_before == git_after
        ),
    }

    passed = all(checks.values())

    report = {
        "schema_version": 1,
        "project": "WETD",
        "phase": "18.6",
        "experiment_id": "WETD-PILOT-001",
        "ruleset_id": "WETD-RULESET-002",
        "protocol_id": "WETD-EXP-002",
        "purpose": "initial_pilot_calibration",
        "status": "completed" if passed else "failed",
        "split": "pilot",
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "git_commit": git_before.commit,
        "git_dirty": git_before.dirty,
        "environment": environment_metadata(),
        "fingerprint": hashes_before,
        "dataset": dataset_summary,
        "correlation_window_seconds": config.window_seconds,
        "minimum_distinct_indicators": (
            config.minimum_distinct_indicators
        ),
        "overall": finalize_counts(total),
        "rule_alert_counts": dict(rule_alert_counts),
        "rule_positive_unit_counts": dict(rule_unit_counts),
        "indicator_patterns": dict(pattern_counts),
        "by_host": {
            host: finalize_counts(counts)
            for host, counts in host_counts.items()
        },
        "latency": {
            "common_detected_units": len(correlation_delays),
            "additional_correlation_delay_seconds": (
                correlation_delays
            ),
            "minimum_seconds": (
                min(correlation_delays)
                if correlation_delays
                else None
            ),
            "median_seconds": (
                median(correlation_delays)
                if correlation_delays
                else None
            ),
            "maximum_seconds": (
                max(correlation_delays)
                if correlation_delays
                else None
            ),
        },
        "validation_checks": checks,
        "passed_checks": sum(checks.values()),
        "total_checks": len(checks),
        "all_checks_passed": passed,
        "binary_classification_metrics": None,
        "positive_recall_calibration_available": False,
        "pilot_alert_rate_is_verified_fpr": False,
        "individual_benign_status_verified": False,
        "held_out_telemetry_loaded": False,
        "held_out_detection_executed": False,
        "ruleset_modified_during_execution": False,
        "performance_benchmark_included": False,
        "configuration_frozen": False,
        "approved_for_final_evaluation": False,
        "processing_seconds": round(
            time.perf_counter() - started,
            6,
        ),
    }

    with OUTPUT.open("x", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=2,
            allow_nan=False,
        )

        file.write("\n")

    print()
    print("=" * 70)
    print("INITIAL PILOT EXPERIMENT REPORT")
    print("=" * 70)

    print(json.dumps(report, indent=2))

    print(
        f"\nValidation checks: "
        f"{sum(checks.values())}/{len(checks)}"
    )

    print(f"Evidence SHA-256: {sha256_file(OUTPUT)}")

    print(f"Evidence file: {OUTPUT.relative_to(ROOT)}")

    if not passed:
        raise SystemExit(
            "Pilot experiment integrity validation failed."
        )

    print("INITIAL DEDALE PILOT EXPERIMENT: PASSED")


if __name__ == "__main__":
    main()