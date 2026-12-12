"""Export and verify private DEDALE experimental evidence."""

import csv
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from wetd.dedale_evaluation_models import GroundTruthProfile, UnitLabel
from wetd.dedale_experiment_matrix import ExperimentKind, get_configuration
from wetd.dedale_experiment_runner import ConfigurationResult
from wetd.dedale_scientific_analysis import (
    analyze_primary_result,
    summarize_profiles,
)
from wetd.experiment_freeze import (
    read_json_object,
    sha256_file,
    write_json_exclusive,
)


class EvidenceExportError(ValueError):
    """Indicate an invalid or incomplete experimental evidence package."""


CSV_FIELDS = (
    "configuration_id",
    "unit_id",
    "cohort",
    "computer",
    "process_guid",
    "source_hour_utc",
    "ground_truth_profile",
    "ground_truth_label",
    "original_events",
    "retained_events",
    "method",
    "predicted_positive",
    "alert_count",
    "classification",
    "first_detection_at",
    "delay_from_first_observed_seconds",
    "offset_from_first_labelled_seconds",
)


def classification(label, predicted_positive):
    """Classify a prediction without treating unknown units as negative."""
    if label == UnitLabel.UNKNOWN:
        return None

    if label == UnitLabel.POSITIVE:
        return "TP" if predicted_positive else "FN"

    if label == UnitLabel.ASSUMED_NEGATIVE:
        return "FP" if predicted_positive else "TN"

    raise EvidenceExportError("Unsupported ground truth label")


def outcome_rows(
    result: ConfigurationResult,
) -> Iterator[dict]:
    """Flatten paired predictions without exporting raw event content."""
    if not isinstance(result, ConfigurationResult):
        raise EvidenceExportError("Invalid configuration result")

    for outcome in result.outcomes:
        unit = outcome.unit

        for profile in (
            GroundTruthProfile.STRICT,
            GroundTruthProfile.EXTENDED,
        ):
            label = unit.label(profile)

            first_labelled = unit.first_labelled_at(profile)

            for prediction in (
                outcome.baseline,
                outcome.correlation,
            ):
                detected_at = prediction.first_detection_at

                observed_delay = None
                label_offset = None

                if detected_at is not None:
                    observed_delay = (
                        detected_at - unit.first_observed_at
                    ).total_seconds()

                    if first_labelled is not None:
                        label_offset = (
                            detected_at - first_labelled
                        ).total_seconds()

                yield {
                    "configuration_id": (
                        result.configuration.configuration_id
                    ),
                    "unit_id": unit.unit_id,
                    "cohort": unit.cohort.value,
                    "computer": unit.computer,
                    "process_guid": str(unit.process_guid),
                    "source_hour_utc": (
                        unit.source_hour.isoformat()
                    ),
                    "ground_truth_profile": profile.value,
                    "ground_truth_label": label.value,
                    "original_events": unit.event_count,
                    "retained_events": (
                        outcome.retained_event_count
                    ),
                    "method": prediction.method,
                    "predicted_positive": (
                        prediction.predicted_positive
                    ),
                    "alert_count": prediction.alert_count,
                    "classification": classification(
                        label,
                        prediction.predicted_positive,
                    ),
                    "first_detection_at": (
                        detected_at.isoformat()
                        if detected_at is not None
                        else None
                    ),
                    "delay_from_first_observed_seconds": (
                        observed_delay
                    ),
                    "offset_from_first_labelled_seconds": (
                        label_offset
                    ),
                }


def file_metadata(path: Path) -> dict:
    """Record the size and fingerprint of an evidence file."""
    return {
        "filename": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def export_configuration(
    result: ConfigurationResult,
    output_root: Path,
    provenance: dict,
) -> Path:
    """Export one configuration without replacing existing evidence.

    This function does not authorize final research execution.
    The production runner must verify the configuration freeze.
    """
    if not isinstance(result, ConfigurationResult):
        raise EvidenceExportError("Invalid configuration result")

    if not isinstance(provenance, dict):
        raise EvidenceExportError("Invalid experiment provenance")

    configuration = result.configuration

    if configuration != get_configuration(
        configuration.configuration_id
    ):
        raise EvidenceExportError("Unexpected configuration")

    directory = (
        output_root / configuration.configuration_id
    )

    directory.mkdir(
        parents=True,
        exist_ok=False,
    )

    summary = {
        "schema_version": 1,
        "project": "WETD",
        "protocol_id": "WETD-EXP-002",
        "evidence_type": "paired_configuration_result",
        "configuration": configuration.to_dict(),
        "exported_at_utc": datetime.now(UTC).isoformat(),
        "provenance": provenance,
        "evaluation_units": result.unit_count,
        "original_events": result.original_events,
        "retained_events": result.retained_events,
        "removed_events": result.removed_events,
        "fully_removed_units": result.fully_removed_units,
        "telemetry_mask": result.mask_metadata,
        "scientific_summary": summarize_profiles(result),
        "raw_event_content_exported": False,
        "private_evidence": True,
        "none_csv_representation": "empty_field",
        "performance_benchmark_included": False,
    }

    summary_path = directory / "summary.json"

    write_json_exclusive(
        summary_path,
        summary,
    )

    csv_path = directory / "outcomes.csv"

    row_count = 0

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

        for row in outcome_rows(result):
            writer.writerow(row)
            row_count += 1

    expected_rows = result.unit_count * 4

    if row_count != expected_rows:
        raise EvidenceExportError(
            "Exported outcome row accounting mismatch"
        )

    files = [
        file_metadata(summary_path),
        file_metadata(csv_path),
    ]

    if configuration.experiment == ExperimentKind.PRIMARY:
        analysis_path = (
            directory / "scientific_analysis.json"
        )

        write_json_exclusive(
            analysis_path,
            analyze_primary_result(result),
        )

        files.append(
            file_metadata(analysis_path)
        )

    manifest = {
        "schema_version": 1,
        "record_type": "dedale_evidence_manifest",
        "configuration_id": (
            configuration.configuration_id
        ),
        "status": "completed",
        "evaluation_units": result.unit_count,
        "outcome_rows": row_count,
        "files": files,
        "raw_event_content_exported": False,
        "private_evidence": True,
    }

    write_json_exclusive(
        directory / "evidence_manifest.json",
        manifest,
    )

    verify_evidence(directory)

    return directory


def verify_evidence(directory: Path) -> dict:
    """Verify the completeness and integrity of exported evidence."""
    manifest_path = directory / "evidence_manifest.json"

    if not manifest_path.is_file():
        raise EvidenceExportError(
            "Missing evidence completion manifest"
        )

    manifest = read_json_object(manifest_path)

    if (
        manifest.get("schema_version") != 1
        or manifest.get("record_type")
        != "dedale_evidence_manifest"
        or manifest.get("status") != "completed"
    ):
        raise EvidenceExportError(
            "Invalid evidence manifest"
        )

    configuration = get_configuration(
        manifest["configuration_id"]
    )

    if directory.name != configuration.configuration_id:
        raise EvidenceExportError(
            "Evidence directory identity mismatch"
        )

    expected_files = {
        "summary.json",
        "outcomes.csv",
    }

    if configuration.experiment == ExperimentKind.PRIMARY:
        expected_files.add(
            "scientific_analysis.json"
        )

    entries = manifest.get("files")

    if not isinstance(entries, list):
        raise EvidenceExportError(
            "Invalid evidence file inventory"
        )

    filenames = [
        entry["filename"]
        for entry in entries
    ]

    if (
        set(filenames) != expected_files
        or len(filenames) != len(expected_files)
    ):
        raise EvidenceExportError(
            "Unexpected evidence file inventory"
        )

    actual_files = {
        path.name
        for path in directory.iterdir()
    }

    if actual_files != (
        expected_files | {"evidence_manifest.json"}
    ):
        raise EvidenceExportError(
            "Unexpected evidence directory contents"
        )

    for entry in entries:
        path = directory / entry["filename"]

        if path.is_symlink() or not path.is_file():
            raise EvidenceExportError(
                "Missing or invalid evidence file"
            )

        if file_metadata(path) != entry:
            raise EvidenceExportError(
                f"Evidence fingerprint mismatch: {path.name}"
            )

    summary = read_json_object(
        directory / "summary.json"
    )

    if summary["configuration"] != configuration.to_dict():
        raise EvidenceExportError(
            "Summary configuration mismatch"
        )

    if (
        summary["evaluation_units"]
        != manifest["evaluation_units"]
    ):
        raise EvidenceExportError(
            "Evaluation unit accounting mismatch"
        )

    with (directory / "outcomes.csv").open(
        encoding="utf-8",
        newline="",
    ) as file:
        reader = csv.DictReader(file)

        if tuple(reader.fieldnames or ()) != CSV_FIELDS:
            raise EvidenceExportError(
                "Unexpected outcome CSV schema"
            )

        seen = set()

        for row in reader:
            if (
                row["configuration_id"]
                != configuration.configuration_id
            ):
                raise EvidenceExportError(
                    "Outcome configuration mismatch"
                )

            if row["ground_truth_profile"] not in (
                "class_1",
                "class_1_and_2",
            ):
                raise EvidenceExportError(
                    "Unexpected outcome profile"
                )

            if row["method"] not in (
                "single_event",
                "multi_event",
            ):
                raise EvidenceExportError(
                    "Unexpected detector method"
                )

            key = (
                row["unit_id"],
                row["ground_truth_profile"],
                row["method"],
            )

            if key in seen:
                raise EvidenceExportError(
                    "Duplicate exported prediction"
                )

            seen.add(key)

    if (
        len(seen) != manifest["outcome_rows"]
        or len(seen) != manifest["evaluation_units"] * 4
    ):
        raise EvidenceExportError(
            "Outcome row accounting mismatch"
        )

    unit_ids = {
        key[0]
        for key in seen
    }

    if len(unit_ids) != manifest["evaluation_units"]:
        raise EvidenceExportError(
            "Unique unit accounting mismatch"
        )

    return manifest