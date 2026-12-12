"""Read and validate prepared DEDALE process-hour datasets."""

import hashlib
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from uuid import UUID

from wetd.dedale_evaluation_models import (
    Cohort,
    GroundTruthProfile,
    ObservedProcessHour,
    event_key,
)
from wetd.models import EventType, SysmonEvent


class PreparedDatasetError(ValueError):
    """Indicate invalid prepared dataset content or integrity."""


def sha256_file(path: Path) -> str:
    """Calculate a file fingerprint without loading it into memory."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)

    return digest.hexdigest()


def deserialize_event(record: dict) -> SysmonEvent:
    """Reconstruct a normalized event from its serialized form."""
    if not isinstance(record, dict):
        raise PreparedDatasetError("Invalid serialized event.")

    try:
        if type(record["event_id"]) is not int:
            raise ValueError("Invalid event ID.")

        if type(record["record_id"]) is not int:
            raise ValueError("Invalid record ID.")

        if type(record["process_id"]) is not int:
            raise ValueError("Invalid process ID.")

        if not isinstance(record["fields"], dict):
            raise ValueError("Invalid event fields.")

        event = SysmonEvent(
            event_id=EventType(record["event_id"]),
            record_id=record["record_id"],
            timestamp=datetime.fromisoformat(
                record["timestamp"]
            ),
            process_guid=UUID(record["process_guid"]),
            process_id=record["process_id"],
            image=record["image"],
            computer=record["computer"],
            fields=record["fields"],
        )

    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise PreparedDatasetError(
            "Unable to reconstruct normalized event."
        ) from error

    if event.to_dict() != record:
        raise PreparedDatasetError(
            "Serialized event round-trip mismatch."
        )

    return event


def deserialize_label_keys(value) -> frozenset[tuple[str, int]]:
    """Validate serialized annotation identities."""
    if not isinstance(value, list):
        raise PreparedDatasetError(
            "Annotation identities must be a list."
        )

    keys = set()

    for item in value:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not isinstance(item[0], str)
            or not item[0].strip()
            or item[0] != item[0].casefold()
            or type(item[1]) is not int
            or item[1] <= 0
        ):
            raise PreparedDatasetError(
                "Invalid serialized annotation identity."
            )

        key = (item[0], item[1])

        if key in keys:
            raise PreparedDatasetError(
                "Duplicate serialized annotation identity."
            )

        keys.add(key)

    return frozenset(keys)


def deserialize_unit(record: dict) -> ObservedProcessHour:
    """Reconstruct and validate one serialized evaluation unit."""
    if not isinstance(record, dict):
        raise PreparedDatasetError(
            "Invalid serialized evaluation unit."
        )

    if set(record) != {
        "metadata",
        "strict_label_keys",
        "extended_label_keys",
        "events",
    }:
        raise PreparedDatasetError(
            "Unexpected serialized unit structure."
        )

    metadata = record["metadata"]

    if not isinstance(metadata, dict):
        raise PreparedDatasetError("Invalid unit metadata.")

    if not isinstance(record["events"], list):
        raise PreparedDatasetError("Invalid serialized event collection.")

    try:
        events = tuple(
            deserialize_event(event)
            for event in record["events"]
        )

        unit = ObservedProcessHour(
            cohort=Cohort(metadata["cohort"]),
            computer=metadata["computer"],
            process_guid=UUID(metadata["process_guid"]),
            source_hour=datetime.fromisoformat(
                metadata["source_hour_utc"]
            ),
            events=events,
            strict_label_keys=deserialize_label_keys(
                record["strict_label_keys"]
            ),
            extended_label_keys=deserialize_label_keys(
                record["extended_label_keys"]
            ),
        )

    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise PreparedDatasetError(
            "Unable to reconstruct evaluation unit."
        ) from error

    if unit.to_metadata() != metadata:
        raise PreparedDatasetError(
            "Unit metadata round-trip mismatch."
        )

    if [event.to_dict() for event in unit.events] != record["events"]:
        raise PreparedDatasetError(
            "Unit event order round-trip mismatch."
        )

    return unit


def load_manifest(
    path: Path,
    expected_sha256: str,
) -> dict:
    """Load an immutable prepared dataset manifest."""
    if sha256_file(path) != expected_sha256:
        raise PreparedDatasetError(
            "Prepared manifest SHA-256 mismatch."
        )

    with path.open(encoding="utf-8-sig") as file:
        manifest = json.load(file)

    if not isinstance(manifest, dict):
        raise PreparedDatasetError("Invalid manifest structure.")

    if (
        type(manifest.get("schema_version")) is not int
        or manifest["schema_version"] != 1
        or manifest.get("dataset_id") != "WETD-DEDALE-OPHU-V1"
        or manifest.get("evaluation_unit") != "observed_process_hour"
    ):
        raise PreparedDatasetError(
            "Unsupported prepared dataset manifest."
        )

    cohorts = manifest.get("cohorts")

    if not isinstance(cohorts, dict):
        raise PreparedDatasetError("Invalid cohort manifest.")

    if set(cohorts) != {cohort.value for cohort in Cohort}:
        raise PreparedDatasetError(
            "Prepared manifest cohort membership mismatch."
        )

    if sha256_file(path) != expected_sha256:
        raise PreparedDatasetError(
            "Prepared manifest changed during loading."
        )

    return manifest


def summarize_units(
    units: tuple[ObservedProcessHour, ...],
) -> dict:
    """Summarize reconstructed telemetry and annotation counts."""
    event_counts = Counter()
    strict_counts = Counter()
    extended_counts = Counter()

    identities = set()
    groups = set()
    unit_ids = set()

    strict_keys = set()
    extended_keys = set()

    for unit in units:
        if unit.unit_id in unit_ids:
            raise PreparedDatasetError(
                "Duplicate evaluation unit identifier."
            )

        unit_ids.add(unit.unit_id)

        groups.add((
            unit.computer,
            unit.process_guid,
        ))

        strict_counts[
            unit.label(GroundTruthProfile.STRICT).value
        ] += 1

        extended_counts[
            unit.label(GroundTruthProfile.EXTENDED).value
        ] += 1

        strict_keys.update(unit.strict_label_keys)
        extended_keys.update(unit.extended_label_keys)

        for event in unit.events:
            key = event_key(event)

            if key in identities:
                raise PreparedDatasetError(
                    "Repeated event identity across units."
                )

            identities.add(key)

            event_counts[str(int(event.event_id))] += 1

    return {
        "observed_process_hours": len(unit_ids),
        "unique_events": len(identities),
        "unique_process_groups": len(groups),
        "event_counts": dict(sorted(event_counts.items())),
        "strict_unit_labels": dict(sorted(strict_counts.items())),
        "extended_unit_labels": dict(sorted(extended_counts.items())),
        "strict_labelled_events": len(strict_keys),
        "extended_labelled_events": len(extended_keys),
    }


def load_prepared_cohort(
    root: Path,
    cohort: Cohort,
    manifest: dict,
) -> tuple[ObservedProcessHour, ...]:
    """Load one fingerprinted cohort and validate all reconstructed units."""
    if not isinstance(cohort, Cohort):
        raise PreparedDatasetError("Invalid research cohort.")

    specification = manifest["cohorts"][cohort.value]

    expected_filename = f"{cohort.value}.jsonl"

    if (
        specification["filename"] != expected_filename
        or specification["cohort"] != cohort.value
    ):
        raise PreparedDatasetError(
            "Unexpected prepared cohort specification."
        )

    root = root.resolve()

    path = root / expected_filename

    if path.resolve().parent != root:
        raise PreparedDatasetError(
            "Prepared source path escapes dataset directory."
        )

    expected_hash = specification["sha256"]

    if path.stat().st_size != specification["size_bytes"]:
        raise PreparedDatasetError(
            "Prepared cohort size mismatch."
        )

    if sha256_file(path) != expected_hash:
        raise PreparedDatasetError(
            "Prepared cohort SHA-256 mismatch."
        )

    units = []
    previous_key = None

    with path.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                raise PreparedDatasetError(
                    "Blank prepared dataset line."
                )

            try:
                record = json.loads(line)

                unit = deserialize_unit(record)

            except (ValueError, TypeError, KeyError) as error:
                raise PreparedDatasetError(
                    f"Invalid cohort record at line {line_number}."
                ) from error

            if unit.cohort != cohort:
                raise PreparedDatasetError(
                    "Evaluation unit belongs to another cohort."
                )

            order_key = (
                unit.source_hour,
                unit.unit_id,
            )

            if (
                previous_key is not None
                and order_key <= previous_key
            ):
                raise PreparedDatasetError(
                    "Unexpected prepared unit ordering."
                )

            previous_key = order_key

            units.append(unit)

    result = tuple(units)

    summary = summarize_units(result)

    for key, value in summary.items():
        if value != specification[key]:
            raise PreparedDatasetError(
                f"Prepared cohort accounting mismatch: {key}"
            )

    if sha256_file(path) != expected_hash:
        raise PreparedDatasetError(
            "Prepared cohort changed during loading."
        )

    return result