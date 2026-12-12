"""Test prepared DEDALE dataset reconstruction and integrity."""

import hashlib
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from wetd.dedale_evaluation_models import (
    Cohort,
    ObservedProcessHour,
)
from wetd.dedale_prepared_dataset import (
    PreparedDatasetError,
    deserialize_event,
    deserialize_label_keys,
    deserialize_unit,
    load_manifest,
    load_prepared_cohort,
    sha256_file,
    summarize_units,
)
from wetd.models import EventType, SysmonEvent

HOUR = datetime(2025, 1, 7, 11, tzinfo=UTC)
GUID = UUID("11111111-2222-3333-4444-555555555555")


@pytest.fixture
def unit():
    event = SysmonEvent(
        event_id=EventType(1),
        record_id=1001,
        timestamp=HOUR + timedelta(seconds=5),
        process_guid=GUID,
        process_id=4200,
        image=r"C:\WETD-Lab\application.exe",
        computer="WETD-LAB",
        fields={
            "CommandLine": "application.exe",
        },
    )

    keys = frozenset({
        ("wetd-lab", 1001),
    })

    return ObservedProcessHour(
        cohort=Cohort.ATTACK_PERIOD,
        computer="WETD-LAB",
        process_guid=GUID,
        source_hour=HOUR,
        events=(event,),
        strict_label_keys=keys,
        extended_label_keys=keys,
    )


@pytest.fixture
def serialized(unit):
    return {
        "metadata": unit.to_metadata(),
        "strict_label_keys": [
            list(key)
            for key in sorted(unit.strict_label_keys)
        ],
        "extended_label_keys": [
            list(key)
            for key in sorted(unit.extended_label_keys)
        ],
        "events": [
            event.to_dict()
            for event in unit.events
        ],
    }


@pytest.fixture
def prepared(tmp_path, unit, serialized):
    path = tmp_path / "attack_period.jsonl"

    path.write_text(
        json.dumps(serialized) + "\n",
        encoding="utf-8",
    )

    specification = {
        "cohort": "attack_period",
        "filename": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        **summarize_units((unit,)),
    }

    manifest = {
        "schema_version": 1,
        "dataset_id": "WETD-DEDALE-OPHU-V1",
        "evaluation_unit": "observed_process_hour",
        "cohorts": {
            "pilot": {},
            "attack_period": specification,
            "negative_control": {},
        },
    }

    manifest_path = tmp_path / "manifest.json"

    manifest_path.write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    return path, manifest_path, manifest


def refresh_specification(path, manifest):
    specification = manifest["cohorts"]["attack_period"]

    specification["size_bytes"] = path.stat().st_size
    specification["sha256"] = sha256_file(path)


def test_sha256(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_bytes(b"wetd")

    assert sha256_file(path) == hashlib.sha256(
        b"wetd"
    ).hexdigest()


def test_event_roundtrip(unit):
    event = unit.events[0]

    assert deserialize_event(event.to_dict()) == event


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("event_id", True),
        ("record_id", True),
        ("record_id", 0),
        ("process_id", False),
        ("process_guid", "invalid"),
        ("timestamp", "invalid"),
        ("fields", []),
    ],
)
def test_invalid_serialized_event(unit, field, value):
    record = unit.events[0].to_dict()
    record[field] = value

    with pytest.raises(PreparedDatasetError):
        deserialize_event(record)


def test_non_dictionary_event():
    with pytest.raises(PreparedDatasetError):
        deserialize_event(None)


def test_missing_event_field(unit):
    record = unit.events[0].to_dict()
    del record["timestamp"]

    with pytest.raises(PreparedDatasetError):
        deserialize_event(record)


def test_event_roundtrip_mismatch(unit):
    record = unit.events[0].to_dict()
    record["unexpected_field"] = True

    with pytest.raises(PreparedDatasetError):
        deserialize_event(record)


def test_label_key_roundtrip():
    assert deserialize_label_keys(
        [["wetd-lab", 1001]]
    ) == frozenset({
        ("wetd-lab", 1001),
    })


@pytest.mark.parametrize(
    "value",
    [
        None,
        "invalid",
        [None],
        [["wetd-lab"]],
        [["", 1001]],
        [["WETD-LAB", 1001]],
        [[None, 1001]],
        [["wetd-lab", 0]],
        [["wetd-lab", True]],
        [["wetd-lab", "1001"]],
        [["wetd-lab", 1001], ["wetd-lab", 1001]],
    ],
)
def test_invalid_label_keys(value):
    with pytest.raises(PreparedDatasetError):
        deserialize_label_keys(value)


def test_unit_roundtrip(unit, serialized):
    assert deserialize_unit(serialized) == unit


def test_non_dictionary_unit():
    with pytest.raises(PreparedDatasetError):
        deserialize_unit(None)


def test_missing_unit_field(serialized):
    del serialized["events"]

    with pytest.raises(PreparedDatasetError):
        deserialize_unit(serialized)


def test_invalid_unit_metadata(serialized):
    serialized["metadata"] = []

    with pytest.raises(PreparedDatasetError):
        deserialize_unit(serialized)


def test_invalid_unit_events(serialized):
    serialized["events"] = None

    with pytest.raises(PreparedDatasetError):
        deserialize_unit(serialized)


def test_invalid_unit_cohort(serialized):
    serialized["metadata"]["cohort"] = "invalid"

    with pytest.raises(PreparedDatasetError):
        deserialize_unit(serialized)


def test_metadata_tampering(serialized):
    serialized["metadata"]["event_count"] = 999

    with pytest.raises(PreparedDatasetError):
        deserialize_unit(serialized)


def test_annotation_tampering(serialized):
    serialized["extended_label_keys"] = []

    with pytest.raises(PreparedDatasetError):
        deserialize_unit(serialized)


def test_unit_summary(unit):
    summary = summarize_units((unit,))

    assert summary["observed_process_hours"] == 1
    assert summary["unique_events"] == 1
    assert summary["unique_process_groups"] == 1
    assert summary["event_counts"] == {"1": 1}
    assert summary["strict_unit_labels"] == {"positive": 1}
    assert summary["extended_unit_labels"] == {"positive": 1}
    assert summary["strict_labelled_events"] == 1
    assert summary["extended_labelled_events"] == 1


def test_duplicate_units_rejected(unit):
    with pytest.raises(PreparedDatasetError):
        summarize_units((unit, unit))


def test_manifest_loading(prepared):
    _, path, manifest = prepared

    assert load_manifest(
        path,
        sha256_file(path),
    ) == manifest


def test_manifest_hash_mismatch(prepared):
    _, path, _ = prepared

    with pytest.raises(PreparedDatasetError):
        load_manifest(path, "0" * 64)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", True),
        ("schema_version", 2),
        ("dataset_id", "invalid"),
        ("evaluation_unit", "scenario"),
        ("cohorts", []),
        ("cohorts", {}),
    ],
)
def test_invalid_manifest(prepared, field, value):
    _, path, manifest = prepared

    manifest[field] = value

    path.write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    with pytest.raises(PreparedDatasetError):
        load_manifest(path, sha256_file(path))


def test_load_prepared_cohort(tmp_path, unit, prepared):
    _, _, manifest = prepared

    result = load_prepared_cohort(
        tmp_path,
        Cohort.ATTACK_PERIOD,
        manifest,
    )

    assert result == (unit,)


def test_invalid_requested_cohort(tmp_path, prepared):
    _, _, manifest = prepared

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            "invalid",
            manifest,
        )


def test_invalid_cohort_filename(tmp_path, prepared):
    _, _, manifest = prepared

    manifest["cohorts"]["attack_period"]["filename"] = "../invalid.jsonl"

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            Cohort.ATTACK_PERIOD,
            manifest,
        )


def test_wrong_cohort_size(tmp_path, prepared):
    _, _, manifest = prepared

    manifest["cohorts"]["attack_period"]["size_bytes"] += 1

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            Cohort.ATTACK_PERIOD,
            manifest,
        )


def test_wrong_cohort_hash(tmp_path, prepared):
    _, _, manifest = prepared

    manifest["cohorts"]["attack_period"]["sha256"] = "0" * 64

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            Cohort.ATTACK_PERIOD,
            manifest,
        )


def test_blank_line_rejected(tmp_path, prepared):
    path, _, manifest = prepared

    with path.open("a", encoding="utf-8") as file:
        file.write("\n")

    refresh_specification(path, manifest)

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            Cohort.ATTACK_PERIOD,
            manifest,
        )


def test_invalid_json_rejected(tmp_path, prepared):
    path, _, manifest = prepared

    path.write_text(
        "invalid json\n",
        encoding="utf-8",
    )

    refresh_specification(path, manifest)

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            Cohort.ATTACK_PERIOD,
            manifest,
        )


def test_duplicate_serialized_unit_rejected(
    tmp_path,
    prepared,
    serialized,
):
    path, _, manifest = prepared

    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(serialized) + "\n")

    refresh_specification(path, manifest)

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            Cohort.ATTACK_PERIOD,
            manifest,
        )


def test_accounting_mismatch(tmp_path, prepared):
    _, _, manifest = prepared

    modified = deepcopy(manifest)

    modified["cohorts"]["attack_period"]["unique_events"] = 999

    with pytest.raises(PreparedDatasetError):
        load_prepared_cohort(
            tmp_path,
            Cohort.ATTACK_PERIOD,
            modified,
        )