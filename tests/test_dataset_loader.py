"""Test labeled research dataset loading and integrity validation."""

import json
from pathlib import Path

import pytest

from wetd.dataset_loader import (
    DatasetSplit,
    DatasetValidationError,
    load_dataset,
    load_manifest,
    parse_utc_timestamp,
    read_bounded_file,
    resolve_dataset_path,
    sha256_bytes,
)
from wetd.evaluation_models import ScenarioLabel
from wetd.parser import parse_event

FIXTURES = Path(__file__).parent / "fixtures"


def write_manifest(path, payload):
    """Write a synthetic test manifest."""
    path.write_text(
        json.dumps(payload, indent=2),
        encoding="utf-8",
    )


@pytest.fixture
def dataset(tmp_path):
    """Build a temporary dataset with two synthetic test runs."""
    runs = []

    for index, split in enumerate(
        ("pilot", "held_out"),
        start=1,
    ):
        run_id = f"RUN-{index:03d}"

        directory = tmp_path / split / run_id

        directory.mkdir(parents=True)

        telemetry_files = []
        events = []

        for source in sorted(FIXTURES.glob("*.xml")):
            xml = source.read_text(
                encoding="utf-8-sig"
            )

            if split == "held_out":
                xml = xml.replace(
                    "11111111-2222-3333-4444-555555555555",
                    "22222222-3333-4444-5555-666666666666",
                )

            destination = directory / source.name

            content = xml.encode("utf-8")

            destination.write_bytes(content)

            telemetry_files.append(
                {
                    "path": destination.relative_to(
                        tmp_path
                    ).as_posix(),
                    "sha256": sha256_bytes(content),
                }
            )

            events.append(parse_event(xml))

        events.sort(
            key=lambda event: event.timestamp
        )

        runs.append(
            {
                "run_id": run_id,
                "scenario_id": "TEST-SCENARIO",
                "split": split,
                "label": "benign",
                "computer": events[0].computer,
                "process_guid": str(
                    events[0].process_guid
                ),
                "started_at": (
                    events[0].timestamp.isoformat()
                ),
                "ended_at": (
                    events[-1].timestamp.isoformat()
                ),
                "ground_truth_source": (
                    "Synthetic unit test assignment"
                ),
                "telemetry_files": telemetry_files,
            }
        )

    payload = {
        "schema_version": 1,
        "dataset_id": "WETD-TEST",
        "runs": runs,
    }

    path = tmp_path / "manifest.json"

    write_manifest(path, payload)

    return path, payload


def test_sha256_bytes():
    assert sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_read_bounded_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_bytes(b"hello")

    assert read_bounded_file(path, 5) == b"hello"


def test_oversized_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_bytes(b"hello")

    with pytest.raises(
        DatasetValidationError,
        match="exceeds size limit",
    ):
        read_bounded_file(path, 4)


def test_missing_file(tmp_path):
    with pytest.raises(
        DatasetValidationError,
        match="Unable to read",
    ):
        read_bounded_file(
            tmp_path / "missing.txt",
            100,
        )


def test_valid_manifest(dataset):
    path, _ = dataset

    manifest = load_manifest(path)

    assert manifest.dataset_id == "WETD-TEST"
    assert manifest.schema_version == 1
    assert len(manifest.runs) == 2
    assert len(manifest.manifest_sha256) == 64


def test_manifest_split_selection(dataset):
    path, _ = dataset

    manifest = load_manifest(path)

    pilot = manifest.select(
        DatasetSplit.PILOT
    )

    held_out = manifest.select(
        DatasetSplit.HELD_OUT
    )

    assert len(pilot) == 1
    assert len(held_out) == 1
    assert pilot[0].run_id != held_out[0].run_id


def test_invalid_split_selection(dataset):
    path, _ = dataset

    with pytest.raises(
        DatasetValidationError,
        match="Invalid dataset split",
    ):
        load_manifest(path).select("unknown")


@pytest.mark.parametrize(
    "split",
    [
        DatasetSplit.PILOT,
        DatasetSplit.HELD_OUT,
    ],
)
def test_load_dataset(dataset, split):
    path, _ = dataset

    loaded = load_dataset(path, split)

    assert loaded.total_runs == 1
    assert loaded.total_events == 3
    assert loaded.benign_runs == 1
    assert loaded.suspicious_runs == 0

    assert loaded.runs[0].label == (
        ScenarioLabel.BENIGN
    )


def test_dataset_summary(dataset):
    path, _ = dataset

    result = load_dataset(
        path,
        DatasetSplit.PILOT,
    ).summary()

    assert result["dataset_id"] == "WETD-TEST"
    assert result["split"] == "pilot"
    assert result["total_runs"] == 1
    assert result["total_events"] == 3
    assert len(result["manifest_sha256"]) == 64


def test_pilot_does_not_open_held_out_files(dataset):
    path, payload = dataset

    held_out_file = (
        path.parent
        / payload["runs"][1]["telemetry_files"][0]["path"]
    )

    held_out_file.unlink()

    result = load_dataset(
        path,
        DatasetSplit.PILOT,
    )

    assert result.total_runs == 1


def test_invalid_json(dataset):
    path, _ = dataset

    path.write_text(
        "invalid-json",
        encoding="utf-8",
    )

    with pytest.raises(
        DatasetValidationError,
        match="Invalid dataset manifest JSON",
    ):
        load_manifest(path)


def test_duplicate_json_keys(dataset):
    path, _ = dataset

    path.write_text(
        '{"schema_version":1,"schema_version":1}',
        encoding="utf-8",
    )

    with pytest.raises(
        DatasetValidationError,
        match="Duplicate JSON key",
    ):
        load_manifest(path)


@pytest.mark.parametrize(
    "version",
    [0, 2, True, "1"],
)
def test_invalid_schema_version(dataset, version):
    path, payload = dataset

    payload["schema_version"] = version

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Unsupported manifest schema",
    ):
        load_manifest(path)


def test_invalid_manifest_root(dataset):
    path, _ = dataset

    write_manifest(path, [])

    with pytest.raises(
        DatasetValidationError,
        match="root must be an object",
    ):
        load_manifest(path)


def test_empty_run_collection(dataset):
    path, payload = dataset

    payload["runs"] = []

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid manifest run collection",
    ):
        load_manifest(path)


def test_invalid_run_entry_type(dataset):
    """Reject manifest runs that are not JSON objects."""
    path, payload = dataset

    payload["runs"][0] = "invalid-run"

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid scenario run entry",
    ):
        load_manifest(path)


def test_duplicate_run_identifiers(dataset):
    path, payload = dataset

    payload["runs"][1]["run_id"] = (
        payload["runs"][0]["run_id"]
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Duplicate scenario run ID",
    ):
        load_manifest(path)


def test_invalid_identifier(dataset):
    path, payload = dataset

    payload["dataset_id"] = "../invalid"

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid identifier",
    ):
        load_manifest(path)


def test_invalid_ground_truth_label(dataset):
    path, payload = dataset

    payload["runs"][0]["label"] = "unknown"

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid split, label",
    ):
        load_manifest(path)


def test_missing_ground_truth_source(dataset):
    path, payload = dataset

    del payload["runs"][0]["ground_truth_source"]

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="ground_truth_source",
    ):
        load_manifest(path)


def test_inconsistent_scenario_labels(dataset):
    path, payload = dataset

    payload["runs"][1]["label"] = "suspicious"

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Inconsistent ground truth",
    ):
        load_manifest(path)


def test_invalid_process_guid(dataset):
    path, payload = dataset

    payload["runs"][0]["process_guid"] = "invalid"

    write_manifest(path, payload)

    with pytest.raises(DatasetValidationError):
        load_manifest(path)


def test_zero_process_guid(dataset):
    path, payload = dataset

    payload["runs"][0]["process_guid"] = (
        "00000000-0000-0000-0000-000000000000"
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="cannot be zero",
    ):
        load_manifest(path)


@pytest.mark.parametrize(
    "value",
    [
        "invalid-time",
        "2026-01-01T12:00:00",
        "2026-01-01T12:00:00+03:30",
    ],
)
def test_invalid_timestamp(value):
    with pytest.raises(DatasetValidationError):
        parse_utc_timestamp(value)


def test_reversed_run_interval(dataset):
    path, payload = dataset

    payload["runs"][0]["ended_at"] = (
        "2025-01-01T00:00:00+00:00"
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="end time precedes start time",
    ):
        load_manifest(path)


def test_empty_telemetry_collection(dataset):
    path, payload = dataset

    payload["runs"][0]["telemetry_files"] = []

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid telemetry file collection",
    ):
        load_manifest(path)


def test_invalid_telemetry_entry_type(dataset):
    """Reject telemetry entries that are not JSON objects."""
    path, payload = dataset

    payload["runs"][0]["telemetry_files"][0] = (
        "invalid-telemetry"
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid telemetry file entry",
    ):
        load_manifest(path)


def test_non_xml_telemetry_rejected(dataset):
    """Require the XML extension for telemetry files."""
    path, payload = dataset

    payload["runs"][0]["telemetry_files"][0]["path"] = (
        "pilot/RUN-001/event.txt"
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Telemetry files must use the XML extension",
    ):
        load_manifest(path)


def test_invalid_sha256(dataset):
    path, payload = dataset

    payload["runs"][0]["telemetry_files"][0]["sha256"] = (
        "invalid-hash"
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid SHA-256",
    ):
        load_manifest(path)


def test_cross_split_duplicate_digest(dataset):
    path, payload = dataset

    original = (
        payload["runs"][0]["telemetry_files"][0]
    )

    duplicate = (
        payload["runs"][1]["telemetry_files"][0]
    )

    duplicate["sha256"] = original["sha256"]

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Duplicate telemetry SHA-256",
    ):
        load_manifest(path)


def test_duplicate_telemetry_path(dataset):
    path, payload = dataset

    files = payload["runs"][0]["telemetry_files"]
    files.append(dict(files[0]))

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Telemetry path reused",
    ):
        load_manifest(path)


def test_incorrect_partition_path(dataset):
    path, payload = dataset

    payload["runs"][0]["telemetry_files"][0]["path"] = (
        "held_out/RUN-001/event.xml"
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="does not match run partition",
    ):
        load_manifest(path)


@pytest.mark.parametrize(
    "relative_path",
    [
        "../outside.xml",
        "/absolute.xml",
        "C:/outside.xml",
        "C:\\outside.xml",
        "",
    ],
)
def test_unsafe_dataset_paths(tmp_path, relative_path):
    with pytest.raises(DatasetValidationError):
        resolve_dataset_path(
            tmp_path,
            relative_path,
        )


def test_valid_relative_path(tmp_path):
    path = tmp_path / "event.xml"
    path.write_text("test", encoding="utf-8")

    assert resolve_dataset_path(
        tmp_path,
        "event.xml",
    ) == path.resolve()


def test_resolved_path_escaping_root(
    tmp_path,
    monkeypatch,
):
    """Reject paths resolving outside the dataset root."""
    root = tmp_path / "dataset"
    root.mkdir()

    outside = tmp_path / "outside.xml"

    outside.write_text(
        "Synthetic test content",
        encoding="utf-8",
    )

    root = root.resolve()
    outside = outside.resolve()

    requested = root / "linked.xml"

    original_resolve = Path.resolve

    def mocked_resolve(self, *args, **kwargs):
        if self == requested:
            return outside

        return original_resolve(
            self,
            *args,
            **kwargs,
        )

    monkeypatch.setattr(
        Path,
        "resolve",
        mocked_resolve,
    )

    with pytest.raises(
        DatasetValidationError,
        match="Dataset path escapes the dataset root",
    ):
        resolve_dataset_path(
            root,
            "linked.xml",
        )


def test_directory_path_rejected(tmp_path):
    directory = tmp_path / "folder"
    directory.mkdir()

    with pytest.raises(
        DatasetValidationError,
        match="reference a file",
    ):
        resolve_dataset_path(
            tmp_path,
            "folder",
        )


def test_missing_telemetry_file(dataset):
    path, payload = dataset

    entry = (
        payload["runs"][0]["telemetry_files"][0]
    )

    (path.parent / entry["path"]).unlink()

    with pytest.raises(
        DatasetValidationError,
        match="cannot be resolved",
    ):
        load_dataset(path, DatasetSplit.PILOT)


def test_tampered_telemetry_rejected(dataset):
    path, payload = dataset

    entry = (
        payload["runs"][0]["telemetry_files"][0]
    )

    telemetry = path.parent / entry["path"]

    telemetry.write_bytes(
        telemetry.read_bytes() + b"\n"
    )

    with pytest.raises(
        DatasetValidationError,
        match="SHA-256 mismatch",
    ):
        load_dataset(path, DatasetSplit.PILOT)


def test_invalid_xml_with_matching_hash(dataset):
    path, payload = dataset

    entry = (
        payload["runs"][0]["telemetry_files"][0]
    )

    content = b"<invalid"

    (path.parent / entry["path"]).write_bytes(
        content
    )

    entry["sha256"] = sha256_bytes(content)

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid telemetry event",
    ):
        load_dataset(path, DatasetSplit.PILOT)


def test_missing_target_process(dataset):
    path, payload = dataset

    payload["runs"][0]["process_guid"] = (
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    )

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="Invalid scenario telemetry",
    ):
        load_dataset(path, DatasetSplit.PILOT)


def test_empty_requested_split(dataset):
    path, payload = dataset

    payload["runs"] = payload["runs"][:1]

    write_manifest(path, payload)

    with pytest.raises(
        DatasetValidationError,
        match="contains no runs",
    ):
        load_dataset(
            path,
            DatasetSplit.HELD_OUT,
        )