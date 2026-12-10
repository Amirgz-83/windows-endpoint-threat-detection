"""Load and validate labeled endpoint research datasets."""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path, PurePosixPath, PureWindowsPath
from uuid import UUID

from wetd.evaluation_models import ScenarioLabel, ScenarioRun
from wetd.exceptions import EventParseError, WETDError
from wetd.models import SysmonEvent
from wetd.parser import MAX_XML_LENGTH, parse_event

MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_EVENT_BYTES = MAX_XML_LENGTH * 4 + 4
MAX_RUNS = 1000
MAX_FILES_PER_RUN = 10000

SHA256_PATTERN = re.compile(r"[a-fA-F0-9]{64}")
IDENTIFIER_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")


class DatasetValidationError(WETDError):
    """Indicate an invalid or inconsistent research dataset."""


class DatasetSplit(StrEnum):
    """Represent the experimental partition of a scenario run."""

    PILOT = "pilot"
    HELD_OUT = "held_out"


@dataclass(frozen=True, slots=True)
class TelemetryFile:
    """Represent one verified XML telemetry file."""

    relative_path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class RunManifest:
    """Store metadata for one experimental run."""

    run_id: str
    scenario_id: str
    split: DatasetSplit
    label: ScenarioLabel
    computer: str
    process_guid: UUID
    started_at: datetime
    ended_at: datetime
    ground_truth_source: str
    telemetry_files: tuple[TelemetryFile, ...]


@dataclass(frozen=True, slots=True)
class DatasetManifest:
    """Represent a validated dataset manifest."""

    dataset_id: str
    schema_version: int
    manifest_sha256: str
    runs: tuple[RunManifest, ...]

    def select(self, split: DatasetSplit) -> tuple[RunManifest, ...]:
        """Select metadata belonging to one experimental split."""
        if not isinstance(split, DatasetSplit):
            raise DatasetValidationError("Invalid dataset split")

        return tuple(
            run for run in self.runs
            if run.split == split
        )


@dataclass(frozen=True, slots=True)
class LoadedDataset:
    """Represent validated scenario runs from one dataset split."""

    dataset_id: str
    split: DatasetSplit
    manifest_sha256: str
    runs: tuple[ScenarioRun, ...]

    @property
    def total_runs(self) -> int:
        """Return the number of loaded runs."""
        return len(self.runs)

    @property
    def total_events(self) -> int:
        """Return the number of normalized events."""
        return sum(len(run.events) for run in self.runs)

    @property
    def benign_runs(self) -> int:
        """Return the number of benign scenario runs."""
        return sum(
            run.label == ScenarioLabel.BENIGN
            for run in self.runs
        )

    @property
    def suspicious_runs(self) -> int:
        """Return the number of suspicious scenario runs."""
        return sum(
            run.label == ScenarioLabel.SUSPICIOUS
            for run in self.runs
        )

    def summary(self) -> dict:
        """Return a JSON-compatible dataset summary."""
        return {
            "dataset_id": self.dataset_id,
            "split": self.split.value,
            "manifest_sha256": self.manifest_sha256,
            "total_runs": self.total_runs,
            "benign_runs": self.benign_runs,
            "suspicious_runs": self.suspicious_runs,
            "total_events": self.total_events,
        }


def sha256_bytes(content: bytes) -> str:
    """Calculate the SHA-256 digest of a byte sequence."""
    return hashlib.sha256(content).hexdigest()


def read_bounded_file(path: Path, limit: int) -> bytes:
    """Read a file without exceeding the configured size limit."""
    try:
        with path.open("rb") as file:
            content = file.read(limit + 1)
    except OSError as error:
        raise DatasetValidationError(
            f"Unable to read dataset file: {path.name}"
        ) from error

    if len(content) > limit:
        raise DatasetValidationError(
            f"Dataset file exceeds size limit: {path.name}"
        )

    return content


def resolve_dataset_path(root: Path, relative_path: str) -> Path:
    """Resolve a restricted relative path inside the dataset root."""
    if (
        not isinstance(relative_path, str)
        or not relative_path.strip()
        or "\\" in relative_path
        or "\x00" in relative_path
        or ":" in relative_path
    ):
        raise DatasetValidationError("Invalid dataset path")

    posix_path = PurePosixPath(relative_path)
    windows_path = PureWindowsPath(relative_path)

    if (
        posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or ".." in posix_path.parts
    ):
        raise DatasetValidationError("Unsafe dataset path")

    try:
        root = root.resolve(strict=True)
        resolved = (root / relative_path).resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise DatasetValidationError(
            "Dataset path does not exist or cannot be resolved"
        ) from error

    if not resolved.is_relative_to(root):
        raise DatasetValidationError(
            "Dataset path escapes the dataset root"
        )

    if not resolved.is_file():
        raise DatasetValidationError(
            "Dataset path must reference a file"
        )

    return resolved


def required_string(mapping: dict, field: str) -> str:
    """Read a required non-empty string."""
    value = mapping.get(field)

    if not isinstance(value, str) or not value.strip():
        raise DatasetValidationError(
            f"Invalid or missing manifest field: {field}"
        )

    return value.strip()


def parse_identifier(mapping: dict, field: str) -> str:
    """Validate a stable research identifier."""
    value = required_string(mapping, field)

    if IDENTIFIER_PATTERN.fullmatch(value) is None:
        raise DatasetValidationError(
            f"Invalid identifier: {field}"
        )

    return value


def parse_utc_timestamp(value: str) -> datetime:
    """Parse an explicitly UTC-aware ISO timestamp."""
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError as error:
        raise DatasetValidationError(
            "Invalid manifest timestamp"
        ) from error

    if timestamp.utcoffset() != timedelta(0):
        raise DatasetValidationError(
            "Manifest timestamps must be UTC-aware"
        )

    return timestamp


def reject_duplicate_json_keys(pairs: list[tuple]) -> dict:
    """Reject ambiguous JSON objects containing duplicate keys."""
    result = {}

    for key, value in pairs:
        if key in result:
            raise DatasetValidationError(
                f"Duplicate JSON key: {key}"
            )

        result[key] = value

    return result


def parse_telemetry_file(item: dict) -> TelemetryFile:
    """Parse and validate telemetry file metadata."""
    if not isinstance(item, dict):
        raise DatasetValidationError(
            "Invalid telemetry file entry"
        )

    path = required_string(item, "path")
    digest = required_string(item, "sha256")

    if PurePosixPath(path).suffix.lower() != ".xml":
        raise DatasetValidationError(
            "Telemetry files must use the XML extension"
        )

    if SHA256_PATTERN.fullmatch(digest) is None:
        raise DatasetValidationError(
            "Invalid SHA-256 digest"
        )

    return TelemetryFile(
        relative_path=path,
        sha256=digest.lower(),
    )


def parse_run_manifest(item: dict) -> RunManifest:
    """Parse one experimental run from the manifest."""
    if not isinstance(item, dict):
        raise DatasetValidationError(
            "Invalid scenario run entry"
        )

    run_id = parse_identifier(item, "run_id")
    scenario_id = parse_identifier(item, "scenario_id")

    try:
        split = DatasetSplit(
            required_string(item, "split")
        )

        label = ScenarioLabel(
            required_string(item, "label")
        )

        process_guid = UUID(
            required_string(item, "process_guid")
        )

    except ValueError as error:
        raise DatasetValidationError(
            "Invalid split, label, or process GUID"
        ) from error

    if process_guid.int == 0:
        raise DatasetValidationError(
            "Target process GUID cannot be zero"
        )

    started_at = parse_utc_timestamp(
        required_string(item, "started_at")
    )

    ended_at = parse_utc_timestamp(
        required_string(item, "ended_at")
    )

    if ended_at < started_at:
        raise DatasetValidationError(
            "Run end time precedes start time"
        )

    files = item.get("telemetry_files")

    if (
        not isinstance(files, list)
        or not 1 <= len(files) <= MAX_FILES_PER_RUN
    ):
        raise DatasetValidationError(
            "Invalid telemetry file collection"
        )

    telemetry_files = tuple(
        parse_telemetry_file(file)
        for file in files
    )

    return RunManifest(
        run_id=run_id,
        scenario_id=scenario_id,
        split=split,
        label=label,
        computer=required_string(item, "computer"),
        process_guid=process_guid,
        started_at=started_at,
        ended_at=ended_at,
        ground_truth_source=required_string(
            item,
            "ground_truth_source",
        ),
        telemetry_files=telemetry_files,
    )


def load_manifest(manifest_path: Path) -> DatasetManifest:
    """Load manifest metadata and validate cross-run separation."""
    manifest_path = Path(manifest_path)

    raw = read_bounded_file(
        manifest_path,
        MAX_MANIFEST_BYTES,
    )

    try:
        payload = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=reject_duplicate_json_keys,
        )
    except (UnicodeError, ValueError) as error:
        raise DatasetValidationError(
            "Invalid dataset manifest JSON"
        ) from error

    if not isinstance(payload, dict):
        raise DatasetValidationError(
            "Manifest root must be an object"
        )

    version = payload.get("schema_version")

    if type(version) is not int or version != 1:
        raise DatasetValidationError(
            "Unsupported manifest schema version"
        )

    dataset_id = parse_identifier(
        payload,
        "dataset_id",
    )

    items = payload.get("runs")

    if (
        not isinstance(items, list)
        or not 1 <= len(items) <= MAX_RUNS
    ):
        raise DatasetValidationError(
            "Invalid manifest run collection"
        )

    runs = tuple(
        parse_run_manifest(item)
        for item in items
    )

    run_ids = set()
    paths = set()
    digests = set()
    scenario_labels = {}

    for run in runs:
        run_key = run.run_id.casefold()

        if run_key in run_ids:
            raise DatasetValidationError(
                "Duplicate scenario run ID"
            )

        run_ids.add(run_key)

        scenario_key = run.scenario_id.casefold()
        previous_label = scenario_labels.get(scenario_key)

        if (
            previous_label is not None
            and previous_label != run.label
        ):
            raise DatasetValidationError(
                "Inconsistent ground truth for scenario family"
            )

        scenario_labels[scenario_key] = run.label

        for telemetry in run.telemetry_files:
            expected_prefix = (
                run.split.value,
                run.run_id,
            )

            relative = PurePosixPath(
                telemetry.relative_path
            )

            if (
                len(relative.parts) != 3
                or relative.parts[:2] != expected_prefix
            ):
                raise DatasetValidationError(
                    "Telemetry path does not match run partition"
                )

            path_key = relative.as_posix().casefold()

            if path_key in paths:
                raise DatasetValidationError(
                    "Telemetry path reused in manifest"
                )

            if telemetry.sha256 in digests:
                raise DatasetValidationError(
                    "Duplicate telemetry SHA-256 digest"
                )

            paths.add(path_key)
            digests.add(telemetry.sha256)

    return DatasetManifest(
        dataset_id=dataset_id,
        schema_version=version,
        manifest_sha256=sha256_bytes(raw),
        runs=runs,
    )


def load_run_events(
    root: Path,
    run: RunManifest,
) -> tuple[SysmonEvent, ...]:
    """Verify and parse every declared telemetry file."""
    events = []

    for telemetry in run.telemetry_files:
        path = resolve_dataset_path(
            root,
            telemetry.relative_path,
        )

        raw = read_bounded_file(
            path,
            MAX_EVENT_BYTES,
        )

        if sha256_bytes(raw) != telemetry.sha256:
            raise DatasetValidationError(
                f"Telemetry SHA-256 mismatch: {path.name}"
            )

        try:
            xml = raw.decode("utf-8-sig")
            event = parse_event(xml)

        except (UnicodeError, EventParseError) as error:
            raise DatasetValidationError(
                f"Invalid telemetry event: {path.name}"
            ) from error

        events.append(event)

    return tuple(events)


def load_dataset(
    manifest_path: Path,
    split: DatasetSplit,
) -> LoadedDataset:
    """Load one partition without opening the other partition's XML."""
    manifest_path = Path(manifest_path)

    manifest = load_manifest(manifest_path)
    selected = manifest.select(split)

    if not selected:
        raise DatasetValidationError(
            "Requested dataset split contains no runs"
        )

    root = manifest_path.parent.resolve()
    runs = []

    for run in selected:
        events = load_run_events(root, run)

        try:
            scenario = ScenarioRun(
                run_id=run.run_id,
                scenario_id=run.scenario_id,
                label=run.label,
                computer=run.computer,
                process_guid=run.process_guid,
                started_at=run.started_at,
                ended_at=run.ended_at,
                events=events,
            )

        except ValueError as error:
            raise DatasetValidationError(
                f"Invalid scenario telemetry: {run.run_id}"
            ) from error

        runs.append(scenario)

    return LoadedDataset(
        dataset_id=manifest.dataset_id,
        split=split,
        manifest_sha256=manifest.manifest_sha256,
        runs=tuple(runs),
    )