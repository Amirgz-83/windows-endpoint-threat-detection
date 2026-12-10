"""Record and verify frozen research experiment configurations."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from wetd.exceptions import WETDError


class ExperimentIntegrityError(WETDError):
    """Indicate an experiment integrity or provenance failure."""


REQUIRED_HASH_KEYS = (
    "baseline_rules_sha256",
    "correlation_config_sha256",
    "dataset_manifest_sha256",
    "dependency_lock_sha256",
    "sysmon_config_sha256",
)


def sha256_file(path: Path) -> str:
    """Calculate the SHA-256 digest of a file."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        while chunk := file.read(65536):
            digest.update(chunk)

    return digest.hexdigest()


def configuration_fingerprint(
    rules_path: Path,
    config_path: Path,
    manifest_path: Path,
    lock_path: Path,
    sysmon_path: Path,
) -> dict[str, str]:
    """Record hashes of all research configuration inputs."""
    return {
        "baseline_rules_sha256": sha256_file(rules_path),
        "correlation_config_sha256": sha256_file(config_path),
        "dataset_manifest_sha256": sha256_file(manifest_path),
        "dependency_lock_sha256": sha256_file(lock_path),
        "sysmon_config_sha256": sha256_file(sysmon_path),
    }


def validate_fingerprint(fingerprint: dict) -> None:
    """Validate the structure of a configuration fingerprint."""
    if not isinstance(fingerprint, dict):
        raise ExperimentIntegrityError(
            "Invalid configuration fingerprint"
        )

    if set(fingerprint) != set(REQUIRED_HASH_KEYS):
        raise ExperimentIntegrityError(
            "Incomplete configuration fingerprint"
        )

    for value in fingerprint.values():
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(
                character not in "0123456789abcdef"
                for character in value
            )
        ):
            raise ExperimentIntegrityError(
                "Invalid SHA-256 fingerprint value"
            )


def write_json_exclusive(
    path: Path,
    payload: dict,
) -> None:
    """Write JSON evidence without replacing existing files."""
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open("x", encoding="utf-8") as file:
        json.dump(
            payload,
            file,
            indent=4,
            allow_nan=False,
        )

        file.write("\n")


def read_json_object(path: Path) -> dict:
    """Read a JSON object used as research evidence."""
    try:
        with path.open("r", encoding="utf-8-sig") as file:
            payload = json.load(file)

    except (OSError, ValueError) as error:
        raise ExperimentIntegrityError(
            f"Unable to read research evidence: {path.name}"
        ) from error

    if not isinstance(payload, dict):
        raise ExperimentIntegrityError(
            "Research evidence must be a JSON object"
        )

    return payload


def create_freeze(
    fingerprint: dict[str, str],
    git_commit: str,
    git_dirty: bool,
    pilot_report_path: Path,
    output_path: Path,
    purpose: str,
) -> dict:
    """Create a freeze record from a matching pilot report."""
    validate_fingerprint(fingerprint)

    if git_dirty:
        raise ExperimentIntegrityError(
            "Configuration freeze requires a clean Git working tree"
        )

    if purpose not in ("verification", "research"):
        raise ExperimentIntegrityError(
            "Invalid experiment purpose"
        )

    pilot_hash = sha256_file(pilot_report_path)
    pilot = read_json_object(pilot_report_path)

    if sha256_file(pilot_report_path) != pilot_hash:
        raise ExperimentIntegrityError(
            "Pilot report changed while being read"
        )

    if pilot.get("status") != "completed":
        raise ExperimentIntegrityError(
            "Pilot evaluation is incomplete"
        )

    if pilot.get("split") != "pilot":
        raise ExperimentIntegrityError(
            "Configuration freeze requires a pilot report"
        )

    if pilot.get("purpose") != purpose:
        raise ExperimentIntegrityError(
            "Pilot report purpose does not match"
        )

    if pilot.get("fingerprint") != fingerprint:
        raise ExperimentIntegrityError(
            "Pilot report configuration does not match"
        )

    if (
        pilot.get("git_commit") != git_commit
        or pilot.get("git_dirty") is not False
    ):
        raise ExperimentIntegrityError(
            "Pilot report Git revision does not match"
        )

    if purpose == "research":
        dataset = pilot.get("dataset", {})

        if (
            dataset.get("total_runs") != 30
            or dataset.get("benign_runs") != 15
            or dataset.get("suspicious_runs") != 15
        ):
            raise ExperimentIntegrityError(
                "Research freeze requires 30 balanced pilot runs"
            )

    record = {
        "schema_version": 1,
        "record_type": "configuration_freeze",
        "purpose": purpose,
        "frozen_at": datetime.now(UTC).isoformat(),
        "git_commit": git_commit,
        "git_dirty": False,
        "pilot_report_sha256": pilot_hash,
        "fingerprint": dict(fingerprint),
    }

    write_json_exclusive(
        output_path,
        record,
    )

    return record


def verify_freeze(
    freeze_path: Path,
    fingerprint: dict[str, str],
    git_commit: str,
    git_dirty: bool,
    pilot_report_path: Path,
    purpose: str,
) -> dict:
    """Verify that held-out evaluation uses frozen inputs."""
    validate_fingerprint(fingerprint)

    if git_dirty:
        raise ExperimentIntegrityError(
            "Held-out evaluation requires a clean Git working tree"
        )

    record = read_json_object(freeze_path)

    if (
        type(record.get("schema_version")) is not int
        or record.get("schema_version") != 1
        or record.get("record_type") != "configuration_freeze"
    ):
        raise ExperimentIntegrityError(
            "Invalid configuration freeze record"
        )

    if record.get("purpose") != purpose:
        raise ExperimentIntegrityError(
            "Configuration freeze purpose does not match"
        )

    if record.get("git_commit") != git_commit:
        raise ExperimentIntegrityError(
            "Git revision differs from frozen revision"
        )

    if record.get("git_dirty") is not False:
        raise ExperimentIntegrityError(
            "Frozen Git working tree was not clean"
        )

    if record.get("fingerprint") != fingerprint:
        raise ExperimentIntegrityError(
            "Frozen configuration fingerprint mismatch"
        )

    if (
        record.get("pilot_report_sha256")
        != sha256_file(pilot_report_path)
    ):
        raise ExperimentIntegrityError(
            "Frozen pilot report SHA-256 mismatch"
        )

    return record