"""Create and enforce a verified DEDALE research configuration freeze."""

from datetime import UTC, datetime
from pathlib import Path

from wetd.dedale_approval_evidence import (
    verify_bound_approval_evidence,
    verify_final_revision_report,
)
from wetd.dedale_experiment_freeze import (
    EXPECTED_PYTHON_VERSION,
    PREPARED_DIRECTORY,
    PREREQUISITE_FILES,
    PRIVATE_DIRECTORY,
    PROTOCOL_ID,
    DedaleFreezeError,
    read_verified_document,
    require_checks,
    verified_file,
    verify_research_prerequisites,
)
from wetd.experiment_freeze import (
    read_json_object,
    sha256_file,
    write_json_exclusive,
)
from wetd.experiment_runner import (
    environment_metadata,
    get_git_state,
)

FREEZE_ID = "WETD-FREEZE-002"

EXPECTED_DEPENDENCIES = {
    "pywin32": "312",
    "PyYAML": "6.0.4",
    "psutil": "7.2.2",
}

EXPECTED_DATASET_FILES = {
    "pilot": {
        "filename": "pilot.jsonl",
        "size_bytes": 8641175,
        "sha256": (
            "d62acdb6cebca45261bbbc89e87bbb4534"
            "f176a25116719b1e04b8e1bf21ee30"
        ),
    },
    "attack_period": {
        "filename": "attack_period.jsonl",
        "size_bytes": 112822486,
        "sha256": (
            "7c9232c9eae17b038e207704f46aee599"
            "2b045c855a00e1c9081796afae155ab"
        ),
    },
    "negative_control": {
        "filename": "negative_control.jsonl",
        "size_bytes": 111783849,
        "sha256": (
            "9c33246b8300814e80208c57a1371ef0"
            "a6f6f20ca5d11d453f675a87cbcffa79"
        ),
    },
}

PREFLIGHT_REPORT = (
    f"{PRIVATE_DIRECTORY}/"
    "dedale_freeze_prerequisite_validation.json"
)

PREFLIGHT_SHA256 = (
    "fc7eb31f1c1429a0200f7f0ae77fac112"
    "3404d56b26ca17252ee5cb3a3e0312b"
)

PREREQUISITE_MODULE_SHA256 = (
    "6dea42f92a53bafab2008756b1517207"
    "f5c2e5177804275654c8e699024a4f09"
)

APPROVAL_PATH = (
    "experiments/dedale_research_approval.json"
)

FREEZE_PATH = (
    "results/private/dedale_configuration_freeze.json"
)


def validate_sha256(value: str) -> None:
    """Reject malformed SHA-256 fingerprints."""
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise DedaleFreezeError(
            "Invalid SHA-256 fingerprint"
        )


def validate_environment(environment: dict) -> None:
    """Require the predefined research runtime versions."""
    if not isinstance(environment, dict):
        raise DedaleFreezeError(
            "Invalid execution environment"
        )

    require_checks({
        "expected_python_version": (
            environment.get("python_version")
            == EXPECTED_PYTHON_VERSION
        ),
        "expected_architecture": (
            environment.get("architecture") == "AMD64"
        ),
        "expected_wetd_version": (
            environment.get("wetd_version") == "0.1.0"
        ),
        "expected_dependencies": (
            environment.get("dependencies")
            == EXPECTED_DEPENDENCIES
        ),
    })


def verify_prepared_files(
    root: Path,
    manifest: dict,
) -> dict:
    """Verify actual prepared dataset bytes without parsing events."""
    cohorts = manifest.get("cohorts")

    if (
        not isinstance(cohorts, dict)
        or set(cohorts) != set(EXPECTED_DATASET_FILES)
    ):
        raise DedaleFreezeError(
            "Unexpected prepared dataset inventory"
        )

    verified = {}

    for name, expected in EXPECTED_DATASET_FILES.items():
        cohort = cohorts[name]

        metadata = {
            "filename": cohort["filename"],
            "size_bytes": cohort["size_bytes"],
            "sha256": cohort["sha256"],
        }

        if metadata != expected:
            raise DedaleFreezeError(
                f"Prepared dataset metadata mismatch: {name}"
            )

        validate_sha256(
            expected["sha256"]
        )

        path = verified_file(
            root,
            f"{PREPARED_DIRECTORY}/{expected['filename']}",
            expected["sha256"],
        )

        if path.stat().st_size != expected["size_bytes"]:
            raise DedaleFreezeError(
                f"Prepared dataset size mismatch: {name}"
            )

        verified[name] = dict(expected)

    return verified


def verify_historical_preflight(root: Path) -> dict:
    """Verify the preserved prerequisite verification evidence."""
    path = verified_file(
        root,
        PREFLIGHT_REPORT,
        PREFLIGHT_SHA256,
    )

    document = read_json_object(path)

    verified_file(
        root,
        "src/wetd/dedale_experiment_freeze.py",
        PREREQUISITE_MODULE_SHA256,
    )

    checks = document.get(
        "validation_checks"
    )

    if not isinstance(checks, dict):
        raise DedaleFreezeError(
            "Invalid historical validation checks"
        )

    require_checks(checks)

    require_checks({
        "correct_preflight_identity": (
            document.get("record_type")
            == "dedale_prerequisite_verification"
        ),
        "preflight_passed": (
            document.get("all_checks_passed") is True
        ),
        "expected_preflight_checks": (
            document.get("total_checks") == 50
            and len(checks) == 50
        ),
        "expected_prerequisite_count": (
            document.get("verified_prerequisite_files") == 16
        ),
        "preflight_module_preserved": (
            document.get("verification_module_sha256")
            == PREREQUISITE_MODULE_SHA256
        ),
        "preflight_fingerprints_preserved": (
            document.get("fingerprints")
            == {
                name: expected
                for name, (_, expected)
                in PREREQUISITE_FILES.items()
            }
        ),
        "preflight_did_not_execute_detection": (
            document.get("held_out_detection_executed")
            is False
        ),
        "preflight_not_final_approval": (
            document.get("approved_for_final_evaluation")
            is False
        ),
        "preflight_report_preserved": (
            sha256_file(path) == PREFLIGHT_SHA256
        ),
    })

    return document


def verify_research_approval(root: Path) -> dict:
    """Require explicit research approval before creating a freeze."""
    path = root / APPROVAL_PATH

    if not path.is_file():
        raise DedaleFreezeError(
            "Research approval document is missing"
        )

    digest = sha256_file(path)

    document = read_json_object(path)

    require_checks({
        "approval_schema": (
            type(document.get("schema_version")) is int
            and document["schema_version"] == 1
        ),
        "approval_identity": (
            document.get("record_type")
            == "dedale_research_approval"
        ),
        "approval_protocol": (
            document.get("protocol_id") == PROTOCOL_ID
        ),
        "approval_protocol_fingerprint": (
            document.get("protocol_sha256")
            == PREREQUISITE_FILES["final_protocol"][1]
        ),
        "approval_matrix_fingerprint": (
            document.get("matrix_sha256")
            == PREREQUISITE_FILES["experiment_matrix"][1]
        ),
        "approval_literature_complete": (
            document.get("literature_review_complete")
            is True
        ),
        "approval_runner_verified": (
            document.get("runner_verification_complete")
            is True
        ),
        "approval_held_out_not_previously_executed": (
            document.get("held_out_detection_executed")
            is False
        ),
        "explicit_final_evaluation_approval": (
            document.get("approved_for_final_evaluation")
            is True
        ),
        "approval_preserved": (
            sha256_file(path) == digest
        ),
    })

    return {
        "sha256": digest,
        "record": document,
    }


def collect_freeze_inputs(
    root: Path,
) -> dict:
    """Collect and verify all inputs required for research execution."""
    root = root.resolve()

    git_before = get_git_state(root)

    if git_before.dirty:
        raise DedaleFreezeError(
            "Research freeze requires a clean working tree"
        )

    environment = environment_metadata()

    validate_environment(environment)

    prerequisite_report = (
        verify_research_prerequisites(root)
    )

    verify_historical_preflight(root)

    approval = verify_research_approval(root)

    approval_evidence = verify_bound_approval_evidence(
        root,
        approval["record"],
    )

    final_revision = verify_final_revision_report(
        root=root,
        approval_sha256=approval["sha256"],
        git_commit=git_before.commit,
        environment=environment,
    )

    manifest = read_verified_document(
        root,
        "prepared_manifest",
    )

    prepared_files = verify_prepared_files(
        root,
        manifest,
    )

    if get_git_state(root) != git_before:
        raise DedaleFreezeError(
            "Git state changed during freeze verification"
        )

    if environment_metadata() != environment:
        raise DedaleFreezeError(
            "Execution environment changed"
        )

    return {
        "git_commit": git_before.commit,
        "git_dirty": False,
        "environment": environment,
        "prerequisite_fingerprints": (
            prerequisite_report["fingerprints"]
        ),
        "historical_preflight_sha256": PREFLIGHT_SHA256,
        "prepared_files": prepared_files,
        "research_approval_sha256": approval["sha256"],
        "approval_evidence": approval_evidence,
        "final_revision_verification": final_revision,
    }
def validate_freeze_inputs(inputs: dict) -> None:
    """Reject missing or malformed freeze input collections."""
    if not isinstance(inputs, dict):
        raise DedaleFreezeError(
            "Freeze inputs must be a dictionary"
        )

    expected_keys = {
        "git_commit",
        "git_dirty",
        "environment",
        "prerequisite_fingerprints",
        "historical_preflight_sha256",
        "prepared_files",
        "research_approval_sha256",
        "approval_evidence",
        "final_revision_verification",
    }

    if set(inputs) != expected_keys:
        raise DedaleFreezeError(
            "Invalid freeze input inventory"
        )

    commit = inputs["git_commit"]

    require_checks({
        "valid_git_commit": (
            isinstance(commit, str)
            and len(commit) == 40
            and all(
                character in "0123456789abcdef"
                for character in commit
            )
        ),
        "clean_frozen_git_state": (
            inputs["git_dirty"] is False
        ),
        "valid_environment_object": (
            isinstance(inputs["environment"], dict)
            and bool(inputs["environment"])
        ),
        "valid_prerequisite_object": (
            isinstance(
                inputs["prerequisite_fingerprints"],
                dict,
            )
            and bool(inputs["prerequisite_fingerprints"])
        ),
        "valid_prepared_files_object": (
            isinstance(inputs["prepared_files"], dict)
            and bool(inputs["prepared_files"])
        ),
        "valid_approval_evidence_object": (
            isinstance(inputs["approval_evidence"], dict)
            and bool(inputs["approval_evidence"])
        ),
        "valid_final_revision_object": (
            isinstance(
                inputs["final_revision_verification"],
                dict,
            )
            and bool(inputs["final_revision_verification"])
        ),
    })

    validate_sha256(
        inputs["historical_preflight_sha256"]
    )

    validate_sha256(
        inputs["research_approval_sha256"]
    )

    revision = inputs["final_revision_verification"]

    validate_sha256(
        revision.get("sha256")
    )

    require_checks({
        "final_revision_commit_matches": (
            revision.get("git_commit") == commit
        ),
    })

def create_research_freeze(
    root: Path,
) -> dict:
    """Create an exclusive freeze record after all approvals pass."""
    root = root.resolve()

    output = root / FREEZE_PATH

    if output.exists():
        raise DedaleFreezeError(
            "Configuration freeze already exists"
        )

    inputs = collect_freeze_inputs(root)

    validate_freeze_inputs(inputs)

    record = {
        "schema_version": 1,
        "project": "WETD",
        "record_type": "dedale_configuration_freeze",
        "freeze_id": FREEZE_ID,
        "protocol_id": PROTOCOL_ID,
        "frozen_at_utc": datetime.now(UTC).isoformat(),
        "inputs": inputs,
        "configuration_frozen": True,
        "approved_for_final_evaluation": True,
        "held_out_detection_executed_during_freeze": False,
        "held_out_events_parsed_during_freeze": False,
    }

    write_json_exclusive(
        output,
        record,
    )

    return record


def verify_research_freeze(
    root: Path,
    expected_freeze_sha256: str,
) -> dict:
    """Reject held-out execution unless frozen inputs remain identical."""
    root = root.resolve()

    validate_sha256(
        expected_freeze_sha256
    )

    path = verified_file(
        root,
        FREEZE_PATH,
        expected_freeze_sha256,
    )

    record = read_json_object(path)

    require_checks({
        "freeze_schema": (
            type(record.get("schema_version")) is int
            and record["schema_version"] == 1
        ),
        "freeze_record_type": (
            record.get("record_type")
            == "dedale_configuration_freeze"
        ),
        "freeze_identity": (
            record.get("freeze_id") == FREEZE_ID
        ),
        "freeze_protocol": (
            record.get("protocol_id") == PROTOCOL_ID
        ),
        "configuration_frozen": (
            record.get("configuration_frozen") is True
        ),
        "final_evaluation_approved": (
            record.get("approved_for_final_evaluation")
            is True
        ),
    })

    frozen_inputs = record.get("inputs")

    validate_freeze_inputs(frozen_inputs)

    current_inputs = collect_freeze_inputs(root)

    validate_freeze_inputs(current_inputs)

    if frozen_inputs != current_inputs:
        raise DedaleFreezeError(
            "Current inputs differ from frozen inputs"
        )

    if sha256_file(path) != expected_freeze_sha256:
        raise DedaleFreezeError(
            "Freeze record changed during verification"
        )

    return record