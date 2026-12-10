"""Validate labeled endpoint datasets before detector evaluation."""

import argparse
import json
import sys
from pathlib import Path

from wetd.dataset_loader import (
    DatasetSplit,
    DatasetValidationError,
    load_dataset,
)


def main() -> int:
    """Validate one experimental dataset partition."""
    parser = argparse.ArgumentParser(
        description=(
            "Validate a WETD experimental dataset"
        )
    )

    parser.add_argument(
        "manifest",
        type=Path,
        help="Path to the dataset manifest",
    )

    parser.add_argument(
        "--split",
        choices=("pilot", "held_out"),
        required=True,
        help="Experimental partition to validate",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional JSON verification report",
    )

    args = parser.parse_args()

    try:
        dataset = load_dataset(
            args.manifest,
            DatasetSplit(args.split),
        )

        report = {
            "verification_type": "dataset_validation",
            "schema_version": 1,
            "status": "passed",
            "detector_evaluation_performed": False,
            "dataset": dataset.summary(),
            "validation_checks": {
                "manifest_schema": "passed",
                "declared_partition_separation": "passed",
                "run_identifiers": "passed",
                "ground_truth_fields": "passed",
                "telemetry_file_integrity": "passed",
                "event_parsing": "passed",
                "scenario_identity_and_timing": "passed",
            },
        }

        output = json.dumps(
            report,
            indent=4,
        )

        if args.output is not None:
            args.output.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            with args.output.open(
                "x",
                encoding="utf-8",
            ) as file:
                file.write(output)

        print(output)

        return 0

    except (DatasetValidationError, OSError) as error:
        print(
            f"Dataset validation failed: {error}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())