"""Test the WETD command-line interface."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from wetd.__main__ import main
from wetd.collector import CollectionResult
from wetd.exceptions import CollectionError

FIXTURES = Path(__file__).parent / "fixtures"


def test_cli_version(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["wetd", "--version"])

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 0
    assert "0.1.0" in capsys.readouterr().out


def test_cli_help(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["wetd", "--help"])

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 0

    output = capsys.readouterr().out

    assert "replay" in output
    assert "collect" in output


def test_cli_replay(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["wetd", "replay", str(FIXTURES)],
    )

    assert main() == 0

    output = json.loads(capsys.readouterr().out)

    assert output == {
        "total": 3,
        "accepted": 3,
        "rejected": 0,
        "unsupported": 0,
    }


def test_cli_missing_directory(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        "sys.argv",
        ["wetd", "replay", str(tmp_path / "missing")],
    )

    assert main() == 1
    assert "Error:" in capsys.readouterr().err


def test_cli_mocked_collection(monkeypatch, capsys):
    mocked_collection = MagicMock(
        return_value=CollectionResult()
    )

    monkeypatch.setattr(
        "wetd.__main__.collect_events",
        mocked_collection,
    )

    monkeypatch.setattr(
        "sys.argv",
        ["wetd", "collect", "--max-events", "10"],
    )

    assert main() == 0

    mocked_collection.assert_called_once_with(10)

    output = json.loads(capsys.readouterr().out)

    assert output["total"] == 0


def test_cli_collection_error(monkeypatch, capsys):
    monkeypatch.setattr(
        "wetd.__main__.collect_events",
        MagicMock(
            side_effect=CollectionError("Test API failure")
        ),
    )

    monkeypatch.setattr(
        "sys.argv",
        ["wetd", "collect"],
    )

    assert main() == 1
    assert "Test API failure" in capsys.readouterr().err


def test_cli_invalid_collection_limit(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["wetd", "collect", "--max-events", "0"],
    )

    assert main() == 1
    assert "Error:" in capsys.readouterr().err

def test_cli_correlation_detection(monkeypatch, capsys):
    """Verify correlation detection through the CLI."""

    root = FIXTURES.parent.parent

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--mode",
            "correlation",
            "--rules",
            str(root / "rules" / "baseline_rules.yaml"),
            "--config",
            str(root / "configs" / "correlation.yaml"),
        ],
    )

    assert main() == 0

    output = json.loads(
        capsys.readouterr().out
    )

    assert output["detection_method"] == "multi_event"
    assert output["collection"]["accepted"] == 3
    assert output["alerts_generated"] == 0


def test_cli_comparison_detection(monkeypatch, capsys):
    """Compare both detection methods on identical events."""

    root = FIXTURES.parent.parent

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--mode",
            "compare",
            "--rules",
            str(root / "rules" / "baseline_rules.yaml"),
            "--config",
            str(root / "configs" / "correlation.yaml"),
        ],
    )

    assert main() == 0

    output = json.loads(
        capsys.readouterr().out
    )

    assert output["detection_method"] == "comparison"
    assert output["baseline_alerts_generated"] == 1
    assert output["correlation_alerts_generated"] == 0
    assert output["alert_volume_reduction_percent"] == 100.0


def test_cli_json_output(monkeypatch, capsys, tmp_path):
    """Save detection results as a JSON evidence file."""

    root = FIXTURES.parent.parent

    output_path = tmp_path / "results" / "detection.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--mode",
            "baseline",
            "--rules",
            str(root / "rules" / "baseline_rules.yaml"),
            "--output",
            str(output_path),
        ],
    )

    assert main() == 0

    assert output_path.is_file()

    saved_output = json.loads(
        output_path.read_text(encoding="utf-8")
    )

    console_output = json.loads(
        capsys.readouterr().out
    )

    assert saved_output == console_output
    assert saved_output["alerts_generated"] == 1


def test_cli_invalid_correlation_config(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Handle missing correlation configuration files."""

    root = FIXTURES.parent.parent

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--mode",
            "correlation",
            "--rules",
            str(root / "rules" / "baseline_rules.yaml"),
            "--config",
            str(tmp_path / "missing.yaml"),
        ],
    )

    assert main() == 1

    assert "Error:" in capsys.readouterr().err


def test_cli_invalid_mode(monkeypatch):
    """Reject unsupported detection modes."""

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--mode",
            "invalid",
        ],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2


def test_cli_empty_comparison(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Handle comparisons without matching indicators."""

    root = FIXTURES.parent.parent

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(tmp_path),
            "--mode",
            "compare",
            "--rules",
            str(root / "rules" / "baseline_rules.yaml"),
            "--config",
            str(root / "configs" / "correlation.yaml"),
        ],
    )

    assert main() == 0

    output = json.loads(
        capsys.readouterr().out
    )

    assert output["baseline_alerts_generated"] == 0
    assert output["correlation_alerts_generated"] == 0
    assert output["alert_volume_reduction_percent"] is None


def test_cli_prevents_output_overwrite(
    monkeypatch,
    capsys,
    tmp_path,
):
    """Protect existing experimental evidence."""

    root = FIXTURES.parent.parent

    output_path = tmp_path / "existing.json"

    output_path.write_text(
        "original evidence",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--rules",
            str(root / "rules" / "baseline_rules.yaml"),
            "--output",
            str(output_path),
        ],
    )

    assert main() == 1

    assert "Error:" in capsys.readouterr().err

    assert output_path.read_text(
        encoding="utf-8"
    ) == "original evidence"

def test_cli_baseline_detection(monkeypatch, capsys):
    """Verify baseline detection through the CLI."""

    root = FIXTURES.parent.parent

    rule_path = root / "rules" / "baseline_rules.yaml"

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--mode",
            "baseline",
            "--rules",
            str(rule_path),
        ],
    )

    assert main() == 0

    output = json.loads(
        capsys.readouterr().out
    )

    assert output["detection_method"] == "single_event"
    assert output["rules_loaded"] == 3
    assert output["alerts_generated"] == 1
    assert output["alerts"][0]["rule_id"] == "WETD-002"
    assert output["collection"]["accepted"] == 3
    assert output["collection"]["rejected"] == 0