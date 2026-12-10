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

def test_cli_baseline_detection(monkeypatch, capsys):
    """Verify baseline detection through the CLI."""
    rule_path = (
        FIXTURES.parent.parent
        / "rules"
        / "baseline_rules.yaml"
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "wetd",
            "detect",
            str(FIXTURES),
            "--rules",
            str(rule_path),
        ],
    )

    assert main() == 0

    output = json.loads(capsys.readouterr().out)

    assert output["detection_method"] == "single_event"
    assert output["rules_loaded"] == 3
    assert output["alerts_generated"] == 1
    assert output["alerts"][0]["rule_id"] == "WETD-002"
    assert output["collection"]["accepted"] == 3