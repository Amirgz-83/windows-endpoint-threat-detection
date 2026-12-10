"""Test reproducible offline telemetry replay."""

from pathlib import Path

import pytest

from wetd.exceptions import CollectionError
from wetd.models import EventType
from wetd.replay import replay_directory

FIXTURES = Path(__file__).parent / "fixtures"


def test_replay_all_fixtures():
    result = replay_directory(FIXTURES)

    assert result.total == 3
    assert result.accepted == 3
    assert result.rejected == 0
    assert result.unsupported == 0


def test_replay_chronological_order():
    result = replay_directory(FIXTURES)

    assert [event.event_id for event in result.events] == [
        EventType.PROCESS_CREATE,
        EventType.NETWORK_CONNECT,
        EventType.FILE_CREATE,
    ]


def test_replay_is_deterministic():
    first = replay_directory(FIXTURES)
    second = replay_directory(FIXTURES)

    assert first.events == second.events


def test_missing_replay_directory(tmp_path):
    with pytest.raises(CollectionError):
        replay_directory(tmp_path / "missing")


def test_empty_replay_directory(tmp_path):
    result = replay_directory(tmp_path)

    assert result.total == 0


def test_malformed_replay_file(tmp_path):
    (tmp_path / "invalid.xml").write_text(
        "<invalid>",
        encoding="utf-8",
    )

    result = replay_directory(tmp_path)

    assert result.rejected == 1
    assert result.accepted == 0


def test_non_xml_files_are_ignored(tmp_path):
    (tmp_path / "notes.txt").write_text(
        "Not an event",
        encoding="utf-8",
    )

    result = replay_directory(tmp_path)

    assert result.total == 0


def test_invalid_encoding_is_rejected(tmp_path):
    (tmp_path / "invalid.xml").write_bytes(
        b"\xff\xff\xff"
    )

    result = replay_directory(tmp_path)

    assert result.rejected == 1


def test_mixed_valid_and_invalid_events(tmp_path):
    valid_xml = (FIXTURES / "process_create.xml").read_text(
        encoding="utf-8"
    )

    (tmp_path / "valid.xml").write_text(
        valid_xml,
        encoding="utf-8",
    )

    (tmp_path / "invalid.xml").write_text(
        "",
        encoding="utf-8",
    )

    result = replay_directory(tmp_path)

    assert result.accepted == 1
    assert result.rejected == 1
    assert result.total == 2