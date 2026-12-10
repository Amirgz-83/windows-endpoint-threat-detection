"""Test telemetry collection and ingestion behavior."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest
import pywintypes

from wetd.collector import (
    CollectionResult,
    collect_events,
    ingest_xml,
)
from wetd.exceptions import CollectionError

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def valid_xml():
    return (FIXTURES / "process_create.xml").read_text(
        encoding="utf-8"
    )


def test_empty_collection():
    result = CollectionResult()

    assert result.total == 0
    assert result.accepted == 0


def test_valid_event_ingestion(valid_xml):
    result = CollectionResult()

    ingest_xml(valid_xml, result)

    assert result.accepted == 1
    assert result.rejected == 0


def test_invalid_event_ingestion():
    result = CollectionResult()

    ingest_xml("<invalid>", result)

    assert result.accepted == 0
    assert result.rejected == 1


def test_unsupported_event_ingestion(valid_xml):
    result = CollectionResult()

    xml = valid_xml.replace(
        "<EventID>1</EventID>",
        "<EventID>99</EventID>",
    )

    ingest_xml(xml, result)

    assert result.unsupported == 1
    assert result.rejected == 0


def test_collection_summary(valid_xml):
    result = CollectionResult()

    ingest_xml(valid_xml, result)
    ingest_xml("", result)

    assert result.summary() == {
        "total": 2,
        "accepted": 1,
        "rejected": 1,
        "unsupported": 0,
    }


@pytest.mark.parametrize("limit", [0, -1, 100001])
def test_invalid_collection_limit(limit):
    with pytest.raises(ValueError):
        collect_events(limit)


def test_mocked_windows_collection(monkeypatch, valid_xml):
    query_handle = MagicMock()
    event_handle = MagicMock()

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtQuery",
        MagicMock(return_value=query_handle),
    )

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtNext",
        MagicMock(side_effect=[(event_handle,), ()]),
    )

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtRender",
        MagicMock(return_value=valid_xml),
    )

    result = collect_events(max_events=10)

    assert result.accepted == 1
    assert result.total == 1

    event_handle.Close.assert_called_once()
    query_handle.Close.assert_called_once()


def test_collection_respects_limit(monkeypatch, valid_xml):
    query_handle = MagicMock()
    event_handle = MagicMock()

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtQuery",
        MagicMock(return_value=query_handle),
    )

    next_event = MagicMock(
        return_value=(event_handle,)
    )

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtNext",
        next_event,
    )

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtRender",
        MagicMock(return_value=valid_xml),
    )

    result = collect_events(max_events=1)

    assert result.total == 1
    next_event.assert_called_once()
    event_handle.Close.assert_called_once()
    query_handle.Close.assert_called_once()

def test_collection_query_failure(monkeypatch):
    """Handle Windows API errors during query creation."""
    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtQuery",
        MagicMock(
            side_effect=pywintypes.error(
                5, "EvtQuery", "Access denied"
            )
        ),
    )

    with pytest.raises(
        CollectionError,
        match="Unable to read Sysmon event log",
    ):
        collect_events()


def test_collection_read_failure(monkeypatch):
    """Release the query handle after a read failure."""
    query_handle = MagicMock()

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtQuery",
        MagicMock(return_value=query_handle),
    )

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtNext",
        MagicMock(
            side_effect=pywintypes.error(
                5, "EvtNext", "Access denied"
            )
        ),
    )

    with pytest.raises(CollectionError):
        collect_events()

    query_handle.Close.assert_called_once()


def test_collection_render_failure(monkeypatch):
    """Release event and query handles after rendering failure."""
    query_handle = MagicMock()
    event_handle = MagicMock()

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtQuery",
        MagicMock(return_value=query_handle),
    )

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtNext",
        MagicMock(return_value=(event_handle,)),
    )

    monkeypatch.setattr(
        "wetd.collector.win32evtlog.EvtRender",
        MagicMock(
            side_effect=pywintypes.error(
                5, "EvtRender", "Access denied"
            )
        ),
    )

    with pytest.raises(CollectionError):
        collect_events()

    event_handle.Close.assert_called_once()
    query_handle.Close.assert_called_once()