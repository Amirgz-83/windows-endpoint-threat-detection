"""Validate the WETD research telemetry configuration."""

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "configs" / "sysmon.xml"

PRIMARY_EVENTS = {
    "ProcessCreate",
    "NetworkConnect",
    "FileCreate",
}


@pytest.fixture
def config_root():
    """Load the research configuration."""
    return ET.parse(CONFIG_PATH).getroot()


def test_config_file_exists():
    """Ensure the research configuration is available."""
    assert CONFIG_PATH.is_file()


def test_root_element(config_root):
    """Validate the XML root element."""
    assert config_root.tag == "Sysmon"


def test_schema_version(config_root):
    """Ensure the expected schema version is used."""
    assert config_root.attrib["schemaversion"] == "4.91"


def test_hash_algorithm(config_root):
    """Ensure SHA256 hashing is configured."""
    assert config_root.findtext("HashAlgorithms") == "SHA256"


@pytest.mark.parametrize("event_name", sorted(PRIMARY_EVENTS))
def test_primary_events_enabled(config_root, event_name):
    """Ensure primary research events are collected."""
    event = config_root.find(f"EventFiltering/{event_name}")

    assert event is not None
    assert event.attrib["onmatch"] == "exclude"
    assert len(event) == 0


def test_non_primary_events_excluded(config_root):
    """Ensure configured non-primary events are not collected."""
    filters = config_root.find("EventFiltering")

    assert filters is not None

    for event in filters:
        if event.tag not in PRIMARY_EVENTS:
            assert event.attrib["onmatch"] == "include"
            assert len(event) == 0


def test_no_duplicate_event_filters(config_root):
    """Prevent accidental duplicate filters."""
    filters = config_root.find("EventFiltering")

    assert filters is not None

    names = [event.tag for event in filters]

    assert len(names) == len(set(names))


def test_no_active_blocking_rules(config_root):
    """Ensure the research configuration remains detection-only."""
    filters = config_root.find("EventFiltering")

    assert filters is not None

    blocking_rules = {
        "FileBlockExecutable",
        "FileBlockShredding",
    }

    assert all(
        event.tag not in blocking_rules
        for event in filters
    )