"""Test detection rule loading and validation."""

from pathlib import Path

import pytest
import yaml

from wetd.exceptions import RuleValidationError
from wetd.models import EventType
from wetd.rule_loader import load_rules

RULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "rules"
    / "baseline_rules.yaml"
)


@pytest.fixture
def rule_document():
    return yaml.safe_load(
        RULE_PATH.read_text(encoding="utf-8")
    )


def save_rules(tmp_path, document):
    path = tmp_path / "rules.yaml"

    path.write_text(
        yaml.safe_dump(document),
        encoding="utf-8",
    )

    return path


def test_load_baseline_rules():
    rules = load_rules(RULE_PATH)

    assert len(rules) == 3
    assert rules[0].rule_id == "WETD-001"
    assert rules[0].event_id == EventType.PROCESS_CREATE


def test_missing_rule_file(tmp_path):
    with pytest.raises(RuleValidationError):
        load_rules(tmp_path / "missing.yaml")


def test_invalid_yaml(tmp_path):
    path = tmp_path / "invalid.yaml"
    path.write_text("rules: [", encoding="utf-8")

    with pytest.raises(RuleValidationError):
        load_rules(path)


def test_invalid_schema(tmp_path, rule_document):
    rule_document["schema_version"] = 99

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_duplicate_rule_ids(tmp_path, rule_document):
    rule_document["rules"].append(
        rule_document["rules"][0]
    )

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_invalid_event_id(tmp_path, rule_document):
    rule_document["rules"][0]["event_id"] = 99

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_invalid_severity(tmp_path, rule_document):
    rule_document["rules"][0]["severity"] = "invalid"

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_invalid_operator(tmp_path, rule_document):
    condition = rule_document["rules"][0]["conditions"][0]
    condition["operator"] = "invalid"

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_invalid_field(tmp_path, rule_document):
    condition = rule_document["rules"][0]["conditions"][0]
    condition["field"] = "UnknownField"

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_empty_conditions(tmp_path, rule_document):
    rule_document["rules"][0]["conditions"] = []

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_invalid_values(tmp_path, rule_document):
    condition = rule_document["rules"][0]["conditions"][0]
    condition["values"] = []

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))


def test_missing_required_name(tmp_path, rule_document):
    del rule_document["rules"][0]["name"]

    with pytest.raises(RuleValidationError):
        load_rules(save_rules(tmp_path, rule_document))