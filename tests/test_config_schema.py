"""Tests for config_schema.py"""

import pytest
from ai_tool_security_checklist_engine.config_schema import (
    ChecklistConfig,
    ChecklistDimension,
    detect_conflicts,
    get_default_config,
    validate_dimension,
)


class TestChecklistDimension:
    def test_from_dict_creates_valid_dimension(self):
        data = {
            "dimension_id": "test-dim",
            "name": "Test Dimension",
            "description": "A test dimension",
            "rules": [{"rule_id": "rule1", "name": "Rule 1"}],
            "threshold": 75.0,
            "severity": "high",
        }
        dim = ChecklistDimension.from_dict(data)
        assert dim.dimension_id == "test-dim"
        assert dim.name == "Test Dimension"
        assert dim.threshold == 75.0
        assert dim.severity == "high"

    def test_to_dict_round_trip(self):
        dim = ChecklistDimension(
            dimension_id="round-trip",
            name="Round Trip",
            description="Testing round trip",
            rules=[{"rule_id": "r1"}],
            threshold=80.0,
            severity="medium",
        )
        back = ChecklistDimension.from_dict(dim.to_dict())
        assert back.dimension_id == dim.dimension_id
        assert back.threshold == dim.threshold


class TestValidateDimension:
    def test_valid_dimension_no_errors(self):
        dim = {
            "dimension_id": "valid-dim",
            "name": "Valid",
            "description": "Valid dimension",
            "rules": [{"rule_id": "r1", "name": "R1"}],
            "threshold": 70.0,
            "severity": "high",
        }
        errors = validate_dimension(dim)
        assert errors == []

    def test_missing_required_field(self):
        dim = {"dimension_id": "missing-severity"}
        errors = validate_dimension(dim)
        assert any("severity" in e for e in errors)

    def test_invalid_dimension_id_format(self):
        dim = {
            "dimension_id": "Invalid_ID!",  # contains uppercase and special char
            "name": "Test",
            "description": "Test",
            "rules": [],
            "threshold": 50.0,
            "severity": "low",
        }
        errors = validate_dimension(dim)
        assert any("lowercase" in e for e in errors)

    def test_threshold_out_of_range(self):
        dim = {
            "dimension_id": "out-range",
            "name": "Test",
            "description": "Test",
            "rules": [],
            "threshold": 150.0,
            "severity": "medium",
        }
        errors = validate_dimension(dim)
        assert any("between 0 and 100" in e for e in errors)

    def test_invalid_severity(self):
        dim = {
            "dimension_id": "bad-severity",
            "name": "Test",
            "description": "Test",
            "rules": [],
            "threshold": 50.0,
            "severity": "invalid",
        }
        errors = validate_dimension(dim)
        assert any("critical, high, medium, low" in e for e in errors)

    def test_rules_not_a_list(self):
        dim = {
            "dimension_id": "rules-not-list",
            "name": "Test",
            "description": "Test",
            "rules": "not a list",
            "threshold": 50.0,
            "severity": "low",
        }
        errors = validate_dimension(dim)
        assert any("must be a list" in e for e in errors)

    def test_rule_missing_rule_id(self):
        dim = {
            "dimension_id": "missing-rule-id",
            "name": "Test",
            "description": "Test",
            "rules": [{"name": "no rule_id"}],
            "threshold": 50.0,
            "severity": "low",
        }
        errors = validate_dimension(dim)
        assert any("rule_id" in e for e in errors)


class TestDetectConflicts:
    def test_no_conflicts_in_valid_config(self):
        config = {
            "dimensions": [
                {
                    "dimension_id": "dim-1",
                    "name": "Dim 1",
                    "description": "First",
                    "rules": [{"rule_id": "r1"}],
                    "threshold": 60.0,
                    "severity": "high",
                },
                {
                    "dimension_id": "dim-2",
                    "name": "Dim 2",
                    "description": "Second",
                    "rules": [{"rule_id": "r2"}],
                    "threshold": 70.0,
                    "severity": "medium",
                },
            ]
        }
        conflicts = detect_conflicts(config)
        assert conflicts == []

    def test_duplicate_dimension_id(self):
        config = {
            "dimensions": [
                {
                    "dimension_id": "duplicate",
                    "name": "First",
                    "description": "First",
                    "rules": [],
                    "threshold": 60.0,
                    "severity": "high",
                },
                {
                    "dimension_id": "duplicate",
                    "name": "Second",
                    "description": "Second",
                    "rules": [],
                    "threshold": 70.0,
                    "severity": "medium",
                },
            ]
        }
        conflicts = detect_conflicts(config)
        assert any("Duplicate dimension_id" in c for c in conflicts)

    def test_duplicate_rule_id_in_same_dimension(self):
        config = {
            "dimensions": [
                {
                    "dimension_id": "single-dim",
                    "name": "Single",
                    "description": "Single dimension",
                    "rules": [
                        {"rule_id": "dup-rule", "name": "First"},
                        {"rule_id": "dup-rule", "name": "Second"},
                    ],
                    "threshold": 60.0,
                    "severity": "high",
                }
            ]
        }
        conflicts = detect_conflicts(config)
        assert any("duplicate rule_id" in c for c in conflicts)

    def test_excessive_critical_dimensions(self):
        config = {
            "dimensions": [
                {
                    "dimension_id": f"critical-{i}",
                    "name": f"Critical {i}",
                    "description": "Critical",
                    "rules": [],
                    "threshold": 60.0,
                    "severity": "critical",
                }
                for i in range(5)
            ]
        }
        conflicts = detect_conflicts(config)
        assert any("Excessive critical dimensions" in c for c in conflicts)


class TestGetDefaultConfig:
    def test_default_config_has_three_dimensions(self):
        config = get_default_config()
        assert len(config["dimensions"]) == 3

    def test_default_config_dimension_ids(self):
        config = get_default_config()
        dim_ids = {d["dimension_id"] for d in config["dimensions"]}
        assert dim_ids == {"api-data-leak", "device-fingerprint", "sla-commitment"}

    def test_default_config_api_data_leak(self):
        config = get_default_config()
        api_dim = next(d for d in config["dimensions"] if d["dimension_id"] == "api-data-leak")
        assert api_dim["severity"] == "critical"
        assert api_dim["threshold"] == 70.0
        assert len(api_dim["rules"]) == 3

    def test_default_config_device_fingerprint(self):
        config = get_default_config()
        fp_dim = next(d for d in config["dimensions"] if d["dimension_id"] == "device-fingerprint")
        assert fp_dim["severity"] == "high"
        assert len(fp_dim["rules"]) == 3

    def test_default_config_sla_commitment(self):
        config = get_default_config()
        sla_dim = next(d for d in config["dimensions"] if d["dimension_id"] == "sla-commitment")
        assert sla_dim["severity"] == "high"
        assert len(sla_dim["rules"]) == 3


class TestChecklistConfig:
    def test_from_dict_full_config(self):
        data = get_default_config()
        config = ChecklistConfig.from_dict(data)
        assert config.version == "1.0.0"
        assert len(config.dimensions) == 3
        assert config.dimensions[0].dimension_id == "api-data-leak"

    def test_to_dict_round_trip(self):
        data = get_default_config()
        config = ChecklistConfig.from_dict(data)
        back = ChecklistConfig.from_dict(config.to_dict())
        assert back.version == config.version
        assert len(back.dimensions) == len(config.dimensions)