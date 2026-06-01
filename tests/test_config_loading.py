"""
Tests for config_schema.py - config loading functions.
"""

import os
import tempfile
from pathlib import Path

import pytest
import yaml

from ai_tool_security_checklist_engine.config_schema import (
    load_config_from_yaml,
    load_env_config,
    get_default_config,
    validate_dimension,
    detect_conflicts,
)


class TestLoadConfigFromYaml:
    def test_load_valid_yaml_config(self):
        config_data = {
            "dimensions": {
                "api_data_leak": {"threshold": 70.0, "severity": "critical"}
            },
            "report": {"output_dir": "./reports"},
        }
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", delete=False, encoding="utf-8"
        ) as f:
            yaml.dump(config_data, f)
            temp_path = f.name

        try:
            result = load_config_from_yaml(temp_path)
            assert result["dimensions"]["api_data_leak"]["threshold"] == 70.0
            assert result["report"]["output_dir"] == "./reports"
        finally:
            os.unlink(temp_path)

    def test_load_yaml_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            load_config_from_yaml("/nonexistent/path/config.yaml")


class TestLoadEnvConfig:
    def test_load_env_config_defaults(self):
        # Clear any existing env vars
        env_vars = [
            "DATABASE_URL",
            "API_KEY",
            "LOG_LEVEL",
            "REPORT_DIR",
            "THRESHOLD_API_DATA_LEAK",
            "THRESHOLD_DEVICE_FINGERPRINT",
            "THRESHOLD_SLA_COMMITMENT",
        ]
        for var in env_vars:
            os.environ.pop(var, None)

        result = load_env_config()
        assert result["database_url"] == "sqlite:///./data/checklist.db"
        assert result["api_key"] == ""
        assert result["log_level"] == "INFO"
        assert result["report_dir"] == "./reports"
        assert result["config_override"]["api_data_leak_threshold"] == 70.0
        assert result["config_override"]["device_fingerprint_threshold"] == 60.0
        assert result["config_override"]["sla_commitment_threshold"] == 65.0

    def test_load_env_config_with_custom_values(self):
        os.environ["DATABASE_URL"] = "postgresql://test:test@localhost:5432/db"
        os.environ["API_KEY"] = "test-api-key-12345"
        os.environ["LOG_LEVEL"] = "DEBUG"
        os.environ["REPORT_DIR"] = "/tmp/custom_reports"
        os.environ["THRESHOLD_API_DATA_LEAK"] = "75.0"
        os.environ["THRESHOLD_DEVICE_FINGERPRINT"] = "55.0"
        os.environ["THRESHOLD_SLA_COMMITMENT"] = "70.0"

        try:
            result = load_env_config()
            assert result["database_url"] == "postgresql://test:test@localhost:5432/db"
            assert result["api_key"] == "test-api-key-12345"
            assert result["log_level"] == "DEBUG"
            assert result["report_dir"] == "/tmp/custom_reports"
            assert result["config_override"]["api_data_leak_threshold"] == 75.0
            assert result["config_override"]["device_fingerprint_threshold"] == 55.0
            assert result["config_override"]["sla_commitment_threshold"] == 70.0
        finally:
            os.environ.pop("DATABASE_URL", None)
            os.environ.pop("API_KEY", None)
            os.environ.pop("LOG_LEVEL", None)
            os.environ.pop("REPORT_DIR", None)
            os.environ.pop("THRESHOLD_API_DATA_LEAK", None)
            os.environ.pop("THRESHOLD_DEVICE_FINGERPRINT", None)
            os.environ.pop("THRESHOLD_SLA_COMMITMENT", None)


class TestGetDefaultConfig:
    def test_get_default_config_structure(self):
        config = get_default_config()
        assert config["version"] == "1.0.0"
        assert "dimensions" in config
        assert len(config["dimensions"]) == 3

    def test_default_config_has_required_dimensions(self):
        config = get_default_config()
        dim_ids = [d["dimension_id"] for d in config["dimensions"]]
        assert "api-data-leak" in dim_ids
        assert "device-fingerprint" in dim_ids
        assert "sla-commitment" in dim_ids


class TestValidateDimension:
    def test_valid_dimension(self):
        dim = {
            "dimension_id": "test-dim",
            "name": "Test Dimension",
            "description": "A test dimension",
            "rules": [{"rule_id": "rule-1"}],
            "threshold": 75.0,
            "severity": "high",
        }
        errors = validate_dimension(dim)
        assert errors == []

    def test_missing_required_fields(self):
        dim = {"dimension_id": "test"}
        errors = validate_dimension(dim)
        assert len(errors) >= 4  # missing name, description, rules, threshold, severity

    def test_invalid_dimension_id_format(self):
        dim = {
            "dimension_id": "Invalid_ID!",  # contains uppercase and special char
            "name": "Test",
            "description": "Test",
            "rules": [{"rule_id": "rule-1"}],
            "threshold": 50.0,
            "severity": "medium",
        }
        errors = validate_dimension(dim)
        assert any("lowercase alphanumeric" in e for e in errors)

    def test_threshold_out_of_range(self):
        dim = {
            "dimension_id": "test",
            "name": "Test",
            "description": "Test",
            "rules": [{"rule_id": "rule-1"}],
            "threshold": 150.0,  # out of 0-100 range
            "severity": "medium",
        }
        errors = validate_dimension(dim)
        assert any("between 0 and 100" in e for e in errors)

    def test_invalid_severity(self):
        dim = {
            "dimension_id": "test",
            "name": "Test",
            "description": "Test",
            "rules": [{"rule_id": "rule-1"}],
            "threshold": 50.0,
            "severity": "invalid",
        }
        errors = validate_dimension(dim)
        assert any("severity must be one of" in e for e in errors)


class TestDetectConflicts:
    def test_no_conflicts_valid_config(self):
        config = get_default_config()
        errors = detect_conflicts(config)
        assert errors == []

    def test_duplicate_dimension_id(self):
        config = {
            "dimensions": [
                {
                    "dimension_id": "dup-id",
                    "name": "Dim 1",
                    "description": "First",
                    "rules": [],
                    "threshold": 50.0,
                    "severity": "medium",
                },
                {
                    "dimension_id": "dup-id",
                    "name": "Dim 2",
                    "description": "Second",
                    "rules": [],
                    "threshold": 50.0,
                    "severity": "medium",
                },
            ]
        }
        errors = detect_conflicts(config)
        assert any("Duplicate dimension_id" in e for e in errors)

    def test_duplicate_rule_id_in_same_dimension(self):
        config = {
            "dimensions": [
                {
                    "dimension_id": "test-dim",
                    "name": "Test",
                    "description": "Test",
                    "rules": [
                        {"rule_id": "dup-rule"},
                        {"rule_id": "dup-rule"},  # duplicate
                    ],
                    "threshold": 50.0,
                    "severity": "medium",
                }
            ]
        }
        errors = detect_conflicts(config)
        assert any("duplicate rule_id" in e for e in errors)

    def test_excessive_critical_dimensions(self):
        dims = []
        for i in range(5):
            dims.append(
                {
                    "dimension_id": f"dim-{i}",
                    "name": f"Dim {i}",
                    "description": "Test",
                    "rules": [],
                    "threshold": 50.0,
                    "severity": "critical",
                }
            )
        config = {"dimensions": dims}
        errors = detect_conflicts(config)
        assert any("Excessive critical dimensions" in e for e in errors)
