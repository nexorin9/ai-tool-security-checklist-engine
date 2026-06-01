"""
Tests for config_parser.py — M2 Configuration Parser Layer
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))

from ai_tool_security_checklist_engine.config_parser import (
    ApiConfig,
    ConfigParseError,
    ToolConfig,
    ToolConfigValidator,
    ValidationError,
    auto_detect_format,
    parse_config_file,
    parse_json_config,
    parse_toml_config,
    parse_yaml_config,
)


# ---------------------------------------------------------------------------
# JSON parsing
# ---------------------------------------------------------------------------

class TestParseJsonConfig:
    def test_valid_json(self):
        data = parse_json_config('{"tool_name": "test", "tool_type": "chat"}')
        assert data["tool_name"] == "test"
        assert data["tool_type"] == "chat"

    def test_nested_json(self):
        data = parse_json_config(
            '{"tool_name": "test", "api_config": {"endpoint": "https://api.example.com", "sensitive_fields": ["phone"]}}'
        )
        assert data["api_config"]["endpoint"] == "https://api.example.com"
        assert data["api_config"]["sensitive_fields"] == ["phone"]

    def test_invalid_json_raises_error(self):
        with pytest.raises(ConfigParseError) as exc_info:
            parse_json_config('{"tool_name": invalid}')
        assert "Invalid JSON" in str(exc_info.value)

    def test_empty_string_raises_error(self):
        with pytest.raises(ConfigParseError):
            parse_json_config("")


# ---------------------------------------------------------------------------
# YAML parsing
# ---------------------------------------------------------------------------

class TestParseYamlConfig:
    def test_valid_yaml(self):
        data = parse_yaml_config("tool_name: test\ntool_type: chat")
        assert data["tool_name"] == "test"
        assert data["tool_type"] == "chat"

    def test_yaml_with_nested(self):
        content = """
tool_name: test
api_config:
  endpoint: https://api.example.com
  sensitive_fields:
    - phone
    - id_card
"""
        data = parse_yaml_config(content)
        assert data["api_config"]["endpoint"] == "https://api.example.com"
        assert data["api_config"]["sensitive_fields"] == ["phone", "id_card"]

    def test_empty_yaml_returns_empty_dict(self):
        data = parse_yaml_config("")
        assert data == {}

    def test_invalid_yaml_raises_error(self):
        with pytest.raises(ConfigParseError) as exc_info:
            parse_yaml_config("  invalid: yaml: content:")
        assert "Invalid YAML" in str(exc_info.value)


# ---------------------------------------------------------------------------
# TOML parsing
# ---------------------------------------------------------------------------

class TestParseTomlConfig:
    def test_valid_toml(self):
        content = 'tool_name = "test"\ntool_type = "chat"'
        data = parse_toml_config(content)
        assert data["tool_name"] == "test"
        assert data["tool_type"] == "chat"

    def test_toml_with_api_config(self):
        content = """
tool_name = "test"
tool_type = "chat"

[api_config]
endpoint = "https://api.example.com"
sensitive_fields = ["phone", "id_card"]
"""
        data = parse_toml_config(content)
        assert data["api_config"]["endpoint"] == "https://api.example.com"
        assert data["api_config"]["sensitive_fields"] == ["phone", "id_card"]

    def test_invalid_toml_raises_error(self):
        with pytest.raises(ConfigParseError):
            parse_toml_config('tool_name = "missing_quote)')


# ---------------------------------------------------------------------------
# Auto-detect format
# ---------------------------------------------------------------------------

class TestAutoDetectFormat:
    def test_detects_json(self):
        assert auto_detect_format('{"tool_name": "test"}') == "json"

    def test_detects_json_array(self):
        assert auto_detect_format('[{"tool_name": "test"}]') == "json"

    def test_detects_yaml(self):
        content = "tool_name: test\ntool_type: chat"
        assert auto_detect_format(content) == "yaml"

    def test_detects_toml(self):
        content = 'tool_name = "test"\n[api_config]\nendpoint = "https://api.example.com"'
        assert auto_detect_format(content) == "toml"

    def test_yaml_with_colon_in_value(self):
        content = "description: 'Uses: port 8080'"
        assert auto_detect_format(content) == "yaml"

    def test_empty_content_raises_error(self):
        with pytest.raises(ConfigParseError):
            auto_detect_format("")


# ---------------------------------------------------------------------------
# parse_config_file
# ---------------------------------------------------------------------------

class TestParseConfigFile:
    def test_parse_json_file(self, tmp_path):
        config_file = tmp_path / "config.json"
        config_file.write_text('{"tool_name": "test", "tool_type": "chat"}', encoding="utf-8")
        data = parse_config_file(config_file)
        assert data["tool_name"] == "test"

    def test_parse_yaml_file(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        config_file.write_text("tool_name: test\ntool_type: chat", encoding="utf-8")
        data = parse_config_file(config_file)
        assert data["tool_name"] == "test"

    def test_parse_yml_file(self, tmp_path):
        config_file = tmp_path / "config.yml"
        config_file.write_text("tool_name: test\ntool_type: chat", encoding="utf-8")
        data = parse_config_file(config_file)
        assert data["tool_name"] == "test"

    def test_parse_toml_file(self, tmp_path):
        config_file = tmp_path / "config.toml"
        config_file.write_text('tool_name = "test"\ntool_type = "chat"', encoding="utf-8")
        data = parse_config_file(config_file)
        assert data["tool_name"] == "test"

    def test_auto_detect_by_content(self, tmp_path):
        config_file = tmp_path / "config.txt"
        config_file.write_text("tool_name: test\ntool_type: chat", encoding="utf-8")
        data = parse_config_file(config_file)
        assert data["tool_name"] == "test"

    def test_file_not_found_raises_error(self):
        with pytest.raises(ConfigParseError) as exc_info:
            parse_config_file("/nonexistent/path/config.json")
        assert "not found" in str(exc_info.value)


# ---------------------------------------------------------------------------
# ToolConfigValidator
# ---------------------------------------------------------------------------

class TestToolConfigValidator:
    def test_valid_config_passes(self):
        validator = ToolConfigValidator()
        config = {
            "tool_name": "pre-consultation-ai",
            "tool_type": "chat",
            "api_config": {"endpoint": "https://api.example.com"},
        }
        result = validator.validate(config)
        assert isinstance(result, ToolConfig)
        assert result.tool_name == "pre-consultation-ai"

    def test_missing_tool_name_raises(self):
        validator = ToolConfigValidator()
        config = {"tool_type": "chat", "api_config": {}}
        with pytest.raises(ValidationError) as exc_info:
            validator.validate(config)
        assert "tool_name" in str(exc_info.value)

    def test_missing_tool_type_raises(self):
        validator = ToolConfigValidator()
        config = {"tool_name": "test", "api_config": {}}
        with pytest.raises(ValidationError):
            validator.validate(config)

    def test_missing_api_config_raises(self):
        validator = ToolConfigValidator()
        config = {"tool_name": "test", "tool_type": "chat"}
        with pytest.raises(ValidationError):
            validator.validate(config)

    def test_empty_api_config_raises(self):
        validator = ToolConfigValidator()
        config = {"tool_name": "test", "tool_type": "chat", "api_config": {}}
        with pytest.raises(ValidationError) as exc_info:
            validator.validate(config)
        assert "empty" in str(exc_info.value).lower()

    def test_is_valid_returns_bool(self):
        validator = ToolConfigValidator()
        valid_config = {
            "tool_name": "test",
            "tool_type": "chat",
            "api_config": {"endpoint": "https://api.example.com"},
        }
        invalid_config = {"tool_name": "test"}
        assert validator.is_valid(valid_config) is True
        assert validator.is_valid(invalid_config) is False

    def test_extra_fields_preserved(self):
        validator = ToolConfigValidator()
        config = {
            "tool_name": "test",
            "tool_type": "chat",
            "api_config": {"endpoint": "https://api.example.com"},
            "vendor": "ACME Corp",
            "description": "A test tool",
        }
        result = validator.validate(config)
        assert result.vendor == "ACME Corp"
        assert result.description == "A test tool"


# ---------------------------------------------------------------------------
# ApiConfig dataclass
# ---------------------------------------------------------------------------

class TestApiConfig:
    def test_from_dict(self):
        data = {
            "endpoint": "https://api.example.com",
            "auth_type": "bearer",
            "sensitive_fields": ["phone"],
            "third_party_endpoints": ["https://third.com"],
            "data_flow": ["user", "server", "third"],
        }
        api_config = ApiConfig.from_dict(data)
        assert api_config.endpoint == "https://api.example.com"
        assert api_config.auth_type == "bearer"
        assert api_config.sensitive_fields == ["phone"]
        assert api_config.third_party_endpoints == ["https://third.com"]
        assert api_config.data_flow == ["user", "server", "third"]

    def test_from_dict_with_extra_fields(self):
        data = {
            "endpoint": "https://api.example.com",
            "custom_field": "custom_value",
        }
        api_config = ApiConfig.from_dict(data)
        assert api_config.extra["custom_field"] == "custom_value"

    def test_to_dict(self):
        api_config = ApiConfig(
            endpoint="https://api.example.com",
            auth_type="bearer",
            sensitive_fields=["phone"],
        )
        result = api_config.to_dict()
        assert result["endpoint"] == "https://api.example.com"
        assert result["auth_type"] == "bearer"
        assert result["sensitive_fields"] == ["phone"]


# ---------------------------------------------------------------------------
# ToolConfig dataclass
# ---------------------------------------------------------------------------

class TestToolConfig:
    def test_from_dict(self):
        data = {
            "tool_name": "pre-consultation-ai",
            "tool_type": "chat",
            "api_config": {
                "endpoint": "https://api.example.com",
                "sensitive_fields": ["phone"],
            },
            "version": "1.0.0",
            "vendor": "ACME Corp",
        }
        tool_config = ToolConfig.from_dict(data)
        assert tool_config.tool_name == "pre-consultation-ai"
        assert tool_config.tool_type == "chat"
        assert isinstance(tool_config.api_config, ApiConfig)
        assert tool_config.api_config.endpoint == "https://api.example.com"
        assert tool_config.version == "1.0.0"
        assert tool_config.vendor == "ACME Corp"

    def test_from_dict_with_api_config_object(self):
        api_config = ApiConfig(endpoint="https://api.example.com")
        data = {
            "tool_name": "test",
            "tool_type": "chat",
            "api_config": api_config,
        }
        tool_config = ToolConfig.from_dict(data)
        assert tool_config.api_config.endpoint == "https://api.example.com"

    def test_to_dict(self):
        tool_config = ToolConfig(
            tool_name="test",
            tool_type="chat",
            api_config=ApiConfig(endpoint="https://api.example.com"),
            version="1.0.0",
        )
        result = tool_config.to_dict()
        assert result["tool_name"] == "test"
        assert result["tool_type"] == "chat"
        assert result["api_config"]["endpoint"] == "https://api.example.com"
        assert result["version"] == "1.0.0"
