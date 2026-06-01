"""
M2 Configuration Parser Layer
Supports JSON/YAML/TOML format AI tool configuration input parsing.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# tomllib is Python 3.11+, use tomli or toml as fallback for older versions
if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomli as tomllib
    except ImportError:
        import toml as tomllib


class ConfigParseError(Exception):
    """Raised when configuration parsing fails."""
    pass


class ValidationError(Exception):
    """Raised when configuration validation fails."""
    pass


def parse_json_config(json_str: str) -> dict[str, Any]:
    """
    Parse a JSON string into a configuration dictionary.
    Raises ConfigParseError on invalid JSON.
    """
    try:
        return json.loads(json_str)
    except json.JSONDecodeError as e:
        raise ConfigParseError(f"Invalid JSON: {e}") from e


def parse_yaml_config(yaml_str: str) -> dict[str, Any]:
    """
    Parse a YAML string into a configuration dictionary.
    Raises ConfigParseError on invalid YAML.
    """
    try:
        return yaml.safe_load(yaml_str) or {}
    except yaml.YAMLError as e:
        raise ConfigParseError(f"Invalid YAML: {e}") from e


def parse_toml_config(toml_str: str) -> dict[str, Any]:
    """
    Parse a TOML string into a configuration dictionary.
    Raises ConfigParseError on invalid TOML.
    """
    try:
        return tomllib.loads(toml_str)
    except Exception as e:
        raise ConfigParseError(f"Invalid TOML: {e}") from e


def auto_detect_format(content: str) -> str:
    """
    Auto-detect configuration format from content string.
    Returns: "json", "yaml", or "toml".
    Raises ConfigParseError if format cannot be detected.
    """
    content = content.strip()

    if not content:
        raise ConfigParseError("Cannot detect format of empty content")

    # JSON typically starts with { or [
    if content.startswith("{"):
        return "json"
    if content.startswith("["):
        return "json"

    # Try to detect YAML vs TOML by common patterns
    # TOML typically has sections with = and no indentation-based nesting like YAML
    lines = content.split("\n")
    has_toml_tables = False
    has_yaml_indicators = False

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # TOML table header format: [section.subsection]
        if stripped.startswith("[") and stripped.endswith("]"):
            has_toml_tables = True
        # YAML document separator
        if stripped.startswith("---") or stripped.startswith("..."):
            has_yaml_indicators = True
        # YAML key-value with colon (but not in a value)
        if ":" in stripped and "=" not in stripped.split(":")[0]:
            has_yaml_indicators = True

    if has_toml_tables and not has_yaml_indicators:
        return "toml"

    # Default to YAML for most configuration files
    return "yaml"


def parse_config_file(file_path: str | Path) -> dict[str, Any]:
    """
    Auto-detect format and parse a configuration file.
    Supports .json, .yaml, .yml, .toml extensions.
    Raises ConfigParseError on parse failure.
    """
    path = Path(file_path)

    if not path.exists():
        raise ConfigParseError(f"Config file not found: {file_path}")

    content = path.read_text(encoding="utf-8")

    # Detect format from extension
    suffix = path.suffix.lower()

    if suffix == ".json":
        format_type = "json"
    elif suffix in (".yaml", ".yml"):
        format_type = "yaml"
    elif suffix == ".toml":
        format_type = "toml"
    else:
        # Auto-detect from content
        format_type = auto_detect_format(content)

    if format_type == "json":
        return parse_json_config(content)
    elif format_type == "yaml":
        return parse_yaml_config(content)
    elif format_type == "toml":
        return parse_toml_config(content)
    else:
        raise ConfigParseError(f"Unknown format type: {format_type}")


@dataclass
class ApiConfig:
    """API configuration sub-structure."""
    endpoint: str | None = None
    auth_type: str | None = None
    sensitive_fields: list[str] = field(default_factory=list)
    third_party_endpoints: list[str] = field(default_factory=list)
    data_flow: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApiConfig:
        return cls(
            endpoint=data.get("endpoint"),
            auth_type=data.get("auth_type"),
            sensitive_fields=data.get("sensitive_fields", []),
            third_party_endpoints=data.get("third_party_endpoints", []),
            data_flow=data.get("data_flow", []),
            extra={k: v for k, v in data.items()
                   if k not in ("endpoint", "auth_type", "sensitive_fields",
                               "third_party_endpoints", "data_flow")},
        )

    def to_dict(self) -> dict[str, Any]:
        result = {"endpoint": self.endpoint, "auth_type": self.auth_type}
        if self.sensitive_fields:
            result["sensitive_fields"] = self.sensitive_fields
        if self.third_party_endpoints:
            result["third_party_endpoints"] = self.third_party_endpoints
        if self.data_flow:
            result["data_flow"] = self.data_flow
        result.update(self.extra)
        return result


@dataclass
class ToolConfig:
    """
    Validated AI tool configuration.
    Represents the minimal data contract for checklist engine input.
    """
    tool_name: str
    tool_type: str
    api_config: ApiConfig
    version: str | None = None
    vendor: str | None = None
    description: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ToolConfig:
        api_data = data.get("api_config", {})
        if isinstance(api_data, dict):
            api_config = ApiConfig.from_dict(api_data)
        else:
            api_config = api_data

        # Capture extra fields
        known_fields = {"tool_name", "tool_type", "api_config", "version", "vendor", "description"}
        extra = {k: v for k, v in data.items() if k not in known_fields}

        return cls(
            tool_name=data["tool_name"],
            tool_type=data["tool_type"],
            api_config=api_config,
            version=data.get("version"),
            vendor=data.get("vendor"),
            description=data.get("description"),
            extra=extra,
        )

    def to_dict(self) -> dict[str, Any]:
        result = {
            "tool_name": self.tool_name,
            "tool_type": self.tool_type,
            "api_config": self.api_config.to_dict() if isinstance(self.api_config, ApiConfig) else self.api_config,
            "version": self.version,
            "vendor": self.vendor,
            "description": self.description,
        }
        result.update(self.extra)
        return result


class ToolConfigValidator:
    """
    Validates AI tool configuration for required fields.
    Required: tool_name, tool_type, api_config (as dict or ApiConfig).
    """

    REQUIRED_FIELDS = ["tool_name", "tool_type", "api_config"]

    def __init__(self, strict: bool = True):
        """
        Initialize validator.

        Args:
            strict: If True, raise on first error. If False, collect all errors.
        """
        self.strict = strict
        self.errors: list[str] = []

    def validate(self, config: dict[str, Any]) -> ToolConfig:
        """
        Validate configuration dictionary.
        Returns ToolConfig on success.
        Raises ValidationError if validation fails.
        """
        self.errors = []
        self._check_required_fields(config)

        if self.errors:
            if self.strict:
                raise ValidationError("; ".join(self.errors))
            else:
                raise ValidationError("; ".join(self.errors))

        return ToolConfig.from_dict(config)

    def _check_required_fields(self, config: dict[str, Any]) -> None:
        """Check that all required fields are present."""
        for field_name in self.REQUIRED_FIELDS:
            if field_name not in config:
                self.errors.append(f"Missing required field: {field_name}")

        # Validate api_config structure if present
        if "api_config" in config:
            api_config = config["api_config"]
            if not isinstance(api_config, (dict, list)):
                self.errors.append("api_config must be a dictionary or list")
            elif isinstance(api_config, dict) and not api_config:
                self.errors.append("api_config cannot be empty")

    def is_valid(self, config: dict[str, Any]) -> bool:
        """
        Check if configuration is valid without raising.
        Returns True if valid, False otherwise.
        """
        try:
            self.validate(config)
            return True
        except ValidationError:
            return False
