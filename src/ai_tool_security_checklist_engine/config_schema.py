"""
M1 Checklist Configuration Layer
Defines JSON Schema for checklist dimensions with version management and conflict detection.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import yaml


@dataclass
class ChecklistDimension:
    dimension_id: str
    name: str
    description: str
    rules: list[dict[str, Any]]
    threshold: float
    severity: str  # "critical" | "high" | "medium" | "low"

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimension_id": self.dimension_id,
            "name": self.name,
            "description": self.description,
            "rules": self.rules,
            "threshold": self.threshold,
            "severity": self.severity,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChecklistDimension:
        return cls(
            dimension_id=data["dimension_id"],
            name=data["name"],
            description=data["description"],
            rules=data["rules"],
            threshold=data["threshold"],
            severity=data["severity"],
        )


@dataclass
class ChecklistConfig:
    version: str
    dimensions: list[ChecklistDimension] = field(default_factory=list)
    update_timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "dimensions": [d.to_dict() for d in self.dimensions],
            "update_timestamp": self.update_timestamp,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChecklistConfig:
        dims = [ChecklistDimension.from_dict(d) for d in data.get("dimensions", [])]
        return cls(
            version=data["version"],
            dimensions=dims,
            update_timestamp=data.get("update_timestamp", datetime.utcnow().isoformat() + "Z"),
        )


def validate_dimension(dimension: dict[str, Any]) -> list[str]:
    """
    Validate a single dimension dictionary.
    Returns list of validation error messages (empty if valid).
    """
    errors = []

    required_fields = ["dimension_id", "name", "description", "rules", "threshold", "severity"]
    for field_name in required_fields:
        if field_name not in dimension:
            errors.append(f"Missing required field: {field_name}")

    if "dimension_id" in dimension:
        dim_id = dimension["dimension_id"]
        if not re.match(r"^[a-z0-9-]+$", dim_id):
            errors.append(f"dimension_id must be lowercase alphanumeric with hyphens: '{dim_id}'")

    if "threshold" in dimension:
        try:
            t = float(dimension["threshold"])
            if not (0 <= t <= 100):
                errors.append(f"threshold must be between 0 and 100: {t}")
        except (TypeError, ValueError):
            errors.append(f"threshold must be a number: {dimension['threshold']}")

    if "severity" in dimension:
        if dimension["severity"] not in ("critical", "high", "medium", "low"):
            errors.append(f"severity must be one of: critical, high, medium, low")

    if "rules" in dimension:
        if not isinstance(dimension["rules"], list):
            errors.append("rules must be a list")
        else:
            for i, rule in enumerate(dimension["rules"]):
                if not isinstance(rule, dict):
                    errors.append(f"rules[{i}] must be a dictionary")
                elif "rule_id" not in rule:
                    errors.append(f"rules[{i}] missing required field: rule_id")

    return errors


def detect_conflicts(config: dict[str, Any]) -> list[str]:
    """
    Detect conflicts between dimensions in a config.
    Returns list of conflict descriptions (empty if no conflicts).
    """
    conflicts = []
    dimensions = config.get("dimensions", [])

    # Build index of dimension_ids and their rules
    dim_ids_seen: dict[str, int] = {}
    for i, dim in enumerate(dimensions):
        dim_id = dim.get("dimension_id", f"unnamed-{i}")
        if dim_id in dim_ids_seen:
            conflicts.append(
                f"Duplicate dimension_id '{dim_id}' at positions {dim_ids_seen[dim_id]} and {i}"
            )
        else:
            dim_ids_seen[dim_id] = i

    # Check for rule_id collisions within same dimension
    for i, dim in enumerate(dimensions):
        rule_ids: dict[str, int] = {}
        for j, rule in enumerate(dim.get("rules", [])):
            rule_id = rule.get("rule_id", f"unnamed-{j}")
            if rule_id in rule_ids:
                conflicts.append(
                    f"Dimension '{dim.get('dimension_id', f'dim-{i}')}' has duplicate rule_id '{rule_id}' "
                    f"at positions {rule_ids[rule_id]} and {j}"
                )
            else:
                rule_ids[rule_id] = j

    # Check for semantically conflicting thresholds (e.g., two dimensions both critical)
    severity_counts: dict[str, int] = {}
    for dim in dimensions:
        sev = dim.get("severity", "unknown")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # More than 3 critical dimensions may indicate poor structuring
    if severity_counts.get("critical", 0) > 3:
        conflicts.append(
            f"Excessive critical dimensions ({severity_counts['critical']}), "
            "consider revising dimension scope"
        )

    return conflicts


def get_default_config() -> dict[str, Any]:
    """
    Return default checklist configuration with three dimensions:
    - api-data-leak: API data exposure risk
    - device-fingerprint: Device fingerprint collection
    - sla-commitment: SLA and data residency commitments
    """
    return {
        "version": "1.0.0",
        "update_timestamp": datetime.utcnow().isoformat() + "Z",
        "dimensions": [
            {
                "dimension_id": "api-data-leak",
                "name": "API数据外泄风险",
                "description": "检测AI工具API配置是否可能导致敏感数据外泄至第三方",
                "threshold": 70.0,
                "severity": "critical",
                "rules": [
                    {
                        "rule_id": "api-sensitives-field-check",
                        "name": "敏感字段检测",
                        "description": "检测API配置中是否包含敏感字段（手机号、身份证、病情等）发送至第三方",
                        "check_type": "field_exposure",
                        "severity": "critical",
                    },
                    {
                        "rule_id": "api-data-flow-topology",
                        "name": "数据流拓扑检测",
                        "description": "检测数据流是否经过境外节点",
                        "check_type": "data_flow",
                        "severity": "critical",
                    },
                    {
                        "rule_id": "api-third-party-isolation",
                        "name": "第三方服务隔离",
                        "description": "检测第三方服务调用是否有效隔离",
                        "check_type": "isolation",
                        "severity": "high",
                    },
                ],
            },
            {
                "dimension_id": "device-fingerprint",
                "name": "设备指纹收集最小化",
                "description": "评估设备指纹信息收集是否符合《个人信息保护法》最小化原则",
                "threshold": 60.0,
                "severity": "high",
                "rules": [
                    {
                        "rule_id": "fingerprint-webgl",
                        "name": "WebGL指纹检测",
                        "description": "检测是否过度收集WebGL指纹信息",
                        "check_type": "webgl_fingerprint",
                        "severity": "medium",
                    },
                    {
                        "rule_id": "fingerprint-canvas",
                        "name": "Canvas指纹检测",
                        "description": "检测是否收集Canvas指纹",
                        "check_type": "canvas_fingerprint",
                        "severity": "medium",
                    },
                    {
                        "rule_id": "fingerprint-ua-collection",
                        "name": "UA信息收集检测",
                        "description": "检测User-Agent信息收集范围",
                        "check_type": "ua_collection",
                        "severity": "low",
                    },
                ],
            },
            {
                "dimension_id": "sla-commitment",
                "name": "SLA与数据驻留承诺",
                "description": "验证AI供应商SLA文档中的数据驻留和服务可用性承诺",
                "threshold": 65.0,
                "severity": "high",
                "rules": [
                    {
                        "rule_id": "sla-data-residency",
                        "name": "数据驻留承诺",
                        "description": "检测SLA是否明确数据驻留地区",
                        "check_type": "data_residency",
                        "severity": "high",
                    },
                    {
                        "rule_id": "sla-training-data-prohibition",
                        "name": "训练数据禁止条款",
                        "description": "检测是否禁止将用户数据用于模型训练",
                        "check_type": "training_prohibition",
                        "severity": "critical",
                    },
                    {
                        "rule_id": "sla-service-availability",
                        "name": "服务可用性承诺",
                        "description": "检测SLA是否包含明确的可用性承诺",
                        "check_type": "availability",
                        "severity": "medium",
                    },
                ],
            },
        ],
    }


def load_config_from_yaml(yaml_path: str) -> dict[str, Any]:
    """
    Load checklist configuration from a YAML file.
    Returns the parsed dictionary.
    """
    with open(yaml_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_env_config() -> dict[str, Any]:
    """
    Load configuration from environment variables.
    Returns a dictionary with validated environment-based settings.
    """
    return {
        "database_url": os.getenv("DATABASE_URL", "sqlite:///./data/checklist.db"),
        "api_key": os.getenv("API_KEY", ""),
        "log_level": os.getenv("LOG_LEVEL", "INFO"),
        "report_dir": os.getenv("REPORT_DIR", "./reports"),
        "config_override": {
            "api_data_leak_threshold": float(os.getenv("THRESHOLD_API_DATA_LEAK", "70.0")),
            "device_fingerprint_threshold": float(os.getenv("THRESHOLD_DEVICE_FINGERPRINT", "60.0")),
            "sla_commitment_threshold": float(os.getenv("THRESHOLD_SLA_COMMITMENT", "65.0")),
        },
    }