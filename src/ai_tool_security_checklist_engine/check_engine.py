"""
M3 Checklist Engine Layer
Multi-dimensional assessment engine for AI tool security checklist.
Includes ApiDataLeakChecker, DeviceFingerprintChecker, SlaCommitmentChecker,
and the unified ChecklistEngine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# ApiDataLeakChecker — M3 Part 1: API Data Exposure Detection
# ---------------------------------------------------------------------------


@dataclass
class ApiDataLeakResult:
    """Result of a single API data leak check."""
    rule_id: str
    passed: bool
    score: float  # 0-100
    finding: str
    severity: str
    details: dict[str, Any] = field(default_factory=dict)


class ApiDataLeakChecker:
    """
    Checks API configuration for data exposure risks.

    Detects:
    - Sensitive fields (phone, ID card, medical info) sent to third parties
    - Data flow topology including overseas nodes
    - Third-party service isolation
    """

    # Sensitive field patterns that should not be sent to third parties
    SENSITIVE_FIELDS = [
        "phone", "mobile", "tel", "telephone",
        "id_card", "idnumber", "national_id", "identity",
        "passport", "social_credit_no",
        "medical_record", "diagnosis", "prescription",
        "patient_name", "patient_id", "medical_history",
        "bank_card", "bank_account", "credit_card",
        "address", "detailed_address",
        "email" if "@" in "email" else "email_addr",
    ]
    # Normalize: we check field name patterns, not display labels
    SENSITIVE_PATTERNS = [
        r"(?i)(phone|mobile|tel|电话)",
        r"(?i)(id_card|national_id|identity|身份证|证件号)",
        r"(?i)(medical_record|diagnosis|prescription|病历|诊断|处方)",
        r"(?i)(patient_name|patient_id|患者|病患)",
        r"(?i)(bank_card|bank_account|银行卡|账号)",
        r"(?i)(address|详细地址|住址)",
    ]

    # Known third-party domains (domestic and overseas)
    THIRD_PARTY_PATTERNS = [
        r"(?i)(aliyun|aliyuncs|alibaba)",
        r"(?i)(tencent|tencentcloud|qcloud)",
        r"(?i)(baidu|baidubce)",
        r"(?i)(huawei|huaweicloud)",
        r"(?i)(aws|amazon|amazonaws)",
        r"(?i)(azure|microsoft)",
        r"(?i)(google|gcp)",
        r"(?i)(cloudflare|cfcdn)",
        r"(?i)(facebook|meta)",
        r"(?i)(openai|openaiapi)",
        r"(?i)(anthropic|anthropicapi)",
    ]

    OVERSEAS_PATTERNS = [
        r"(?i)(overseas|abroad|foreign|境外|海外|国外)",
        r"\b(?:US|EU|JP|SG|AU)\b",
        r"(?i)(america|united_states|germany|france|japan|korea|australia|澳大利亚)",
        r'"region"\s*:\s*"[^"]*(?:US|EU|JP|SG|AU|overseas|海外|国外)"',
        r'"node"\s*:\s*"[^"]*(?:us-|eu-|jp-|US-|EU-|JP-)',
    ]

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.dimension_id = "api-data-leak"
        self.threshold = self.config.get("threshold", 70.0)

    def check_sensitive_field_exposure(self, api_config: dict[str, Any]) -> ApiDataLeakResult:
        """
        Check whether sensitive fields are sent to third parties.
        Scans api_config for field names matching SENSITIVE_PATTERNS
        and checks if they are included in external API calls.
        """
        findings: list[str] = []
        score = 100.0

        api_body = api_config.get("api_body", api_config.get("body", {}))
        if isinstance(api_body, dict):
            flat_fields = self._flatten_keys(api_body)
            exposed_sensitive: list[str] = []
            for field_path, field_value in flat_fields:
                for pattern in self.SENSITIVE_PATTERNS:
                    if re.search(pattern, field_path):
                        # Check if field value suggests third-party destination
                        if self._is_sent_to_third_party(field_value, api_config):
                            exposed_sensitive.append(field_path)
                            break

            if exposed_sensitive:
                findings.append(
                    f"发现 {len(exposed_sensitive)} 个敏感字段可能被发送到第三方: "
                    + ", ".join(exposed_sensitive[:5])
                )
                # Deduct score per exposed sensitive field
                score = max(0.0, score - len(exposed_sensitive) * 20)
        else:
            findings.append("api_body 为空或格式异常，跳过敏感字段检测")

        return ApiDataLeakResult(
            rule_id="api-sensitives-field-check",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "未发现敏感字段外泄",
            severity="critical",
            details={"exposed_fields": exposed_sensitive if exposed_sensitive else []},
        )

    def check_data_flow_topology(self, api_config: dict[str, Any]) -> ApiDataLeakResult:
        """
        Check whether data flow topology includes overseas nodes.
        """
        score = 100.0
        findings: list[str] = []

        data_flow = api_config.get("data_flow", api_config.get("dataFlow", []))
        if not isinstance(data_flow, list):
            data_flow = [data_flow] if data_flow else []

        overseas_nodes: list[str] = []
        for node in data_flow:
            node_str = str(node)
            # Also check dict keys for region/country fields
            if isinstance(node, dict):
                for val in node.values():
                    node_str += " " + str(val)
            for pattern in self.OVERSEAS_PATTERNS:
                if re.search(pattern, node_str):
                    overseas_nodes.append(node_str)
                    break

        if overseas_nodes:
            findings.append(
                f"数据流包含境外节点 ({len(overseas_nodes)}个): " + ", ".join(overseas_nodes[:3])
            )
            score = max(0.0, score - len(overseas_nodes) * 40)

        return ApiDataLeakResult(
            rule_id="api-data-flow-topology",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "数据流未发现境外节点",
            severity="critical",
            details={"overseas_nodes": overseas_nodes},
        )

    def check_third_party_service_isolation(self, api_config: dict[str, Any]) -> ApiDataLeakResult:
        """
        Check whether third-party service calls are properly isolated.
        """
        score = 100.0
        findings: list[str] = []

        third_party_calls = api_config.get("third_party_calls", api_config.get("thirdPartyCalls", []))
        if not isinstance(third_party_calls, list):
            third_party_calls = [third_party_calls] if third_party_calls else []

        unisolated: list[str] = []
        for call in third_party_calls:
            call_str = str(call)
            # Check if isolation is explicitly disabled or missing
            isolation = api_config.get("isolation", "enabled").lower()
            if isolation in ("disabled", "none", "no"):
                unisolated.append(call_str)

        if unisolated:
            findings.append(f"发现 {len(unisolated)} 个第三方调用未隔离")
            score = max(0.0, score - len(unisolated) * 30)

        return ApiDataLeakResult(
            rule_id="api-third-party-isolation",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "第三方服务隔离检查通过",
            severity="high",
            details={"unisolated_calls": unisolated},
        )

    def compute_api_leak_score(self, check_results: list[ApiDataLeakResult]) -> float:
        """
        Compute weighted 0-100 score across all API leak checks.
        """
        if not check_results:
            return 0.0

        # Weight by severity
        severity_weights = {
            "critical": 0.5,
            "high": 0.3,
            "medium": 0.15,
            "low": 0.05,
        }

        total_weight = 0.0
        weighted_score = 0.0
        for result in check_results:
            weight = severity_weights.get(result.severity, 0.1)
            weighted_score += result.score * weight
            total_weight += weight

        if total_weight == 0:
            return 0.0
        return round(weighted_score / total_weight, 2)

    # ---- internal helpers ----

    def _flatten_keys(self, d: dict[str, Any], parent_key: str = "") -> list[tuple[str, Any]]:
        """Flatten nested dict into list of (field_path, value) tuples."""
        items: list[tuple[str, Any]] = []
        for k, v in d.items():
            new_key = f"{parent_key}.{k}" if parent_key else k
            if isinstance(v, dict):
                items.extend(self._flatten_keys(v, new_key))
            elif isinstance(v, list):
                for i, elem in enumerate(v):
                    if isinstance(elem, dict):
                        items.extend(self._flatten_keys(elem, f"{new_key}[{i}]"))
                    else:
                        items.append((f"{new_key}[{i}]", elem))
            else:
                items.append((new_key, v))
        return items

    def _is_sent_to_third_party(self, field_value: Any, api_config: dict[str, Any]) -> bool:
        """Check whether a field value indicates third-party destination."""
        v_str = str(field_value).lower()
        for pattern in self.THIRD_PARTY_PATTERNS:
            if re.search(pattern, v_str):
                return True
        # Also check if endpoint_url points to third party
        endpoint = str(api_config.get("endpoint_url", api_config.get("endpoint", "")))
        for pattern in self.THIRD_PARTY_PATTERNS:
            if re.search(pattern, endpoint):
                return True
        return False


# ---------------------------------------------------------------------------
# DeviceFingerprintChecker — M3 Part 2: Device Fingerprint Collection
# ---------------------------------------------------------------------------


@dataclass
class FingerprintResult:
    """Result of a device fingerprint check."""
    rule_id: str
    passed: bool
    score: float  # 0-100
    finding: str
    severity: str
    details: dict[str, Any] = field(default_factory=dict)


class DeviceFingerprintChecker:
    """
    Checks device fingerprint collection against minimization principle
    (《个人信息保护法》最小化原则).
    """

    # Fields that indicate fingerprint collection
    FINGERPRINT_FIELDS = [
        "webgl", "webgl_renderer", "webgl_vendor",
        "canvas", "canvas_fingerprint", "canvas_hash",
        "ua", "user_agent", "useragent",
        "device_id", "device_idfa", "idfa",
        "android_id", "oaid", "openudid",
        "screen_resolution", "screen_size",
        "timezone", "time_zone",
        "language", "languages",
        "platform", "os_version",
        "fonts", "font_list",
        "plugins", "installed_plugins",
    ]

    # High-risk fingerprint fields
    HIGH_RISK_FIELDS = [
        "webgl", "webgl_renderer", "webgl_vendor",
        "canvas", "canvas_fingerprint",
        "device_id", "device_idfa", "idfa",
        "android_id", "oaid",
    ]

    # Pipl minimization rule mapping
    PII_MINIMIZATION_RULES = {
        "webgl_renderer": "个人权利保护-最小化原则：仅收集实现业务所需的最少信息",
        "webgl_vendor": "个人权利保护-最小化原则：GPU信息非必要不收集",
        "canvas_fingerprint": "个人权利保护-最小化原则：设备指纹属非必要不收集",
        "device_id": "个人权利保护-最小化原则：设备ID属敏感信息",
        "idfa": "个人权利保护-最小化原则：IDFA为敏感标识符",
    }

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.threshold = self.config.get("threshold", 60.0)

    def check_webgl_fingerprint(self, config: dict[str, Any]) -> FingerprintResult:
        """Check whether WebGL fingerprint is overly collected."""
        score = 100.0
        findings: list[str] = []

        # Look in top-level keys and inside known nested containers
        webgl_fields = self._find_fingerprint_fields(config, "webgl")
        if webgl_fields:
            findings.append(f"发现 WebGL 相关字段: {', '.join(webgl_fields)}")
            # Deduct score based on how many WebGL fields
            score = max(0.0, score - len(webgl_fields) * 25)

        return FingerprintResult(
            rule_id="fingerprint-webgl",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "未发现 WebGL 指纹收集",
            severity="medium",
            details={"webgl_fields": webgl_fields},
        )

    def check_canvas_fingerprint(self, config: dict[str, Any]) -> FingerprintResult:
        """Check whether canvas fingerprint is collected."""
        score = 100.0
        findings: list[str] = []

        canvas_fields = self._find_fingerprint_fields(config, "canvas")
        if canvas_fields:
            findings.append(f"发现 Canvas 指纹相关字段: {', '.join(canvas_fields)}")
            score = max(0.0, score - len(canvas_fields) * 30)

        return FingerprintResult(
            rule_id="fingerprint-canvas",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "未发现 Canvas 指纹收集",
            severity="medium",
            details={"canvas_fields": canvas_fields},
        )

    def check_ua_collection(self, config: dict[str, Any]) -> FingerprintResult:
        """Check User-Agent information collection scope."""
        score = 100.0
        findings: list[str] = []

        ua_fields = self._find_fingerprint_fields(config, "ua")
        if ua_fields:
            findings.append(f"发现 UA 信息收集字段: {', '.join(ua_fields)}")
            score = max(0.0, score - len(ua_fields) * 15)

        return FingerprintResult(
            rule_id="fingerprint-ua-collection",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "未发现 UA 信息过度收集",
            severity="low",
            details={"ua_fields": ua_fields},
        )

    def map_to_pipl_minimization_rule(self, field: str) -> str:
        """Map a fingerprint field to PiPL minimization principle description."""
        field_lower = field.lower()
        for key, rule_text in self.PII_MINIMIZATION_RULES.items():
            if key in field_lower:
                return rule_text
        return "个人权利保护-最小化原则：收集信息应限于实现业务目的所必需的最小范围"

    def compute_fingerprint_score(self, check_results: list[FingerprintResult]) -> float:
        """Compute weighted 0-100 score across fingerprint checks."""
        if not check_results:
            return 0.0

        severity_weights = {"critical": 0.5, "high": 0.3, "medium": 0.15, "low": 0.05}
        total_weight = 0.0
        weighted_score = 0.0
        for result in check_results:
            weight = severity_weights.get(result.severity, 0.1)
            weighted_score += result.score * weight
            total_weight += weight

        if total_weight == 0:
            return 0.0
        return round(weighted_score / total_weight, 2)

    def _find_fingerprint_fields(self, config: dict[str, Any], prefix: str) -> list[str]:
        """Recursively find fields containing the given prefix (case-insensitive)."""
        found: list[str] = []
        for k, v in config.items():
            if prefix.lower() in k.lower():
                found.append(k)
            elif isinstance(v, dict):
                for sub_k in v.keys():
                    if prefix.lower() in sub_k.lower():
                        found.append(f"{k}.{sub_k}")
        return found


# ---------------------------------------------------------------------------
# SlaCommitmentChecker — M3 Part 3: SLA and Data Residency Commitment
# ---------------------------------------------------------------------------


@dataclass
class SlaResult:
    """Result of an SLA check."""
    rule_id: str
    passed: bool
    score: float  # 0-100
    finding: str
    severity: str
    details: dict[str, Any] = field(default_factory=dict)


class SlaCommitmentChecker:
    """
    Validates SLA documents for data residency, training data prohibition,
    and service availability commitments.
    """

    # Data residency keywords
    DATA_RESIDENCY_KEYWORDS = [
        r"(?i)(数据驻留|data.residency|数据存储地|服务器位于|境内部署)",
        r"(?i)(仅存储于|存储于|仅在|仅限|不超过).*(中国|大陆|境内|国内)",
        r"(?i)(不会|不会将|不将).*(境外|海外|国外)",
    ]

    # Training data prohibition keywords
    TRAINING_PROHIBITION_KEYWORDS = [
        r"(?i)(不将|禁止将|不得将|不会将).*(训练|模型训练|机器学习)",
        r"(?i)(不用于|禁止用于|不得用于|不会用于).*(训练|模型训练|机器学习)",
        r"(?i)(训练数据|data.training|model.training)",
        r"(?i)(用户数据.*(不会|不将|不得).*训练)",
    ]

    # Availability keywords
    AVAILABILITY_KEYWORDS = [
        r"(?i)(可用性|availability| uptime |正常运行)",
        r"(?i)(服务可用性|服务等级|sla)",
        r"(?i)(99\.[0-9]|99.[0-9]%)",
    ]

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.threshold = self.config.get("threshold", 65.0)

    def parse_sla_document(self, sla_text: str) -> dict[str, Any]:
        """
        Extract key terms from SLA document text.
        Returns structured summary.
        """
        if not sla_text:
            return {"raw": "", "has_content": False}

        text_lower = sla_text.lower()
        keywords_found: dict[str, list[str]] = {
            "data_residency": [],
            "training_prohibition": [],
            "availability": [],
        }

        all_keywords = {
            "data_residency": self.DATA_RESIDENCY_KEYWORDS,
            "training_prohibition": self.TRAINING_PROHIBITION_KEYWORDS,
            "availability": self.AVAILABILITY_KEYWORDS,
        }

        for category, patterns in all_keywords.items():
            for pattern in patterns:
                matches = re.findall(pattern, sla_text)
                if matches:
                    keywords_found[category].extend([str(m) for m in matches[:3]])

        return {
            "raw": sla_text[:200],
            "has_content": bool(sla_text.strip()),
            "keywords_found": keywords_found,
        }

    def check_data_residency_commitment(self, sla_text: str) -> SlaResult:
        """Check whether SLA explicitly commits to data residency."""
        score = 100.0
        findings: list[str] = []

        parsed = self.parse_sla_document(sla_text)
        keywords = parsed.get("keywords_found", {}).get("data_residency", [])

        if keywords:
            findings.append(f"发现数据驻留承诺条款: {', '.join(set(keywords))}")
            score = min(100.0, score + 10)  # Bonus for explicit commitment
        else:
            findings.append("未发现明确的数据驻留承诺")
            score = max(0.0, score - 40)

        return SlaResult(
            rule_id="sla-data-residency",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "数据驻留条款未明确",
            severity="high",
            details={"keywords": keywords},
        )

    def check_training_data_prohibition(self, sla_text: str) -> SlaResult:
        """Check whether SLA prohibits using data for training."""
        score = 100.0
        findings: list[str] = []

        parsed = self.parse_sla_document(sla_text)
        keywords = parsed.get("keywords_found", {}).get("training_prohibition", [])

        if keywords:
            findings.append(f"发现训练数据禁止条款: {', '.join(set(keywords))}")
            score = min(100.0, score + 10)
        else:
            findings.append("未发现明确禁止将数据用于训练的条款")
            score = max(0.0, score - 50)  # Heavy penalty for missing

        return SlaResult(
            rule_id="sla-training-data-prohibition",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "训练数据禁止条款未明确",
            severity="critical",
            details={"keywords": keywords},
        )

    def check_service_availability_commitment(self, sla_text: str) -> SlaResult:
        """Check whether SLA specifies service availability."""
        score = 100.0
        findings: list[str] = []

        parsed = self.parse_sla_document(sla_text)
        keywords = parsed.get("keywords_found", {}).get("availability", [])

        if keywords:
            findings.append(f"发现服务可用性承诺: {', '.join(set(keywords))}")
            score = min(100.0, score + 5)
        else:
            findings.append("未发现明确的服务可用性承诺")
            score = max(0.0, score - 20)

        return SlaResult(
            rule_id="sla-service-availability",
            passed=score >= self.threshold,
            score=score,
            finding="; ".join(findings) if findings else "服务可用性条款未明确",
            severity="medium",
            details={"keywords": keywords},
        )

    def compute_sla_score(self, check_results: list[SlaResult]) -> float:
        """Compute weighted 0-100 score across SLA checks."""
        if not check_results:
            return 0.0

        severity_weights = {"critical": 0.5, "high": 0.3, "medium": 0.15, "low": 0.05}
        total_weight = 0.0
        weighted_score = 0.0
        for result in check_results:
            weight = severity_weights.get(result.severity, 0.1)
            weighted_score += result.score * weight
            total_weight += weight

        if total_weight == 0:
            return 0.0
        return round(weighted_score / total_weight, 2)


# ---------------------------------------------------------------------------
# ChecklistEngine — M3 Part 4: Unified Multi-Dimensional Scoring Engine
# ---------------------------------------------------------------------------


@dataclass
class DimensionScore:
    """Score for a single dimension."""
    dimension_id: str
    score: float  # 0-100
    passed: bool
    status: str  # "pass" | "pending" | "fail"
    findings: list[str]
    severity: str = "medium"  # highest severity among check results in this dimension
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class OverallCheckResult:
    """Aggregated result of a full checklist run."""
    tool_name: str
    overall_pass: bool
    overall_status: str  # "pass" | "pending" | "fail"
    dimension_scores: list[DimensionScore]
    overall_score: float


class ChecklistEngine:
    """
    Unified checklist engine that runs all three checkers and computes
    multi-dimensional scores with pass/fail/pending status.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}

        # Build per-dimension configs
        dims = self.config.get("dimensions", [])
        self.api_leak_cfg = self._find_dim_config(dims, "api-data-leak")
        self.fingerprint_cfg = self._find_dim_config(dims, "device-fingerprint")
        self.sla_cfg = self._find_dim_config(dims, "sla-commitment")

        self.api_checker = ApiDataLeakChecker(self.api_leak_cfg)
        self.fingerprint_checker = DeviceFingerprintChecker(self.fingerprint_cfg)
        self.sla_checker = SlaCommitmentChecker(self.sla_cfg)

    def _find_dim_config(self, dims: list[dict[str, Any]], dim_id: str) -> dict[str, Any]:
        """Find dimension config by dimension_id."""
        for d in dims:
            if d.get("dimension_id") == dim_id:
                return d
        return {}

    def run_all_checks(self, tool_config: dict[str, Any]) -> OverallCheckResult:
        """
        Run all checks for a given tool configuration.
        Returns aggregated result with per-dimension scores.
        """
        api_results = self._run_api_checks(tool_config)
        fp_results = self._run_fingerprint_checks(tool_config)
        sla_results = self._run_sla_checks(tool_config)

        dimension_scores = [
            self._score_dimension("api-data-leak", api_results),
            self._score_dimension("device-fingerprint", fp_results),
            self._score_dimension("sla-commitment", sla_results),
        ]

        overall_score = self._compute_overall_score(dimension_scores)
        overall_status = self.determine_overall_pass(dimension_scores, {})

        tool_name = tool_config.get("tool_name", "unknown")
        return OverallCheckResult(
            tool_name=tool_name,
            overall_pass=overall_status == "pass",
            overall_status=overall_status,
            dimension_scores=dimension_scores,
            overall_score=overall_score,
        )

    def _run_api_checks(self, tool_config: dict[str, Any]) -> list[ApiDataLeakResult]:
        """Run all API data leak checks."""
        results = []
        api_config = tool_config.get("api_config", tool_config)
        results.append(self.api_checker.check_sensitive_field_exposure(api_config))
        results.append(self.api_checker.check_data_flow_topology(api_config))
        results.append(self.api_checker.check_third_party_service_isolation(api_config))
        return results

    def _run_fingerprint_checks(self, tool_config: dict[str, Any]) -> list[FingerprintResult]:
        """Run all device fingerprint checks."""
        results = []
        # Check both device_config sub-key and top-level (for flat configs)
        device_cfg = tool_config.get("device_config", tool_config)
        results.append(self.fingerprint_checker.check_webgl_fingerprint(device_cfg))
        results.append(self.fingerprint_checker.check_canvas_fingerprint(device_cfg))
        results.append(self.fingerprint_checker.check_ua_collection(device_cfg))
        return results

    def _run_sla_checks(self, tool_config: dict[str, Any]) -> list[SlaResult]:
        """Run all SLA checks."""
        results = []
        sla_text = tool_config.get("sla_document", tool_config.get("sla", ""))
        results.append(self.sla_checker.check_data_residency_commitment(sla_text))
        results.append(self.sla_checker.check_training_data_prohibition(sla_text))
        results.append(self.sla_checker.check_service_availability_commitment(sla_text))
        return results

    def _score_dimension(
        self, dimension_id: str, results: list[Any]
    ) -> DimensionScore:
        """Compute a dimension score from check results."""
        if dimension_id == "api-data-leak":
            score = self.api_checker.compute_api_leak_score(results)
        elif dimension_id == "device-fingerprint":
            score = self.fingerprint_checker.compute_fingerprint_score(results)
        elif dimension_id == "sla-commitment":
            score = self.sla_checker.compute_sla_score(results)
        else:
            score = 0.0

        # Find threshold
        dim_cfg = self._find_dim_config(
            self.config.get("dimensions", []), dimension_id
        )
        threshold = dim_cfg.get("threshold", 70.0) if dim_cfg else 70.0

        passed = score >= threshold
        status = "pass" if passed else "fail"
        findings = [r.finding for r in results if not r.passed]

        # Determine highest severity among check results
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        worst_severity = "low"
        worst_rank = 3
        for r in results:
            rank = severity_rank.get(r.severity, 3)
            if rank < worst_rank:
                worst_rank = rank
                worst_severity = r.severity

        return DimensionScore(
            dimension_id=dimension_id,
            score=score,
            passed=passed,
            status=status,
            findings=findings,
            severity=worst_severity,
        )

    def compute_dimension_scores(self, results: dict[str, list[Any]]) -> list[DimensionScore]:
        """Compute scores for all dimensions from raw check results."""
        dimension_scores: list[DimensionScore] = []
        for dim_id in ["api-data-leak", "device-fingerprint", "sla-commitment"]:
            dim_results = results.get(dim_id, [])
            dimension_scores.append(self._score_dimension(dim_id, dim_results))
        return dimension_scores

    def determine_overall_pass(
        self,
        dimension_scores: list[DimensionScore],
        _thresholds: dict[str, float] | None = None,
    ) -> str:
        """
        Determine overall pass/pending/fail status.
        - pass: all dimensions pass
        - fail: any dimension fails with critical severity
        - pending: other cases
        """
        if all(ds.passed for ds in dimension_scores):
            return "pass"

        # Check for critical failures
        for ds in dimension_scores:
            if not ds.passed:
                # Use severity from the check result (per-rule severity), not from dimension config
                if ds.severity == "critical":
                    return "fail"

        return "pending"

    def generate_dimension_report(
        self, dimension_scores: list[DimensionScore]
    ) -> dict[str, Any]:
        """Generate structured dimension-level report."""
        return {
            "dimensions": [
                {
                    "dimension_id": ds.dimension_id,
                    "score": ds.score,
                    "status": ds.status,
                    "severity": ds.severity,
                    "findings": ds.findings,
                }
                for ds in dimension_scores
            ]
        }

    def _compute_overall_score(self, dimension_scores: list[DimensionScore]) -> float:
        """Compute unweighted average overall score."""
        if not dimension_scores:
            return 0.0
        return round(sum(ds.score for ds in dimension_scores) / len(dimension_scores), 2)