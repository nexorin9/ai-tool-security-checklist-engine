"""
Tests for check_engine.py — M3 Detection Engine Layer
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from ai_tool_security_checklist_engine.check_engine import (
    ApiDataLeakChecker,
    ApiDataLeakResult,
    DeviceFingerprintChecker,
    FingerprintResult,
    SlaCommitmentChecker,
    SlaResult,
    ChecklistEngine,
    DimensionScore,
    OverallCheckResult,
)


# ---------------------------------------------------------------------------
# ApiDataLeakChecker Tests
# ---------------------------------------------------------------------------


class TestApiDataLeakChecker:
    """Tests for ApiDataLeakChecker."""

    def test_check_sensitive_field_exposure_no_issue(self):
        """No sensitive fields → pass."""
        checker = ApiDataLeakChecker({"threshold": 70.0})
        config = {
            "api_body": {"name": "张三", "department": "内科"},
            "endpoint_url": "https://hospital.example.com/api/patient",
        }
        result = checker.check_sensitive_field_exposure(config)
        assert result.rule_id == "api-sensitives-field-check"
        assert result.passed is True
        assert result.score == 100.0

    def test_check_sensitive_field_exposure_with_phone(self):
        """Phone field sent to third party → fail."""
        checker = ApiDataLeakChecker({"threshold": 70.0})
        config = {
            "api_body": {"phone": "13800138000", "diagnosis": "感冒"},
            "endpoint_url": "https://aliyun.example.com/api/submit",
        }
        result = checker.check_sensitive_field_exposure(config)
        assert result.passed is False
        assert result.score < 100.0
        assert "phone" in result.finding

    def test_check_sensitive_field_exposure_nested(self):
        """Nested sensitive fields should be detected."""
        checker = ApiDataLeakChecker({"threshold": 70.0})
        config = {
            "api_body": {
                "patient": {
                    "id_card": "110101199001011234",
                    "phone": "13900001111"
                }
            },
            "endpoint_url": "https://tencent.example.com/api/data",
        }
        result = checker.check_sensitive_field_exposure(config)
        assert result.passed is False
        assert result.score <= 60.0  # 2 fields × 20 deduction = 60

    def test_check_data_flow_topology_clean(self):
        """Data flow without overseas nodes → pass."""
        checker = ApiDataLeakChecker({"threshold": 70.0})
        config = {
            "data_flow": [
                {"node": "hospital-server", "region": "中国大陆"},
                {"node": "domestic-db", "region": "华东"},
            ]
        }
        result = checker.check_data_flow_topology(config)
        assert result.passed is True
        assert result.score == 100.0

    def test_check_data_flow_topology_overseas(self):
        """Data flow with overseas nodes → fail."""
        checker = ApiDataLeakChecker({"threshold": 70.0})
        config = {
            "data_flow": [
                {"node": "hospital-server", "region": "中国大陆"},
                {"node": "us-west-2", "region": "US"},
            ]
        }
        result = checker.check_data_flow_topology(config)
        assert result.passed is False
        assert result.score < 75.0

    def test_check_third_party_service_isolation_enabled(self):
        """Isolation enabled → pass."""
        checker = ApiDataLeakChecker({"threshold": 70.0})
        config = {
            "third_party_calls": ["https://api.weather.com"],
            "isolation": "enabled",
        }
        result = checker.check_third_party_service_isolation(config)
        assert result.passed is True
        assert result.score == 100.0

    def test_check_third_party_service_isolation_disabled(self):
        """Isolation disabled → fail."""
        checker = ApiDataLeakChecker({"threshold": 75.0})
        config = {
            "third_party_calls": ["https://openai.example.com/api"],
            "isolation": "disabled",
        }
        result = checker.check_third_party_service_isolation(config)
        assert result.passed is False
        assert result.score < 75.0

    def test_compute_api_leak_score(self):
        """Weighted score computation."""
        checker = ApiDataLeakChecker()
        results = [
            ApiDataLeakResult("r1", True, 100.0, "ok", "critical", {}),
            ApiDataLeakResult("r2", False, 40.0, "found", "high", {}),
        ]
        score = checker.compute_api_leak_score(results)
        # critical:0.5*100 + high:0.3*40 = 50+12 = 62; weight=0.8; 62/0.8=77.5
        assert 70.0 <= score <= 80.0

    def test_compute_api_leak_score_empty(self):
        """Empty results → 0."""
        checker = ApiDataLeakChecker()
        assert checker.compute_api_leak_score([]) == 0.0


# ---------------------------------------------------------------------------
# DeviceFingerprintChecker Tests
# ---------------------------------------------------------------------------


class TestDeviceFingerprintChecker:
    """Tests for DeviceFingerprintChecker."""

    def test_check_webgl_fingerprint_clean(self):
        """No WebGL fields → pass."""
        checker = DeviceFingerprintChecker({"threshold": 60.0})
        config = {"app_version": "1.0.0", "os": "iOS 17"}
        result = checker.check_webgl_fingerprint(config)
        assert result.passed is True
        assert result.score == 100.0

    def test_check_webgl_fingerprint_collected(self):
        """WebGL fields present → score deduction."""
        checker = DeviceFingerprintChecker({"threshold": 60.0})
        config = {
            "webgl_renderer": "Apple GPU",
            "webgl_vendor": "Apple Inc.",
            "app_version": "1.0.0",
        }
        result = checker.check_webgl_fingerprint(config)
        assert result.passed is False
        assert result.score == 50.0

    def test_check_canvas_fingerprint_clean(self):
        """No canvas fields → pass."""
        checker = DeviceFingerprintChecker({"threshold": 60.0})
        config = {"screen_size": "390x844", "timezone": "Asia/Shanghai"}
        result = checker.check_canvas_fingerprint(config)
        assert result.passed is True
        assert result.score == 100.0

    def test_check_canvas_fingerprint_collected(self):
        """Canvas fingerprint field → fail (threshold > 70)."""
        checker = DeviceFingerprintChecker({"threshold": 75.0})
        config = {"device_config": {"canvas_fingerprint": "abc123hash"}}
        result = checker.check_canvas_fingerprint(config)
        assert result.passed is False
        assert result.score <= 70.0

    def test_check_ua_collection_clean(self):
        """Minimal UA → pass."""
        checker = DeviceFingerprintChecker({"threshold": 60.0})
        config = {"app_name": "hospital_app", "version": "1.0"}
        result = checker.check_ua_collection(config)
        assert result.passed is True
        assert result.score == 100.0

    def test_check_ua_collection_excessive(self):
        """Excessive UA collection → fail (threshold > 70)."""
        checker = DeviceFingerprintChecker({"threshold": 75.0})
        config = {
            "ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
            "ua_full": "full user agent string here",
        }
        result = checker.check_ua_collection(config)
        assert result.passed is False
        assert result.score <= 70.0

    def test_map_to_pipl_minimization_rule(self):
        """Rule mapping returns correct principle text."""
        checker = DeviceFingerprintChecker()
        rule = checker.map_to_pipl_minimization_rule("webgl_renderer")
        assert "最小化原则" in rule
        rule2 = checker.map_to_pipl_minimization_rule("unknown_field")
        assert "最小化原则" in rule2

    def test_compute_fingerprint_score(self):
        """Weighted score across fingerprint checks."""
        checker = DeviceFingerprintChecker()
        results = [
            FingerprintResult("r1", True, 100.0, "ok", "medium", {}),
            FingerprintResult("r2", False, 40.0, "found", "high", {}),
        ]
        score = checker.compute_fingerprint_score(results)
        # medium:0.15*100 + high:0.3*40 = 15+12=27; weight=0.45; 27/0.45=60.0
        assert score == 60.0


# ---------------------------------------------------------------------------
# SlaCommitmentChecker Tests
# ---------------------------------------------------------------------------


class TestSlaCommitmentChecker:
    """Tests for SlaCommitmentChecker."""

    def test_parse_sla_document_with_content(self):
        """SLA text parsed into structured summary."""
        checker = SlaCommitmentChecker()
        sla = "数据仅存储于中国大陆，不会将用户数据用于模型训练，可用性99.9%"
        result = checker.parse_sla_document(sla)
        assert result["has_content"] is True
        assert len(result["keywords_found"]["data_residency"]) > 0
        assert len(result["keywords_found"]["training_prohibition"]) > 0

    def test_parse_sla_document_empty(self):
        """Empty SLA text."""
        checker = SlaCommitmentChecker()
        result = checker.parse_sla_document("")
        assert result["has_content"] is False

    def test_check_data_residency_commitment_found(self):
        """Data residency commitment found → pass."""
        checker = SlaCommitmentChecker({"threshold": 65.0})
        sla = "数据仅存储于中国大陆境内，不会上传至境外服务器"
        result = checker.check_data_residency_commitment(sla)
        assert result.passed is True
        assert result.score >= 100.0

    def test_check_data_residency_commitment_missing(self):
        """No data residency commitment → fail."""
        checker = SlaCommitmentChecker({"threshold": 65.0})
        sla = "服务可用性99.9%，联系我们 support@example.com"
        result = checker.check_data_residency_commitment(sla)
        assert result.passed is False
        assert result.score < 65.0

    def test_check_training_data_prohibition_found(self):
        """Training prohibition clause found → pass."""
        checker = SlaCommitmentChecker({"threshold": 65.0})
        sla = "我们承诺不会将用户数据用于模型训练或机器学习"
        result = checker.check_training_data_prohibition(sla)
        assert result.passed is True
        assert result.score >= 100.0

    def test_check_training_data_prohibition_missing(self):
        """No training prohibition → heavy penalty, fail."""
        checker = SlaCommitmentChecker({"threshold": 65.0})
        sla = "数据仅存储于中国大陆"
        result = checker.check_training_data_prohibition(sla)
        assert result.passed is False
        assert result.score <= 50.0

    def test_check_service_availability_found(self):
        """Availability commitment found → pass."""
        checker = SlaCommitmentChecker({"threshold": 65.0})
        sla = "提供服务可用性99.95%的SLA"
        result = checker.check_service_availability_commitment(sla)
        assert result.passed is True

    def test_check_service_availability_missing(self):
        """No availability clause → fail (threshold > 80)."""
        checker = SlaCommitmentChecker({"threshold": 85.0})
        sla = "数据存储在中国大陆"
        result = checker.check_service_availability_commitment(sla)
        assert result.passed is False

    def test_compute_sla_score(self):
        """Weighted SLA score."""
        checker = SlaCommitmentChecker()
        results = [
            SlaResult("r1", True, 100.0, "ok", "critical", {}),
            SlaResult("r2", False, 20.0, "missing", "critical", {}),
        ]
        score = checker.compute_sla_score(results)
        # critical weight 0.5 each: 0.5*100 + 0.5*20 = 60; weight 1.0 → 60.0
        assert score == 60.0


# ---------------------------------------------------------------------------
# ChecklistEngine Tests
# ---------------------------------------------------------------------------


class TestChecklistEngine:
    """Tests for the unified ChecklistEngine."""

    @pytest.fixture
    def default_config(self):
        """Default checklist config."""
        return {
            "dimensions": [
                {
                    "dimension_id": "api-data-leak",
                    "name": "API数据外泄风险",
                    "threshold": 70.0,
                    "severity": "critical",
                },
                {
                    "dimension_id": "device-fingerprint",
                    "name": "设备指纹收集最小化",
                    "threshold": 60.0,
                    "severity": "high",
                },
                {
                    "dimension_id": "sla-commitment",
                    "name": "SLA与数据驻留承诺",
                    "threshold": 65.0,
                    "severity": "high",
                },
            ]
        }

    def test_engine_initialization(self, default_config):
        """Engine initializes all three checkers."""
        engine = ChecklistEngine(default_config)
        assert engine.api_checker is not None
        assert engine.fingerprint_checker is not None
        assert engine.sla_checker is not None

    def test_run_all_checks_clean_config(self, default_config):
        """Clean config → all dimensions pass."""
        engine = ChecklistEngine(default_config)
        tool_config = {
            "tool_name": "预问诊AI",
            "api_config": {
                "api_body": {"name": "张三", "department": "内科"},
                "endpoint_url": "https://hospital.example.com/api",
                "data_flow": [{"node": "hospital-server", "region": "中国大陆"}],
                "isolation": "enabled",
            },
            "device_config": {"app_version": "1.0.0"},
            "sla_document": "数据仅存储于中国大陆，不用于训练，可用性99.9%",
        }
        result = engine.run_all_checks(tool_config)
        assert isinstance(result, OverallCheckResult)
        assert result.tool_name == "预问诊AI"
        assert len(result.dimension_scores) == 3
        # All clean → all pass
        for ds in result.dimension_scores:
            assert ds.passed is True

    def test_run_all_checks_failing_config(self, default_config):
        """Failing config → overall fail."""
        engine = ChecklistEngine(default_config)
        tool_config = {
            "tool_name": "处方审核AI",
            "api_config": {
                "api_body": {
                    "patient": {
                        "phone": "13800138000",
                        "id_card": "110101199001011234"
                    }
                },
                "endpoint_url": "https://aliyun.example.com/api",
                "data_flow": [{"node": "us-west-2", "region": "US"}],
                "isolation": "disabled",
            },
            "device_config": {
                "webgl_renderer": "Apple GPU",
                "canvas_fingerprint": "hash123",
            },
            "sla_document": "无任何条款",
        }
        result = engine.run_all_checks(tool_config)
        assert result.overall_pass is False
        assert result.overall_status == "fail"
        # api-data-leak and sla-commitment should fail (critical severity dimensions)
        for ds in result.dimension_scores:
            if ds.dimension_id in ("api-data-leak", "sla-commitment"):
                assert ds.passed is False, f"{ds.dimension_id} should fail"

    def test_compute_dimension_scores(self, default_config):
        """compute_dimension_scores from raw results dict."""
        engine = ChecklistEngine(default_config)
        api_results = [
            ApiDataLeakResult("r1", True, 100.0, "ok", "critical", {}),
        ]
        results = {
            "api-data-leak": api_results,
            "device-fingerprint": [],
            "sla-commitment": [],
        }
        scores = engine.compute_dimension_scores(results)
        assert len(scores) == 3

    def test_determine_overall_pass_all_pass(self, default_config):
        """All pass → overall pass."""
        engine = ChecklistEngine(default_config)
        scores = [
            DimensionScore("api-data-leak", 80.0, True, "pass", []),
            DimensionScore("device-fingerprint", 70.0, True, "pass", []),
            DimensionScore("sla-commitment", 75.0, True, "pass", []),
        ]
        assert engine.determine_overall_pass(scores, {}) == "pass"

    def test_determine_overall_pass_critical_fail(self, default_config):
        """Critical failure → overall fail."""
        engine = ChecklistEngine(default_config)
        scores = [
            DimensionScore("api-data-leak", 50.0, False, "fail", [], severity="critical"),
            DimensionScore("device-fingerprint", 70.0, True, "pass", []),
            DimensionScore("sla-commitment", 75.0, True, "pass", []),
        ]
        assert engine.determine_overall_pass(scores, {}) == "fail"

    def test_determine_overall_pass_pending(self, default_config):
        """Non-critical failure → pending."""
        engine = ChecklistEngine(default_config)
        scores = [
            DimensionScore("api-data-leak", 50.0, False, "fail", []),
            DimensionScore("device-fingerprint", 70.0, True, "pass", []),
            DimensionScore("sla-commitment", 75.0, True, "pass", []),
        ]
        assert engine.determine_overall_pass(scores, {}) == "pending"

    def test_generate_dimension_report(self, default_config):
        """Report structure contains all dimensions."""
        engine = ChecklistEngine(default_config)
        scores = [
            DimensionScore("api-data-leak", 80.0, True, "pass", []),
            DimensionScore("device-fingerprint", 70.0, True, "pass", []),
            DimensionScore("sla-commitment", 75.0, True, "pass", []),
        ]
        report = engine.generate_dimension_report(scores)
        assert "dimensions" in report
        assert len(report["dimensions"]) == 3

    def test_compute_overall_score(self, default_config):
        """Average of dimension scores."""
        engine = ChecklistEngine(default_config)
        scores = [
            DimensionScore("api-data-leak", 80.0, True, "pass", []),
            DimensionScore("device-fingerprint", 70.0, True, "pass", []),
            DimensionScore("sla-commitment", 75.0, True, "pass", []),
        ]
        overall = engine._compute_overall_score(scores)
        assert overall == 75.0

    def test_empty_tool_name(self, default_config):
        """Missing tool_name → 'unknown'."""
        engine = ChecklistEngine(default_config)
        tool_config = {
            "api_config": {
                "api_body": {},
                "endpoint_url": "https://example.com/api",
            },
            "sla_document": "",
        }
        result = engine.run_all_checks(tool_config)
        assert result.tool_name == "unknown"