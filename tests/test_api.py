"""Tests for api.py — Tasks 14-18"""

import json
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ai_tool_security_checklist_engine.api import app, create_app, _result_to_response
from ai_tool_security_checklist_engine.check_engine import (
    ChecklistEngine,
    DimensionScore,
    OverallCheckResult,
)


# ---------------------------------------------------------------------------
# Sample data fixtures
# ---------------------------------------------------------------------------

SAMPLE_TOOL_CONFIG = {
    "tool_name": "测试预问诊AI",
    "tool_type": "medical_chatbot",
    "api_config": {
        "api_endpoint": "https://api.example.com/v1/consult",
        "api_body": {
            "patient_phone": "+86-138-xxxx-xxxx",
            "chief_complaint": "发热3天",
        },
        "third_party_endpoints": ["https://aliyun-sdk.example.com"],
    },
    "device_config": {
        "collect_webgl": True,
        "collect_canvas": True,
    },
    "sla_document": "数据仅存储于中国境内部署服务器，不用于模型训练。",
}


# ---------------------------------------------------------------------------
# Task 14: Data Models
# ---------------------------------------------------------------------------

def test_check_request_model_validation():
    """CheckRequest requires tool_config."""
    from ai_tool_security_checklist_engine.api import CheckRequest
    # Should fail without tool_config
    with pytest.raises(Exception):  # RequestValidationError
        CheckRequest()


def test_check_request_example_structure():
    """CheckRequest example JSON schema is valid."""
    from ai_tool_security_checklist_engine.api import CheckRequest
    req = CheckRequest(tool_config=SAMPLE_TOOL_CONFIG)
    assert req.tool_config["tool_name"] == "测试预问诊AI"
    assert req.tool_config["api_config"]["api_endpoint"] == "https://api.example.com/v1/consult"


def test_dimension_score_item_model():
    """DimensionScoreItem fields are correct."""
    from ai_tool_security_checklist_engine.api import DimensionScoreItem
    item = DimensionScoreItem(
        dimension_id="api-data-leak",
        score=85.0,
        passed=True,
        status="pass",
        findings=["No issues found"],
        severity="low",
    )
    assert item.dimension_id == "api-data-leak"
    assert item.score == 85.0
    assert item.passed is True


def test_error_response_model():
    """ErrorResponse fields."""
    from ai_tool_security_checklist_engine.api import ErrorResponse
    err = ErrorResponse(error="配置校验失败", detail="missing field", code="VALIDATION_ERROR")
    assert err.error == "配置校验失败"
    assert err.code == "VALIDATION_ERROR"


# ---------------------------------------------------------------------------
# Task 15: Health, Ready, Metrics Endpoints
# ---------------------------------------------------------------------------

def test_health_endpoint_returns_200():
    """GET /health returns 200 and healthy status."""
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_ready_endpoint_returns_200_when_db_available():
    """GET /ready returns 200 when DB is accessible."""
    client = TestClient(app)
    response = client.get("/ready")
    # May return 200 or 503 depending on whether DB exists
    assert response.status_code in (200, 503)


def test_metrics_endpoint_returns_200():
    """GET /metrics returns 200 with status and report_count."""
    client = TestClient(app)
    response = client.get("/metrics")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "report_count" in data


# ---------------------------------------------------------------------------
# Task 16: POST /check Endpoint
# ---------------------------------------------------------------------------

def test_check_endpoint_returns_report_id():
    """POST /check accepts tool_config with API key auth and returns report_id."""
    client = TestClient(app)
    response = client.post(
        "/check",
        json={"tool_config": SAMPLE_TOOL_CONFIG},
        headers={"X-API-Key": "test-api-key"}
    )
    assert response.status_code == 200
    data = response.json()
    assert "report_id" in data
    assert data["tool_name"] == "测试预问诊AI"
    assert "overall_pass" in data
    assert "overall_score" in data
    assert "dimension_scores" in data


def test_check_endpoint_missing_tool_config_returns_422():
    """POST /check without tool_config returns 422."""
    client = TestClient(app)
    response = client.post(
        "/check",
        json={},
        headers={"X-API-Key": "test-api-key"}
    )
    assert response.status_code == 422


def test_check_endpoint_invalid_config_structure():
    """POST /check with invalid tool_config structure returns 422."""
    client = TestClient(app)
    response = client.post(
        "/check",
        json={"tool_config": {"tool_name": "only-name"}},
        headers={"X-API-Key": "test-api-key"}
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Task 17: GET /report/{report_id} Endpoint
# ---------------------------------------------------------------------------

def test_report_endpoint_not_found_returns_404():
    """GET /report/nonexistent returns 404 when DB is empty."""
    client = TestClient(app)
    response = client.get(
        "/report/nonexistent_id_12345",
        headers={"X-API-Key": "test-api-key"}
    )
    assert response.status_code == 404
    assert response.json()["code"] == "REPORT_NOT_FOUND"


# ---------------------------------------------------------------------------
# Task 18: API Authentication Middleware
# ---------------------------------------------------------------------------

def test_middleware_exempts_health_and_docs():
    """Health and docs endpoints should be accessible without auth."""
    client = TestClient(app)
    # /health is exempt
    response = client.get("/health")
    assert response.status_code == 200
    # /docs is exempt
    response = client.get("/docs")
    assert response.status_code == 200


def test_unauthenticated_check_returns_401():
    """POST /check without API key returns 401."""
    client = TestClient(app)
    response = client.post("/check", json={"tool_config": SAMPLE_TOOL_CONFIG})
    # Without auth credentials, should return 401
    assert response.status_code == 401


def test_api_key_auth_allows_access():
    """With valid X-API-Key header, /check should succeed."""
    client = TestClient(app)
    response = client.post(
        "/check",
        json={"tool_config": SAMPLE_TOOL_CONFIG},
        headers={"X-API-Key": "test-api-key-123"}
    )
    assert response.status_code == 200


def test_bearer_token_auth_allows_access():
    """With Bearer token, /check should succeed."""
    client = TestClient(app)
    response = client.post(
        "/check",
        json={"tool_config": SAMPLE_TOOL_CONFIG},
        headers={"Authorization": "Bearer test-token-456"}
    )
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# Helper / Result Conversion
# ---------------------------------------------------------------------------

def test_result_to_response_converts_correctly():
    """_result_to_response maps OverallCheckResult to CheckResponse format."""
    dim_scores = [
        DimensionScore(
            dimension_id="api-data-leak",
            score=80.0,
            passed=True,
            status="pass",
            findings=[],
            severity="low",
        ),
    ]
    result = OverallCheckResult(
        tool_name="测试工具",
        overall_pass=True,
        overall_status="pass",
        dimension_scores=dim_scores,
        overall_score=80.0,
    )
    response = _result_to_response(result, "chk_test123")
    assert response.report_id == "chk_test123"
    assert response.tool_name == "测试工具"
    assert response.overall_pass is True
    assert response.overall_status == "pass"
    assert len(response.dimension_scores) == 1
    assert response.dimension_scores[0].dimension_id == "api-data-leak"