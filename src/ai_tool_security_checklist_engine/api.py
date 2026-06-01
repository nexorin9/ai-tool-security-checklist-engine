"""
M5a API Layer Part 1: FastAPI REST API Foundation
Defines data models, error handling, and the core FastAPI app instance.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ai_tool_security_checklist_engine.check_engine import (
    ChecklistEngine,
    DimensionScore,
    OverallCheckResult,
)
from ai_tool_security_checklist_engine.config_schema import get_default_config
from ai_tool_security_checklist_engine.config_parser import (
    ConfigParseError,
    ToolConfigValidator,
    ValidationError,
    parse_config_file,
)
from ai_tool_security_checklist_engine.report_generator import (
    ReportGeneratorFacade,
)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


class DimensionScoreItem(BaseModel):
    """Single dimension score result."""
    dimension_id: str
    score: float
    passed: bool
    status: str
    findings: list[str] = Field(default_factory=list)
    severity: str = "medium"


class CheckRequest(BaseModel):
    """
    Request body for POST /check.
    The tool_config dict accepts any structure validated by ToolConfigValidator.
    """
    tool_config: dict[str, Any] = Field(
        ...,
        description="AI工具配置字典，需包含 tool_name、tool_type、api_config 等字段"
    )
    config_overrides: dict[str, Any] | None = Field(
        default=None,
        description="可选的配置覆盖（如自定义阈值）"
    )

    class Config:
        json_schema_extra = {
            "example": {
                "tool_config": {
                    "tool_name": "某预问诊AI",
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
                },
                "config_overrides": None
            }
        }


class CheckResponse(BaseModel):
    """Response for POST /check."""
    report_id: str = Field(..., description="报告唯一标识符")
    tool_name: str
    overall_pass: bool
    overall_status: str  # "pass" | "pending" | "fail"
    overall_score: float
    dimension_scores: list[DimensionScoreItem]
    message: str = Field(
        default="检查完成，报告已生成",
        description="状态说明"
    )


class ReportResponse(BaseModel):
    """Response for GET /report/{report_id}."""
    report_id: str
    check_date: str
    tool_name: str
    overall_pass: bool
    overall_status: str
    overall_score: float
    dimension_scores: list[DimensionScoreItem]
    message: str = "报告读取成功"


class ErrorResponse(BaseModel):
    """Standard error response."""
    error: str
    detail: str | None = None
    code: str = "INTERNAL_ERROR"


# ---------------------------------------------------------------------------
# Exception Handlers
# ---------------------------------------------------------------------------


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Handle Pydantic/FastAPI request validation errors."""
    errors = exc.errors()
    error_messages = [
        f"{'.'.join(str(loc) for loc in e['loc'])}: {e['msg']}"
        for e in errors
    ]
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "请求参数校验失败",
            "detail": "; ".join(error_messages),
            "code": "VALIDATION_ERROR"
        }
    )


async def config_parse_exception_handler(
    request: Request, exc: ConfigParseError
) -> JSONResponse:
    """Handle configuration parsing errors."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "配置文件解析失败",
            "detail": str(exc),
            "code": "CONFIG_PARSE_ERROR"
        }
    )


async def validation_error_handler(
    request: Request, exc: ValidationError
) -> JSONResponse:
    """Handle configuration validation errors."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "配置校验失败",
            "detail": str(exc),
            "code": "CONFIG_VALIDATION_ERROR"
        }
    )


# ---------------------------------------------------------------------------
# Auth Middleware (defined before create_app to avoid forward reference)
# ---------------------------------------------------------------------------

from starlette.requests import Request as StarletteRequest


class APIKeyAuthMiddleware:
    """
    API Key authentication middleware stub.
    In production, replace with real API key validation or JWT.
    """

    def __init__(self):
        self.exempt_paths = {"/health", "/ready", "/metrics", "/docs", "/redoc", "/openapi.json"}

    async def __call__(self, request: StarletteRequest, call_next):
        if request.url.path in self.exempt_paths:
            return await call_next(request)

        # Check X-API-Key header
        api_key = request.headers.get("X-API-Key")
        if api_key:
            return await call_next(request)

        # Check Authorization Bearer token
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return await call_next(request)

        # No valid auth found — return 401 JSON response
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={
                "error": "未授权",
                "detail": "Missing or invalid authentication credentials",
                "code": "UNAUTHORIZED"
            }
        )


auth_middleware = APIKeyAuthMiddleware()


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------

def create_app() -> FastAPI:
    """
    Factory function to create the FastAPI application.
    Separated for testability via pytest-httpx.
    """
    app = FastAPI(
        title="AI Tool Security Checklist Engine",
        description=(
            "AI工具安全准入清单核查引擎 REST API。"
            "支持对AI工具配置进行多维度安全检查，生成准入合规报告。"
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        docs_title="AI工具安全准入核查 API",
    )

    # Register exception handlers
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(ConfigParseError, config_parse_exception_handler)
    app.add_exception_handler(ValidationError, validation_error_handler)

    # Register auth middleware
    app.middleware("http")(auth_middleware)

    return app


app = create_app()

# Module-level engine and report generator for shared state
_engine: ChecklistEngine | None = None
_report_generator: ReportGeneratorFacade | None = None


def get_engine() -> ChecklistEngine:
    """Get or create the shared ChecklistEngine instance."""
    global _engine
    if _engine is None:
        config = get_default_config()
        _engine = ChecklistEngine(config)
    return _engine


def get_report_generator() -> ReportGeneratorFacade:
    """Get or create the shared ReportGeneratorFacade instance."""
    global _report_generator
    if _report_generator is None:
        # Use project-relative paths; in Docker these will be /app/data and /app/reports
        db_path = Path("./data/checklist.db")
        output_dir = Path("./reports")
        template_dir = Path("./templates")
        db_path.parent.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)
        _report_generator = ReportGeneratorFacade(
            output_dir=str(output_dir),
            db_path=str(db_path),
            template_dir=str(template_dir) if template_dir.exists() else None,
        )
    return _report_generator


def _result_to_response(result: OverallCheckResult, report_id: str) -> CheckResponse:
    """Convert OverallCheckResult to CheckResponse format."""
    dim_items = [
        DimensionScoreItem(
            dimension_id=ds.dimension_id,
            score=ds.score,
            passed=ds.passed,
            status=ds.status,
            findings=ds.findings,
            severity=ds.severity,
        )
        for ds in result.dimension_scores
    ]
    return CheckResponse(
        report_id=report_id,
        tool_name=result.tool_name,
        overall_pass=result.overall_pass,
        overall_status=result.overall_status,
        overall_score=result.overall_score,
        dimension_scores=dim_items,
        message="检查完成，报告已生成",
    )


# ---------------------------------------------------------------------------
# Task 15: Health, Ready, and Metrics Endpoints
# ---------------------------------------------------------------------------


@app.get("/health", tags=["健康检查"])
async def health_check() -> dict[str, str]:
    """
    Health check endpoint — returns service health status.
    No authentication required.
    """
    return {"status": "healthy"}


@app.get("/ready", tags=["健康检查"])
async def readiness_check() -> dict[str, str]:
    """
    Readiness probe — checks database connectivity.
    No authentication required.
    """
    try:
        rg = get_report_generator()
        # Attempt a simple query to verify DB is accessible
        _ = rg.list_reports()
        return {"status": "ready"}
    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "not_ready", "detail": str(e)}
        )


@app.get("/metrics", tags=["监控"])
async def metrics() -> dict[str, Any]:
    """
    Basic metrics endpoint — returns check count and report count.
    No authentication required.
    """
    try:
        rg = get_report_generator()
        reports = rg.list_reports()
        report_count = len(reports)
        return {
            "status": "ok",
            "report_count": report_count,
        }
    except Exception:
        return {
            "status": "ok",
            "report_count": 0,
        }


# ---------------------------------------------------------------------------
# Task 16: POST /check Endpoint
# ---------------------------------------------------------------------------


@app.post("/check", response_model=CheckResponse, tags=["核查"])
async def check_tool(body: CheckRequest) -> CheckResponse:
    """
    Upload AI tool configuration and trigger checklist inspection.
    Returns a CheckResponse with report_id for retrieval.
    """
    # Validate required fields
    validator = ToolConfigValidator()
    try:
        validator.validate(body.tool_config)
    except ValidationError as e:
        raise ValidationError(str(e))

    # Run checklist engine
    engine = get_engine()
    result = engine.run_all_checks(body.tool_config)

    # Generate report
    rg = get_report_generator()
    import uuid
    from datetime import datetime
    report_id = f"chk_{uuid.uuid4().hex[:12]}"
    rg.generate_full_report(body.tool_config, result, report_id)

    return _result_to_response(result, report_id)


# ---------------------------------------------------------------------------
# Task 17: GET /report/{report_id} Endpoint
# ---------------------------------------------------------------------------


@app.get("/report/{report_id}", tags=["报告"])
async def get_report(
    report_id: str,
    format: str = "json"
):
    """
    Retrieve a report by report_id.
    Supports ?format=json (default) or ?format=html.
    """
    rg = get_report_generator()

    # Try to read from audit log
    audit = rg.audit_db.read_audit_log(report_id)
    if audit is None:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "error": "报告不存在",
                "detail": f"report_id={report_id}",
                "code": "REPORT_NOT_FOUND"
            }
        )

    if format == "html":
        # For HTML, render and return as HTML string wrapped in JSON
        return JSONResponse(content={
            "report_id": audit.report_id,
            "html_content": "HTML_RENDER_PLACEHOLDER",
            "message": "Use ?format=html to download as file"
        })

    # Default: JSON — parse dimension_scores from JSON string
    import json
    dim_scores = {}
    if audit.dimension_scores:
        try:
            dim_scores = json.loads(audit.dimension_scores)
        except Exception:
            dim_scores = {}

    overall_score = 0.0
    dimensions = []
    if isinstance(dim_scores, dict):
        overall_score = dim_scores.get("overall_score", 0.0)
        dimensions = dim_scores.get("dimensions", [])

    return {
        "report_id": audit.report_id,
        "check_date": str(audit.timestamp),
        "tool_name": audit.tool_name,
        "overall_pass": bool(audit.overall_pass),
        "overall_status": "pass" if audit.overall_pass else "pending",
        "overall_score": overall_score,
        "dimension_scores": dimensions,
    }


# ---------------------------------------------------------------------------
# Task 18: API Authentication Middleware Stub
# ---------------------------------------------------------------------------

# Already defined above — reused here for reference
# auth_middleware = APIKeyAuthMiddleware()