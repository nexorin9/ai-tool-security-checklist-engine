"""Tests for report_generator.py - AuditLogDatabase and JsonReportGenerator"""

import pytest
import tempfile
import os
import sys
import json as json_lib
from pathlib import Path

# Add src to path for imports
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

from ai_tool_security_checklist_engine.report_generator import AuditLogDatabase, AuditLogEntry, JsonReportGenerator, HtmlReportGenerator
from ai_tool_security_checklist_engine.check_engine import (
    OverallCheckResult,
    DimensionScore,
)


class TestAuditLogDatabase:
    """Test AuditLogDatabase class"""

    def test_init_creates_table(self, tmp_path):
        """Test database initialization creates correct table structure"""
        db_path = str(tmp_path / "test.db")
        db = AuditLogDatabase(db_path)

        assert Path(db_path).exists()
        with __import__("sqlite3").connect(db_path) as conn:
            cursor = conn.execute("""
                SELECT name FROM sqlite_master
                WHERE type='table' AND name='audit_logs'
            """)
            assert cursor.fetchone() is not None

    def test_write_and_read_audit_log(self, tmp_path):
        """Test writing and reading audit log"""
        db_path = str(tmp_path / "test.db")
        db = AuditLogDatabase(db_path)

        check_results = {
            "tool_name": "test-ai-tool",
            "dimension_scores": {
                "api-data-leak": 85,
                "device-fingerprint": 90,
                "sla-commitment": 75
            },
            "overall_pass": True
        }

        db.write_audit_log("report-001", check_results)
        entry = db.read_audit_log("report-001")

        assert entry is not None
        assert entry.report_id == "report-001"
        assert entry.tool_name == "test-ai-tool"
        assert entry.overall_pass is True
        import json
        scores = json.loads(entry.dimension_scores)
        assert scores["api-data-leak"] == 85

    def test_write_audit_log_not_pass(self, tmp_path):
        """Test writing audit log with overall_pass=False"""
        db_path = str(tmp_path / "test.db")
        db = AuditLogDatabase(db_path)

        check_results = {
            "tool_name": "failing-tool",
            "dimension_scores": {"api-data-leak": 30},
            "overall_pass": False
        }

        db.write_audit_log("report-002", check_results)
        entry = db.read_audit_log("report-002")

        assert entry is not None
        assert entry.overall_pass is False

    def test_read_nonexistent_report(self, tmp_path):
        """Test reading non-existent report returns None"""
        db_path = str(tmp_path / "test.db")
        db = AuditLogDatabase(db_path)

        entry = db.read_audit_log("nonexistent")
        assert entry is None

    def test_query_by_tool_name(self, tmp_path):
        """Test querying audit logs by tool name"""
        db_path = str(tmp_path / "test.db")
        db = AuditLogDatabase(db_path)

        # Write two different tools
        db.write_audit_log("report-a", {
            "tool_name": "tool-alpha",
            "dimension_scores": "{}",
            "overall_pass": True
        })
        db.write_audit_log("report-b", {
            "tool_name": "tool-beta",
            "dimension_scores": "{}",
            "overall_pass": False
        })
        db.write_audit_log("report-c", {
            "tool_name": "tool-alpha",
            "dimension_scores": "{}",
            "overall_pass": True
        })

        results = db.query_audit_logs(tool_name="tool-alpha")
        assert len(results) == 2
        assert all(r.tool_name == "tool-alpha" for r in results)

    def test_query_by_date_range(self, tmp_path):
        """Test querying audit logs by date range"""
        db_path = str(tmp_path / "test.db")
        db = AuditLogDatabase(db_path)

        db.write_audit_log("report-1", {
            "tool_name": "tool-x",
            "dimension_scores": "{}",
            "overall_pass": True
        })

        # Query with a wide date range that definitely includes today
        from datetime import datetime, timedelta
        start_date = (datetime.now() - timedelta(days=1)).isoformat()
        end_date = (datetime.now() + timedelta(days=1)).isoformat()

        results = db.query_audit_logs(start_date=start_date, end_date=end_date)
        assert len(results) >= 1

    def test_query_all_logs(self, tmp_path):
        """Test querying all audit logs without filters"""
        db_path = str(tmp_path / "test.db")
        db = AuditLogDatabase(db_path)

        for i in range(5):
            db.write_audit_log(f"report-{i}", {
                "tool_name": f"tool-{i}",
                "dimension_scores": "{}",
                "overall_pass": i % 2 == 0
            })

        results = db.query_audit_logs()
        assert len(results) == 5

    def test_audit_log_entry_dataclass(self):
        """Test AuditLogEntry dataclass fields"""
        entry = AuditLogEntry(
            report_id="r1",
            timestamp="2024-01-01T00:00:00",
            tool_name="test",
            dimension_scores="{}",
            overall_pass=True
        )

        assert entry.report_id == "r1"
        assert entry.tool_name == "test"
        assert entry.overall_pass is True


class TestJsonReportGenerator:
    """Test JsonReportGenerator class"""

    def _make_check_result(self, overall_pass: bool = True) -> OverallCheckResult:
        """Helper to create an OverallCheckResult for testing"""
        return OverallCheckResult(
            tool_name="test-ai-tool",
            overall_pass=overall_pass,
            overall_status="pass" if overall_pass else "fail",
            dimension_scores=[
                DimensionScore(
                    dimension_id="api-data-leak",
                    score=85.0,
                    passed=True,
                    status="pass",
                    findings=[],
                    severity="low",
                ),
                DimensionScore(
                    dimension_id="device-fingerprint",
                    score=60.0,
                    passed=False,
                    status="fail",
                    findings=["发现 WebGL 相关字段: webgl_renderer"],
                    severity="medium",
                ),
                DimensionScore(
                    dimension_id="sla-commitment",
                    score=90.0,
                    passed=True,
                    status="pass",
                    findings=[],
                    severity="low",
                ),
            ],
            overall_score=78.33,
        )

    def test_generate_report_creates_correct_structure(self):
        """Test generate_report produces correct JSON structure"""
        gen = JsonReportGenerator()
        result = self._make_check_result()
        gen.generate_report(result, "report-001")

        report = json_lib.loads(gen.to_json_string())
        assert report["report_id"] == "report-001"
        assert report["tool_name"] == "test-ai-tool"
        assert report["overall_pass"] is True
        assert report["overall_status"] == "pass"
        assert "check_date" in report
        assert len(report["dimensions"]) == 3
        assert len(report["findings"]) == 1

    def test_to_json_string_is_valid_json(self):
        """Test to_json_string returns valid JSON"""
        gen = JsonReportGenerator()
        gen.generate_report(self._make_check_result(), "report-002")
        json_str = gen.to_json_string()

        parsed = json_lib.loads(json_str)
        assert parsed["report_id"] == "report-002"

    def test_to_json_string_indent_parameter(self):
        """Test to_json_string respects indent parameter"""
        gen = JsonReportGenerator()
        gen.generate_report(self._make_check_result(), "report-003")

        json_indent2 = gen.to_json_string(indent=2)
        json_indent4 = gen.to_json_string(indent=4)

        assert json_indent2.startswith("{")
        assert json_indent4.startswith("{")

    def test_save_to_file(self, tmp_path):
        """Test save_to_file writes correct JSON to disk"""
        gen = JsonReportGenerator()
        gen.generate_report(self._make_check_result(), "report-004")

        file_path = tmp_path / "report-004.json"
        gen.save_to_file(str(file_path))

        assert file_path.exists()
        with open(file_path, "r", encoding="utf-8") as f:
            loaded = json_lib.load(f)
        assert loaded["report_id"] == "report-004"

    def test_findings_collected_from_failed_dimensions(self):
        """Test that findings are correctly collected from dimension scores"""
        gen = JsonReportGenerator()
        result = self._make_check_result(overall_pass=False)
        gen.generate_report(result, "report-005")

        report = json_lib.loads(gen.to_json_string())
        assert len(report["findings"]) == 1
        assert report["findings"][0]["dimension_id"] == "device-fingerprint"
        assert report["findings"][0]["severity"] == "medium"

    def test_overall_pass_false_reflected_in_report(self):
        """Test that overall_pass=False is correctly reflected in JSON"""
        gen = JsonReportGenerator()
        result = self._make_check_result(overall_pass=False)
        gen.generate_report(result, "report-006")

        report = json_lib.loads(gen.to_json_string())
        assert report["overall_pass"] is False
        assert report["overall_status"] == "fail"

    def test_report_id_and_check_date_fields(self):
        """Test report_id and check_date are present and valid"""
        gen = JsonReportGenerator()
        result = self._make_check_result()
        gen.generate_report(result, "report-007")

        report = json_lib.loads(gen.to_json_string())
        assert report["report_id"] == "report-007"
        assert "check_date" in report
        # check_date should be ISO format
        from datetime import datetime
        datetime.fromisoformat(report["check_date"])

    def test_dimension_scores_include_all_fields(self):
        """Test each dimension includes score, status, passed, severity, findings"""
        gen = JsonReportGenerator()
        result = self._make_check_result()
        gen.generate_report(result, "report-008")

        report = json_lib.loads(gen.to_json_string())
        for dim in report["dimensions"]:
            assert "dimension_id" in dim
            assert "score" in dim
            assert "status" in dim
            assert "passed" in dim
            assert "severity" in dim
            assert "findings" in dim


class TestHtmlReportGenerator:
    """Test HtmlReportGenerator class"""

    def _make_check_result(self, overall_pass: bool = True) -> OverallCheckResult:
        """Create a sample OverallCheckResult for testing"""
        return OverallCheckResult(
            tool_name="test-ai-tool",
            overall_pass=overall_pass,
            overall_status="pass" if overall_pass else "fail",
            dimension_scores=[
                DimensionScore(
                    dimension_id="api-data-leak",
                    score=90,
                    passed=True,
                    status="pass",
                    findings=[],
                    severity="low",
                    details={},
                ),
                DimensionScore(
                    dimension_id="device-fingerprint",
                    score=55,
                    passed=False,
                    status="fail",
                    findings=["WebGL fingerprint collection excessive", "Canvas fingerprint not protected"],
                    severity="medium",
                    details={},
                ),
                DimensionScore(
                    dimension_id="sla-commitment",
                    score=75,
                    passed=overall_pass,
                    status="pass" if overall_pass else "pending",
                    findings=[],
                    severity="low",
                    details={},
                ),
            ],
            overall_score=73 if overall_pass else 65,
        )

    def test_render_html_report_returns_string(self):
        """Test render_html_report returns HTML string"""
        gen = HtmlReportGenerator()
        result = self._make_check_result()
        html = gen.render_html_report(result, "html-report-001")
        assert isinstance(html, str)
        assert len(html) > 0

    def test_render_html_contains_report_id(self):
        """Test HTML output contains report_id"""
        gen = HtmlReportGenerator()
        result = self._make_check_result()
        html = gen.render_html_report(result, "html-report-002")
        assert "html-report-002" in html

    def test_render_html_contains_tool_name(self):
        """Test HTML output contains tool name"""
        gen = HtmlReportGenerator()
        result = self._make_check_result()
        html = gen.render_html_report(result, "html-report-003")
        assert "test-ai-tool" in html

    def test_render_html_contains_dimension_scores(self):
        """Test HTML contains dimension score details"""
        gen = HtmlReportGenerator()
        result = self._make_check_result()
        html = gen.render_html_report(result, "html-report-004")
        assert "api-data-leak" in html
        assert "device-fingerprint" in html

    def test_render_html_contains_overall_score(self):
        """Test HTML contains overall score"""
        gen = HtmlReportGenerator()
        result = self._make_check_result()
        html = gen.render_html_report(result, "html-report-005")
        assert "73" in html

    def test_render_html_fail_status_shows_suggestions(self):
        """Test HTML for failed check contains 整改建议"""
        gen = HtmlReportGenerator()
        result = self._make_check_result(overall_pass=False)
        html = gen.render_html_report(result, "html-report-006")
        assert "整改建议" in html

    def test_render_html_contains_findings_when_failed(self):
        """Test HTML contains findings for failed dimensions"""
        gen = HtmlReportGenerator()
        result = self._make_check_result(overall_pass=False)
        html = gen.render_html_report(result, "html-report-007")
        assert "WebGL fingerprint collection excessive" in html

    def test_save_to_file_creates_file(self, tmp_path):
        """Test save_to_file creates HTML file"""
        gen = HtmlReportGenerator()
        result = self._make_check_result()
        file_path = tmp_path / "report.html"
        gen.save_to_file(str(file_path), result, "html-report-008")
        assert file_path.exists()
        content = file_path.read_text(encoding="utf-8")
        assert "html-report-008" in content
        assert "<!DOCTYPE html>" in content


class TestReportGeneratorFacade:
    """Test ReportGeneratorFacade class - integration of JSON, HTML, audit log"""

    def _make_check_result(self, overall_pass: bool = True) -> OverallCheckResult:
        """Create a sample OverallCheckResult for testing"""
        return OverallCheckResult(
            tool_name="test-ai-tool",
            overall_pass=overall_pass,
            overall_status="pass" if overall_pass else "fail",
            dimension_scores=[
                DimensionScore(
                    dimension_id="api-data-leak",
                    score=85.0,
                    passed=True,
                    status="pass",
                    findings=[],
                    severity="low",
                    details={},
                ),
                DimensionScore(
                    dimension_id="device-fingerprint",
                    score=60.0,
                    passed=False,
                    status="fail",
                    findings=["发现 WebGL 相关字段: webgl_renderer"],
                    severity="medium",
                    details={},
                ),
            ],
            overall_score=72.5,
        )

    def test_init_creates_output_directory(self, tmp_path):
        """Test facade initializes and creates output directory"""
        from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

        output_dir = tmp_path / "reports"
        db_path = tmp_path / "test.db"
        facade = ReportGeneratorFacade(str(output_dir), str(db_path))

        assert output_dir.exists()

    def test_generate_full_report_creates_both_files(self, tmp_path):
        """Test generate_full_report creates JSON and HTML files"""
        from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

        output_dir = tmp_path / "reports"
        db_path = tmp_path / "test.db"
        facade = ReportGeneratorFacade(str(output_dir), str(db_path))

        tool_config = {"tool_name": "test-tool", "tool_type": "chat"}
        result = self._make_check_result(overall_pass=False)
        report_id = "facade-report-001"

        paths = facade.generate_full_report(tool_config, result, report_id)

        assert "json" in paths
        assert "html" in paths
        assert Path(paths["json"]).exists()
        assert Path(paths["html"]).exists()

    def test_generate_full_report_writes_audit_log(self, tmp_path):
        """Test generate_full_report writes audit log to database"""
        from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

        output_dir = tmp_path / "reports"
        db_path = tmp_path / "test.db"
        facade = ReportGeneratorFacade(str(output_dir), str(db_path))

        tool_config = {"tool_name": "audit-test-tool"}
        result = self._make_check_result()
        report_id = "facade-audit-001"

        facade.generate_full_report(tool_config, result, report_id)

        entry = facade.audit_db.read_audit_log(report_id)
        assert entry is not None
        assert entry.report_id == report_id
        assert entry.tool_name == "test-ai-tool"

    def test_get_report_path(self, tmp_path):
        """Test get_report_path returns correct paths"""
        from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

        output_dir = tmp_path / "reports"
        db_path = tmp_path / "test.db"
        facade = ReportGeneratorFacade(str(output_dir), str(db_path))

        report_id = "path-test-001"
        paths = facade.get_report_path(report_id)

        assert "json" in paths
        assert "html" in paths
        assert report_id in paths["json"]
        assert report_id in paths["html"]

    def test_list_reports_returns_list(self, tmp_path):
        """Test list_reports returns list of all reports"""
        from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

        output_dir = tmp_path / "reports"
        db_path = tmp_path / "test.db"
        facade = ReportGeneratorFacade(str(output_dir), str(db_path))

        tool_config = {"tool_name": "list-test-tool"}
        result = self._make_check_result()

        # Generate two reports
        facade.generate_full_report(tool_config, result, "list-report-001")
        facade.generate_full_report(tool_config, result, "list-report-002")

        reports = facade.list_reports()
        assert isinstance(reports, list)
        assert len(reports) >= 2

        report_ids = [r["report_id"] for r in reports]
        assert "list-report-001" in report_ids
        assert "list-report-002" in report_ids

    def test_list_reports_includes_scores(self, tmp_path):
        """Test list_reports includes dimension scores"""
        from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

        output_dir = tmp_path / "reports"
        db_path = tmp_path / "test.db"
        facade = ReportGeneratorFacade(str(output_dir), str(db_path))

        tool_config = {"tool_name": "scores-test-tool"}
        result = self._make_check_result()

        facade.generate_full_report(tool_config, result, "scores-report-001")

        reports = facade.list_reports()
        scores_report = next(r for r in reports if r["report_id"] == "scores-report-001")
        assert "scores" in scores_report
        assert isinstance(scores_report["scores"], dict)

    def test_generate_full_report_json_valid(self, tmp_path):
        """Test generated JSON file is valid and parseable"""
        from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

        output_dir = tmp_path / "reports"
        db_path = tmp_path / "test.db"
        facade = ReportGeneratorFacade(str(output_dir), str(db_path))

        tool_config = {"tool_name": "json-valid-tool"}
        result = self._make_check_result(overall_pass=False)
        report_id = "json-valid-001"

        paths = facade.generate_full_report(tool_config, result, report_id)

        with open(paths["json"], "r", encoding="utf-8") as f:
            report = json_lib.load(f)

        assert report["report_id"] == report_id
        assert "dimensions" in report
        assert "findings" in report