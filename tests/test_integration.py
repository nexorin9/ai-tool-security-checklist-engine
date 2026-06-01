"""Integration tests for the full checklist pipeline (Task 27)"""
import sys
from pathlib import Path

# Add src to path for imports
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

import json
import tempfile
import shutil
from ai_tool_security_checklist_engine.check_engine import ChecklistEngine
from ai_tool_security_checklist_engine.config_schema import get_default_config
from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade


def test_full_check_pipeline():
    """Test complete pipeline: load config -> run checks -> generate reports -> verify audit log."""
    # Create temp directory for this test
    temp_dir = tempfile.mkdtemp()
    try:
        # Paths
        db_path = Path(temp_dir) / "test_checklist.db"
        output_dir = Path(temp_dir) / "reports"

        # Load example config
        config_path = Path(__file__).parent.parent / "examples" / "sample_pre_consultation_config.json"
        with open(config_path, encoding='utf-8') as f:
            tool_config = json.load(f)

        # Initialize engine
        engine_config = get_default_config()
        engine = ChecklistEngine(engine_config)

        # Run checks
        result = engine.run_all_checks(tool_config)

        # Generate reports
        rg = ReportGeneratorFacade(
            output_dir=str(output_dir),
            db_path=str(db_path),
            template_dir=None,
        )
        report_id = "test_integration_001"
        rg.generate_full_report(tool_config, result, report_id)

        # Verify JSON report was created
        json_report_path = output_dir / f"{report_id}.json"
        assert json_report_path.exists(), f"JSON report not created at {json_report_path}"

        # Verify HTML report was created
        html_report_path = output_dir / f"{report_id}.html"
        assert html_report_path.exists(), f"HTML report not created at {html_report_path}"

        # Verify JSON content
        with open(json_report_path, encoding='utf-8') as f:
            json_content = json.load(f)
        assert json_content["report_id"] == report_id
        assert json_content["tool_name"] == tool_config["tool_name"]
        assert "overall_score" in json_content
        assert "dimensions" in json_content

        # Verify audit log was written
        audit = rg.audit_db.read_audit_log(report_id)
        assert audit is not None, "Audit log not found"
        assert audit.report_id == report_id
        assert audit.tool_name == tool_config["tool_name"]
        assert audit.overall_pass == result.overall_pass

    finally:
        # Cleanup
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_integration_with_problematic_config():
    """Test pipeline with a config that has multiple issues."""
    temp_dir = tempfile.mkdtemp()
    try:
        db_path = Path(temp_dir) / "test_checklist.db"
        output_dir = Path(temp_dir) / "reports"

        # Load config with issues
        config_path = Path(__file__).parent.parent / "examples" / "sample_tool_config_with_issues.json"
        with open(config_path, encoding='utf-8') as f:
            tool_config = json.load(f)

        # Initialize engine
        engine_config = get_default_config()
        engine = ChecklistEngine(engine_config)

        # Run checks
        result = engine.run_all_checks(tool_config)

        # Should have multiple findings since config has issues
        assert len(result.dimension_scores) > 0

        # Generate reports
        rg = ReportGeneratorFacade(
            output_dir=str(output_dir),
            db_path=str(db_path),
            template_dir=None,
        )
        report_id = "test_integration_002"
        rg.generate_full_report(tool_config, result, report_id)

        # Verify JSON report content
        with open(output_dir / f"{report_id}.json", encoding='utf-8') as f:
            json_content = json.load(f)

        # Overall should be fail since there are issues
        assert json_content["overall_pass"] == False

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_example_files_are_parsable():
    """Verify all example files can be loaded and parsed."""
    examples_dir = Path(__file__).parent.parent / "examples"
    example_files = [
        "sample_pre_consultation_config.json",
        "sample_prescription_review_config.json",
        "sample_tool_config_with_issues.json",
    ]

    for fname in example_files:
        fpath = examples_dir / fname
        assert fpath.exists(), f"Example file not found: {fpath}"
        with open(fpath, encoding='utf-8') as f:
            config = json.load(f)
        # Basic validation: should have tool_name
        assert "tool_name" in config, f"{fname} missing tool_name"
        assert "api_config" in config, f"{fname} missing api_config"