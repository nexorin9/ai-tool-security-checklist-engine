"""Tests for CLI commands (Tasks 19-21)"""
import sys
from pathlib import Path

# Add src to path for imports
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))

import json
import tempfile
from typer.testing import CliRunner

from ai_tool_security_checklist_engine.cli import app

runner = CliRunner()


def test_version_command():
    """Test version command output."""
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "AI Tool Security Checklist Engine" in result.stdout
    assert "Version: 1.0.0" in result.stdout


def test_check_command_help():
    """Test check command --help."""
    result = runner.invoke(app, ["check", "--help"])
    assert result.exit_code == 0
    assert "--input" in result.stdout or "-i" in result.stdout


def test_report_command_help():
    """Test report command --help."""
    result = runner.invoke(app, ["report", "--help"])
    assert result.exit_code == 0
    assert "报告ID" in result.stdout


def test_list_command_help():
    """Test list command --help."""
    result = runner.invoke(app, ["list", "--help"])
    assert result.exit_code == 0


def test_check_command_missing_input():
    """Test check command without required --input argument."""
    result = runner.invoke(app, ["check"])
    assert result.exit_code != 0


def test_report_command_missing_report_id():
    """Test report command without report_id argument."""
    result = runner.invoke(app, ["report"])
    assert result.exit_code != 0


def test_list_command_empty():
    """Test list command with no database."""
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
