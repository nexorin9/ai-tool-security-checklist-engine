"""
M5b CLI Layer Part 2: check, report, list subcommands
Defines the command-line interface commands using Typer and Rich.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from ai_tool_security_checklist_engine.config_schema import get_default_config
from ai_tool_security_checklist_engine.check_engine import ChecklistEngine
from ai_tool_security_checklist_engine.config_parser import parse_config_file
from ai_tool_security_checklist_engine.report_generator import ReportGeneratorFacade

# ---------------------------------------------------------------------------
# CLI App Initialization
# ---------------------------------------------------------------------------

app = typer.Typer(
    name="ai-checklist",
    help="AI工具安全准入清单核查引擎 - AI Tool Security Checklist Engine",
    add_completion=False,
)

console = Console()


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_CONFIG_PATH = Path("./config.yaml")
DEFAULT_OUTPUT_DIR = Path("./reports")
DEFAULT_DB_PATH = Path("./data/checklist.db")


# ---------------------------------------------------------------------------
# Utility Functions
# ---------------------------------------------------------------------------

def get_report_generator(output_dir: Path, db_path: Path) -> ReportGeneratorFacade:
    """Create and return a ReportGeneratorFacade instance."""
    template_dir = Path("./templates")
    return ReportGeneratorFacade(
        output_dir=str(output_dir),
        db_path=str(db_path),
        template_dir=str(template_dir) if template_dir.exists() else None,
    )


def load_tool_config(input_path: Path) -> dict:
    """Load and parse tool configuration from file."""
    try:
        config = parse_config_file(str(input_path))
        return config
    except Exception as e:
        console.print(f"[red]错误：无法解析配置文件 {input_path}: {e}[/red]")
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# Version Command
# ---------------------------------------------------------------------------

@app.command()
def version():
    """Display version information."""
    console.print("[bold]AI Tool Security Checklist Engine[/bold]")
    console.print("Version: 1.0.0")
    console.print("Type: ai-checklist --help for usage information")


# ---------------------------------------------------------------------------
# Task 20: check command
# ---------------------------------------------------------------------------

@app.command()
def check(
    input: Path = typer.Option(
        ...,
        "--input",
        "-i",
        help="AI工具配置文件路径（支持 JSON/YAML/TOML）",
    ),
    output_dir: Path = typer.Option(
        DEFAULT_OUTPUT_DIR,
        "--output-dir",
        "-o",
        help="报告输出目录",
    ),
    config: Path = typer.Option(
        DEFAULT_CONFIG_PATH,
        "--config",
        "-c",
        help="检查维度配置文件路径",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="显示详细输出"),
):
    """
    对 AI 工具配置文件执行安全准入清单核查。

    示例：
        ai-checklist check --input examples/sample_pre_consultation_config.json
        ai-checklist check -i config.json -o ./reports -c config.yaml
    """
    console.print(f"[bold cyan]AI Tool Security Checklist Engine[/bold cyan]")
    console.print(f"[dim]配置文件: {input}[/dim]\n")

    # Load tool config
    try:
        tool_config = load_tool_config(input)
    except Exception:
        raise typer.Exit(1)

    # Initialize engine
    engine_config = get_default_config()
    engine = ChecklistEngine(engine_config)

    # Run checks
    console.print("[dim]正在运行安全检查...[/dim]")
    result = engine.run_all_checks(tool_config)

    # Generate report
    output_dir.mkdir(parents=True, exist_ok=True)
    db_path = DEFAULT_DB_PATH
    db_path.parent.mkdir(parents=True, exist_ok=True)

    rg = get_report_generator(output_dir, db_path)
    import uuid
    report_id = f"chk_{uuid.uuid4().hex[:12]}"
    rg.generate_full_report(tool_config, result, report_id)

    # Print summary
    status_color = "green" if result.overall_pass else "red"
    status_text = "通过" if result.overall_pass else "待补充" if result.overall_status == "pending" else "未通过"

    console.print(f"\n[bold]检查完成[/bold]")
    console.print(f"  工具名称: [cyan]{result.tool_name}[/cyan]")
    console.print(f"  总体状态: [{status_color}]{status_text}[/{status_color}]")
    console.print(f"  综合评分: [yellow]{result.overall_score:.1f}[/yellow] / 100")
    console.print(f"  报告ID:   [dim]{report_id}[/dim]")
    console.print(f"  报告目录: [dim]{output_dir}[/dim]\n")

    if verbose:
        table = Table(title="维度评分详情")
        table.add_column("维度", style="cyan")
        table.add_column("评分", justify="right")
        table.add_column("状态", justify="center")
        table.add_column("发现", style="dim")

        for ds in result.dimension_scores:
            dim_status = "✓" if ds.passed else "✗"
            dim_status_color = "green" if ds.passed else "red"
            findings_text = "; ".join(ds.findings[:2]) if ds.findings else "-"
            if len(ds.findings) > 2:
                findings_text += f" (+{len(ds.findings) - 2} more)"
            table.add_row(
                ds.dimension_id,
                f"{ds.score:.0f}",
                f"[{dim_status_color}]{dim_status}[/{dim_status_color}]",
                findings_text,
            )
        console.print(table)


# ---------------------------------------------------------------------------
# Task 21: report and list commands
# ---------------------------------------------------------------------------

@app.command()
def report(
    report_id: str = typer.Argument(..., help="报告ID"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式：json 或 html"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="显示完整报告内容"),
):
    """
    根据报告ID获取并显示核查报告内容。

    示例：
        ai-checklist report chk_abc123def456
        ai-checklist report chk_abc123 -f html
    """
    db_path = DEFAULT_DB_PATH
    rg = get_report_generator(DEFAULT_OUTPUT_DIR, db_path)

    audit = rg.audit_db.read_audit_log(report_id)
    if audit is None:
        console.print(f"[red]错误：找不到报告ID {report_id}[/red]")
        raise typer.Exit(1)

    dim_scores = {}
    if audit.dimension_scores:
        try:
            dim_scores = json.loads(audit.dimension_scores)
        except Exception:
            dim_scores = {}

    overall_score = dim_scores.get("overall_score", 0.0) if isinstance(dim_scores, dict) else 0.0

    console.print(f"[bold]报告详情[/bold]")
    console.print(f"  报告ID:   [cyan]{audit.report_id}[/cyan]")
    console.print(f"  工具名称: [cyan]{audit.tool_name}[/cyan]")
    console.print(f"  检查时间: [dim]{audit.timestamp}[/dim]")
    console.print(f"  总体状态: {'[green]通过[/green]' if audit.overall_pass else '[red]未通过[/red]'}")
    console.print(f"  综合评分: [yellow]{overall_score:.1f}[/yellow] / 100")

    if verbose:
        console.print("\n[bold]维度评分：[/bold]")
        for dim in dim_scores.get("dimensions", []) if isinstance(dim_scores, dict) else []:
            status_icon = "[green]✓[/green]" if dim.get("passed") else "[red]✗[/red]"
            console.print(f"  {dim.get('dimension_id', '?')}: {dim.get('score', 0):.0f} {status_icon}")
            for finding in dim.get("findings", [])[:3]:
                console.print(f"    - {finding}")


@app.command()
def list(
    tool_name: Optional[str] = typer.Option(None, "--tool", "-t", help="按工具名称过滤"),
    limit: int = typer.Option(20, "--limit", "-n", help="显示报告数量上限"),
):
    """
    列出所有历史核查报告。

    示例：
        ai-checklist list
        ai-checklist list --tool 预问诊AI --limit 10
    """
    db_path = DEFAULT_DB_PATH
    rg = get_report_generator(DEFAULT_OUTPUT_DIR, db_path)

    reports = rg.list_reports()

    # Filter by tool_name if specified
    if tool_name:
        reports = [r for r in reports if tool_name.lower() in r.get("tool_name", "").lower()]

    # Limit results
    reports = reports[:limit]

    if not reports:
        console.print("[dim]暂无报告记录[/dim]")
        return

    table = Table(title=f"历史报告 (共 {len(reports)} 条)")
    table.add_column("报告ID", style="cyan")
    table.add_column("工具名称", style="white")
    table.add_column("检查时间", style="dim")
    table.add_column("状态", justify="center")
    table.add_column("评分", justify="right")

    for r in reports:
        status_color = "green" if r.get("overall_pass") else "red"
        status_text = "通过" if r.get("overall_pass") else "未通过"
        table.add_row(
            r.get("report_id", ""),
            r.get("tool_name", ""),
            r.get("check_date", "")[:19] if r.get("check_date") else "",
            f"[{status_color}]{status_text}[/{status_color}]",
            f"{r.get('overall_score', 0):.0f}",
        )

    console.print(table)