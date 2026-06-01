"""M4 报告生成层 Part 1：SQLite 审计日志持久化"""

import sqlite3
import json
from datetime import datetime
from typing import TYPE_CHECKING, Optional, List, Dict, Any
from dataclasses import dataclass

if TYPE_CHECKING:
    from ai_tool_security_checklist_engine.check_engine import OverallCheckResult


@dataclass
class AuditLogEntry:
    """审计日志条目"""
    report_id: str
    timestamp: str
    tool_name: str
    dimension_scores: str  # JSON string
    overall_pass: bool


class AuditLogDatabase:
    """SQLite 审计日志数据库"""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        """初始化数据库表结构"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    dimension_scores TEXT NOT NULL,
                    overall_pass INTEGER NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_tool_name ON audit_logs(tool_name)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_timestamp ON audit_logs(timestamp)
            """)

    def write_audit_log(self, report_id: str, check_results: Dict[str, Any]) -> None:
        """
        写入审计日志

        Args:
            report_id: 报告ID
            check_results: 检查结果字典，包含 tool_name, dimension_scores, overall_pass
        """
        timestamp = datetime.now().isoformat()
        tool_name = check_results.get("tool_name", "unknown")
        dimension_scores = json.dumps(check_results.get("dimension_scores", {}))
        overall_pass = 1 if check_results.get("overall_pass", False) else 0

        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT OR REPLACE INTO audit_logs
                (report_id, timestamp, tool_name, dimension_scores, overall_pass)
                VALUES (?, ?, ?, ?, ?)
            """, (report_id, timestamp, tool_name, dimension_scores, overall_pass))

    def read_audit_log(self, report_id: str) -> Optional[AuditLogEntry]:
        """
        读取单条审计日志

        Args:
            report_id: 报告ID

        Returns:
            AuditLogEntry 或 None
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("""
                SELECT report_id, timestamp, tool_name, dimension_scores, overall_pass
                FROM audit_logs WHERE report_id = ?
            """, (report_id,)).fetchone()

            if row is None:
                return None

            return AuditLogEntry(
                report_id=row["report_id"],
                timestamp=row["timestamp"],
                tool_name=row["tool_name"],
                dimension_scores=row["dimension_scores"],
                overall_pass=bool(row["overall_pass"])
            )

    def query_audit_logs(
        self,
        tool_name: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None
    ) -> List[AuditLogEntry]:
        """
        按条件查询审计日志

        Args:
            tool_name: 按工具名过滤
            start_date: 开始日期 (ISO格式)
            end_date: 结束日期 (ISO格式)

        Returns:
            匹配的审计日志列表
        """
        query = "SELECT report_id, timestamp, tool_name, dimension_scores, overall_pass FROM audit_logs WHERE 1=1"
        params = []

        if tool_name:
            query += " AND tool_name = ?"
            params.append(tool_name)

        if start_date:
            query += " AND timestamp >= ?"
            params.append(start_date)

        if end_date:
            query += " AND timestamp <= ?"
            params.append(end_date)

        query += " ORDER BY timestamp DESC"

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()

            return [
                AuditLogEntry(
                    report_id=row["report_id"],
                    timestamp=row["timestamp"],
                    tool_name=row["tool_name"],
                    dimension_scores=row["dimension_scores"],
                    overall_pass=bool(row["overall_pass"])
                )
                for row in rows
            ]


class JsonReportGenerator:
    """生成机器可读的 JSON 格式报告"""

    def __init__(self):
        self._report: dict[str, Any] = {}

    def generate_report(
        self,
        check_results: "OverallCheckResult",
        report_id: str,
    ) -> "JsonReportGenerator":
        """
        生成 JSON 报告

        Args:
            check_results: ChecklistEngine.run_all_checks() 返回的 OverallCheckResult
            report_id: 报告唯一标识

        Returns:
            self（支持链式调用）
        """
        from datetime import datetime

        # 构建维度评分列表
        dimensions = []
        all_findings: list[dict[str, Any]] = []

        for ds in check_results.dimension_scores:
            dimensions.append({
                "dimension_id": ds.dimension_id,
                "score": ds.score,
                "status": ds.status,
                "passed": ds.passed,
                "severity": ds.severity,
                "findings": ds.findings,
            })
            # 收集 findings（按维度归类）
            for finding_text in ds.findings:
                all_findings.append({
                    "dimension_id": ds.dimension_id,
                    "severity": ds.severity,
                    "finding": finding_text,
                })

        self._report = {
            "report_id": report_id,
            "check_date": datetime.now().isoformat(),
            "tool_name": check_results.tool_name,
            "overall_pass": check_results.overall_pass,
            "overall_status": check_results.overall_status,
            "overall_score": check_results.overall_score,
            "dimensions": dimensions,
            "findings": all_findings,
        }
        return self

    def to_json_string(self, indent: int = 2) -> str:
        """
        将报告序列化为 JSON 字符串

        Args:
            indent: JSON 缩进空格数

        Returns:
            JSON 字符串
        """
        return json.dumps(self._report, ensure_ascii=False, indent=indent)

    def save_to_file(self, file_path: str) -> None:
        """
        保存到指定文件

        Args:
            file_path: 文件路径
        """
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(self.to_json_string())


class HtmlReportGenerator:
    """生成人工可读的 HTML 格式报告，含整改建议清单"""

    def __init__(self, template_dir: str | None = None):
        from pathlib import Path
        self.template_dir = Path(template_dir) if template_dir else Path(__file__).parent.parent.parent / "templates"
        self._jinja_env: dict[str, Any] = {}

    def _get_jinja_env(self) -> dict[str, Any]:
        """初始化 Jinja2 模板环境（延迟加载）"""
        if not self._jinja_env:
            try:
                from jinja2 import Environment, FileSystemLoader, select_autoescape
                self._jinja_env["env"] = Environment(
                    loader=FileSystemLoader(str(self.template_dir)),
                    autoescape=select_autoescape(["html", "xml"])
                )
            except ImportError:
                return {}
        return self._jinja_env.get("env", {})

    def render_html_report(
        self,
        check_results: "OverallCheckResult",
        report_id: str,
    ) -> str:
        """
        渲染 HTML 报告

        Args:
            check_results: ChecklistEngine.run_all_checks() 返回的 OverallCheckResult
            report_id: 报告唯一标识

        Returns:
            HTML 字符串
        """
        from datetime import datetime

        env = self._get_jinja_env()
        template_path = self.template_dir / "report.html.j2"

        if env and template_path.exists():
            try:
                template = env.get_template("report.html.j2")
                return template.render(
                    report_id=report_id,
                    check_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    tool_name=check_results.tool_name,
                    overall_pass=check_results.overall_pass,
                    overall_status=check_results.overall_status,
                    overall_score=check_results.overall_score,
                    dimension_scores=check_results.dimension_scores,
                )
            except Exception:
                pass

        # Fallback: 生成简单的 HTML 报告
        return self._render_fallback_html(check_results, report_id)

    def _render_fallback_html(
        self,
        check_results: "OverallCheckResult",
        report_id: str,
    ) -> str:
        """当 Jinja2 不可用或模板不存在时，生成简单 HTML 报告"""
        from datetime import datetime

        dimension_rows = ""
        for ds in check_results.dimension_scores:
            status_color = {
                "pass": "#28a745",
                "pending": "#ffc107",
                "fail": "#dc3545",
            }.get(ds.status, "#6c757d")

            findings_list = "".join(
                f"<li>{f}</li>" for f in ds.findings
            ) if ds.findings else "<li>无</li>"

            dimension_rows += f"""
            <tr>
                <td>{ds.dimension_id}</td>
                <td>{ds.score}</td>
                <td style="color: {status_color}; font-weight: bold;">{ds.status.upper()}</td>
                <td>{ds.severity}</td>
                <td><ul>{findings_list}</ul></td>
            </tr>
            """

        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI工具安全准入清单核查报告 - {report_id}</title>
    <style>
        body {{ font-family: "Microsoft YaHei", "SimHei", Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .container {{ max-width: 1000px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 3px solid #007bff; padding-bottom: 15px; }}
        .summary {{ background: #e9f4ff; padding: 20px; border-radius: 6px; margin: 20px 0; }}
        .summary .tool-name {{ font-size: 1.3em; font-weight: bold; color: #0056b3; }}
        .overall-status {{ display: inline-block; padding: 8px 20px; border-radius: 4px; font-weight: bold; margin-top: 10px; }}
        .overall-status.pass {{ background: #d4edda; color: #155724; }}
        .overall-status.pending {{ background: #fff3cd; color: #856404; }}
        .overall-status.fail {{ background: #f8d7da; color: #721c24; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th {{ background: #007bff; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px; border-bottom: 1px solid #ddd; }}
        tr:hover {{ background: #f8f9fa; }}
        .severity-high {{ color: #dc3545; font-weight: bold; }}
        .severity-medium {{ color: #ffc107; }}
        .severity-low {{ color: #28a745; }}
        .suggestions {{ background: #fff3cd; padding: 15px; border-radius: 6px; margin-top: 20px; }}
        .suggestions h3 {{ color: #856404; margin-top: 0; }}
        .suggestions ul {{ margin: 0; padding-left: 20px; }}
        .footer {{ text-align: center; color: #999; font-size: 0.85em; margin-top: 30px; padding-top: 15px; border-top: 1px solid #eee; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>AI工具安全准入清单核查报告</h1>
        <div class="summary">
            <div class="tool-name">工具名称：{check_results.tool_name}</div>
            <div>报告ID：{report_id}</div>
            <div>检查时间：{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
            <div>综合评分：{check_results.overall_score}/100</div>
            <div class="overall-status {check_results.overall_status}">
                准入状态：{{"通过" if check_results.overall_pass else "待补充" if check_results.overall_status == "pending" else "未通过"}}
            </div>
        </div>

        <h2>维度评分详情</h2>
        <table>
            <thead>
                <tr>
                    <th>维度ID</th>
                    <th>评分</th>
                    <th>状态</th>
                    <th>严重程度</th>
                    <th>检查发现</th>
                </tr>
            </thead>
            <tbody>
                {dimension_rows}
            </tbody>
        </table>

        <div class="suggestions">
            <h3>整改建议清单</h3>
            <ul>
"""
        # Add suggestions for each failing dimension
        for ds in check_results.dimension_scores:
            if not ds.passed and ds.findings:
                html += f"<li><strong>【{ds.dimension_id}】</strong>：{'；'.join(ds.findings)}"
                if ds.severity == "high":
                    html += " <span class='severity-high'>[高危]</span>"
                html += "</li>\n"

        html += """            </ul>
        </div>

        <div class="footer">
            报告ID：{report_id} &nbsp;|&nbsp; 检查时间：{check_date} &nbsp;|&nbsp; AI工具安全准入清单核查引擎
        </div>
    </div>
</body>
</html>"""
        return html

    def save_to_file(self, file_path: str, check_results: "OverallCheckResult", report_id: str) -> None:
        """
        保存 HTML 报告到文件

        Args:
            file_path: 文件路径
            check_results: 检查结果
            report_id: 报告ID
        """
        html_content = self.render_html_report(check_results, report_id)
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(html_content)


class ReportGeneratorFacade:
    """整合 JSON、HTML、审计日志输出的统一门面"""

    def __init__(self, output_dir: str, db_path: str, template_dir: str | None = None):
        from pathlib import Path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.audit_db = AuditLogDatabase(db_path)
        self.json_generator = JsonReportGenerator()
        self.html_generator = HtmlReportGenerator(template_dir)

    def generate_full_report(
        self,
        tool_config: dict[str, Any],
        check_results: "OverallCheckResult",
        report_id: str,
    ) -> dict[str, str]:
        """
        生成完整报告包（JSON + HTML + 审计日志）

        Args:
            tool_config: 工具配置
            check_results: 检查结果
            report_id: 报告ID

        Returns:
            包含各报告路径的字典 {"json": path, "html": path}
        """
        # 写入审计日志
        audit_entry = {
            "tool_name": check_results.tool_name,
            "dimension_scores": {
                ds.dimension_id: ds.score for ds in check_results.dimension_scores
            },
            "overall_pass": check_results.overall_pass,
        }
        self.audit_db.write_audit_log(report_id, audit_entry)

        # 生成 JSON 报告
        json_path = self.output_dir / f"{report_id}.json"
        self.json_generator.generate_report(check_results, report_id)
        self.json_generator.save_to_file(str(json_path))

        # 生成 HTML 报告
        html_path = self.output_dir / f"{report_id}.html"
        self.html_generator.save_to_file(str(html_path), check_results, report_id)

        return {
            "json": str(json_path),
            "html": str(html_path),
        }

    def get_report_path(self, report_id: str) -> dict[str, str]:
        """
        获取报告文件路径

        Args:
            report_id: 报告ID

        Returns:
            包含路径的字典
        """
        return {
            "json": str(self.output_dir / f"{report_id}.json"),
            "html": str(self.output_dir / f"{report_id}.html"),
        }

    def list_reports(self) -> list[dict[str, str]]:
        """
        列出所有历史报告

        Returns:
            报告列表，每项包含 report_id, tool_name, check_date, overall_pass
        """
        reports = []
        for entry in self.audit_db.query_audit_logs():
            import json as json_mod
            try:
                scores = json_mod.loads(entry.dimension_scores)
            except Exception:
                scores = {}
            reports.append({
                "report_id": entry.report_id,
                "tool_name": entry.tool_name,
                "check_date": entry.timestamp,
                "overall_pass": str(entry.overall_pass),
                "scores": scores,
            })
        return reports