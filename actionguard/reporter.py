"""
Multi-format report generator for ActionGuard.

Supports JSON, HTML, Markdown, and SARIF output formats.
"""

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .rules.base import Finding, Severity
from .scorer import SecurityScore
from .utils import severity_color, grade_color, colorize, Colors


class ReportGenerator:
    """Generate security audit reports in multiple formats.

    Usage::

        reporter = ReportGenerator(result, score)
        reporter.print_text()          # Colored terminal output
        reporter.write_json("report.json")
        reporter.write_html("report.html")
        reporter.write_markdown("report.md")
        reporter.write_sarif("report.sarif")
    """

    def __init__(
        self,
        findings: List[Finding],
        score: Optional[SecurityScore] = None,
        files_scanned: int = 0,
        rules_run: int = 0,
        scan_duration: float = 0.0,
        errors: Optional[List[str]] = None,
    ) -> None:
        self.findings = findings
        self.score = score
        self.files_scanned = files_scanned
        self.rules_run = rules_run
        self.scan_duration = scan_duration
        self.errors = errors or []
        self._timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # ------------------------------------------------------------------
    # Terminal output (colored)
    # ------------------------------------------------------------------

    def print_text(self, file: Any = None) -> None:
        """Print a colored summary to the terminal.

        Args:
            file: File-like object to write to (default: stdout).
        """
        out = file or sys.stdout

        # Header
        print(colorize("=" * 70, Colors.CYAN), file=out)
        print(colorize("  ActionGuard Security Audit Report", Colors.BOLD), file=out)
        print(colorize("=" * 70, Colors.CYAN), file=out)
        print(f"  Timestamp:    {self._timestamp}", file=out)
        print(f"  Files scanned: {self.files_scanned}", file=out)
        print(f"  Rules run:    {self.rules_run}", file=out)
        print(f"  Duration:     {self.scan_duration:.2f}s", file=out)
        print(colorize("=" * 70, Colors.CYAN), file=out)
        print(file=out)

        # Score
        if self.score:
            grade_str = grade_color(self.score.grade)
            score_color = Colors.GREEN if self.score.score >= 80 else (
                Colors.YELLOW if self.score.score >= 60 else Colors.RED
            )
            print(
                f"  Security Score: {colorize(str(self.score.score), score_color, bold=True)}/100 "
                f"  Grade: {grade_str} ({self.score.grade_label})",
                file=out,
            )
            print(file=out)

        # Summary counts
        counts = self._count_by_severity()
        print("  Findings Summary:", file=out)
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = counts.get(sev, 0)
            if count > 0:
                print(f"    {severity_color(sev):12s} {count}", file=out)
        if not any(counts.values()):
            print(colorize("    No findings. All clear!", Colors.GREEN, bold=True), file=out)
        print(file=out)

        # Detailed findings
        if self.findings:
            print(colorize("  Detailed Findings:", Colors.BOLD), file=out)
            print(colorize("-" * 70, Colors.DIM), file=out)
            for i, finding in enumerate(self.findings, 1):
                self._print_finding(finding, i, out)
            print(colorize("-" * 70, Colors.DIM), file=out)

        # Errors
        if self.errors:
            print(colorize("  Errors:", Colors.YELLOW), file=out)
            for err in self.errors:
                print(f"    {colorize('!', Colors.YELLOW)} {err}", file=out)

        print(file=out)

    def _print_finding(self, finding: Finding, index: int, out: Any) -> None:
        """Print a single finding to the terminal."""
        sev_label = severity_color(str(finding.severity))
        print(
            f"  {colorize(f'[{index}]', Colors.DIM)} "
            f"{sev_label} "
            f"{colorize(finding.rule_id, Colors.BOLD)}: {finding.message}",
            file=out,
        )
        if finding.file:
            loc = finding.file
            if finding.line:
                loc += f":{finding.line}"
            print(f"       {colorize('Location:', Colors.DIM)} {loc}", file=out)
        if finding.context:
            ctx = finding.context[:100]
            print(f"       {colorize('Context:', Colors.DIM)} {ctx}", file=out)
        if finding.remediation:
            print(f"       {colorize('Fix:', Colors.DIM)} {finding.remediation[:100]}", file=out)
        if finding.cwe:
            print(f"       {colorize('CWE:', Colors.DIM)} {finding.cwe}", file=out)
        print(file=out)

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------

    def generate_json(self) -> str:
        """Generate a JSON report.

        Returns:
            JSON string.
        """
        report = {
            "actionguard_version": "1.0.0",
            "timestamp": self._timestamp,
            "summary": {
                "files_scanned": self.files_scanned,
                "rules_run": self.rules_run,
                "total_findings": len(self.findings),
                "scan_duration_seconds": round(self.scan_duration, 3),
                "severity_counts": self._count_by_severity(),
            },
            "score": self.score.to_dict() if self.score else None,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }
        return json.dumps(report, indent=2, ensure_ascii=False)

    def write_json(self, filepath: str) -> None:
        """Write a JSON report to a file.

        Args:
            filepath: Output file path.
        """
        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(self.generate_json())

    # ------------------------------------------------------------------
    # HTML
    # ------------------------------------------------------------------

    def generate_html(self) -> str:
        """Generate a standalone HTML report.

        Returns:
            Complete HTML document as a string.
        """
        counts = self._count_by_severity()
        score_val = self.score.score if self.score else 0
        grade_val = self.score.grade if self.score else "N/A"
        grade_label = self.score.grade_label if self.score else "N/A"

        # Determine score color
        if score_val >= 80:
            score_color = "#28a745"
        elif score_val >= 60:
            score_color = "#ffc107"
        else:
            score_color = "#dc3545"

        findings_rows = ""
        for i, f in enumerate(self.findings, 1):
            sev_bg = {
                "critical": "#f5c6cb",
                "high": "#f8d7da",
                "medium": "#fff3cd",
                "low": "#d1ecf1",
                "info": "#d4edda",
            }.get(str(f.severity), "#e2e3e5")

            findings_rows += f"""
            <tr>
                <td>{i}</td>
                <td><span class="badge badge-{f.severity}">{f.severity}</span></td>
                <td><code>{f.rule_id}</code></td>
                <td>{self._html_escape(f.message)}</td>
                <td><code>{self._html_escape(f.file)}</code>{f':{f.line}' if f.line else ''}</td>
                <td>{self._html_escape(f.cwe)}</td>
            </tr>"""

        category_rows = ""
        if self.score and self.score.category_breakdown:
            for cat, count in sorted(
                self.score.category_breakdown.items(), key=lambda x: -x[1]
            ):
                category_rows += f"""
            <tr>
                <td>{self._html_escape(cat)}</td>
                <td>{count}</td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ActionGuard Security Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f6f8fa;
            color: #24292e;
            line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        .header {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 20px;
        }}
        .header h1 {{ font-size: 24px; margin-bottom: 10px; }}
        .header .meta {{ opacity: 0.8; font-size: 14px; }}
        .score-card {{
            display: flex;
            align-items: center;
            gap: 20px;
            background: white;
            padding: 24px;
            border-radius: 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            margin-bottom: 20px;
        }}
        .score-circle {{
            width: 100px;
            height: 100px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 32px;
            font-weight: bold;
            color: white;
            background: {score_color};
            flex-shrink: 0;
        }}
        .score-details h2 {{ font-size: 20px; margin-bottom: 8px; }}
        .score-details .grade {{
            font-size: 18px;
            color: {score_color};
            font-weight: bold;
        }}
        .summary-cards {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 12px;
            margin-bottom: 20px;
        }}
        .summary-card {{
            background: white;
            padding: 16px;
            border-radius: 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            text-align: center;
        }}
        .summary-card .count {{
            font-size: 28px;
            font-weight: bold;
        }}
        .summary-card .label {{
            font-size: 12px;
            text-transform: uppercase;
            color: #586069;
        }}
        .card {{
            background: white;
            border-radius: 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            margin-bottom: 20px;
            overflow: hidden;
        }}
        .card-header {{
            padding: 16px 20px;
            border-bottom: 1px solid #e1e4e8;
            font-size: 16px;
            font-weight: 600;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        th, td {{
            padding: 10px 16px;
            text-align: left;
            border-bottom: 1px solid #e1e4e8;
            font-size: 14px;
        }}
        th {{
            background: #f6f8fa;
            font-weight: 600;
            font-size: 12px;
            text-transform: uppercase;
            color: #586069;
        }}
        tr:hover {{ background: #f6f8fa; }}
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: 600;
        }}
        .badge-critical {{ background: #f5c6cb; color: #721c24; }}
        .badge-high {{ background: #f8d7da; color: #721c24; }}
        .badge-medium {{ background: #fff3cd; color: #856404; }}
        .badge-low {{ background: #d1ecf1; color: #0c5460; }}
        .badge-info {{ background: #d4edda; color: #155724; }}
        code {{
            background: #f1f3f5;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 13px;
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #586069;
            font-size: 13px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>ActionGuard Security Audit Report</h1>
            <div class="meta">
                Generated: {self._timestamp} |
                Files scanned: {self.files_scanned} |
                Rules: {self.rules_run} |
                Duration: {self.scan_duration:.2f}s
            </div>
        </div>

        <div class="score-card">
            <div class="score-circle">{score_val}</div>
            <div class="score-details">
                <h2>Security Score</h2>
                <div class="grade">Grade: {grade_val} - {grade_label}</div>
                <div style="margin-top:8px;color:#586069;">
                    {len(self.findings)} finding(s) across {self.files_scanned} file(s)
                </div>
            </div>
        </div>

        <div class="summary-cards">
            <div class="summary-card">
                <div class="count" style="color:#dc3545;">{counts.get('critical', 0)}</div>
                <div class="label">Critical</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#e74c3c;">{counts.get('high', 0)}</div>
                <div class="label">High</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#f39c12;">{counts.get('medium', 0)}</div>
                <div class="label">Medium</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#3498db;">{counts.get('low', 0)}</div>
                <div class="label">Low</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#27ae60;">{counts.get('info', 0)}</div>
                <div class="label">Info</div>
            </div>
        </div>

        <div class="card">
            <div class="card-header">Findings ({len(self.findings)})</div>
            <table>
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Severity</th>
                        <th>Rule</th>
                        <th>Message</th>
                        <th>Location</th>
                        <th>CWE</th>
                    </tr>
                </thead>
                <tbody>
                    {findings_rows if findings_rows else '<tr><td colspan="6" style="text-align:center;color:#27ae60;font-weight:bold;">No findings detected!</td></tr>'}
                </tbody>
            </table>
        </div>

        {"<div class='card'><div class='card-header'>Category Breakdown</div><table><thead><tr><th>Category</th><th>Count</th></tr></thead><tbody>" + category_rows + "</tbody></table></div>" if category_rows else ""}

        <div class="footer">
            Generated by <strong>ActionGuard v1.0.0</strong> - GitHub Actions Security Audit Engine
        </div>
    </div>
</body>
</html>"""
        return html

    def write_html(self, filepath: str) -> None:
        """Write an HTML report to a file.

        Args:
            filepath: Output file path.
        """
        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(self.generate_html())

    # ------------------------------------------------------------------
    # Markdown
    # ------------------------------------------------------------------

    def generate_markdown(self) -> str:
        """Generate a Markdown report.

        Returns:
            Markdown string.
        """
        lines = []
        lines.append("# ActionGuard Security Audit Report")
        lines.append("")
        lines.append(f"**Generated:** {self._timestamp}")
        lines.append(f"**Files scanned:** {self.files_scanned}")
        lines.append(f"**Rules run:** {self.rules_run}")
        lines.append(f"**Duration:** {self.scan_duration:.2f}s")
        lines.append("")

        # Score
        if self.score:
            lines.append("## Security Score")
            lines.append("")
            lines.append(
                f"| Score | Grade | Rating |"
            )
            lines.append(
                f"|-------|-------|--------|"
            )
            lines.append(
                f"| **{self.score.score}/100** | **{self.score.grade}** | {self.score.grade_label} |"
            )
            lines.append("")

        # Summary
        counts = self._count_by_severity()
        lines.append("## Summary")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        for sev in ["critical", "high", "medium", "low", "info"]:
            c = counts.get(sev, 0)
            lines.append(f"| {sev.capitalize()} | {c} |")
        lines.append(f"| **Total** | **{len(self.findings)}** |")
        lines.append("")

        # Findings
        if self.findings:
            lines.append("## Findings")
            lines.append("")
            for i, f in enumerate(self.findings, 1):
                lines.append(f"### {i}. [{f.rule_id}] {f.message}")
                lines.append("")
                lines.append(f"- **Severity:** {f.severity}")
                if f.file:
                    loc = f.file
                    if f.line:
                        loc += f":{f.line}"
                    lines.append(f"- **Location:** `{loc}`")
                if f.cwe:
                    lines.append(f"- **CWE:** {f.cwe}")
                if f.category:
                    lines.append(f"- **Category:** {f.category}")
                if f.context:
                    lines.append(f"- **Context:** `{f.context}`")
                if f.remediation:
                    lines.append(f"- **Remediation:** {f.remediation}")
                lines.append("")
        else:
            lines.append("## Findings")
            lines.append("")
            lines.append("No security findings detected. All clear!")
            lines.append("")

        # Errors
        if self.errors:
            lines.append("## Errors")
            lines.append("")
            for err in self.errors:
                lines.append(f"- {err}")
            lines.append("")

        lines.append("---")
        lines.append("*Generated by [ActionGuard](https://github.com/actionguard) v1.0.0*")

        return "\n".join(lines)

    def write_markdown(self, filepath: str) -> None:
        """Write a Markdown report to a file.

        Args:
            filepath: Output file path.
        """
        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(self.generate_markdown())

    # ------------------------------------------------------------------
    # SARIF (GitHub Code Scanning compatible)
    # ------------------------------------------------------------------

    def generate_sarif(self) -> str:
        """Generate a SARIF report compatible with GitHub Code Scanning.

        Returns:
            SARIF JSON string.
        """
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ActionGuard",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/actionguard",
                            "rules": self._sarif_rules(),
                        }
                    },
                    "results": self._sarif_results(),
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "endTimeUtc": self._timestamp,
                        }
                    ],
                }
            ],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False)

    def write_sarif(self, filepath: str) -> None:
        """Write a SARIF report to a file.

        Args:
            filepath: Output file path.
        """
        with open(filepath, "w", encoding="utf-8") as fh:
            fh.write(self.generate_sarif())

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _count_by_severity(self) -> Dict[str, int]:
        """Count findings by severity."""
        counts: Dict[str, int] = {}
        for f in self.findings:
            sev = str(f.severity)
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def _sarif_rules(self) -> List[Dict[str, Any]]:
        """Generate SARIF rule definitions from findings."""
        rules_map: Dict[str, Dict[str, Any]] = {}
        for f in self.findings:
            if f.rule_id not in rules_map:
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_name,
                    "shortDescription": {
                        "text": f.rule_name,
                    },
                    "fullDescription": {
                        "text": f.message,
                    },
                    "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.replace('CWE-', '')}.html" if f.cwe and f.cwe.startswith("CWE-") else "",
                    "properties": {
                        "security-severity": self._sarif_severity_level(f.severity),
                    },
                }
        return list(rules_map.values())

    def _sarif_results(self) -> List[Dict[str, Any]]:
        """Generate SARIF results from findings."""
        results = []
        for f in self.findings:
            result = {
                "ruleId": f.rule_id,
                "level": self._sarif_level(f.severity),
                "message": {
                    "text": f.message,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file,
                            },
                            "region": {
                                "startLine": f.line or 1,
                                "startColumn": f.column or 1,
                            },
                        }
                    }
                ],
            }
            if f.remediation:
                result["fixes"] = [
                    {
                        "description": {
                            "text": f.remediation,
                        }
                    }
                ]
            results.append(result)
        return results

    @staticmethod
    def _sarif_level(severity: Severity) -> str:
        """Map ActionGuard severity to SARIF level."""
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return mapping.get(severity, "none")

    @staticmethod
    def _sarif_severity_level(severity: Severity) -> str:
        """Map severity to SARIF security-severity string."""
        mapping = {
            Severity.CRITICAL: "9.0",
            Severity.HIGH: "7.0",
            Severity.MEDIUM: "5.0",
            Severity.LOW: "3.0",
            Severity.INFO: "1.0",
        }
        return mapping.get(severity, "0.0")

    @staticmethod
    def _html_escape(text: str) -> str:
        """Escape HTML special characters."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )
