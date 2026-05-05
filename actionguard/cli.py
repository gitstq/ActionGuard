"""
CLI entry point for ActionGuard.

Provides a command-line interface for scanning GitHub Actions workflow files,
listing rules, and displaying version information.

Usage::

    python -m actionguard scan <path> [options]
    python -m actionguard rules list
    python -m actionguard rules info <rule_id>
    python -m actionguard version
"""

import argparse
import os
import sys
import time

from . import __version__
from .engine import AuditEngine
from .reporter import ReportGenerator
from .rules.base import Severity
from .scorer import SecurityScore
from .utils import (
    Colors,
    colorize,
    find_workflow_files,
    grade_color,
    print_banner,
    severity_color,
)


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser for ActionGuard."""
    parser = argparse.ArgumentParser(
        prog="actionguard",
        description="ActionGuard - GitHub Actions Security Audit Engine",
        epilog="Example: actionguard scan .github/workflows/ --format json --ci",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-v", "--version",
        action="store_true",
        help="Show version and exit",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # ---- scan command ----
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan workflow files for security issues",
        description="Scan GitHub Actions workflow files for security vulnerabilities.",
    )
    scan_parser.add_argument(
        "path",
        help="Path to a workflow file or directory to scan",
    )
    scan_parser.add_argument(
        "-f", "--format",
        choices=["text", "json", "html", "markdown", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    scan_parser.add_argument(
        "-s", "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default=None,
        help="Minimum severity level to report",
    )
    scan_parser.add_argument(
        "--rules",
        metavar="PATH",
        help="Path to custom rules YAML file",
    )
    scan_parser.add_argument(
        "--ignore",
        metavar="RULE_ID",
        action="append",
        default=[],
        help="Ignore a specific rule (can be repeated)",
    )
    scan_parser.add_argument(
        "--ci",
        action="store_true",
        help="CI mode: exit with non-zero code if findings above threshold",
    )
    scan_parser.add_argument(
        "--score",
        action="store_true",
        help="Show security score",
    )
    scan_parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Write report to file instead of stdout",
    )
    scan_parser.add_argument(
        "--no-parallel",
        action="store_true",
        help="Disable parallel rule execution",
    )

    # ---- rules command ----
    rules_parser = subparsers.add_parser(
        "rules",
        help="Manage security rules",
        description="List and inspect available security rules.",
    )
    rules_sub = rules_parser.add_subparsers(dest="rules_command")

    rules_list_parser = rules_sub.add_parser(
        "list",
        help="List all available rules",
    )
    rules_list_parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default=None,
        help="Filter by severity",
    )

    rules_info_parser = rules_sub.add_parser(
        "info",
        help="Show detailed information about a rule",
    )
    rules_info_parser.add_argument(
        "rule_id",
        help="Rule ID to inspect (e.g. AG001)",
    )

    return parser


def cmd_scan(args: argparse.Namespace) -> int:
    """Execute the scan command.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code (0 for success, 1 for findings in CI mode, 2 for errors).
    """
    # Validate path
    path = args.path
    if not os.path.exists(path):
        print(colorize(f"Error: Path does not exist: {path}", Colors.RED), file=sys.stderr)
        return 2

    # Parse severity filter
    severity_filter = None
    if args.severity:
        severity_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
        }
        severity_filter = severity_map[args.severity]

    # Create engine and optionally load custom rules
    engine = AuditEngine()
    if args.rules:
        engine.load_custom_rules(args.rules)

    # Show progress
    print(colorize("Scanning...", Colors.CYAN), end=" ", file=sys.stderr)
    sys.stderr.flush()

    # Run scan
    result = engine.scan(
        path=path,
        severity_filter=severity_filter,
        exclude_rules=args.ignore,
        parallel=not args.no_parallel,
    )

    print(colorize("done!", Colors.GREEN), file=sys.stderr)

    # Calculate score
    score = None
    if args.score or args.format == "text":
        score = SecurityScore(result.findings, result.files_scanned)

    # Generate report
    reporter = ReportGenerator(
        findings=result.findings,
        score=score,
        files_scanned=result.files_scanned,
        rules_run=result.rules_run,
        scan_duration=result.scan_duration,
        errors=result.errors,
    )

    # Output report
    if args.output:
        output_path = args.output
        fmt = args.format

        if fmt == "json":
            reporter.write_json(output_path)
        elif fmt == "html":
            reporter.write_html(output_path)
        elif fmt == "markdown":
            reporter.write_markdown(output_path)
        elif fmt == "sarif":
            reporter.write_sarif(output_path)
        else:
            # Text format to file
            with open(output_path, "w", encoding="utf-8") as fh:
                reporter.print_text(fh)

        print(colorize(f"Report written to: {output_path}", Colors.GREEN))
    else:
        fmt = args.format
        if fmt == "json":
            print(reporter.generate_json())
        elif fmt == "html":
            print(reporter.generate_html())
        elif fmt == "markdown":
            print(reporter.generate_markdown())
        elif fmt == "sarif":
            print(reporter.generate_sarif())
        else:
            reporter.print_text()

    # CI mode exit code
    if args.ci:
        if result.critical_count > 0:
            return 1
        if result.high_count > 0:
            return 1
        if result.total_findings > 0:
            return 1

    return 0


def cmd_rules_list(args: argparse.Namespace) -> int:
    """List all available rules.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code.
    """
    engine = AuditEngine()
    rules = engine.registry.list_rules()

    if args.severity:
        rules = [r for r in rules if r["severity"] == args.severity]

    if not rules:
        print("No rules found.")
        return 0

    print(colorize(f"{'ID':<8} {'Severity':<10} {'Name'}", Colors.BOLD))
    print(colorize("-" * 70, Colors.DIM))
    for rule in rules:
        sev = severity_color(rule["severity"])
        print(f"  {rule['id']:<8} {sev:<10} {rule['name']}")
    print()
    print(f"Total: {len(rules)} rule(s)")

    return 0


def cmd_rules_info(args: argparse.Namespace) -> int:
    """Show detailed information about a rule.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code.
    """
    engine = AuditEngine()
    rule = engine.registry.get(args.rule_id)

    if rule is None:
        print(colorize(f"Error: Rule '{args.rule_id}' not found.", Colors.RED), file=sys.stderr)
        return 2

    print(colorize(f"Rule: {rule.rule_id}", Colors.BOLD))
    print(f"  Name:        {rule.name}")
    print(f"  Severity:    {severity_color(str(rule.severity))}")
    print(f"  CWE:         {rule.cwe}")
    print(f"  Category:    {rule.category}")
    print(f"  Description: {rule.description}")
    print(f"  Remediation: {rule.remediation}")

    return 0


def main(argv: list = None) -> int:
    """Main entry point for the ActionGuard CLI.

    Args:
        argv: Command-line arguments (default: sys.argv[1:]).

    Returns:
        Exit code.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    # Handle bare --version
    if args.version:
        print(f"actionguard v{__version__}")
        return 0

    # Handle bare invocation (no subcommand)
    if not args.command:
        print_banner()
        parser.print_help()
        return 0

    # Dispatch to subcommand
    if args.command == "scan":
        return cmd_scan(args)
    elif args.command == "rules":
        if args.rules_command == "list":
            return cmd_rules_list(args)
        elif args.rules_command == "info":
            return cmd_rules_info(args)
        else:
            parser.parse_args(["rules", "--help"])
            return 0
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
