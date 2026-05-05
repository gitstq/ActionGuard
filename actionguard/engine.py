"""
Audit engine for ActionGuard.

Orchestrates rule execution against parsed workflow files, collects findings,
and provides scan statistics.
"""

import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Set, Tuple

from .parser import parse_yaml_file, YAMLParseError
from .rules.base import BaseRule, Finding, Severity, WorkflowFile
from .rules import RuleRegistry, register_builtin_rules
from .utils import find_workflow_files


class ScanResult:
    """Aggregated result of a security scan.

    Attributes:
        findings: All findings from all rules across all files.
        files_scanned: Number of workflow files scanned.
        files_skipped: Number of files that could not be parsed.
        rules_run: Number of rules that were executed.
        scan_duration: Wall-clock time of the scan in seconds.
        errors: List of error messages encountered during scanning.
    """

    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self.files_scanned: int = 0
        self.files_skipped: int = 0
        self.rules_run: int = 0
        self.scan_duration: float = 0.0
        self.errors: List[str] = []

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    def filter_by_severity(self, min_severity: Optional[Severity] = None) -> List[Finding]:
        """Return findings filtered by minimum severity.

        Args:
            min_severity: Only include findings at or above this severity.

        Returns:
            Filtered list of findings.
        """
        if min_severity is None:
            return self.findings

        severity_order = [
            Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
            Severity.LOW, Severity.INFO,
        ]
        min_idx = severity_order.index(min_severity)
        return [
            f for f in self.findings
            if severity_order.index(f.severity) <= min_idx
        ]

    def deduplicate(self) -> "ScanResult":
        """Return a new ScanResult with duplicate findings removed.

        Two findings are considered duplicates if they share the same
        rule_id, file, message, and line number.
        """
        seen = set()
        unique = []
        for f in self.findings:
            key = (f.rule_id, f.file, f.message, f.line)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        result = ScanResult()
        result.findings = unique
        result.files_scanned = self.files_scanned
        result.files_skipped = self.files_skipped
        result.rules_run = self.rules_run
        result.scan_duration = self.scan_duration
        result.errors = self.errors
        return result


class AuditEngine:
    """Main audit engine that orchestrates security scanning.

    Usage::

        engine = AuditEngine()
        result = engine.scan("/path/to/repo/.github/workflows")
        for finding in result.findings:
            print(finding)
    """

    def __init__(self) -> None:
        self.registry = RuleRegistry()
        self._custom_rules_path: Optional[str] = None
        register_builtin_rules(self.registry)

    def load_custom_rules(self, path: str) -> None:
        """Load custom rules from a YAML configuration file.

        The YAML file should contain a list of rule definitions, each with
        id, name, description, severity, pattern, and remediation.

        Args:
            path: Path to the custom rules YAML file.
        """
        self._custom_rules_path = path
        # Parse and register custom rules
        try:
            from .parser import parse_yaml_file
            rules_config = parse_yaml_file(path)
        except (YAMLParseError, FileNotFoundError, OSError) as exc:
            print(f"Warning: Could not load custom rules from {path}: {exc}",
                  file=sys.stderr)
            return

        if not isinstance(rules_config, dict):
            return

        custom_rules = rules_config.get("rules", [])
        if not isinstance(custom_rules, list):
            return

        for rule_def in custom_rules:
            if not isinstance(rule_def, dict):
                continue
            rule_id = rule_def.get("id", "")
            if not rule_id:
                continue
            # Create a dynamic rule from the definition
            custom_rule = self._create_custom_rule(rule_def)
            if custom_rule:
                try:
                    self.registry.register(custom_rule)
                except ValueError:
                    pass  # Rule ID already exists

    def _create_custom_rule(self, rule_def: Dict[str, Any]) -> Optional[BaseRule]:
        """Create a BaseRule subclass instance from a rule definition dict."""
        import re

        rule_id = rule_def.get("id", "")
        name = rule_def.get("name", "Custom Rule")
        description = rule_def.get("description", "")
        severity_str = rule_def.get("severity", "medium").lower()
        pattern = rule_def.get("pattern", "")
        cwe = rule_def.get("cwe", "")
        category = rule_def.get("category", "custom")
        remediation = rule_def.get("remediation", "")

        severity_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
        }
        severity = severity_map.get(severity_str, Severity.MEDIUM)

        if not pattern:
            return None

        try:
            compiled_pattern = re.compile(pattern)
        except re.error:
            return None

        class _CustomPatternRule(BaseRule):
            pass

        _CustomPatternRule.rule_id = rule_id
        _CustomPatternRule.name = name
        _CustomPatternRule.description = description
        _CustomPatternRule.severity = severity
        _CustomPatternRule.cwe = cwe
        _CustomPatternRule.category = category
        _CustomPatternRule.remediation = remediation

        def _check(self, workflow: WorkflowFile) -> List[Finding]:
            findings = []
            for line_num, line in enumerate(workflow.raw.split("\n"), start=1):
                if compiled_pattern.search(line):
                    findings.append(
                        self._make_finding(
                            message=f"Custom rule matched on line {line_num}: {name}",
                            workflow=workflow,
                            line=line_num,
                            context=line.strip()[:120],
                        )
                    )
            return findings

        _CustomPatternRule.check = _check
        return _CustomPatternRule()

    def scan(
        self,
        path: str,
        severity_filter: Optional[Severity] = None,
        exclude_rules: Optional[List[str]] = None,
        parallel: bool = True,
    ) -> ScanResult:
        """Scan workflow files for security issues.

        Args:
            path: Path to a workflow file or directory.
            severity_filter: Only report findings at or above this severity.
            exclude_rules: List of rule IDs to skip.
            parallel: Whether to run rules in parallel.

        Returns:
            A :class:`ScanResult` with all findings.
        """
        start_time = time.time()
        result = ScanResult()

        # Discover workflow files
        files = find_workflow_files(path)
        if not files:
            result.errors.append(f"No workflow files found at: {path}")
            return result

        # Get rules to run
        rules = self.registry.get_rules(exclude=exclude_rules)
        if not rules:
            result.errors.append("No rules registered")
            return result

        result.rules_run = len(rules)

        # Parse workflow files
        workflows: List[WorkflowFile] = []
        for filepath in files:
            try:
                with open(filepath, "r", encoding="utf-8") as fh:
                    raw = fh.read()
                data = parse_yaml_file(filepath)
                wf = WorkflowFile(
                    path=filepath,
                    raw=raw,
                    data=data if isinstance(data, dict) else {},
                )
                # Extract common fields
                wf.name = str(data.get("name", "")) if isinstance(data, dict) else ""
                wf.triggers = data.get("on", data.get(True, {})) if isinstance(data, dict) else {}
                wf.jobs = data.get("jobs", {}) if isinstance(data, dict) else {}
                wf.permissions = data.get("permissions") if isinstance(data, dict) else None
                wf.env = data.get("env") if isinstance(data, dict) else None
                workflows.append(wf)
                result.files_scanned += 1
            except (YAMLParseError, OSError) as exc:
                result.files_skipped += 1
                result.errors.append(f"Failed to parse {filepath}: {exc}")

        # Run rules
        all_findings: List[Finding] = []

        if parallel and len(rules) > 1:
            # Run each rule against all workflows in parallel
            with ThreadPoolExecutor(max_workers=min(len(rules), 8)) as executor:
                future_to_rule = {
                    executor.submit(self._run_rule, rule, workflows): rule
                    for rule in rules
                }
                for future in as_completed(future_to_rule):
                    rule = future_to_rule[future]
                    try:
                        findings = future.result()
                        all_findings.extend(findings)
                    except Exception as exc:
                        result.errors.append(
                            f"Error running rule {rule.rule_id}: {exc}"
                        )
        else:
            for rule in rules:
                try:
                    findings = self._run_rule(rule, workflows)
                    all_findings.extend(findings)
                except Exception as exc:
                    result.errors.append(
                        f"Error running rule {rule.rule_id}: {exc}"
                    )

        result.findings = all_findings
        result.scan_duration = time.time() - start_time

        # Deduplicate and filter
        result = result.deduplicate()
        if severity_filter:
            filtered = ScanResult()
            filtered.findings = result.filter_by_severity(severity_filter)
            filtered.files_scanned = result.files_scanned
            filtered.files_skipped = result.files_skipped
            filtered.rules_run = result.rules_run
            filtered.scan_duration = result.scan_duration
            filtered.errors = result.errors
            result = filtered

        return result

    @staticmethod
    def _run_rule(rule: BaseRule, workflows: List[WorkflowFile]) -> List[Finding]:
        """Run a single rule against all workflows.

        Args:
            rule: The rule to execute.
            workflows: List of parsed workflow files.

        Returns:
            List of findings from this rule.
        """
        findings = []
        for workflow in workflows:
            try:
                findings.extend(rule.check(workflow))
            except Exception:
                # Rules should not crash the scan
                pass
        return findings
