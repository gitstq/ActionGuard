"""
Base rule class and Finding data structure for ActionGuard rules.

Every security rule must inherit from :class:`BaseRule` and implement the
:meth:`check` method.  Rules are registered in the rule registry and
executed by the audit engine.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(Enum):
    """Severity levels for security findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __lt__(self, other):
        """Allow comparison: CRITICAL > HIGH > MEDIUM > LOW > INFO."""
        order = ["critical", "high", "medium", "low", "info"]
        return order.index(self.value) < order.index(other.value)

    def __str__(self):
        return self.value


@dataclass
class Finding:
    """Represents a single security finding.

    Attributes:
        rule_id: Unique identifier of the rule that produced this finding.
        rule_name: Human-readable name of the rule.
        severity: Severity level of the finding.
        message: Description of the security issue.
        file: Path to the workflow file where the issue was found.
        line: Line number in the file (1-based), if known.
        column: Column number, if known.
        cwe: MITRE CWE identifier (e.g. ``"CWE-78"``).
        remediation: Suggested fix or mitigation.
        context: Additional context (e.g. the offending code snippet).
        category: Category of the finding for grouping in reports.
    """

    rule_id: str
    rule_name: str
    severity: Severity
    message: str
    file: str = ""
    line: int = 0
    column: int = 0
    cwe: str = ""
    remediation: str = ""
    context: str = ""
    category: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the finding to a plain dictionary."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": str(self.severity),
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "cwe": self.cwe,
            "remediation": self.remediation,
            "context": self.context,
            "category": self.category,
        }


@dataclass
class WorkflowFile:
    """Parsed representation of a GitHub Actions workflow file.

    Attributes:
        path: Absolute path to the workflow file.
        raw: Raw YAML content of the file.
        data: Parsed YAML data as a Python dictionary.
        name: The ``name`` field from the workflow.
        triggers: The ``on`` / ``true`` trigger configuration.
        jobs: The ``jobs`` section of the workflow.
        permissions: Top-level ``permissions`` block.
        env: Top-level ``env`` block.
    """

    path: str
    raw: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    name: str = ""
    triggers: Dict[str, Any] = field(default_factory=dict)
    jobs: Dict[str, Any] = field(default_factory=dict)
    permissions: Optional[Dict[str, Any]] = None
    env: Optional[Dict[str, Any]] = None


class BaseRule(ABC):
    """Abstract base class for all security rules.

    Subclasses must define the following class attributes and implement
    the :meth:`check` method.

    Class Attributes:
        rule_id: Unique identifier (e.g. ``"AG001"``).
        name: Short human-readable name.
        description: Detailed description of what the rule checks.
        severity: Default severity for findings from this rule.
        cwe: MITRE CWE reference.
        category: Category for grouping (e.g. ``"injection"``, ``"secrets"``).
        remediation: Default remediation guidance.
    """

    rule_id: str = ""
    name: str = ""
    description: str = ""
    severity: Severity = Severity.MEDIUM
    cwe: str = ""
    category: str = ""
    remediation: str = ""

    @abstractmethod
    def check(self, workflow: WorkflowFile) -> List[Finding]:
        """Run the rule against a parsed workflow file.

        Args:
            workflow: The parsed workflow to analyze.

        Returns:
            A list of :class:`Finding` objects.  An empty list means no issues.
        """
        ...

    def _make_finding(
        self,
        message: str,
        workflow: WorkflowFile,
        line: int = 0,
        column: int = 0,
        context: str = "",
        severity: Optional[Severity] = None,
        cwe: str = "",
        remediation: str = "",
        category: str = "",
    ) -> Finding:
        """Helper to create a :class:`Finding` with rule metadata pre-filled."""
        return Finding(
            rule_id=self.rule_id,
            rule_name=self.name,
            severity=severity or self.severity,
            message=message,
            file=workflow.path,
            line=line,
            column=column,
            cwe=cwe or self.cwe,
            remediation=remediation or self.remediation,
            context=context,
            category=category or self.category,
        )

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} {self.rule_id}: {self.name}>"
