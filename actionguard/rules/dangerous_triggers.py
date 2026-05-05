"""
AG012: Dangerous workflow trigger combinations.

Detects combinations of triggers that together create security risks,
such as having both pull_request and workflow_dispatch with write access.

CWE-285: Improper Authorization
CWE-862: Missing Authorization
"""

from typing import Any, Dict, List, Set

from .base import BaseRule, Finding, Severity, WorkflowFile


# Combinations of triggers that are considered dangerous
DANGEROUS_COMBINATIONS = [
    {
        "triggers": {"pull_request", "workflow_dispatch"},
        "reason": "Combining pull_request with workflow_dispatch may allow "
                  "unauthorized workflow execution with PR context.",
        "severity": "medium",
    },
    {
        "triggers": {"pull_request_target", "schedule"},
        "reason": "pull_request_target with schedule could allow persistent "
                  "access via fork PRs on a schedule.",
        "severity": "high",
    },
    {
        "triggers": {"pull_request_target", "workflow_dispatch"},
        "reason": "pull_request_target with workflow_dispatch allows manual "
                  "triggering with fork PR context.",
        "severity": "high",
    },
    {
        "triggers": {"issues", "issue_comment"},
        "reason": "Issues and issue_comment triggers without input validation "
                  "can be exploited through comment-based attacks.",
        "severity": "low",
    },
]


class DangerousTriggersRule(BaseRule):
    """Detect dangerous workflow trigger combinations."""

    rule_id = "AG012"
    name = "Dangerous Workflow Trigger Combinations"
    description = (
        "Detects combinations of workflow triggers that together create "
        "security risks, such as enabling unauthorized access or persistent "
        "compromise."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-862"
    category = "triggers"
    remediation = (
        "Review the trigger combination and ensure proper authorization "
        "checks are in place. Consider separating concerns into different "
        "workflows with appropriate permission scoping."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        triggers = workflow.triggers

        if not isinstance(triggers, dict):
            return findings

        active_triggers = set(triggers.keys())

        for combo in DANGEROUS_COMBINATIONS:
            if combo["triggers"].issubset(active_triggers):
                sev = Severity.MEDIUM
                if combo["severity"] == "high":
                    sev = Severity.HIGH
                elif combo["severity"] == "low":
                    sev = Severity.LOW

                findings.append(
                    self._make_finding(
                        message=(
                            f"Dangerous trigger combination detected: "
                            f"{', '.join(sorted(combo['triggers']))}. "
                            f"{combo['reason']}"
                        ),
                        workflow=workflow,
                        severity=sev,
                    )
                )

        return findings
