"""
AG011: Insecure github-script usage.

Detects usage of actions/github-script with elevated permissions or
untrusted input, which could lead to repository manipulation.

CWE-94: Improper Control of Generation of Code
CWE-269: Improper Privilege Management
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile
from ..utils import contains_expression, extract_expressions, is_untrusted_context


class InsecureCommandsRule(BaseRule):
    """Detect insecure github-script usage."""

    rule_id = "AG011"
    name = "Insecure GitHub Script Commands"
    description = (
        "Detects usage of actions/github-script with elevated permissions, "
        "untrusted input, or dangerous API calls that could lead to "
        "repository manipulation or data exfiltration."
    )
    severity = Severity.HIGH
    cwe = "CWE-94"
    category = "injection"
    remediation = (
        "1) Limit permissions for github-script steps using job-level "
        "permissions. 2) Never pass untrusted input directly to API calls. "
        "3) Validate and sanitize all inputs. 4) Use the principle of least "
        "privilege for the GITHUB_TOKEN."
    )

    # Dangerous GitHub API operations
    DANGEROUS_APIS = [
        "repos.createDeployment",
        "repos.createRelease",
        "repos.deleteRelease",
        "actions.createWorkflowDispatch",
        "actions.enableWorkflow",
        "actions.disableWorkflow",
        "orgs.createOrUpdateRepoSecrets",
        "repos.createOrUpdateEnvironmentSecret",
        "repos.createOrUpdateSecret",
        "repos.createFile",
        "repos.deleteFile",
        "repos.merge",
    ]

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                continue
            steps = job_config.get("steps", [])
            if not isinstance(steps, list):
                continue

            for step_idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses", "")
                if not isinstance(uses, str) or "github-script" not in uses:
                    continue

                script = step.get("with", {}).get("script", "") if isinstance(step.get("with"), dict) else ""
                if not script or not isinstance(script, str):
                    continue

                # Check for dangerous API calls
                for api in self.DANGEROUS_APIS:
                    if api in script:
                        findings.append(
                            self._make_finding(
                                message=(
                                    f"github-script in job '{job_name}', step "
                                    f"{step_idx + 1} calls dangerous API: {api}. "
                                    f"Ensure this is intentional and properly authorized."
                                ),
                                workflow=workflow,
                                context=f"API: {api}",
                                severity=Severity.HIGH,
                            )
                        )

                # Check for untrusted input in script
                if contains_expression(script):
                    for expr in extract_expressions(script):
                        if is_untrusted_context(expr):
                            findings.append(
                                self._make_finding(
                                    message=(
                                        f"github-script in job '{job_name}', step "
                                        f"{step_idx + 1} uses untrusted input: "
                                        f"${{{{{expr}}}}}. This could lead to "
                                        f"script injection."
                                    ),
                                    workflow=workflow,
                                    context=f"Expression: ${{{{{expr}}}}}",
                                    severity=Severity.HIGH,
                                )
                            )

        return findings
