"""
AG009: workflow_dispatch with environment write access.

Detects workflows triggered by workflow_dispatch that have write access
to environments, which could allow unauthorized deployments.

CWE-862: Missing Authorization
CWE-285: Improper Authorization
"""

from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


class WorkflowDispatchRule(BaseRule):
    """Detect workflow_dispatch with risky environment access."""

    rule_id = "AG009"
    name = "workflow_dispatch with Environment Write Access"
    description = (
        "Detects workflows triggered by workflow_dispatch that deploy to "
        "environments without proper protection (reviewers, branches, etc.)."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-862"
    category = "authorization"
    remediation = (
        "Configure environment protection rules: 1) Add required reviewers "
        "for sensitive environments. 2) Set branch restrictions. 3) Use "
        "wait timer for production environments. 4) Consider using "
        "OIDC for authentication instead of stored secrets."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        triggers = workflow.triggers

        # Check if workflow_dispatch is a trigger
        has_wd = False
        if isinstance(triggers, dict):
            has_wd = "workflow_dispatch" in triggers
        elif isinstance(triggers, str):
            has_wd = triggers == "workflow_dispatch"

        if not has_wd:
            return findings

        # Check jobs for environment usage
        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                continue
            environment = job_config.get("environment")
            if not environment:
                continue

            if isinstance(environment, str):
                env_name = environment
                findings.append(
                    self._make_finding(
                        message=(
                            f"Job '{job_name}' deploys to environment '{env_name}' "
                            f"via workflow_dispatch. Ensure this environment has "
                            f"protection rules configured (reviewers, branches)."
                        ),
                        workflow=workflow,
                        severity=Severity.MEDIUM,
                    )
                )
            elif isinstance(environment, dict):
                env_name = environment.get("name", "unknown")
                url = environment.get("url", "")
                has_reviewers = "reviewers" in environment
                if not has_reviewers:
                    findings.append(
                        self._make_finding(
                            message=(
                                f"Job '{job_name}' deploys to environment "
                                f"'{env_name}' via workflow_dispatch without "
                                f"required reviewers. Consider adding environment "
                                f"protection rules."
                            ),
                            workflow=workflow,
                            severity=Severity.MEDIUM,
                        )
                    )

        return findings
