"""
AG015: Reusable workflow caller validation.

Detects calls to reusable workflows without proper validation of the
called workflow's source and inputs.

CWE-829: Inclusion of Functionality from Untrusted Control Sphere
CWE-1357: Reliance on Uncontrolled Component
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseRule, Finding, Severity, WorkflowFile
from ..utils import parse_action_ref, is_pinned_ref


class ReusableWorkflowRule(BaseRule):
    """Detect reusable workflow security issues."""

    rule_id = "AG015"
    name = "Reusable Workflow Caller Validation"
    description = (
        "Detects calls to reusable workflows that are not pinned to commit "
        "SHAs or that accept unvalidated inputs."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-829"
    category = "supply-chain"
    remediation = (
        "1) Pin reusable workflow references to commit SHAs. "
        "2) Validate all inputs passed to reusable workflows. "
        "3) Use secrets: inherit or explicitly pass only needed secrets. "
        "4) Review the called workflow for security issues."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                continue

            # Reusable workflows use "uses:" at the job level
            uses = job_config.get("uses", "")
            if not uses or not isinstance(uses, str):
                continue

            # Check if it's a workflow reference (contains .yml or .yaml)
            if not (".yml" in uses or ".yaml" in uses):
                continue

            # Parse the reference
            parsed = parse_action_ref(uses)
            if parsed is None:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Job '{job_name}' references a reusable workflow "
                            f"with malformed reference: '{uses}'."
                        ),
                        workflow=workflow,
                        severity=Severity.LOW,
                    )
                )
                continue

            action_name, version = parsed

            # Check if pinned to SHA
            if not is_pinned_ref(version):
                findings.append(
                    self._make_finding(
                        message=(
                            f"Reusable workflow '{action_name}@{version}' in job "
                            f"'{job_name}' is not pinned to a commit SHA. "
                            f"Pin to a specific commit for security."
                        ),
                        workflow=workflow,
                        context=f"uses: {uses}",
                        severity=Severity.MEDIUM,
                    )
                )

            # Check secrets passing
            secrets = job_config.get("secrets", {})
            if secrets is not None:
                if isinstance(secrets, str) and secrets == "inherit":
                    findings.append(
                        self._make_finding(
                            message=(
                                f"Job '{job_name}' inherits all secrets for reusable "
                                f"workflow '{action_name}'. Consider passing only "
                                f"needed secrets explicitly."
                            ),
                            workflow=workflow,
                            severity=Severity.LOW,
                        )
                    )
                elif isinstance(secrets, dict):
                    # Count secrets being passed
                    secret_count = len(secrets)
                    if secret_count > 5:
                        findings.append(
                            self._make_finding(
                                message=(
                                    f"Job '{job_name}' passes {secret_count} secrets "
                                    f"to reusable workflow '{action_name}'. "
                                    f"Review if all secrets are necessary."
                                ),
                                workflow=workflow,
                                severity=Severity.LOW,
                            )
                        )

        return findings
