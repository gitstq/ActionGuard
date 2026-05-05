"""
AG003: Excessive workflow permissions.

Detects workflows that request more permissions than necessary, particularly
``contents: write``, ``packages: write``, and other high-privilege scopes.

CWE-265: Privilege Issues
CWE-269: Improper Privilege Management
"""

from typing import Any, Dict, List, Set

from .base import BaseRule, Finding, Severity, WorkflowFile


# Permissions that are considered high-risk when granted broadly
HIGH_RISK_PERMISSIONS = {
    "contents": "write",
    "packages": "write",
    "actions": "write",
    "security-events": "write",
    "attestations": "write",
    "id-token": "write",
}

# Permissions that are moderately risky
MEDIUM_RISK_PERMISSIONS = {
    "deployments": "write",
    "administration": "write",
    "checks": "write",
}


class PermissionExcessiveRule(BaseRule):
    """Detect workflows with excessive or overly broad permissions."""

    rule_id = "AG003"
    name = "Excessive Workflow Permissions"
    description = (
        "Detects workflows that request more permissions than necessary, "
        "particularly write access to sensitive scopes like contents, packages, "
        "and actions."
    )
    severity = Severity.HIGH
    cwe = "CWE-265"
    category = "permissions"
    remediation = (
        "Apply the principle of least privilege. Use job-level or step-level "
        "permissions instead of workflow-level permissions. Only grant write "
        "access to the specific scopes required. Consider using "
        "permissions: read-all or specific read-only scopes for most jobs."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        permissions = workflow.permissions

        if permissions is None:
            # No explicit permissions - this means default permissions apply
            # which could be read-all or write-all depending on repo settings
            findings.append(
                self._make_finding(
                    message=(
                        "Workflow does not specify explicit permissions. "
                        "This inherits the repository's default token permissions, "
                        "which may be overly permissive."
                    ),
                    workflow=workflow,
                    severity=Severity.MEDIUM,
                )
            )
            return findings

        if isinstance(permissions, str):
            # permissions: read-all or permissions: write-all
            if permissions == "write-all":
                findings.append(
                    self._make_finding(
                        message=(
                            "Workflow uses 'permissions: write-all', granting "
                            "maximum privileges. This violates the principle of "
                            "least privilege."
                        ),
                        workflow=workflow,
                        severity=Severity.CRITICAL,
                    )
                )
            return findings

        if not isinstance(permissions, dict):
            return findings

        # Check for high-risk write permissions
        for scope, access in permissions.items():
            if not isinstance(access, str):
                continue
            access_lower = access.lower()

            if scope in HIGH_RISK_PERMISSIONS and access_lower == "write":
                findings.append(
                    self._make_finding(
                        message=(
                            f"High-risk permission '{scope}: {access}' at workflow level. "
                            f"Consider restricting this to specific jobs or steps."
                        ),
                        workflow=workflow,
                        severity=Severity.HIGH,
                    )
                )
            elif scope in MEDIUM_RISK_PERMISSIONS and access_lower == "write":
                findings.append(
                    self._make_finding(
                        message=(
                            f"Elevated permission '{scope}: {access}' at workflow level. "
                            f"Verify this is necessary and consider scoping to specific jobs."
                        ),
                        workflow=workflow,
                        severity=Severity.MEDIUM,
                    )
                )

        # Also check job-level permissions
        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                continue
            job_perms = job_config.get("permissions")
            if job_perms is None:
                continue

            if isinstance(job_perms, dict):
                for scope, access in job_perms.items():
                    if not isinstance(access, str):
                        continue
                    if scope in HIGH_RISK_PERMISSIONS and access.lower() == "write":
                        findings.append(
                            self._make_finding(
                                message=(
                                    f"High-risk permission '{scope}: {access}' in "
                                    f"job '{job_name}'. Verify this is the minimum required."
                                ),
                                workflow=workflow,
                                severity=Severity.MEDIUM,
                            )
                        )

        return findings
