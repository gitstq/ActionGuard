"""
AG007: Known vulnerable action versions.

Detects usage of action references that are not pinned to a specific commit
SHA, which could allow supply chain attacks if a tag is moved to a malicious
commit.

CWE-829: Inclusion of Functionality from Untrusted Control Sphere
CWE-1357: Reliance on Uncontrolled Component in Product Definition
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseRule, Finding, Severity, WorkflowFile
from ..utils import parse_action_ref, is_pinned_ref, is_tag_ref


# Actions known to have had security vulnerabilities in certain versions
KNOWN_VULNERABLE = {
    # actions/checkout before v2 had credential exposure issues
    "actions/checkout": {
        "v1": "actions/checkout@v1 has known credential exposure issues. Use v3+.",
        "v2": "Consider upgrading to actions/checkout@v4 for latest fixes.",
    },
    # actions/cache had path traversal issues
    "actions/cache": {
        "v1": "actions/cache@v1 has known path traversal vulnerabilities. Use v3+.",
        "v2": "Consider upgrading to actions/cache@v4 for latest fixes.",
    },
    # actions/upload-artifact and download-artifact
    "actions/upload-artifact": {
        "v1": "actions/upload-artifact@v1 has known issues. Use v3+.",
        "v2": "Consider upgrading to actions/upload-artifact@v4.",
    },
    "actions/download-artifact": {
        "v1": "actions/download-artifact@v1 has known issues. Use v3+.",
        "v2": "Consider upgrading to actions/download-artifact@v4.",
    },
}


class KnownVulnerableActionsRule(BaseRule):
    """Detect unpinned or known-vulnerable action versions."""

    rule_id = "AG007"
    name = "Known Vulnerable Action Versions"
    description = (
        "Detects action references that are not pinned to a commit SHA or "
        "that use known-vulnerable versions of popular actions."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-829"
    category = "supply-chain"
    remediation = (
        "Pin all action references to a specific commit SHA (40-character hex). "
        "For example, use 'uses: actions/checkout@abc123def456...' instead of "
        "'uses: actions/checkout@v3'. This prevents supply chain attacks if a "
        "tag is moved to a malicious commit."
    )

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
                if not uses or not isinstance(uses, str):
                    continue

                findings.extend(
                    self._check_action_ref(uses, workflow, job_name, step_idx)
                )

        return findings

    def _check_action_ref(
        self, ref: str, workflow: WorkflowFile,
        job_name: str, step_idx: int
    ) -> List[Finding]:
        """Check a single action reference for issues."""
        findings = []

        # Skip local actions, docker references
        if ref.startswith("./") or ref.startswith("docker://"):
            return findings

        parsed = parse_action_ref(ref)
        if parsed is None:
            # Malformed reference
            findings.append(
                self._make_finding(
                    message=(
                        f"Malformed action reference '{ref}' in job '{job_name}', "
                        f"step {step_idx + 1}."
                    ),
                    workflow=workflow,
                    severity=Severity.LOW,
                )
            )
            return findings

        action_name, version = parsed

        # Check if pinned to SHA
        if is_pinned_ref(version):
            # Properly pinned - check if it's a known vulnerable action
            if action_name in KNOWN_VULNERABLE:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Action '{action_name}' has known vulnerabilities in "
                            f"older versions. Verify the pinned commit includes "
                            f"security fixes."
                        ),
                        workflow=workflow,
                        context=f"uses: {ref}",
                        severity=Severity.LOW,
                    )
                )
            return findings

        # Not pinned to SHA
        if is_tag_ref(version):
            # Tag reference - check for known vulnerable versions
            vuln_info = KNOWN_VULNERABLE.get(action_name, {})
            if version in vuln_info:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Action '{action_name}@{version}' is known to be "
                            f"vulnerable. {vuln_info[version]}"
                        ),
                        workflow=workflow,
                        context=f"uses: {ref}",
                        severity=Severity.HIGH,
                    )
                )
            else:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Action '{action_name}@{version}' is referenced by "
                            f"tag, not commit SHA. Pin to a specific commit to "
                            f"prevent supply chain attacks."
                        ),
                        workflow=workflow,
                        context=f"uses: {ref}",
                        severity=Severity.MEDIUM,
                    )
                )
        elif version == "main" or version == "master":
            findings.append(
                self._make_finding(
                    message=(
                        f"Action '{action_name}@{version}' references a branch, "
                        f"which is mutable. Pin to a specific commit SHA."
                    ),
                    workflow=workflow,
                    context=f"uses: {ref}",
                    severity=Severity.HIGH,
                )
            )
        else:
            findings.append(
                self._make_finding(
                    message=(
                        f"Action '{action_name}@{version}' is not pinned to a "
                        f"commit SHA. Pin to a specific commit for security."
                    ),
                    workflow=workflow,
                    context=f"uses: {ref}",
                    severity=Severity.MEDIUM,
                )
            )

        return findings
