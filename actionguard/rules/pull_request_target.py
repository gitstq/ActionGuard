"""
AG008: pull_request_target without checkout safety.

Detects usage of the ``pull_request_target`` trigger without proper safety
measures, which can lead to code execution from untrusted forks.

CWE-94: Improper Control of Generation of Code (Code Injection)
CWE-502: Deserialization of Untrusted Data
"""

from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


class PullRequestTargetRule(BaseRule):
    """Detect unsafe pull_request_target usage."""

    rule_id = "AG008"
    name = "pull_request_target Without Checkout Safety"
    description = (
        "Detects workflows triggered by pull_request_target that check out "
        "fork code without proper safeguards, enabling code execution from "
        "untrusted forks."
    )
    severity = Severity.CRITICAL
    cwe = "CWE-94"
    category = "triggers"
    remediation = (
        "When using pull_request_target: 1) Never check out PR code with "
        "actions/checkout in the default mode. 2) If you must check out PR "
        "code, use 'persist-credentials: false'. 3) Consider using "
        "pull_request instead if you don't need write access. 4) Always "
        "validate the PR author or use branch protections."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        triggers = workflow.triggers

        # Check if pull_request_target is a trigger
        has_prt = False
        if isinstance(triggers, dict):
            has_prt = "pull_request_target" in triggers
        elif isinstance(triggers, str):
            has_prt = triggers == "pull_request_target"

        if not has_prt:
            return findings

        # Check jobs for unsafe checkout patterns
        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        has_unsafe_checkout = False
        has_safe_checkout = False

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
                if not isinstance(uses, str):
                    continue

                if "actions/checkout" in uses:
                    with_config = step.get("with", {})
                    if isinstance(with_config, dict):
                        ref = with_config.get("ref", "")
                        persist = with_config.get("persist-credentials", "")
                        if ref and ("refs/pull" not in str(ref)):
                            has_safe_checkout = True
                        elif persist == "false":
                            has_safe_checkout = True
                        else:
                            has_unsafe_checkout = True
                    else:
                        # No with config - default checkout
                        has_unsafe_checkout = True

        if has_unsafe_checkout and not has_safe_checkout:
            findings.append(
                self._make_finding(
                    message=(
                        "Workflow uses pull_request_target trigger with "
                        "actions/checkout without 'persist-credentials: false'. "
                        "This allows code execution from untrusted fork PRs."
                    ),
                    workflow=workflow,
                    severity=Severity.CRITICAL,
                )
            )
        elif has_unsafe_checkout:
            findings.append(
                self._make_finding(
                    message=(
                        "Workflow uses pull_request_target trigger. "
                        "Some checkout steps lack 'persist-credentials: false'."
                    ),
                    workflow=workflow,
                    severity=Severity.HIGH,
                )
            )
        else:
            findings.append(
                self._make_finding(
                    message=(
                        "Workflow uses pull_request_target trigger. "
                        "Verify that all checkout steps are properly secured."
                    ),
                    workflow=workflow,
                    severity=Severity.MEDIUM,
                )
            )

        return findings
