"""
AG014: Fork PR interaction risks.

Detects workflows that interact with pull requests from forks without
proper safety measures, which could lead to code execution or data theft.

CWE-346: Origin Validation Error
CWE-494: Download of Code Without Integrity Check
"""

from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


class ForkPRRisksRule(BaseRule):
    """Detect fork PR interaction risks."""

    rule_id = "AG014"
    name = "Fork PR Interaction Risks"
    description = (
        "Detects workflows that may be triggered by fork PRs and interact "
        "with PR code or metadata without proper safety measures."
    )
    severity = Severity.HIGH
    cwe = "CWE-346"
    category = "triggers"
    remediation = (
        "1) Use pull_request (not pull_request_target) when possible. "
        "2) If using pull_request_target, never check out untrusted code. "
        "3) Validate PR author and branch before processing. 4) Use "
        "environment protection rules. 5) Limit permissions for fork PR workflows."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        triggers = workflow.triggers

        # Check for fork-related triggers
        fork_triggers = {"pull_request", "pull_request_target"}
        active_fork_triggers = set()
        if isinstance(triggers, dict):
            active_fork_triggers = fork_triggers & set(triggers.keys())
        elif isinstance(triggers, str):
            if triggers in fork_triggers:
                active_fork_triggers = {triggers}

        if not active_fork_triggers:
            return findings

        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                continue
            steps = job_config.get("steps", [])
            if not isinstance(steps, list):
                continue

            # Check for risky patterns
            has_checkout = False
            has_unsafe_ops = False
            uses_fork_env = False

            for step_idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue

                uses = step.get("uses", "")
                if isinstance(uses, str) and "actions/checkout" in uses:
                    has_checkout = True
                    with_config = step.get("with", {})
                    if isinstance(with_config, dict):
                        ref = str(with_config.get("ref", ""))
                        if "pull" in ref or "merge" in ref:
                            has_unsafe_ops = True

                run_block = step.get("run", "")
                if isinstance(run_block, str):
                    # Check for operations on PR code
                    risky_ops = [
                        "npm install", "npm ci", "pip install",
                        "yarn install", "bundle install",
                        "cargo build", "go build", "make",
                        "composer install", "mix deps.get",
                    ]
                    for op in risky_ops:
                        if op in run_block.lower():
                            has_unsafe_ops = True
                            break

            if has_checkout and has_unsafe_ops:
                if "pull_request_target" in active_fork_triggers:
                    findings.append(
                        self._make_finding(
                            message=(
                                f"Job '{job_name}' uses pull_request_target trigger, "
                                f"checks out code, and runs build/install commands. "
                                f"This could execute malicious code from fork PRs."
                            ),
                            workflow=workflow,
                            severity=Severity.CRITICAL,
                        )
                    )
                else:
                    findings.append(
                        self._make_finding(
                            message=(
                                f"Job '{job_name}' is triggered by pull_request and "
                                f"runs build/install commands on PR code. "
                                f"GitHub Actions limits permissions for fork PRs, "
                                f"but verify this is safe."
                            ),
                            workflow=workflow,
                            severity=Severity.MEDIUM,
                        )
                    )

        return findings
