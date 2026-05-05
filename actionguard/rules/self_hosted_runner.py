"""
AG004: Self-hosted runner without isolation.

Detects usage of self-hosted runners without proper isolation measures,
which can lead to supply chain attacks and persistent compromise.

CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition
CWE-829: Inclusion of Functionality from Untrusted Control Sphere
"""

from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


class SelfHostedRunnerRule(BaseRule):
    """Detect self-hosted runner usage without proper isolation."""

    rule_id = "AG004"
    name = "Self-Hosted Runner Without Isolation"
    description = (
        "Detects workflows running on self-hosted runners without proper "
        "isolation, which can be exploited by malicious PRs to compromise "
        "the runner machine."
    )
    severity = Severity.HIGH
    cwe = "CWE-829"
    category = "runner"
    remediation = (
        "If self-hosted runners are necessary: 1) Use ephemeral runners that "
        "are destroyed after each job. 2) Run self-hosted runners in isolated "
        "containers or VMs. 3) Do not run workflows from untrusted forks on "
        "persistent self-hosted runners. 4) Use GitHub-hosted runners for "
        "PRs from forks."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        jobs = workflow.jobs
        if not jobs or not isinstance(jobs, dict):
            return findings

        # Check if the workflow is triggered by forkable events
        triggers = workflow.triggers
        has_fork_trigger = self._has_fork_trigger(triggers)

        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                continue
            runs_on = job_config.get("runs-on", "")
            if not runs_on:
                continue

            # Handle both string and list forms of runs-on
            labels = []
            if isinstance(runs_on, str):
                labels = [runs_on]
            elif isinstance(runs_on, list):
                labels = runs_on

            is_self_hosted = any(
                "self-hosted" in str(label).lower() for label in labels
            )

            if not is_self_hosted:
                continue

            # Check for isolation indicators
            has_isolation = self._has_isolation(job_config, labels)

            if has_fork_trigger and not has_isolation:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Job '{job_name}' runs on a self-hosted runner and "
                            f"is triggered by events that can be fired from forks. "
                            f"This is a critical security risk."
                        ),
                        workflow=workflow,
                        severity=Severity.CRITICAL,
                    )
                )
            elif not has_isolation:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Job '{job_name}' runs on a self-hosted runner without "
                            f"apparent isolation measures. Consider using ephemeral "
                            f"runners or container isolation."
                        ),
                        workflow=workflow,
                        severity=Severity.HIGH,
                    )
                )
            else:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Job '{job_name}' runs on a self-hosted runner. "
                            f"Verify that proper isolation and cleanup is in place."
                        ),
                        workflow=workflow,
                        severity=Severity.LOW,
                    )
                )

        return findings

    def _has_fork_trigger(self, triggers: Any) -> bool:
        """Check if any trigger can be fired from a forked repository."""
        if isinstance(triggers, dict):
            fork_triggers = {
                "pull_request", "pull_request_target",
                "issues", "issue_comment", "discussion",
                "discussion_comment", "schedule", "workflow_dispatch",
            }
            return bool(fork_triggers & set(triggers.keys()))
        if isinstance(triggers, str):
            return triggers in ("pull_request", "pull_request_target")
        return False

    def _has_isolation(self, job_config: Dict, labels: List) -> bool:
        """Check if the job has isolation measures in place."""
        # Check for container isolation
        if job_config.get("container"):
            return True

        # Check for ephemeral label
        label_str = " ".join(str(l).lower() for l in labels)
        if "ephemeral" in label_str:
            return True

        # Check for sandbox label
        if "sandbox" in label_str:
            return True

        return False
