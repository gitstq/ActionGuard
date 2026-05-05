"""
AG005: Untrusted input in shell commands.

Detects usage of untrusted GitHub contexts (e.g. github.event inputs,
pull request titles, etc.) that are passed to shell commands without
proper sanitization.

CWE-78: OS Command Injection
CWE-20: Improper Input Validation
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile
from ..utils import (
    contains_expression,
    extract_expressions,
    is_untrusted_context,
)


# Patterns for detecting untrusted data flow into shell commands
UNTRUSTED_ENV_PATTERNS = [
    re.compile(r"github\.event\.(issue|pull_request|comment|discussion|review)\.\w+"),
    re.compile(r"github\.event\.head_commit"),
    re.compile(r"github\.head_ref"),
    re.compile(r"github\.event\.pull_request\.head\.\w+"),
    re.compile(r"github\.event\.sender\.\w+"),
    re.compile(r"inputs\.\w+"),
]


class UntrustedInputRule(BaseRule):
    """Detect untrusted input flowing into shell commands."""

    rule_id = "AG005"
    name = "Untrusted Input in Shell Commands"
    description = (
        "Detects usage of attacker-controlled GitHub contexts (event data, "
        "inputs, etc.) that are passed to shell commands without sanitization."
    )
    severity = Severity.HIGH
    cwe = "CWE-78"
    category = "injection"
    remediation = (
        "Sanitize all untrusted input before using it in shell commands. "
        "Use environment variables to pass data to run blocks, and validate "
        "or escape the input. Consider using GitHub's built-in input "
        "validation or a dedicated sanitization action."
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

                # Check run blocks
                run_block = step.get("run", "")
                if run_block and isinstance(run_block, str):
                    findings.extend(
                        self._check_run_block(run_block, workflow, job_name, step_idx)
                    )

                # Check env blocks for untrusted values
                env = step.get("env", {})
                if env and isinstance(env, dict):
                    findings.extend(
                        self._check_env_block(env, workflow, job_name, step_idx)
                    )

        return findings

    def _check_run_block(
        self, run_block: str, workflow: WorkflowFile,
        job_name: str, step_idx: int
    ) -> List[Finding]:
        """Check a run block for untrusted input usage."""
        findings = []
        if not contains_expression(run_block):
            return findings

        expressions = extract_expressions(run_block)
        for expr in expressions:
            if is_untrusted_context(expr):
                # Check if the expression is inside an env var reference
                # (e.g. $MY_VAR is safer than direct interpolation)
                findings.append(
                    self._make_finding(
                        message=(
                            f"Untrusted input in run block of job '{job_name}', "
                            f"step {step_idx + 1}: ${{{{{expr}}}}}. "
                            f"This could allow command injection."
                        ),
                        workflow=workflow,
                        context=run_block.strip()[:120],
                        severity=Severity.HIGH,
                    )
                )

        return findings

    def _check_env_block(
        self, env: Dict[str, Any], workflow: WorkflowFile,
        job_name: str, step_idx: int
    ) -> List[Finding]:
        """Check an env block for untrusted values."""
        findings = []
        for key, value in env.items():
            if not isinstance(value, str):
                continue
            for pattern in UNTRUSTED_ENV_PATTERNS:
                if pattern.search(value):
                    findings.append(
                        self._make_finding(
                            message=(
                                f"Untrusted context in env variable '{key}' of "
                                f"job '{job_name}', step {step_idx + 1}. "
                                f"Validate or sanitize this value before use."
                            ),
                            workflow=workflow,
                            context=f"{key}: {value}",
                            severity=Severity.MEDIUM,
                        )
                    )
                    break
        return findings
