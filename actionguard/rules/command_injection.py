"""
AG006: Command injection via GitHub expressions.

Detects patterns where GitHub Actions expressions are used in ways that
could lead to command injection, particularly through string concatenation
with shell commands.

CWE-78: OS Command Injection
CWE-94: Improper Control of Generation of Code
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile
from ..utils import contains_expression, extract_expressions, is_untrusted_context


# Patterns that indicate command injection risk
INJECTION_PATTERNS = [
    re.compile(r"\$\{\{.*?(github\.event|inputs\.).*?\}\}.*?(\||;|&&|`|\$\()"),
    re.compile(r"(\||;|&&|`|\$\().*?\$\{\{.*?\}\}"),
    re.compile(r"echo.*?\$\{\{.*?\}\}.*?(\||;|>|>>|&&)"),
    re.compile(r"curl.*?\$\{\{.*?\}\}"),
    re.compile(r"wget.*?\$\{\{.*?\}\}"),
    re.compile(r"eval.*?\$\{\{.*?\}\}"),
    re.compile(r"exec.*?\$\{\{.*?\}\}"),
    re.compile(r"bash\s+-c.*?\$\{\{.*?\}\}"),
    re.compile(r"sh\s+-c.*?\$\{\{.*?\}\}"),
    re.compile(r"powershell.*?\$\{\{.*?\}\}"),
]


class CommandInjectionRule(BaseRule):
    """Detect command injection via GitHub Actions expressions."""

    rule_id = "AG006"
    name = "Command Injection via Expressions"
    description = (
        "Detects patterns where GitHub Actions expressions are concatenated "
        "with shell commands, enabling command injection attacks."
    )
    severity = Severity.CRITICAL
    cwe = "CWE-78"
    category = "injection"
    remediation = (
        "Never concatenate GitHub expressions directly into shell commands. "
        "Use environment variables to pass expression values safely. "
        "For example: env: VALUE: ${{ expr }} then use $VALUE in the run block. "
        "Additionally, validate and sanitize all input values."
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
                run_block = step.get("run", "")
                if not run_block or not isinstance(run_block, str):
                    continue

                for pattern in INJECTION_PATTERNS:
                    if pattern.search(run_block):
                        findings.append(
                            self._make_finding(
                                message=(
                                    f"Potential command injection in run block of "
                                    f"job '{job_name}', step {step_idx + 1}. "
                                    f"Expression is used alongside shell metacharacters."
                                ),
                                workflow=workflow,
                                context=run_block.strip()[:120],
                                severity=Severity.CRITICAL,
                            )
                        )
                        break  # One finding per step is enough

        return findings
