"""
AG001: Template injection in run blocks.

Detects usage of GitHub Actions template expressions (``${{ }}``) inside
``run:`` blocks, which can lead to code injection when the expression
contains attacker-controlled data.

CWE-94: Improper Control of Generation of Code (Code Injection)
"""

import re
from typing import List

from .base import BaseRule, Finding, Severity, WorkflowFile
from ..utils import contains_expression, extract_expressions, is_untrusted_context


class TemplateInjectionRule(BaseRule):
    """Detect template injection vulnerabilities in ``run:`` blocks."""

    rule_id = "AG001"
    name = "Template Injection in Run Blocks"
    description = (
        "Detects GitHub Actions template expressions (${{ }}) used inside "
        "run blocks, which can lead to command injection when the expression "
        "evaluates attacker-controlled input."
    )
    severity = Severity.HIGH
    cwe = "CWE-94"
    category = "injection"
    remediation = (
        "Avoid using ${{ }} expressions directly in run blocks. Instead, pass "
        "expressions as environment variables and reference them with $VAR. "
        "For example, use env: MY_VAR: ${{ github.event.inputs.value }} and "
        "then reference $MY_VAR in the run block."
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

                if contains_expression(run_block):
                    expressions = extract_expressions(run_block)
                    for expr in expressions:
                        if is_untrusted_context(expr):
                            findings.append(
                                self._make_finding(
                                    message=(
                                        f"Untrusted template expression in run block of "
                                        f"job '{job_name}', step {step_idx + 1}: "
                                        f"${{{{{expr}}}}}"
                                    ),
                                    workflow=workflow,
                                    context=run_block.strip()[:120],
                                    severity=Severity.HIGH,
                                )
                            )
                        else:
                            # Even trusted expressions in run blocks can be risky
                            findings.append(
                                self._make_finding(
                                    message=(
                                        f"Template expression in run block of "
                                        f"job '{job_name}', step {step_idx + 1}: "
                                        f"${{{{{expr}}}}}. Consider using environment "
                                        f"variables instead."
                                    ),
                                    workflow=workflow,
                                    context=run_block.strip()[:120],
                                    severity=Severity.MEDIUM,
                                )
                            )

        return findings
