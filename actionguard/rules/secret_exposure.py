"""
AG013: Secret exposure in logs.

Detects patterns where secrets may be accidentally exposed in workflow logs
through echo statements, debug output, or error messages.

CWE-532: Insertion of Sensitive Information into Log File
CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


# Patterns that indicate potential secret exposure
EXPOSURE_PATTERNS = [
    re.compile(r"\becho\s.*\$?\{\{?\s*secrets\.", re.IGNORECASE),
    re.compile(r"\bprint\s*\(.*secrets\.", re.IGNORECASE),
    re.compile(r"\bconsole\.log\s*\(.*secrets\.", re.IGNORECASE),
    re.compile(r"\bwrite-host\s.*secrets\.", re.IGNORECASE),
    re.compile(r"\bWrite-Output\s.*secrets\.", re.IGNORECASE),
    re.compile(r"\bset\s+-[xv]\b"),  # set -x or set -v (debug mode)
    re.compile(r"\bset\s+[-+]x\b"),
    re.compile(r"\bDEBUG\s*=\s*true", re.IGNORECASE),
    re.compile(r"\bACTIONS_STEP_DEBUG\s*=\s*true", re.IGNORECASE),
    re.compile(r"\becho\s.*\$\{\{\s*secrets\.\w+\s*\}\}"),
    re.compile(r"\b::debug::.*secrets\.", re.IGNORECASE),
    re.compile(r"\b::warning::.*secrets\.", re.IGNORECASE),
    re.compile(r"\becho\s.*\$[A-Z_]*TOKEN"),
    re.compile(r"\becho\s.*\$[A-Z_]*KEY"),
    re.compile(r"\becho\s.*\$[A-Z_]*SECRET"),
    re.compile(r"\becho\s.*\$[A-Z_]*PASSWORD"),
    re.compile(r"\becho\s.*\$GH_TOKEN"),
    re.compile(r"\becho\s.*\$GITHUB_TOKEN"),
]


class SecretExposureRule(BaseRule):
    """Detect potential secret exposure in workflow logs."""

    rule_id = "AG013"
    name = "Secret Exposure in Logs"
    description = (
        "Detects patterns where secrets or sensitive environment variables "
        "may be accidentally printed to workflow logs."
    )
    severity = Severity.HIGH
    cwe = "CWE-532"
    category = "secrets"
    remediation = (
        "1) Never echo or print secrets to logs. 2) Use GitHub's built-in "
        "secret masking (secrets are automatically masked in logs). 3) Avoid "
        "enabling debug mode (ACTIONS_STEP_DEBUG=true) in production. 4) Use "
        "::add-mask:: to mask additional sensitive values. 5) Be careful with "
        "set -x as it prints all executed commands."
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

                for pattern in EXPOSURE_PATTERNS:
                    if pattern.search(run_block):
                        findings.append(
                            self._make_finding(
                                message=(
                                    f"Potential secret exposure in run block of "
                                    f"job '{job_name}', step {step_idx + 1}. "
                                    f"Secrets or sensitive values may be printed to logs."
                                ),
                                workflow=workflow,
                                context=run_block.strip()[:120],
                                severity=Severity.HIGH,
                            )
                        )
                        break  # One finding per step

        return findings
