"""
AG016: Artifact poisoning risks.

Detects patterns where workflow artifacts are downloaded and used without
verification, which could allow artifact poisoning attacks.

CWE-345: Insufficient Verification of Data Authenticity
CWE-494: Download of Code Without Integrity Check
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


class ArtifactPoisoningRule(BaseRule):
    """Detect artifact poisoning risks."""

    rule_id = "AG016"
    name = "Artifact Poisoning Risks"
    description = (
        "Detects workflows that download and use artifacts without integrity "
        "verification, which could allow artifact poisoning attacks."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-345"
    category = "supply-chain"
    remediation = (
        "1) Verify artifact integrity using checksums. 2) Use "
        "actions/download-artifact@v4 with explicit run IDs. 3) Validate "
        "artifact contents before use. 4) Consider using GitHub Packages "
        "or container registries for tamper-resistant distribution."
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

            has_download = False
            has_unsafe_use = False

            for step_idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue

                uses = step.get("uses", "")
                if isinstance(uses, str) and "download-artifact" in uses:
                    has_download = True

                run_block = step.get("run", "")
                if isinstance(run_block, str):
                    # Check for execution of downloaded artifacts
                    exec_patterns = [
                        re.compile(r"\b(bash|sh|zsh|python|node|ruby|perl|java)\s"),
                        re.compile(r"\bchmod\s.*\+x\b"),
                        re.compile(r"\b\.\s*/"),
                        re.compile(r"\bsource\s"),
                        re.compile(r"\beval\s"),
                        re.compile(r"\bexec\s"),
                        re.compile(r"\bimport\s"),
                        re.compile(r"\brequire\s"),
                        re.compile(r"\bload\s"),
                        re.compile(r"\binclude\s"),
                    ]
                    for pattern in exec_patterns:
                        if pattern.search(run_block):
                            has_unsafe_use = True
                            break

            if has_download and has_unsafe_use:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Job '{job_name}' downloads artifacts and executes "
                            f"scripts/commands. Verify artifact integrity before "
                            f"execution to prevent artifact poisoning."
                        ),
                        workflow=workflow,
                        severity=Severity.MEDIUM,
                    )
                )

        return findings
