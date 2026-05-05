"""
AG010: Cached scripts with potential tampering.

Detects patterns where scripts are cached and then executed, which could
allow an attacker to inject malicious code by poisoning the cache.

CWE-829: Inclusion of Functionality from Untrusted Control Sphere
CWE-494: Download of Code Without Integrity Check
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


class CachedScriptsRule(BaseRule):
    """Detect cached script execution risks."""

    rule_id = "AG010"
    name = "Cached Script Execution Risks"
    description = (
        "Detects patterns where scripts are restored from cache and then "
        "executed, which could allow code injection via cache poisoning."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-494"
    category = "supply-chain"
    remediation = (
        "Avoid executing scripts directly from cache. Instead: 1) Cache "
        "dependencies (not scripts). 2) Verify checksums of cached files "
        "before execution. 3) Use actions that are pinned to commit SHAs. "
        "4) Consider using setup actions instead of caching and running scripts."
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

            has_cache_restore = False
            has_script_exec = False
            cache_paths = []

            for step_idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue

                uses = step.get("uses", "")
                if isinstance(uses, str) and "actions/cache" in uses:
                    has_cache_restore = True

                run_block = step.get("run", "")
                if run_block and isinstance(run_block, str):
                    # Detect script execution patterns
                    exec_patterns = [
                        re.compile(r"\b(bash|sh|zsh|python|node|ruby|perl)\b.*\b(cache|\.cache|cached)"),
                        re.compile(r"\./?(cache|cached|\.cache)/"),
                        re.compile(r"\bchmod\s.*\bx\b.*\b(cache|cached)"),
                        re.compile(r"\bsource\s.*\b(cache|cached)"),
                        re.compile(r"\b\.\s.*\b(cache|cached)"),
                    ]
                    for pattern in exec_patterns:
                        if pattern.search(run_block):
                            has_script_exec = True
                            break

            if has_cache_restore and has_script_exec:
                findings.append(
                    self._make_finding(
                        message=(
                            f"Job '{job_name}' restores cache and executes scripts "
                            f"that may reference cached files. Verify cached content "
                            f"integrity before execution."
                        ),
                        workflow=workflow,
                        severity=Severity.MEDIUM,
                    )
                )

        return findings
