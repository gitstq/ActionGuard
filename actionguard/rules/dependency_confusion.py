"""
AG017: Dependency confusion attacks.

Detects patterns that could lead to dependency confusion attacks, where
an internal package name is also available on public registries.

CWE-426: Untrusted Search Path
CWE-829: Inclusion of Functionality from Untrusted Control Sphere
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile


# Patterns that suggest dependency installation without registry protection
DEP_INSTALL_PATTERNS = [
    re.compile(r"\bnpm\s+install\b"),
    re.compile(r"\bnpm\s+ci\b"),
    re.compile(r"\byarn\s+install\b"),
    re.compile(r"\bpip\s+install\b"),
    re.compile(r"\bpipenv\s+install\b"),
    re.compile(r"\bpoetry\s+install\b"),
    re.compile(r"\bbundle\s+install\b"),
    re.compile(r"\bcargo\s+install\b"),
    re.compile(r"\bgo\s+get\b"),
    re.compile(r"\bgo\s+install\b"),
    re.compile(r"\bcomposer\s+install\b"),
    re.compile(r"\bnuget\s+install\b"),
    re.compile(r"\bdotnet\s+restore\b"),
    re.compile(r"\bmvn\s+install\b"),
    re.compile(r"\bgradle\b"),
]


class DependencyConfusionRule(BaseRule):
    """Detect dependency confusion attack risks."""

    rule_id = "AG017"
    name = "Dependency Confusion Attacks"
    description = (
        "Detects dependency installation patterns that could be exploited "
        "via dependency confusion attacks, where public registry packages "
        "shadow internal packages."
    )
    severity = Severity.MEDIUM
    cwe = "CWE-426"
    category = "supply-chain"
    remediation = (
        "1) Use scoped packages (e.g. @myorg/package) to avoid confusion. "
        "2) Configure package managers to prefer internal registries. "
        "3) Use lock files to pin exact dependency versions. "
        "4) Consider using GitHub Packages as a private registry. "
        "5) Set up package namespace protection on public registries."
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

                for pattern in DEP_INSTALL_PATTERNS:
                    if pattern.search(run_block):
                        # Check for protective measures
                        has_protection = self._has_registry_protection(run_block)
                        if not has_protection:
                            findings.append(
                                self._make_finding(
                                    message=(
                                        f"Dependency installation in job '{job_name}', "
                                        f"step {step_idx + 1} without explicit registry "
                                        f"configuration. This could be vulnerable to "
                                        f"dependency confusion attacks."
                                    ),
                                    workflow=workflow,
                                    context=run_block.strip()[:120],
                                    severity=Severity.MEDIUM,
                                )
                            )
                        break  # One finding per step

        return findings

    def _has_registry_protection(self, run_block: str) -> bool:
        """Check if the run block has registry protection measures."""
        protections = [
            re.compile(r"--registry\s+https?://", re.IGNORECASE),
            re.compile(r"--registry=https?://", re.IGNORECASE),
            re.compile(r"npm_config_registry", re.IGNORECASE),
            re.compile(r"NPM_CONFIG_REGISTRY", re.IGNORECASE),
            re.compile(r"--index-url\s+", re.IGNORECASE),
            re.compile(r"PIP_INDEX_URL", re.IGNORECASE),
            re.compile(r"PIP_EXTRA_INDEX_URL", re.IGNORECASE),
            re.compile(r"--source\s+", re.IGNORECASE),
            re.compile(r"@[\w-]+/", re.IGNORECASE),  # Scoped packages
            re.compile(r"--no-registry", re.IGNORECASE),
            re.compile(r"NODE_AUTH_TOKEN", re.IGNORECASE),
        ]
        return any(p.search(run_block) for p in protections)
