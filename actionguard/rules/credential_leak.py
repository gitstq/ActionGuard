"""
AG002: Hardcoded credentials and secrets detection.

Scans workflow files for hardcoded passwords, API keys, tokens, and other
sensitive credentials that should be stored in GitHub Secrets.

CWE-798: Use of Hard-coded Credentials
CWE-259: Use of Hard-coded Password
"""

import re
from typing import Any, Dict, List

from .base import BaseRule, Finding, Severity, WorkflowFile
from ..utils import matches_any_pattern, SECRET_PATTERNS


# Additional patterns specific to env blocks and step configurations
ENV_SECRET_PATTERNS = [
    re.compile(r"(?i)(PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL|AUTH)\s*[:=]\s*['\"]?[^\s'\"}${}]{8,}"),
]

# Patterns that are likely false positives (e.g. variable references)
FALSE_POSITIVE_PATTERNS = [
    re.compile(r"\$\{\{.*\}\}"),  # GitHub expressions
    re.compile(r"\$\w+"),          # Shell variable references
    re.compile(r"^[A-Z_]+$"),      # Just a variable name
    re.compile(r"(?i)example|test|sample|dummy|placeholder|xxx|changeme|your_"),
]


class CredentialLeakRule(BaseRule):
    """Detect hardcoded credentials and secrets in workflow files."""

    rule_id = "AG002"
    name = "Hardcoded Credentials/Secrets"
    description = (
        "Scans for hardcoded passwords, API keys, tokens, private keys, and "
        "other sensitive credentials that should be stored in GitHub Secrets."
    )
    severity = Severity.CRITICAL
    cwe = "CWE-798"
    category = "secrets"
    remediation = (
        "Store sensitive values in GitHub Secrets (Settings > Secrets and "
        "variables > Actions). Reference them using ${{ secrets.SECRET_NAME }} "
        "instead of hardcoding them in the workflow file."
    )

    def check(self, workflow: WorkflowFile) -> List[Finding]:
        findings = []
        raw = workflow.raw

        for line_num, line in enumerate(raw.split("\n"), start=1):
            stripped = line.strip()
            # Skip comments
            if stripped.startswith("#"):
                continue
            # Skip lines that are only whitespace
            if not stripped:
                continue

            for pattern in SECRET_PATTERNS:
                if pattern.search(stripped):
                    # Check for false positives
                    if self._is_false_positive(stripped):
                        continue
                    findings.append(
                        self._make_finding(
                            message=(
                                f"Potential hardcoded credential detected on line {line_num}. "
                                f"Secrets should be stored in GitHub Secrets."
                            ),
                            workflow=workflow,
                            line=line_num,
                            context=stripped[:120],
                            severity=Severity.CRITICAL,
                        )
                    )
                    break  # One finding per line is enough

        return findings

    def _is_false_positive(self, text: str) -> bool:
        """Return True if the matched text is likely a false positive."""
        for pattern in FALSE_POSITIVE_PATTERNS:
            if pattern.search(text):
                return True
        return False
