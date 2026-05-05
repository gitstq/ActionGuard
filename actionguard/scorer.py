"""
Security scoring module for ActionGuard.

Calculates a 0-100 security score based on findings, with weighted penalties
by severity and letter grades.
"""

from typing import Any, Dict, List, Tuple

from .rules.base import Finding, Severity


# Severity weights: how many points to deduct per finding
SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 10,
    Severity.MEDIUM: 5,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

# Grade thresholds
GRADE_THRESHOLDS = [
    (90, "A", "Excellent"),
    (80, "B", "Good"),
    (70, "C", "Fair"),
    (60, "D", "Poor"),
    (0, "F", "Failing"),
]


class SecurityScore:
    """Security score for a scan result.

    Attributes:
        score: Numeric score from 0 to 100.
        grade: Letter grade (A-F).
        grade_label: Human-readable grade description.
        deductions: Breakdown of deductions by severity.
        category_scores: Breakdown by finding category.
    """

    def __init__(
        self,
        findings: List[Finding],
        files_scanned: int = 0,
    ) -> None:
        self.score = 100
        self.grade = "A"
        self.grade_label = "Excellent"
        self.deductions: Dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        self.category_breakdown: Dict[str, int] = {}
        self.findings_count = len(findings)
        self.files_scanned = files_scanned

        self._calculate(findings)

    def _calculate(self, findings: List[Finding]) -> None:
        """Calculate the security score from findings."""
        total_deduction = 0

        for finding in findings:
            sev_str = str(finding.severity)
            weight = SEVERITY_WEIGHTS.get(finding.severity, 0)
            self.deductions[sev_str] += weight
            total_deduction += weight

            # Category breakdown
            cat = finding.category or "other"
            self.category_breakdown[cat] = (
                self.category_breakdown.get(cat, 0) + 1
            )

        # Calculate score (minimum 0)
        self.score = max(0, 100 - total_deduction)

        # Determine grade
        for threshold, grade, label in GRADE_THRESHOLDS:
            if self.score >= threshold:
                self.grade = grade
                self.grade_label = label
                break

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the score to a dictionary."""
        return {
            "score": self.score,
            "grade": self.grade,
            "grade_label": self.grade_label,
            "findings_count": self.findings_count,
            "files_scanned": self.files_scanned,
            "deductions": self.deductions,
            "category_breakdown": self.category_breakdown,
        }

    def summary_text(self) -> str:
        """Return a human-readable summary string."""
        parts = [
            f"Security Score: {self.score}/100 (Grade: {self.grade} - {self.grade_label})",
            f"Findings: {self.findings_count} across {self.files_scanned} file(s)",
        ]
        if self.deductions["critical"]:
            parts.append(f"  Critical: -{self.deductions['critical']} pts")
        if self.deductions["high"]:
            parts.append(f"  High: -{self.deductions['high']} pts")
        if self.deductions["medium"]:
            parts.append(f"  Medium: -{self.deductions['medium']} pts")
        if self.deductions["low"]:
            parts.append(f"  Low: -{self.deductions['low']} pts")
        return "\n".join(parts)
