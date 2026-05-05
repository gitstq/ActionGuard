"""
ActionGuard - A lightweight GitHub Actions security audit engine.

Version: 1.0.0

ActionGuard scans GitHub Actions workflow files for security vulnerabilities,
misconfigurations, and best practice violations. It provides detailed reports
in multiple formats including JSON, HTML, Markdown, and SARIF.

Usage:
    actionguard scan <path> [options]
    actionguard rules list
    actionguard version
"""

__version__ = "1.0.0"
__author__ = "ActionGuard Team"
__license__ = "MIT"

# Severity levels ordered from most to least severe
SEVERITY_LEVELS = ["critical", "high", "medium", "low", "info"]

# Security score grades
SCORE_GRADES = {
    (90, 100): "A",
    (80, 89): "B",
    (70, 79): "C",
    (60, 69): "D",
    (0, 59): "F",
}

# Severity weights for scoring
SEVERITY_WEIGHTS = {
    "critical": -20,
    "high": -10,
    "medium": -5,
    "low": -2,
    "info": 0,
}
