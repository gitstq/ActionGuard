"""Tests for the report generator."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from actionguard.reporter import ReportGenerator
from actionguard.rules.base import Finding, Severity
from actionguard.scorer import SecurityScore


class TestReportGenerator(unittest.TestCase):
    """Tests for the ReportGenerator class."""

    def setUp(self):
        self.findings = [
            Finding(
                rule_id="AG001",
                rule_name="Template Injection",
                severity=Severity.HIGH,
                message="Template expression in run block",
                file="/test/workflow.yml",
                line=15,
                cwe="CWE-94",
                remediation="Use environment variables instead",
                category="injection",
            ),
            Finding(
                rule_id="AG002",
                rule_name="Hardcoded Secret",
                severity=Severity.CRITICAL,
                message="Hardcoded API key detected",
                file="/test/workflow.yml",
                line=22,
                cwe="CWE-798",
                remediation="Use GitHub Secrets",
                category="secrets",
            ),
            Finding(
                rule_id="AG007",
                rule_name="Unpinned Action",
                severity=Severity.MEDIUM,
                message="Action not pinned to SHA",
                file="/test/workflow.yml",
                line=8,
                cwe="CWE-829",
                remediation="Pin to commit SHA",
                category="supply-chain",
            ),
        ]
        self.score = SecurityScore(self.findings, files_scanned=1)
        self.reporter = ReportGenerator(
            findings=self.findings,
            score=self.score,
            files_scanned=1,
            rules_run=18,
            scan_duration=1.5,
        )

    def test_generate_json(self):
        json_str = self.reporter.generate_json()
        data = json.loads(json_str)
        self.assertEqual(data["actionguard_version"], "1.0.0")
        self.assertEqual(len(data["findings"]), 3)
        self.assertIsNotNone(data["score"])
        self.assertEqual(data["score"]["score"], self.score.score)
        self.assertEqual(data["summary"]["files_scanned"], 1)

    def test_generate_html(self):
        html = self.reporter.generate_html()
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("ActionGuard", html)
        self.assertIn("AG001", html)
        self.assertIn("AG002", html)
        self.assertIn("critical", html.lower())

    def test_generate_markdown(self):
        md = self.reporter.generate_markdown()
        self.assertIn("# ActionGuard Security Audit Report", md)
        self.assertIn("AG001", md)
        self.assertIn("AG002", md)
        self.assertIn("Template expression", md)

    def test_generate_sarif(self):
        sarif_str = self.reporter.generate_sarif()
        data = json.loads(sarif_str)
        self.assertEqual(data["$schema"], "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json")
        self.assertEqual(data["version"], "2.1.0")
        self.assertEqual(len(data["runs"]), 1)
        self.assertEqual(len(data["runs"][0]["results"]), 3)
        self.assertEqual(data["runs"][0]["tool"]["driver"]["name"], "ActionGuard")

    def test_write_json_file(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
            tmppath = f.name
        try:
            self.reporter.write_json(tmppath)
            with open(tmppath, "r") as f:
                data = json.load(f)
            self.assertEqual(len(data["findings"]), 3)
        finally:
            os.unlink(tmppath)

    def test_write_html_file(self):
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False, mode="w") as f:
            tmppath = f.name
        try:
            self.reporter.write_html(tmppath)
            with open(tmppath, "r") as f:
                content = f.read()
            self.assertIn("<!DOCTYPE html>", content)
        finally:
            os.unlink(tmppath)

    def test_write_markdown_file(self):
        with tempfile.NamedTemporaryFile(suffix=".md", delete=False, mode="w") as f:
            tmppath = f.name
        try:
            self.reporter.write_markdown(tmppath)
            with open(tmppath, "r") as f:
                content = f.read()
            self.assertIn("ActionGuard", content)
        finally:
            os.unlink(tmppath)

    def test_write_sarif_file(self):
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            tmppath = f.name
        try:
            self.reporter.write_sarif(tmppath)
            with open(tmppath, "r") as f:
                data = json.load(f)
            self.assertEqual(data["version"], "2.1.0")
        finally:
            os.unlink(tmppath)

    def test_empty_findings(self):
        reporter = ReportGenerator(
            findings=[],
            score=SecurityScore([], files_scanned=1),
            files_scanned=1,
            rules_run=18,
            scan_duration=0.5,
        )
        html = reporter.generate_html()
        self.assertIn("No findings detected", html)
        md = reporter.generate_markdown()
        self.assertIn("No security findings detected", md)


if __name__ == "__main__":
    unittest.main()
