"""Tests for the audit engine."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from actionguard.engine import AuditEngine, ScanResult
from actionguard.rules.base import Severity


FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


class TestAuditEngine(unittest.TestCase):
    """Tests for the AuditEngine class."""

    def setUp(self):
        self.engine = AuditEngine()

    def test_registry_has_rules(self):
        self.assertGreater(self.engine.registry.count, 0)

    def test_scan_safe_workflow(self):
        result = self.engine.scan(os.path.join(FIXTURES_DIR, "safe_workflow.yml"))
        self.assertIsInstance(result, ScanResult)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.rules_run, self.engine.registry.count)

    def test_scan_vulnerable_workflow(self):
        result = self.engine.scan(os.path.join(FIXTURES_DIR, "vulnerable_workflow.yml"))
        self.assertIsInstance(result, ScanResult)
        self.assertGreater(result.total_findings, 0)
        self.assertGreater(result.critical_count, 0)

    def test_scan_complex_workflow(self):
        result = self.engine.scan(os.path.join(FIXTURES_DIR, "complex_workflow.yml"))
        self.assertIsInstance(result, ScanResult)
        self.assertGreater(result.total_findings, 0)

    def test_scan_directory(self):
        result = self.engine.scan(FIXTURES_DIR)
        self.assertGreaterEqual(result.files_scanned, 3)
        self.assertGreater(result.total_findings, 0)

    def test_scan_nonexistent_path(self):
        result = self.engine.scan("/nonexistent/path")
        self.assertEqual(result.files_scanned, 0)
        self.assertGreater(len(result.errors), 0)

    def test_severity_filter(self):
        result = self.engine.scan(
            os.path.join(FIXTURES_DIR, "vulnerable_workflow.yml"),
            severity_filter=Severity.CRITICAL,
        )
        for finding in result.findings:
            self.assertEqual(finding.severity, Severity.CRITICAL)

    def test_exclude_rules(self):
        result = self.engine.scan(
            os.path.join(FIXTURES_DIR, "vulnerable_workflow.yml"),
            exclude_rules=["AG002"],
        )
        for finding in result.findings:
            self.assertNotEqual(finding.rule_id, "AG002")

    def test_deduplication(self):
        result = self.engine.scan(os.path.join(FIXTURES_DIR, "vulnerable_workflow.yml"))
        # Check that there are no exact duplicates
        seen = set()
        for f in result.findings:
            key = (f.rule_id, f.file, f.message, f.line)
            self.assertNotIn(key, seen)
            seen.add(key)

    def test_parallel_scan(self):
        result = self.engine.scan(
            FIXTURES_DIR,
            parallel=True,
        )
        self.assertGreater(result.files_scanned, 0)

    def test_sequential_scan(self):
        result = self.engine.scan(
            FIXTURES_DIR,
            parallel=False,
        )
        self.assertGreater(result.files_scanned, 0)


class TestScanResult(unittest.TestCase):
    """Tests for the ScanResult class."""

    def test_empty_result(self):
        result = ScanResult()
        self.assertEqual(result.total_findings, 0)
        self.assertEqual(result.critical_count, 0)
        self.assertEqual(result.high_count, 0)

    def test_filter_by_severity(self):
        from actionguard.rules.base import Finding
        result = ScanResult()
        result.findings = [
            Finding(rule_id="AG001", rule_name="Test", severity=Severity.CRITICAL,
                    message="Critical issue"),
            Finding(rule_id="AG002", rule_name="Test", severity=Severity.LOW,
                    message="Low issue"),
            Finding(rule_id="AG003", rule_name="Test", severity=Severity.HIGH,
                    message="High issue"),
        ]
        filtered = result.filter_by_severity(Severity.HIGH)
        self.assertEqual(len(filtered), 2)
        for f in filtered:
            self.assertIn(f.severity, (Severity.CRITICAL, Severity.HIGH))


if __name__ == "__main__":
    unittest.main()
