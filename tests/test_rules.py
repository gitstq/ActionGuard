"""Tests for security rules."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from actionguard.parser import parse_yaml_file
from actionguard.rules.base import Finding, Severity, WorkflowFile
from actionguard.rules.template_injection import TemplateInjectionRule
from actionguard.rules.credential_leak import CredentialLeakRule
from actionguard.rules.permission_excessive import PermissionExcessiveRule
from actionguard.rules.self_hosted_runner import SelfHostedRunnerRule
from actionguard.rules.untrusted_input import UntrustedInputRule
from actionguard.rules.command_injection import CommandInjectionRule
from actionguard.rules.known_vulnerable_actions import KnownVulnerableActionsRule
from actionguard.rules.pull_request_target import PullRequestTargetRule
from actionguard.rules.workflow_dispatch import WorkflowDispatchRule
from actionguard.rules.cached_scripts import CachedScriptsRule
from actionguard.rules.insecure_commands import InsecureCommandsRule
from actionguard.rules.dangerous_triggers import DangerousTriggersRule
from actionguard.rules.secret_exposure import SecretExposureRule
from actionguard.rules.fork_pr_risks import ForkPRRisksRule
from actionguard.rules.reusable_workflow import ReusableWorkflowRule
from actionguard.rules.artifact_poisoning import ArtifactPoisoningRule
from actionguard.rules.dependency_confusion import DependencyConfusionRule
from actionguard.rules.container_abuse import ContainerAbuseRule


FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def _load_workflow(filename: str) -> WorkflowFile:
    """Load a workflow fixture as a WorkflowFile."""
    filepath = os.path.join(FIXTURES_DIR, filename)
    with open(filepath, "r", encoding="utf-8") as fh:
        raw = fh.read()
    data = parse_yaml_file(filepath)
    wf = WorkflowFile(
        path=filepath,
        raw=raw,
        data=data if isinstance(data, dict) else {},
    )
    wf.name = str(data.get("name", ""))
    wf.triggers = data.get("on", data.get(True, {}))
    wf.jobs = data.get("jobs", {})
    wf.permissions = data.get("permissions")
    wf.env = data.get("env")
    return wf


class TestTemplateInjectionRule(unittest.TestCase):
    def test_safe_workflow_no_findings(self):
        wf = _load_workflow("safe_workflow.yml")
        rule = TemplateInjectionRule()
        findings = rule.check(wf)
        # Safe workflow should have no high-severity template injection findings
        high = [f for f in findings if f.severity == Severity.HIGH]
        self.assertEqual(len(high), 0)

    def test_vulnerable_workflow_has_findings(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = TemplateInjectionRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestCredentialLeakRule(unittest.TestCase):
    def test_detects_hardcoded_secrets(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = CredentialLeakRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)
        self.assertTrue(all(f.severity == Severity.CRITICAL for f in findings))

    def test_safe_workflow_no_findings(self):
        wf = _load_workflow("safe_workflow.yml")
        rule = CredentialLeakRule()
        findings = rule.check(wf)
        self.assertEqual(len(findings), 0)


class TestPermissionExcessiveRule(unittest.TestCase):
    def test_detects_write_all(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = PermissionExcessiveRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)
        # Should find the write-all permission
        has_critical = any(f.severity == Severity.CRITICAL for f in findings)
        self.assertTrue(has_critical)

    def test_safe_permissions(self):
        wf = _load_workflow("safe_workflow.yml")
        rule = PermissionExcessiveRule()
        findings = rule.check(wf)
        # Safe workflow has read-only permissions
        critical = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        self.assertEqual(len(critical), 0)


class TestSelfHostedRunnerRule(unittest.TestCase):
    def test_detects_self_hosted(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = SelfHostedRunnerRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)

    def test_github_hosted_safe(self):
        wf = _load_workflow("safe_workflow.yml")
        rule = SelfHostedRunnerRule()
        findings = rule.check(wf)
        self.assertEqual(len(findings), 0)


class TestKnownVulnerableActionsRule(unittest.TestCase):
    def test_detects_unpinned_actions(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = KnownVulnerableActionsRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)

    def test_pinned_actions_safe(self):
        wf = _load_workflow("safe_workflow.yml")
        rule = KnownVulnerableActionsRule()
        findings = rule.check(wf)
        # Safe workflow uses SHA-pinned actions
        high = [f for f in findings if f.severity in (Severity.HIGH, Severity.MEDIUM)]
        self.assertEqual(len(high), 0)


class TestPullRequestTargetRule(unittest.TestCase):
    def test_detects_unsafe_prt(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = PullRequestTargetRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)

    def test_no_prt_no_findings(self):
        wf = _load_workflow("safe_workflow.yml")
        rule = PullRequestTargetRule()
        findings = rule.check(wf)
        self.assertEqual(len(findings), 0)


class TestSecretExposureRule(unittest.TestCase):
    def test_detects_echo_secrets(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = SecretExposureRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestCommandInjectionRule(unittest.TestCase):
    def test_detects_injection(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = CommandInjectionRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestInsecureCommandsRule(unittest.TestCase):
    def test_detects_dangerous_apis(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = InsecureCommandsRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestWorkflowDispatchRule(unittest.TestCase):
    def test_detects_dispatch_env(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = WorkflowDispatchRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestDangerousTriggersRule(unittest.TestCase):
    def test_detects_combinations(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = DangerousTriggersRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestReusableWorkflowRule(unittest.TestCase):
    def test_detects_unpinned_reusable(self):
        wf = _load_workflow("complex_workflow.yml")
        rule = ReusableWorkflowRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestContainerAbuseRule(unittest.TestCase):
    def test_detects_container_issues(self):
        wf = _load_workflow("complex_workflow.yml")
        rule = ContainerAbuseRule()
        findings = rule.check(wf)
        # Complex workflow has a container without digest pinning
        self.assertGreater(len(findings), 0)


class TestDependencyConfusionRule(unittest.TestCase):
    def test_detects_npm_install(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = DependencyConfusionRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestArtifactPoisoningRule(unittest.TestCase):
    def test_detects_download_and_exec(self):
        wf = _load_workflow("vulnerable_workflow.yml")
        rule = ArtifactPoisoningRule()
        findings = rule.check(wf)
        self.assertGreater(len(findings), 0)


class TestAllRulesHaveRequiredAttributes(unittest.TestCase):
    """Verify all rule classes have the required attributes."""

    def test_rule_attributes(self):
        rules = [
            TemplateInjectionRule,
            CredentialLeakRule,
            PermissionExcessiveRule,
            SelfHostedRunnerRule,
            UntrustedInputRule,
            CommandInjectionRule,
            KnownVulnerableActionsRule,
            PullRequestTargetRule,
            WorkflowDispatchRule,
            CachedScriptsRule,
            InsecureCommandsRule,
            DangerousTriggersRule,
            SecretExposureRule,
            ForkPRRisksRule,
            ReusableWorkflowRule,
            ArtifactPoisoningRule,
            DependencyConfusionRule,
            ContainerAbuseRule,
        ]
        for rule_cls in rules:
            instance = rule_cls()
            self.assertTrue(instance.rule_id.startswith("AG"))
            self.assertTrue(len(instance.name) > 0)
            self.assertTrue(len(instance.description) > 0)
            self.assertIsInstance(instance.severity, Severity)
            self.assertTrue(len(instance.cwe) > 0)
            self.assertTrue(len(instance.remediation) > 0)
            self.assertIsInstance(instance.check(_load_workflow("safe_workflow.yml")), list)


if __name__ == "__main__":
    unittest.main()
