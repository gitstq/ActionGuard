"""
Rule registry for ActionGuard.

The registry maintains a collection of all available rules (both built-in and
user-supplied).  Rules can be looked up by ID, listed, or filtered by
severity.
"""

from typing import Dict, List, Optional, Type

from .base import BaseRule, Severity


class RuleRegistry:
    """Central registry for security rules.

    Usage::

        registry = RuleRegistry()
        registry.register(MyRule())
        rules = registry.get_rules()
    """

    def __init__(self) -> None:
        self._rules: Dict[str, BaseRule] = {}

    def register(self, rule: BaseRule) -> None:
        """Register a rule instance.

        Args:
            rule: A :class:`BaseRule` subclass instance.

        Raises:
            ValueError: If a rule with the same ID is already registered.
        """
        if rule.rule_id in self._rules:
            raise ValueError(f"Rule {rule.rule_id} is already registered")
        self._rules[rule.rule_id] = rule

    def unregister(self, rule_id: str) -> None:
        """Remove a rule from the registry by its ID.

        Args:
            rule_id: The rule to remove.
        """
        self._rules.pop(rule_id, None)

    def get(self, rule_id: str) -> Optional[BaseRule]:
        """Look up a rule by ID.

        Args:
            rule_id: The unique rule identifier.

        Returns:
            The rule instance, or None if not found.
        """
        return self._rules.get(rule_id)

    def get_rules(
        self,
        severity: Optional[Severity] = None,
        exclude: Optional[List[str]] = None,
    ) -> List[BaseRule]:
        """Return registered rules, optionally filtered.

        Args:
            severity: If given, only return rules with this severity.
            exclude: List of rule IDs to exclude.

        Returns:
            A list of rule instances.
        """
        exclude = exclude or []
        rules = [r for rid, r in self._rules.items() if rid not in exclude]
        if severity is not None:
            rules = [r for r in rules if r.severity == severity]
        return rules

    def list_rules(self) -> List[Dict[str, str]]:
        """Return a summary of all registered rules.

        Returns:
            A list of dicts with keys: id, name, severity, description.
        """
        return [
            {
                "id": r.rule_id,
                "name": r.name,
                "severity": str(r.severity),
                "description": r.description,
                "cwe": r.cwe,
                "category": r.category,
            }
            for r in self._rules.values()
        ]

    @property
    def count(self) -> int:
        """Number of registered rules."""
        return len(self._rules)


def register_builtin_rules(registry: RuleRegistry) -> None:
    """Import and register all built-in rules.

    Args:
        registry: The registry to populate.
    """
    # Import all rule modules to trigger registration
    from . import (  # noqa: F401
        template_injection,
        credential_leak,
        permission_excessive,
        self_hosted_runner,
        untrusted_input,
        command_injection,
        known_vulnerable_actions,
        pull_request_target,
        workflow_dispatch,
        cached_scripts,
        insecure_commands,
        dangerous_triggers,
        secret_exposure,
        fork_pr_risks,
        reusable_workflow,
        artifact_poisoning,
        dependency_confusion,
        container_abuse,
    )

    # Collect all rule classes from the imported modules
    import sys
    import inspect

    rule_classes = set()
    for module_name in [
        "actionguard.rules.template_injection",
        "actionguard.rules.credential_leak",
        "actionguard.rules.permission_excessive",
        "actionguard.rules.self_hosted_runner",
        "actionguard.rules.untrusted_input",
        "actionguard.rules.command_injection",
        "actionguard.rules.known_vulnerable_actions",
        "actionguard.rules.pull_request_target",
        "actionguard.rules.workflow_dispatch",
        "actionguard.rules.cached_scripts",
        "actionguard.rules.insecure_commands",
        "actionguard.rules.dangerous_triggers",
        "actionguard.rules.secret_exposure",
        "actionguard.rules.fork_pr_risks",
        "actionguard.rules.reusable_workflow",
        "actionguard.rules.artifact_poisoning",
        "actionguard.rules.dependency_confusion",
        "actionguard.rules.container_abuse",
    ]:
        mod = sys.modules.get(module_name)
        if mod is None:
            continue
        for _name, obj in inspect.getmembers(mod, inspect.isclass):
            if (
                issubclass(obj, BaseRule)
                and obj is not BaseRule
                and obj.rule_id
            ):
                rule_classes.add(obj)

    for cls in rule_classes:
        try:
            registry.register(cls())
        except ValueError:
            pass  # Already registered
