"""Tests for the YAML parser module."""

import os
import sys
import unittest

# Add parent directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from actionguard.parser import (
    parse_yaml,
    parse_yaml_file,
    YAMLParseError,
    YAMLParser,
    _parse_scalar,
    _parse_flow_sequence,
    _parse_flow_mapping,
)


class TestParseScalar(unittest.TestCase):
    """Tests for the _parse_scalar function."""

    def test_double_quoted_string(self):
        self.assertEqual(_parse_scalar('"hello world"'), "hello world")

    def test_single_quoted_string(self):
        self.assertEqual(_parse_scalar("'hello world'"), "hello world")

    def test_unquoted_string(self):
        self.assertEqual(_parse_scalar("hello"), "hello")

    def test_integer(self):
        self.assertEqual(_parse_scalar("42"), 42)

    def test_negative_integer(self):
        self.assertEqual(_parse_scalar("-7"), -7)

    def test_float(self):
        self.assertAlmostEqual(_parse_scalar("3.14"), 3.14)

    def test_boolean_true(self):
        self.assertIs(_parse_scalar("true"), True)
        self.assertIs(_parse_scalar("True"), True)
        self.assertIs(_parse_scalar("yes"), True)
        self.assertIs(_parse_scalar("on"), True)

    def test_boolean_false(self):
        self.assertIs(_parse_scalar("false"), False)
        self.assertIs(_parse_scalar("False"), False)
        self.assertIs(_parse_scalar("no"), False)
        self.assertIs(_parse_scalar("off"), False)

    def test_null(self):
        self.assertIsNone(_parse_scalar("null"))
        self.assertIsNone(_parse_scalar("~"))

    def test_empty_string(self):
        self.assertEqual(_parse_scalar(""), "")

    def test_escape_sequences(self):
        self.assertEqual(_parse_scalar('"line1\\nline2"'), "line1\nline2")
        self.assertEqual(_parse_scalar('"tab\\there"'), "tab\there")


class TestFlowSequence(unittest.TestCase):
    """Tests for flow-style sequence parsing."""

    def test_empty_sequence(self):
        self.assertEqual(_parse_flow_sequence("[]"), [])

    def test_simple_sequence(self):
        result = _parse_flow_sequence("[a, b, c]")
        self.assertEqual(result, ["a", "b", "c"])

    def test_number_sequence(self):
        result = _parse_flow_sequence("[1, 2, 3]")
        self.assertEqual(result, [1, 2, 3])

    def test_mixed_sequence(self):
        result = _parse_flow_sequence('[1, "hello", true]')
        self.assertEqual(result, [1, "hello", True])

    def test_nested_sequence(self):
        # Note: nested flow sequences are parsed as strings in our minimal parser
        result = _parse_flow_sequence("[[1, 2], [3, 4]]")
        self.assertEqual(len(result), 2)


class TestFlowMapping(unittest.TestCase):
    """Tests for flow-style mapping parsing."""

    def test_empty_mapping(self):
        self.assertEqual(_parse_flow_mapping("{}"), {})

    def test_simple_mapping(self):
        result = _parse_flow_mapping("{a: 1, b: 2}")
        self.assertEqual(result, {"a": 1, "b": 2})

    def test_quoted_key_mapping(self):
        result = _parse_flow_mapping('{"key with spaces": "value"}')
        self.assertEqual(result, {"key with spaces": "value"})


class TestParseYAML(unittest.TestCase):
    """Tests for the main parse_yaml function."""

    def test_empty_string(self):
        result = parse_yaml("")
        self.assertEqual(result, {})

    def test_simple_mapping(self):
        yaml_text = "name: test\nversion: 1.0"
        result = parse_yaml(yaml_text)
        self.assertEqual(result, {"name": "test", "version": 1.0})

    def test_nested_mapping(self):
        yaml_text = "outer:\n  inner: value\n  count: 5"
        result = parse_yaml(yaml_text)
        self.assertEqual(result, {"outer": {"inner": "value", "count": 5}})

    def test_sequence(self):
        yaml_text = "items:\n  - one\n  - two\n  - three"
        result = parse_yaml(yaml_text)
        self.assertEqual(result, {"items": ["one", "two", "three"]})

    def test_sequence_of_mappings(self):
        yaml_text = "steps:\n  - name: step1\n    run: echo hello\n  - name: step2\n    run: echo world"
        result = parse_yaml(yaml_text)
        self.assertEqual(len(result["steps"]), 2)
        self.assertEqual(result["steps"][0]["name"], "step1")
        self.assertEqual(result["steps"][1]["run"], "echo world")

    def test_boolean_key_on(self):
        """Test that 'on' is parsed as a string key, not True."""
        yaml_text = "on:\n  push:\n    branches: [main]"
        result = parse_yaml(yaml_text)
        self.assertIn("on", result)
        self.assertIsInstance(result["on"], dict)

    def test_multiline_string_literal(self):
        yaml_text = "script: |\n  line1\n  line2\n  line3"
        result = parse_yaml(yaml_text)
        self.assertIn("line1", result["script"])
        self.assertIn("line2", result["script"])

    def test_comments_ignored(self):
        yaml_text = "# This is a comment\nname: test # inline comment\nversion: 1.0"
        result = parse_yaml(yaml_text)
        self.assertEqual(result, {"name": "test", "version": 1.0})

    def test_flow_mapping_in_block(self):
        yaml_text = "env: {FOO: bar, BAZ: qux}"
        result = parse_yaml(yaml_text)
        self.assertEqual(result["env"], {"FOO": "bar", "BAZ": "qux"})

    def test_flow_sequence_in_block(self):
        yaml_text = "branches: [main, develop, staging]"
        result = parse_yaml(yaml_text)
        self.assertEqual(result["branches"], ["main", "develop", "staging"])

    def test_complex_workflow_structure(self):
        """Test parsing a realistic GitHub Actions workflow structure."""
        yaml_text = """name: CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: echo hello
"""
        result = parse_yaml(yaml_text)
        self.assertEqual(result["name"], "CI")
        self.assertIn("push", result["on"])
        self.assertEqual(result["permissions"], {"contents": "read"})
        self.assertIn("build", result["jobs"])
        self.assertEqual(result["jobs"]["build"]["runs-on"], "ubuntu-latest")
        self.assertEqual(len(result["jobs"]["build"]["steps"]), 2)

    def test_matrix_strategy(self):
        """Test parsing matrix strategy."""
        yaml_text = """strategy:
  matrix:
    node-version: [14, 16, 18]
    os: [ubuntu-latest, macos-latest]
"""
        result = parse_yaml(yaml_text)
        self.assertEqual(result["strategy"]["matrix"]["node-version"], [14, 16, 18])
        self.assertEqual(len(result["strategy"]["matrix"]["os"]), 2)

    def test_with_block(self):
        """Test parsing 'with' block in a step."""
        yaml_text = """steps:
  - name: Setup
    uses: actions/setup-python@v4
    with:
      python-version: "3.11"
"""
        result = parse_yaml(yaml_text)
        step = result["steps"][0]
        self.assertEqual(step["uses"], "actions/setup-python@v4")
        self.assertEqual(step["with"]["python-version"], "3.11")


class TestParseYAMLFile(unittest.TestCase):
    """Tests for parse_yaml_file."""

    def test_parse_safe_workflow(self):
        """Test parsing the safe workflow fixture."""
        fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures")
        filepath = os.path.join(fixtures_dir, "safe_workflow.yml")
        result = parse_yaml_file(filepath)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["name"], "CI Build")
        self.assertIn("on", result)
        self.assertIn("jobs", result)

    def test_parse_vulnerable_workflow(self):
        """Test parsing the vulnerable workflow fixture."""
        fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures")
        filepath = os.path.join(fixtures_dir, "vulnerable_workflow.yml")
        result = parse_yaml_file(filepath)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["name"], "Dangerous Workflow")

    def test_parse_complex_workflow(self):
        """Test parsing the complex workflow fixture."""
        fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures")
        filepath = os.path.join(fixtures_dir, "complex_workflow.yml")
        result = parse_yaml_file(filepath)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["name"], "Complex Workflow")
        self.assertIn("jobs", result)
        # Check matrix
        test_job = result["jobs"].get("test", {})
        if isinstance(test_job, dict):
            matrix = test_job.get("strategy", {}).get("matrix", {})
            if isinstance(matrix, dict):
                self.assertIn("node-version", matrix)

    def test_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            parse_yaml_file("/nonexistent/file.yml")


if __name__ == "__main__":
    unittest.main()
