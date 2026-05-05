"""
Minimal YAML parser for GitHub Actions workflow files.

This module implements a subset of the YAML specification sufficient to parse
GitHub Actions workflow files.  It supports:

- Block mappings and sequences
- Flow mappings (``{}``) and sequences (``[]``)
- Scalar types: strings, integers, floats, booleans, null
- Quoted strings (single and double)
- Multi-line strings (literal ``|`` and folded ``>``)
- Anchors (``&``) and aliases (``*``)
- Comments (``#``)
- Nested structures
- The ``on`` keyword (which is a special YAML boolean but used as a key here)

No external dependencies are required.
"""

import re
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class YAMLParseError(Exception):
    """Raised when YAML parsing fails."""

    def __init__(self, message: str, line: int = 0, column: int = 0):
        self.line = line
        self.column = column
        super().__init__(f"YAML parse error at line {line}, column {column}: {message}")


# ---------------------------------------------------------------------------
# Tokenizer / Scanner
# ---------------------------------------------------------------------------

class _Line:
    """Represents a single line of YAML input with metadata."""

    __slots__ = ("number", "indent", "content", "is_empty", "is_comment")

    def __init__(self, number: int, text: str):
        self.number = number
        stripped = text.rstrip()
        self.is_empty = stripped == "" or stripped.lstrip().startswith("#")
        self.is_comment = stripped.lstrip().startswith("#") if stripped else False
        leading = len(text) - len(text.lstrip())
        self.indent = leading
        # Strip inline comments (but not inside quoted strings)
        self.content = self._strip_inline_comment(stripped.lstrip()) if not self.is_empty else ""

    @staticmethod
    def _strip_inline_comment(text: str) -> str:
        """Remove trailing ``# comment`` from a line, respecting quotes."""
        in_single = False
        in_double = False
        i = 0
        while i < len(text):
            ch = text[i]
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                # Make sure there is a space before the # (or it is at start)
                if i == 0 or text[i - 1] == " " or text[i - 1] == "\t":
                    return text[:i].rstrip()
            i += 1
        return text


def _prepare_lines(text: str) -> List[_Line]:
    """Split YAML text into _Line objects, skipping blank/comment lines."""
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines = []
    for idx, raw in enumerate(raw_lines, start=1):
        line = _Line(idx, raw)
        lines.append(line)
    return lines


# ---------------------------------------------------------------------------
# Scalar parsing helpers
# ---------------------------------------------------------------------------

def _parse_scalar(text: str) -> Any:
    """Parse a YAML scalar value from a string.

    Handles quoted strings, booleans, null, integers, and floats.
    """
    if not text:
        return ""

    # Quoted strings
    if len(text) >= 2:
        if (text[0] == '"' and text[-1] == '"') or (text[0] == "'" and text[-1] == "'"):
            quote = text[0]
            inner = text[1:-1]
            # Process escape sequences for double-quoted strings
            if quote == '"':
                inner = (
                    inner.replace("\\n", "\n")
                    .replace("\\t", "\t")
                    .replace("\\r", "\r")
                    .replace('\\"', '"')
                    .replace("\\\\", "\\")
                )
            return inner

    # Plain scalars
    stripped = text.strip()
    if not stripped:
        return ""

    # Booleans
    lower = stripped.lower()
    if lower in ("true", "yes", "on"):
        return True
    if lower in ("false", "no", "off"):
        return False

    # Null
    if lower in ("null", "~"):
        return None

    # Integers
    try:
        return int(stripped)
    except ValueError:
        pass

    # Floats
    try:
        return float(stripped)
    except ValueError:
        pass

    # Plain string
    return stripped


def _parse_flow_sequence(text: str) -> List[Any]:
    """Parse a flow-style YAML sequence like ``[a, b, c]``."""
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if not text:
        return []

    items = []
    depth = 0
    current = []
    in_single = False
    in_double = False

    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
            current.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
        elif ch == "[" and not in_single and not in_double:
            depth += 1
            current.append(ch)
        elif ch == "]" and not in_single and not in_double:
            depth -= 1
            current.append(ch)
        elif ch == "{" and not in_single and not in_double:
            depth += 1
            current.append(ch)
        elif ch == "}" and not in_single and not in_double:
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0 and not in_single and not in_double:
            items.append(_parse_scalar("".join(current).strip()))
            current = []
        else:
            current.append(ch)

    if current:
        items.append(_parse_scalar("".join(current).strip()))

    return items


def _parse_flow_mapping(text: str) -> Dict[str, Any]:
    """Parse a flow-style YAML mapping like ``{a: 1, b: 2}``."""
    text = text.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1].strip()
    if not text:
        return {}

    result = {}
    depth = 0
    current = []
    in_single = False
    in_double = False
    tokens = []

    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
            current.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
        elif ch == "{" and not in_single and not in_double:
            depth += 1
            current.append(ch)
        elif ch == "}" and not in_single and not in_double:
            depth -= 1
            current.append(ch)
        elif ch == "[" and not in_single and not in_double:
            depth += 1
            current.append(ch)
        elif ch == "]" and not in_single and not in_double:
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0 and not in_single and not in_double:
            tokens.append("".join(current).strip())
            current = []
        else:
            current.append(ch)

    if current:
        tokens.append("".join(current).strip())

    for token in tokens:
        token = token.strip()
        if not token:
            continue
        # Find the first colon that is not inside quotes
        colon_pos = _find_colon(token)
        if colon_pos >= 0:
            key = token[:colon_pos].strip()
            value = token[colon_pos + 1:].strip()
            result[_parse_scalar(key)] = _parse_value(value)
        else:
            result[_parse_scalar(token)] = None

    return result


def _find_colon(text: str) -> int:
    """Find the position of the first colon in *text* that is not inside quotes."""
    in_single = False
    in_double = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            return i
    return -1


def _parse_value(text: str) -> Any:
    """Parse a value that could be a flow sequence, flow mapping, or scalar."""
    text = text.strip()
    if not text:
        return None
    if text.startswith("["):
        return _parse_flow_sequence(text)
    if text.startswith("{"):
        return _parse_flow_mapping(text)
    return _parse_scalar(text)


# ---------------------------------------------------------------------------
# Main block-style parser
# ---------------------------------------------------------------------------

class YAMLParser:
    """Minimal YAML parser tailored for GitHub Actions workflow files."""

    def __init__(self, text: str):
        self._text = text
        self._lines = _prepare_lines(text)
        self._pos = 0  # Current line index
        self._anchors: Dict[str, Any] = {}

    def parse(self) -> Any:
        """Parse the YAML document and return the root value."""
        self._skip_empty()
        if self._pos >= len(self._lines):
            return {}
        return self._parse_block(0)

    def _current_line(self) -> Optional[_Line]:
        """Return the current line or None if at end."""
        if self._pos < len(self._lines):
            return self._lines[self._pos]
        return None

    def _skip_empty(self):
        """Advance past blank and comment-only lines."""
        while self._pos < len(self._lines) and self._lines[self._pos].is_empty:
            self._pos += 1

    def _peek_indent(self) -> int:
        """Return the indent of the current non-empty line, or -1."""
        self._skip_empty()
        if self._pos < len(self._lines):
            return self._lines[self._pos].indent
        return -1

    def _parse_block(self, base_indent: int) -> Any:
        """Parse a block-level YAML construct (mapping or sequence)."""
        self._skip_empty()
        if self._pos >= len(self._lines):
            return None

        current = self._lines[self._pos]
        content = current.content.strip()

        # Detect block sequence: lines starting with "- "
        if content.startswith("- "):
            return self._parse_block_sequence(base_indent)

        # Detect block mapping: lines containing ":"
        # But be careful with sequences inside mappings
        if self._is_mapping_line(content):
            return self._parse_block_mapping(base_indent)

        # Could be a scalar value (e.g. multi-line string)
        return self._parse_block_scalar(base_indent)

    def _is_mapping_line(self, content: str) -> bool:
        """Check if a line looks like a mapping entry (key: value)."""
        # Must have a colon, but not inside quotes, and not a sequence item
        if content.startswith("- "):
            return False
        colon_pos = _find_colon(content)
        if colon_pos < 0:
            return False
        # The colon must be followed by space, end of line, or nothing
        after = content[colon_pos + 1:].strip() if colon_pos + 1 < len(content) else ""
        key_part = content[:colon_pos].strip()
        # Key should not be empty
        if not key_part:
            return False
        return True

    def _parse_block_mapping(self, base_indent: int) -> Dict[str, Any]:
        """Parse a block-style mapping."""
        result = {}
        while self._pos < len(self._lines):
            self._skip_empty()
            if self._pos >= len(self._lines):
                break

            line = self._lines[self._pos]
            if line.indent != base_indent:
                break

            content = line.content.strip()

            # Stop if we hit a sequence item at this level
            if content.startswith("- "):
                break

            # Stop if this is not a mapping line
            if not self._is_mapping_line(content):
                break

            # Handle anchor: &anchor_name
            key, value_str = self._split_key_value(content)

            # Check for anchor on the key line
            if value_str and value_str.strip().startswith("&"):
                anchor_match = re.match(r"&(\S+)\s*(.*)", value_str.strip())
                if anchor_match:
                    anchor_name = anchor_match.group(1)
                    self._pos += 1
                    self._skip_empty()
                    # Parse the anchored value
                    if self._pos < len(self._lines) and self._lines[self._pos].indent > base_indent:
                        anchored_value = self._parse_block(self._lines[self._pos].indent)
                    else:
                        anchored_value = _parse_scalar(anchor_match.group(2).strip()) if anchor_match.group(2).strip() else None
                    self._anchors[anchor_name] = anchored_value
                    result[key] = anchored_value
                    continue

            # Check for alias: *alias_name
            if value_str and value_str.strip().startswith("*"):
                alias_name = value_str.strip()[1:].split()[0] if value_str.strip()[1:] else ""
                self._pos += 1
                if alias_name in self._anchors:
                    result[key] = self._anchors[alias_name]
                else:
                    result[key] = None
                continue

            self._pos += 1

            if value_str is not None and value_str.strip():
                stripped_val = value_str.strip()
                # Handle multiline scalar indicators (| and >)
                if stripped_val == "|" or stripped_val == ">" or stripped_val.startswith("|") or stripped_val.startswith(">"):
                    indicator = stripped_val[0]
                    # Parse chomping from the rest
                    result[key] = self._parse_multiline_scalar(indicator, base_indent)
                else:
                    # Inline value
                    parsed = _parse_value(stripped_val)
                    result[key] = parsed
            else:
                # Block value on next lines
                self._skip_empty()
                if self._pos < len(self._lines):
                    next_line = self._lines[self._pos]
                    next_content = next_line.content.strip()

                    if next_line.indent > base_indent:
                        if next_content.startswith("- "):
                            result[key] = self._parse_block_sequence(next_line.indent)
                        elif next_content.startswith("|") or next_content.startswith(">"):
                            result[key] = self._parse_multiline_scalar(next_content[0], next_line.indent)
                        elif self._is_mapping_line(next_content):
                            result[key] = self._parse_block_mapping(next_line.indent)
                        else:
                            result[key] = self._parse_block_scalar(next_line.indent)
                    else:
                        result[key] = None
                else:
                    result[key] = None

        return result

    def _parse_block_sequence(self, base_indent: int) -> List[Any]:
        """Parse a block-style sequence."""
        result = []
        while self._pos < len(self._lines):
            self._skip_empty()
            if self._pos >= len(self._lines):
                break

            line = self._lines[self._pos]
            if line.indent != base_indent:
                break

            content = line.content.strip()
            if not content.startswith("- "):
                break

            item_content = content[2:].strip()  # Remove "- " prefix
            self._pos += 1

            if not item_content:
                # Empty item - value on next lines
                self._skip_empty()
                if self._pos < len(self._lines) and self._lines[self._pos].indent > base_indent:
                    next_line = self._lines[self._pos]
                    next_content = next_line.content.strip()
                    if next_content.startswith("- "):
                        result.append(self._parse_block_sequence(next_line.indent))
                    elif self._is_mapping_line(next_content):
                        result.append(self._parse_block_mapping(next_line.indent))
                    elif next_content.startswith("|") or next_content.startswith(">"):
                        result.append(self._parse_multiline_scalar(next_content[0], next_line.indent))
                    else:
                        result.append(self._parse_block_scalar(next_line.indent))
                else:
                    result.append(None)
            elif item_content.startswith("|") or item_content.startswith(">"):
                result.append(self._parse_multiline_scalar(item_content[0], base_indent))
            elif item_content.startswith("{"):
                result.append(_parse_flow_mapping(item_content))
            elif item_content.startswith("["):
                result.append(_parse_flow_sequence(item_content))
            elif self._is_mapping_line(item_content):
                # Inline mapping start - check if there are more lines
                # We need to handle this as a mapping at a deeper indent
                self._pos -= 1  # Go back
                # Re-read the line and treat the content after "- " as a mapping
                line = self._lines[self._pos]
                # Create a virtual mapping by adjusting indent
                result.append(self._parse_inline_mapping(item_content, base_indent))
            else:
                result.append(_parse_scalar(item_content))

        return result

    def _parse_inline_mapping(self, first_content: str, seq_indent: int) -> Dict[str, Any]:
        """Parse a mapping that starts inline after a sequence dash."""
        # The first line has the key: value
        # Subsequent lines are at seq_indent + 2 or deeper
        key, value_str = self._split_key_value(first_content)
        self._pos += 1  # Already advanced past the "- key: value" line

        result = {}
        if value_str is not None and value_str.strip():
            stripped_val = value_str.strip()
            if stripped_val == "|" or stripped_val == ">" or stripped_val.startswith("|") or stripped_val.startswith(">"):
                indicator = stripped_val[0]
                result[key] = self._parse_multiline_scalar(indicator, seq_indent)
            else:
                result[key] = _parse_value(stripped_val)
        else:
            self._skip_empty()
            if self._pos < len(self._lines) and self._lines[self._pos].indent > seq_indent:
                next_content = self._lines[self._pos].content.strip()
                if next_content.startswith("- "):
                    result[key] = self._parse_block_sequence(self._lines[self._pos].indent)
                elif self._is_mapping_line(next_content):
                    result[key] = self._parse_block_mapping(self._lines[self._pos].indent)
                elif next_content.startswith("|") or next_content.startswith(">"):
                    result[key] = self._parse_multiline_scalar(next_content[0], self._lines[self._pos].indent)
                else:
                    result[key] = self._parse_block_scalar(self._lines[self._pos].indent)
            else:
                result[key] = None

        # Continue reading more keys at the sequence item's indent level
        item_indent = seq_indent + 2  # Standard YAML indent for items in a sequence
        while self._pos < len(self._lines):
            self._skip_empty()
            if self._pos >= len(self._lines):
                break
            line = self._lines[self._pos]
            if line.indent < item_indent:
                break
            if line.indent > item_indent:
                # This line belongs to a nested structure, skip it
                # Actually this shouldn't happen in well-formed YAML
                break
            content = line.content.strip()
            if content.startswith("- "):
                break
            if not self._is_mapping_line(content):
                break
            key, value_str = self._split_key_value(content)
            self._pos += 1
            if value_str is not None and value_str.strip():
                stripped_val = value_str.strip()
                if stripped_val == "|" or stripped_val == ">" or stripped_val.startswith("|") or stripped_val.startswith(">"):
                    indicator = stripped_val[0]
                    result[key] = self._parse_multiline_scalar(indicator, item_indent)
                else:
                    result[key] = _parse_value(stripped_val)
            else:
                self._skip_empty()
                if self._pos < len(self._lines) and self._lines[self._pos].indent > item_indent:
                    next_content = self._lines[self._pos].content.strip()
                    if next_content.startswith("- "):
                        result[key] = self._parse_block_sequence(self._lines[self._pos].indent)
                    elif self._is_mapping_line(next_content):
                        result[key] = self._parse_block_mapping(self._lines[self._pos].indent)
                    elif next_content.startswith("|") or next_content.startswith(">"):
                        result[key] = self._parse_multiline_scalar(next_content[0], self._lines[self._pos].indent)
                    else:
                        result[key] = self._parse_block_scalar(self._lines[self._pos].indent)
                else:
                    result[key] = None

        return result

    def _parse_block_scalar(self, base_indent: int) -> str:
        """Parse a block scalar (continuation lines at deeper indent)."""
        parts = []
        while self._pos < len(self._lines):
            self._skip_empty()
            if self._pos >= len(self._lines):
                break
            line = self._lines[self._pos]
            if line.indent < base_indent:
                break
            parts.append(line.content)
            self._pos += 1
        return "\n".join(parts)

    def _parse_multiline_scalar(self, indicator: str, base_indent: int) -> str:
        """Parse a literal (``|``) or folded (``>``) multi-line scalar.

        Args:
            indicator: ``|`` for literal, ``>`` for folded.
            base_indent: The indent level of the scalar block.

        Returns:
            The parsed scalar string.
        """
        # Parse optional chomping indicator (+, -)
        chomp = "clip"  # default: single newline at end
        # Check if the current line has the indicator (may already be consumed)
        if self._pos < len(self._lines):
            current_content = self._lines[self._pos].content.strip()
            if current_content.startswith(indicator):
                rest = current_content[1:].strip()
                if rest.startswith("+"):
                    chomp = "keep"
                elif rest.startswith("-"):
                    chomp = "strip"
                self._pos += 1
            # else: indicator was already consumed (inline case)

        # Determine content indent from first non-empty line
        content_indent = None
        lines = []

        while self._pos < len(self._lines):
            line = self._lines[self._pos]
            if line.is_empty:
                lines.append("")
                self._pos += 1
                continue
            if content_indent is None:
                content_indent = line.indent
            if line.indent < content_indent:
                break
            lines.append(line.content)
            self._pos += 1

        if content_indent is None:
            content_indent = base_indent + 2

        # Strip the common indent from each line
        # Note: line.content already has leading whitespace stripped by _Line,
        # so we don't need to strip further. We just use the content as-is.
        stripped_lines = []
        for ln in lines:
            if ln == "":
                stripped_lines.append("")
            else:
                stripped_lines.append(ln)

        # Remove trailing empty lines for processing
        while stripped_lines and stripped_lines[-1] == "":
            stripped_lines.pop()

        if indicator == "|":
            # Literal: preserve newlines
            result = "\n".join(stripped_lines)
        else:
            # Folded: replace single newlines with spaces, keep double newlines
            paragraphs = []
            current = []
            for ln in stripped_lines:
                if ln == "":
                    if current:
                        paragraphs.append(" ".join(current))
                        current = []
                    paragraphs.append("")
                else:
                    current.append(ln)
            if current:
                paragraphs.append(" ".join(current))
            result = "\n".join(paragraphs)

        # Apply chomping
        if chomp == "keep":
            result = result + "\n"
        elif chomp == "strip":
            result = result.rstrip("\n")
        else:  # clip
            result = result + "\n"

        return result

    def _split_key_value(self, content: str) -> Tuple[str, Optional[str]]:
        """Split a mapping line into key and value parts.

        Handles quoted keys and keys containing colons.
        """
        colon_pos = _find_colon(content)
        if colon_pos < 0:
            return (content, None)

        key = content[:colon_pos].strip()
        value = content[colon_pos + 1:].strip() if colon_pos + 1 < len(content) else ""

        # Handle anchor on key: &anchor key:
        if key.startswith("&"):
            anchor_match = re.match(r"&(\S+)\s+(.*)", key)
            if anchor_match:
                # This is an anchor on the mapping itself, not common in GitHub Actions
                key = anchor_match.group(2)

        return (key, value if value else None)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_yaml(text: str) -> Any:
    """Parse a YAML string and return the corresponding Python object.

    This is a minimal parser that handles the subset of YAML used by
    GitHub Actions workflow files.

    Args:
        text: The YAML content as a string.

    Returns:
        The parsed Python object (dict, list, str, int, float, bool, or None).

    Raises:
        YAMLParseError: If the YAML is malformed.
    """
    if not text or not text.strip():
        return {}
    parser = YAMLParser(text)
    try:
        result = parser.parse()
    except (IndexError, KeyError, ValueError) as exc:
        raise YAMLParseError(str(exc)) from exc
    return result if result is not None else {}


def parse_yaml_file(filepath: str) -> Any:
    """Read and parse a YAML file.

    Args:
        filepath: Path to the YAML file.

    Returns:
        The parsed Python object.

    Raises:
        YAMLParseError: If the file cannot be parsed.
        FileNotFoundError: If the file does not exist.
    """
    with open(filepath, "r", encoding="utf-8") as fh:
        return parse_yaml(fh.read())
