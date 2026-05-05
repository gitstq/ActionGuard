"""
Utility functions for ActionGuard.

Provides ANSI color support, file discovery, pattern matching,
and other helper functions used throughout the codebase.
"""

import os
import re
import sys
import fnmatch
from typing import List, Optional, Tuple


# ---------------------------------------------------------------------------
# ANSI Color Codes for terminal output
# ---------------------------------------------------------------------------

class Colors:
    """ANSI escape code constants for colored terminal output."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"

    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"

    @staticmethod
    def supports_color() -> bool:
        """Detect whether the current terminal supports ANSI colors."""
        if os.environ.get("NO_COLOR"):
            return False
        if os.environ.get("TERM") in ("dumb", ""):
            return False
        if sys.platform == "win32":
            return os.environ.get("ANSICON") is not None or "256color" in os.environ.get("TERM", "")
        return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

    @staticmethod
    def disable():
        """Disable all color output by resetting escape codes to empty strings."""
        for attr in ("RESET", "BOLD", "DIM", "UNDERLINE",
                      "BLACK", "RED", "GREEN", "YELLOW", "BLUE",
                      "MAGENTA", "CYAN", "WHITE",
                      "BG_RED", "BG_GREEN", "BG_YELLOW", "BG_BLUE",
                      "BG_MAGENTA", "BG_CYAN"):
            setattr(Colors, attr, "")


# Disable colors if terminal does not support them
if not Colors.supports_color():
    Colors.disable()


def colorize(text: str, color: str, bold: bool = False) -> str:
    """Wrap *text* in ANSI color codes.

    Args:
        text: The string to colorize.
        color: One of the ``Colors`` class attributes (e.g. ``Colors.RED``).
        bold: If True, also apply bold styling.

    Returns:
        The colorized string, or the original text if colors are disabled.
    """
    prefix = Colors.BOLD if bold else ""
    return f"{prefix}{color}{text}{Colors.RESET}"


def severity_color(severity: str) -> str:
    """Return an ANSI-colored severity label.

    Args:
        severity: One of critical, high, medium, low, info.

    Returns:
        A colored string suitable for terminal output.
    """
    mapping = {
        "critical": colorize("CRITICAL", Colors.RED, bold=True),
        "high": colorize("HIGH", Colors.RED),
        "medium": colorize("MEDIUM", Colors.YELLOW),
        "low": colorize("LOW", Colors.BLUE),
        "info": colorize("INFO", Colors.CYAN),
    }
    return mapping.get(severity.lower(), severity.upper())


def grade_color(grade: str) -> str:
    """Return an ANSI-colored grade letter.

    Args:
        grade: A single letter grade (A-F).

    Returns:
        A colored string suitable for terminal output.
    """
    mapping = {
        "A": colorize("A", Colors.GREEN, bold=True),
        "B": colorize("B", Colors.GREEN),
        "C": colorize("C", Colors.YELLOW),
        "D": colorize("D", Colors.YELLOW),
        "F": colorize("F", Colors.RED, bold=True),
    }
    return mapping.get(grade.upper(), grade)


def print_banner():
    """Print the ActionGuard ASCII banner to stdout."""
    banner = r"""
     _                     _            ____                      _ _
    | |   _   _ _ __  ___| |__   ___  |  _ \ ___  _ __   ___  __| | |
    | |  | | | | '_ \/ __| '_ \ / _ \ | |_) / _ \| '_ \ / _ \/ _` | |
    | |__| |_| | |_) \__ \ | | |  __/ |  _ < (_) | |_) |  __/ (_| |_|
    |_____\__,_| .__/|___/_| |_|\___| |_| \_\___/| .__/ \___|\__,_(_)
               |_|                                |_|
    """
    print(colorize(banner, Colors.CYAN))
    print(colorize("  GitHub Actions Security Audit Engine v1.0.0", Colors.BOLD))
    print()


# ---------------------------------------------------------------------------
# File discovery helpers
# ---------------------------------------------------------------------------

WORKFLOW_EXTENSIONS = (".yml", ".yaml")
WORKFLOW_DIRS = (".github/workflows", ".github")


def find_workflow_files(path: str) -> List[str]:
    """Recursively discover GitHub Actions workflow YAML files.

    If *path* points to a single file with a valid extension, that file is
    returned.  If *path* is a directory, it is searched recursively for files
    matching ``*.yml`` or ``*.yaml`` inside ``.github/workflows/`` (or the
    given directory itself).

    Args:
        path: A file path or directory path to search.

    Returns:
        A sorted list of absolute file paths.
    """
    path = os.path.abspath(path)

    if os.path.isfile(path):
        if any(path.endswith(ext) for ext in WORKFLOW_EXTENSIONS):
            return [path]
        return []

    if not os.path.isdir(path):
        return []

    # If the path is .github or .github/workflows, search within it.
    # Otherwise, look for .github/workflows inside the given path.
    search_dirs = []
    if path.endswith(WORKFLOW_DIRS):
        search_dirs.append(path)
    else:
        for wd in WORKFLOW_DIRS:
            candidate = os.path.join(path, wd)
            if os.path.isdir(candidate):
                search_dirs.append(candidate)

    # Fall back to searching the given directory directly.
    if not search_dirs:
        search_dirs.append(path)

    found = []
    for search_dir in search_dirs:
        for root, _dirs, files in os.walk(search_dir):
            for fname in sorted(files):
                if any(fname.endswith(ext) for ext in WORKFLOW_EXTENSIONS):
                    found.append(os.path.join(root, fname))

    return sorted(set(found))


# ---------------------------------------------------------------------------
# Pattern / regex helpers
# ---------------------------------------------------------------------------

# GitHub Actions expression pattern: ${{ ... }}
EXPRESSION_PATTERN = re.compile(r"\$\{\{\s*(.+?)\s*\}\}")

# Pattern for detecting potential secrets / credentials
SECRET_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?\S+"),
    re.compile(r"(?i)(token|api_key|apikey|access_key|secret_key|private_key)\s*[:=]\s*['\"]?\S+"),
    re.compile(r"(?i)(auth_token|bearer)\s*[:=]\s*['\"]?\S+"),
    re.compile(r"(?i)(ghp_|gho_|ghu_|ghs_|ghr_)['\"]?[a-zA-Z0-9_]{36,}"),
    re.compile(r"(?i)(AKIA|ASIA)[A-Z0-9]{16}"),
    re.compile(r"(?i)-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----"),
    re.compile(r"(?i)(npm_token|NPM_TOKEN)\s*[:=]\s*['\"]?\S+"),
    re.compile(r"(?i)(slack_webhook|SLACK_WEBHOOK)\s*[:=]\s*['\"]?\S+"),
]

# Pattern for detecting GitHub expression contexts that may be attacker-controlled
UNTRUSTED_CONTEXTS = re.compile(
    r"\$\{\{\s*(github\.event\.(issue|pull_request|comment|discussion|head_commit)"
    r"|github\.head_ref|github\.base_ref"
    r"|github\.event\.pull_request\.head\.label"
    r"|github\.event\.pull_request\.head\.sha"
    r"|github\.event\.pull_request\.number"
    r"|github\.event\.comment\.body"
    r"|github\.event\.issue\.title"
    r"|github\.event\.issue\.body"
    r"|github\.event\.review\.body"
    r"|github\.event\.pages\b"
    r"|github\.event\.inputs\b"
    r"|inputs\.)"
)

# Pattern for shell metacharacters that enable command injection
SHELL_METACHARACTERS = re.compile(r"[|&;`$()<>]")

# Pattern for detecting action references (owner/repo@ref)
ACTION_REF_PATTERN = re.compile(r"^(.+)@([^@]+)$")

# Pattern for detecting docker:// references
DOCKER_REF_PATTERN = re.compile(r"^docker://(.+)$")

# Pattern for detecting ./ local action references
LOCAL_REF_PATTERN = re.compile(r"^\./")


def contains_expression(text: str) -> bool:
    """Return True if *text* contains a ``${{ ... }}`` expression."""
    return bool(EXPRESSION_PATTERN.search(text))


def extract_expressions(text: str) -> List[str]:
    """Return all ``${{ ... }}`` expression bodies found in *text*."""
    return EXPRESSION_PATTERN.findall(text)


def is_untrusted_context(expr: str) -> bool:
    """Return True if *expr* references an attacker-controlled context."""
    return bool(UNTRUSTED_CONTEXTS.search(expr))


def matches_any_pattern(text: str, patterns: List[re.Pattern]) -> bool:
    """Return True if *text* matches any of the compiled regex *patterns*."""
    return any(p.search(text) for p in patterns)


def parse_action_ref(ref: str) -> Optional[Tuple[str, str]]:
    """Parse an action reference into (owner/repo, version).

    Returns None if the reference is not a standard GitHub action reference.
    """
    match = ACTION_REF_PATTERN.match(ref.strip())
    if match:
        return (match.group(1), match.group(2))
    return None


def is_pinned_ref(version: str) -> bool:
    """Return True if *version* is a SHA-40 commit hash (properly pinned)."""
    return bool(re.match(r"^[0-9a-f]{40}$", version))


def is_tag_ref(version: str) -> bool:
    """Return True if *version* looks like a semantic version tag."""
    return bool(re.match(r"^v?\d+\.\d+\.\d+", version))


def normalize_path(path: str) -> str:
    """Normalize a file path for consistent display."""
    return os.path.normpath(path)


def truncate(text: str, max_length: int = 80) -> str:
    """Truncate *text* to *max_length* characters, appending ``...`` if needed."""
    if len(text) <= max_length:
        return text
    return text[: max_length - 3] + "..."


def safe_filename(name: str) -> str:
    """Convert *name* to a filesystem-safe string."""
    return re.sub(r"[^\w\-.]", "_", name).strip("_")
