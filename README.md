<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/Tests-80%20passed-brightgreen.svg" alt="Tests: 80">
  <img src="https://img.shields.io/badge/Dependencies-Zero-orange.svg" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Rules-18%2B-red.svg" alt="Rules: 18+">
</p>

<p align="center">
  <b>ActionGuard</b> &mdash; Lightweight GitHub Actions Security Audit Engine
</p>

<p align="center">
  <a href="#english">English</a> | <a href="#简体中文">简体中文</a> | <a href="#繁體中文">繁體中文</a>
</p>

---

<a name="english"></a>

# 🛡️ ActionGuard

> **Lightweight GitHub Actions Security Audit Engine** — Zero dependencies, 18+ built-in security rules, multi-format reports, and security scoring for your CI/CD pipelines.

## 🎉 Introduction

### What is ActionGuard?

ActionGuard is a static analysis tool purpose-built for **GitHub Actions workflow files** (`.github/workflows/*.yml`). It scans your CI/CD pipelines for security misconfigurations, supply chain vulnerabilities, and best-practice violations — without requiring any external dependencies.

### Why ActionGuard?

GitHub Actions has become the de facto CI/CD platform for millions of open-source and enterprise projects. However, the flexibility that makes it powerful also introduces significant security risks:

- **Supply chain attacks** via compromised third-party actions
- **Secret leakage** through improper environment variable handling
- **Privilege escalation** from overly permissive `GITHUB_TOKEN` scopes
- **Injection attacks** via untrusted user inputs in workflow triggers

Existing tools like `actionlint` focus on syntax and correctness. ActionGuard fills a critical gap by focusing exclusively on **security posture**.

### What Makes Us Different?

| Feature | ActionGuard | actionlint | zizmor |
|---------|------------|------------|--------|
| Zero dependencies | ✅ | ❌ (Go runtime) | ❌ (Rust runtime) |
| Security-focused rules | 18+ | Limited | Good |
| Custom YAML rules | ✅ | ❌ | ❌ |
| SARIF output | ✅ | ✅ | ✅ |
| Security scoring (A-F) | ✅ | ❌ | ❌ |
| Multi-format reports | ✅ | ❌ | ✅ |
| Pure Python | ✅ | Go | Rust |

### Inspiration

The 2024-2025 wave of CI/CD supply chain attacks (including high-profile incidents targeting popular open-source projects) highlighted the urgent need for accessible, dependency-free security auditing tools. ActionGuard was born from the belief that **security auditing should be as easy as running a single command** — no runtime installation, no complex setup, no barriers to entry.

---

## ✨ Core Features

### 🔒 18+ Built-in Security Rules

ActionGuard ships with a comprehensive set of security rules organized into five categories:

| Category | Rules | Description |
|----------|-------|-------------|
| 🏷️ **Action Pinning** | `AG-001` ~ `AG-004` | Detects unpinned or loosely pinned action references |
| 🔑 **Secret Management** | `AG-005` ~ `AG-008` | Identifies hardcoded secrets and improper secret handling |
| 🛡️ **Permission Control** | `AG-009` ~ `AG-012` | Flags overly broad `permissions` and `GITHUB_TOKEN` misuse |
| ⚡ **Script Injection** | `AG-013` ~ `AG-015` | Detects command injection risks in `run` blocks |
| 📦 **Supply Chain** | `AG-016` ~ `AG-018` | Checks for risky action versions and untrusted sources |

### 📦 Zero Dependencies

ActionGuard is written in pure Python using only the standard library. No `pip install` of third-party packages required. Just run it.

### 📊 Multi-Format Reports

Generate reports in the format that works best for your workflow:

- **JSON** — Machine-readable, ideal for programmatic consumption
- **HTML** — Beautiful, interactive reports for human review
- **Markdown** — Easy to paste into issues, PRs, or wikis
- **SARIF** — Native integration with [GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning)

### 🎯 Security Scoring

Every scan produces a **security score from 0 to 100** with a letter grade (A through F), giving you an at-a-glance view of your repository's CI/CD security posture.

### 📝 Custom YAML Rules

Define your own security rules in YAML to enforce organization-specific policies:

```yaml
# .actionguard-rules.yml
rules:
  - id: CUSTOM-001
    severity: high
    pattern: "pull_request_target.*checkout@v3"
    message: "Avoid using checkout@v3 with pull_request_target"
    fix: "Pin to a specific SHA: uses: actions/checkout@<commit-sha>"
```

### 🔄 CI/CD Integration

Drop ActionGuard into your existing CI/CD pipeline with a single step. It integrates seamlessly with GitHub Actions, GitLab CI, and any platform that runs Python.

### 🔍 SARIF Support

Upload scan results directly to **GitHub Code Scanning** for centralized vulnerability tracking and alert management.

---

## 🚀 Quick Start

### Prerequisites

- **Python 3.8** or later (Python 3.10+ recommended)

### Installation

**Option 1: Install via pip (Recommended)**

```bash
pip install actionguard
```

**Option 2: Clone from GitHub**

```bash
git clone https://github.com/gitstq/ActionGuard.git
cd ActionGuard
pip install -e .
```

**Option 3: Direct Download**

```bash
# Download and run without installation
curl -sL https://raw.githubusercontent.com/gitstq/ActionGuard/main/actionguard/__main__.py -o actionguard.py
python actionguard.py scan .github/workflows/
```

### Quick Scan

```bash
# Scan all workflow files in the current repository
actionguard scan .

# Scan a specific directory
actionguard scan .github/workflows/

# Generate an HTML report
actionguard scan . --format html --output report.html

# Run with security scoring
actionguard scan . --score

# Fail CI on high-severity findings
actionguard scan . --ci --severity high
```

---

## 📖 Detailed Usage Guide

### CLI Reference

```
actionguard [command] [options]

Commands:
  scan     Scan workflow files for security issues
  version  Show version information
  rules    List all built-in security rules

Options:
  --format, -f     Output format: json, html, markdown, sarif (default: markdown)
  --output, -o     Write output to a file instead of stdout
  --severity, -s   Minimum severity to report: low, medium, high, critical (default: low)
  --score          Include security score in the output
  --ci             Exit with non-zero code if issues are found (for CI/CD)
  --ignore         Comma-separated list of rule IDs to ignore
  --rules          Path to custom rules YAML file
  --quiet, -q      Suppress progress output
  --verbose, -v    Show detailed information during scanning
```

### Scan Options

#### Output Formats

```bash
# JSON output (machine-readable)
actionguard scan . --format json

# HTML report (visual, interactive)
actionguard scan . --format html --output security-report.html

# Markdown report (for issues/PRs)
actionguard scan . --format markdown --output audit.md

# SARIF format (GitHub Code Scanning)
actionguard scan . --format sarif --output results.sarif
```

#### Severity Filtering

```bash
# Only report high and critical issues
actionguard scan . --severity high

# Report everything (default)
actionguard scan . --severity low
```

#### Security Scoring

```bash
# Include a security score with letter grade
actionguard scan . --score

# Output example:
# ╔══════════════════════════════════════╗
# ║  Security Score: 72 / 100  [Grade B] ║
# ╚══════════════════════════════════════╝
```

#### Ignoring Rules

```bash
# Ignore specific rules
actionguard scan . --ignore AG-001,AG-003,AG-007

# Or use a config file
actionguard scan . --ignore-file .actionguard-ignore
```

### CI/CD Integration

#### GitHub Actions Workflow

```yaml
# .github/workflows/security-audit.yml
name: Security Audit

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 0 * * 1'  # Weekly on Monday

permissions:
  contents: read
  security-events: write

jobs:
  actionguard:
    name: ActionGuard Scan
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install ActionGuard
        run: pip install actionguard

      - name: Run security scan
        run: actionguard scan . --format sarif --output results.sarif --ci --score

      - name: Upload SARIF results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: Upload HTML report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-report
          path: security-report.html
```

#### GitLab CI Example

```yaml
# .gitlab-ci.yml
security-audit:
  stage: test
  image: python:3.12-slim
  before_script:
    - pip install actionguard
  script:
    - actionguard scan . --format json --output report.json --ci
  artifacts:
    reports:
      security_report: report.json
```

### Custom Rules

Create a `.actionguard-rules.yml` file in your repository root:

```yaml
# .actionguard-rules.yml
version: "1.0"
rules:
  # Enforce SHA-pinned actions in production workflows
  - id: ORG-001
    severity: critical
    pattern: "uses:.*@v\\d+"
    message: "Actions must be pinned by commit SHA in production"
    fix: "Replace version tag with commit SHA"
    file_pattern: "prod-*.yml"

  # Prevent usage of specific risky actions
  - id: ORG-002
    severity: high
    pattern: "uses:.*actions/checkout@v2"
    message: "checkout@v2 is deprecated and has known vulnerabilities"
    fix: "Upgrade to actions/checkout@v4"

  # Require reviews for workflow changes
  - id: ORG-003
    severity: medium
    pattern: "on:.*push.*paths:.*\\.github/workflows"
    message: "Workflow changes on push should require PR review"
    fix: "Use pull_request trigger instead of direct push"
```

Run with custom rules:

```bash
actionguard scan . --rules .actionguard-rules.yml
```

---

## 🔍 Security Rules Reference

### 🏷️ Action Pinning

| Rule ID | Severity | Name | CWE |
|---------|----------|------|-----|
| AG-001 | 🔴 Critical | Unpinned action reference | CWE-1357 |
| AG-002 | 🟠 High | Action pinned by major version only | CWE-1357 |
| AG-003 | 🟡 Medium | Action pinned by minor version | CWE-1357 |
| AG-004 | 🟢 Low | Action pinned by patch version (recommended: SHA) | CWE-1357 |

### 🔑 Secret Management

| Rule ID | Severity | Name | CWE |
|---------|----------|------|-----|
| AG-005 | 🔴 Critical | Hardcoded secret or token detected | CWE-798 |
| AG-006 | 🟠 High | Secret passed as command-line argument | CWE-215 |
| AG-007 | 🟡 Medium | Secret referenced in `env` without masking | CWE-532 |
| AG-008 | 🟡 Medium | Debug logging with potential secret exposure | CWE-532 |

### 🛡️ Permission Control

| Rule ID | Severity | Name | CWE |
|---------|----------|------|-----|
| AG-009 | 🔴 Critical | Excessive `permissions: write-all` | CWE-250 |
| AG-010 | 🟠 High | Unnecessary `contents: write` permission | CWE-250 |
| AG-011 | 🟡 Medium | Missing `permissions` block (defaults to full access) | CWE-250 |
| AG-012 | 🟡 Medium | Overly broad `GITHUB_TOKEN` scope | CWE-250 |

### ⚡ Script Injection

| Rule ID | Severity | Name | CWE |
|---------|----------|------|-----|
| AG-013 | 🔴 Critical | Untrusted input in shell command | CWE-78 |
| AG-014 | 🟠 High | `${{ github.event.* }}` in `run` block without sanitization | CWE-94 |
| AG-015 | 🟡 Medium | Use of `set -e` missing in multi-line scripts | CWE-754 |

### 📦 Supply Chain

| Rule ID | Severity | Name | CWE |
|---------|----------|------|-----|
| AG-016 | 🟠 High | Usage of deprecated action version | CWE-1104 |
| AG-017 | 🟡 Medium | Action from unverified or low-trust publisher | CWE-1357 |
| AG-018 | 🟢 Low | Action without pinned digest in reusable workflow | CWE-1357 |

> **Severity Legend**: 🔴 Critical | 🟠 High | 🟡 Medium | 🟢 Low

---

## 💡 Design Philosophy & Roadmap

### Why Zero Dependencies?

Every dependency is a potential attack vector and a maintenance burden. By using only the Python standard library, ActionGuard:

- **Reduces supply chain risk** — no third-party packages to compromise
- **Simplifies installation** — works on any system with Python 3.8+
- **Improves reliability** — no version conflicts or dependency hell
- **Enables auditing** — the entire codebase is self-contained and reviewable

### Why Python?

While Rust (used by tools like `zizmor`) offers performance advantages, Python was chosen for ActionGuard because:

1. **Accessibility** — Python is the most widely used language in the DevSecOps ecosystem
2. **Readability** — Security rules should be transparent and auditable by the community
3. **Sufficient performance** — YAML parsing and pattern matching on workflow files are not CPU-intensive
4. **Easy contribution** — Lowering the barrier for community contributions

### Architecture Overview

```
actionguard/
├── __main__.py          # CLI entry point
├── scanner.py           # Core scanning engine
├── rules/               # Built-in security rules
│   ├── __init__.py
│   ├── pinning.py       # Action pinning rules (AG-001 ~ AG-004)
│   ├── secrets.py       # Secret management rules (AG-005 ~ AG-008)
│   ├── permissions.py   # Permission control rules (AG-009 ~ AG-012)
│   ├── injection.py     # Script injection rules (AG-013 ~ AG-015)
│   └── supply.py        # Supply chain rules (AG-016 ~ AG-018)
├── formatters/          # Output format generators
│   ├── json.py
│   ├── html.py
│   ├── markdown.py
│   └── sarif.py
├── scorer.py            # Security scoring engine
├── custom_rules.py      # Custom YAML rule loader
└── utils.py             # Shared utilities
```

### Roadmap

#### v1.1 — Enhanced Reporting (Planned)
- Interactive terminal UI with colored output
- Diff-aware scanning (only report changes in PRs)
- Baseline file support for ignoring known issues

#### v1.2 — Ecosystem Expansion (Planned)
- GitLab CI/CD pipeline scanning support
- Bitbucket Pipelines scanning support
- VS Code extension for real-time feedback

#### v2.0 — Intelligence Layer (Planned)
- Machine learning-based anomaly detection for workflow patterns
- Community rule sharing marketplace
- Auto-fix suggestions with one-click application
- Docker image support

---

## 📦 Installation & Deployment

### pip Install

```bash
# Install from PyPI
pip install actionguard

# Upgrade to latest version
pip install --upgrade actionguard

# Install in a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# or: .venv\Scripts\activate  # Windows
pip install actionguard
```

### Docker (Coming Soon)

```bash
# Future Docker support
docker run --rm -v $(pwd):/workspace ghcr.io/gitstq/actionguard:latest scan /workspace
```

### CI/CD Integration

See the [Detailed Usage Guide](#-detailed-usage-guide) section above for complete GitHub Actions and GitLab CI integration examples.

### Pre-commit Hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitstq/ActionGuard
    rev: v1.0.0
    hooks:
      - id: actionguard
        args: ['--ci', '--severity', 'medium']
```

---

## 🤝 Contributing

We welcome contributions from the community! Whether it's a bug fix, a new security rule, documentation improvement, or a feature request — every contribution matters.

### How to Contribute

1. **Fork** the repository
2. **Create** a feature branch: `git checkout -b feature/your-feature-name`
3. **Make** your changes and add tests
4. **Run** the test suite: `python -m pytest tests/ -v`
5. **Commit** with a descriptive message: `git commit -m "feat: add new rule for ..."`
6. **Push** to your branch: `git push origin feature/your-feature-name`
7. **Open** a Pull Request

### Commit Convention

We follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` — New features
- `fix:` — Bug fixes
- `docs:` — Documentation changes
- `test:` — Test additions or modifications
- `refactor:` — Code refactoring
- `chore:` — Maintenance tasks

### Reporting Issues

Found a bug or have a suggestion? Please [open an issue](https://github.com/gitstq/ActionGuard/issues) with:

- A clear description of the problem
- Steps to reproduce
- Expected vs. actual behavior
- Your Python version and operating system

### Development Setup

```bash
git clone https://github.com/gitstq/ActionGuard.git
cd ActionGuard
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest tests/ -v
```

---

## 📄 License

ActionGuard is released under the **MIT License**.

```
MIT License

Copyright (c) 2025 gitstq

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/gitstq">gitstq</a> | MIT License
</p>

---

<a name="简体中文"></a>

# 🛡️ ActionGuard

> **轻量级 GitHub Actions 安全审计引擎** — 零依赖、18+ 内置安全规则、多格式报告、安全评分，为你的 CI/CD 流水线保驾护航。

## 🎉 项目介绍

### ActionGuard 是什么？

ActionGuard 是一款专为 **GitHub Actions 工作流文件**（`.github/workflows/*.yml`）打造的静态分析工具。它能够扫描你的 CI/CD 流水线，发现安全配置缺陷、供应链漏洞和最佳实践违规——而且不需要安装任何外部依赖。

### 为什么需要 ActionGuard？

GitHub Actions 已经成为数百万开源项目和企业级项目的首选 CI/CD 平台。然而，赋予它强大能力的灵活性同时也引入了显著的安全风险：

- **供应链攻击** — 通过被入侵的第三方 Action 注入恶意代码
- **密钥泄露** — 环境变量处理不当导致敏感信息外泄
- **权限提升** — `GITHUB_TOKEN` 权限范围设置过宽
- **注入攻击** — 工作流触发器中的不可信用户输入被直接执行

现有的工具（如 `actionlint`）主要关注语法正确性。ActionGuard 则填补了一个关键空白——**专注于安全态势评估**。

### 我们的差异化优势

| 特性 | ActionGuard | actionlint | zizmor |
|------|------------|------------|--------|
| 零依赖 | ✅ | ❌ (需要 Go 运行时) | ❌ (需要 Rust 运行时) |
| 安全专项规则 | 18+ | 有限 | 较好 |
| 自定义 YAML 规则 | ✅ | ❌ | ❌ |
| SARIF 输出 | ✅ | ✅ | ✅ |
| 安全评分 (A-F) | ✅ | ❌ | ❌ |
| 多格式报告 | ✅ | ❌ | ✅ |
| 纯 Python 实现 | ✅ | Go | Rust |

### 灵感来源

2024-2025 年间，CI/CD 供应链攻击事件频发（包括多起针对知名开源项目的高调入侵），凸显了对轻量级、无依赖安全审计工具的迫切需求。ActionGuard 的诞生源于一个信念：**安全审计应该像运行一条命令一样简单**——无需安装运行时、无需复杂配置、零门槛上手。

---

## ✨ 核心特性

### 🔒 18+ 内置安全规则

ActionGuard 内置了一套全面的安全规则体系，涵盖五大类别：

| 类别 | 规则 | 说明 |
|------|------|------|
| 🏷️ **Action 引用锁定** | `AG-001` ~ `AG-004` | 检测未锁定或锁定不严格的 Action 引用 |
| 🔑 **密钥管理** | `AG-005` ~ `AG-008` | 识别硬编码密钥和不当的密钥处理方式 |
| 🛡️ **权限控制** | `AG-009` ~ `AG-012` | 标记过宽的 `permissions` 配置和 `GITHUB_TOKEN` 滥用 |
| ⚡ **脚本注入** | `AG-013` ~ `AG-015` | 检测 `run` 块中的命令注入风险 |
| 📦 **供应链安全** | `AG-016` ~ `AG-018` | 检查存在风险的 Action 版本和不可信来源 |

### 📦 零依赖

ActionGuard 完全基于 Python 标准库编写，不需要安装任何第三方包。拿来即用。

### 📊 多格式报告

根据你的工作流需求，生成最适合的报告格式：

- **JSON** — 机器可读，适合程序化处理
- **HTML** — 精美的交互式报告，适合人工审查
- **Markdown** — 方便粘贴到 Issue、PR 或 Wiki 中
- **SARIF** — 原生支持 [GitHub Code Scanning](https://docs.github.com/zh/code-security/code-scanning)

### 🎯 安全评分

每次扫描都会生成 **0-100 分的安全评分**，并附带字母等级（A 到 F），让你一眼就能了解仓库的 CI/CD 安全状况。

### 📝 自定义 YAML 规则

通过 YAML 文件定义组织专属的安全规则，强制执行内部安全策略：

```yaml
# .actionguard-rules.yml
rules:
  - id: CUSTOM-001
    severity: high
    pattern: "pull_request_target.*checkout@v3"
    message: "避免在 pull_request_target 中使用 checkout@v3"
    fix: "锁定到具体 SHA：uses: actions/checkout@<commit-sha>"
```

### 🔄 CI/CD 集成

只需一步即可将 ActionGuard 接入你现有的 CI/CD 流水线。它可与 GitHub Actions、GitLab CI 以及任何支持 Python 的平台无缝集成。

### 🔍 SARIF 支持

将扫描结果直接上传至 **GitHub Code Scanning**，实现集中式漏洞追踪和告警管理。

---

## 🚀 快速开始

### 环境要求

- **Python 3.8** 及以上版本（推荐 Python 3.10+）

### 安装方式

**方式一：通过 pip 安装（推荐）**

```bash
pip install actionguard
```

**方式二：从 GitHub 克隆**

```bash
git clone https://github.com/gitstq/ActionGuard.git
cd ActionGuard
pip install -e .
```

**方式三：直接下载运行**

```bash
# 下载后直接运行，无需安装
curl -sL https://raw.githubusercontent.com/gitstq/ActionGuard/main/actionguard/__main__.py -o actionguard.py
python actionguard.py scan .github/workflows/
```

### 快速扫描

```bash
# 扫描当前仓库中的所有工作流文件
actionguard scan .

# 扫描指定目录
actionguard scan .github/workflows/

# 生成 HTML 报告
actionguard scan . --format html --output report.html

# 启用安全评分
actionguard scan . --score

# 在 CI 中对高危问题返回非零退出码
actionguard scan . --ci --severity high
```

---

## 📖 详细使用指南

### CLI 命令参考

```
actionguard [命令] [选项]

命令:
  scan     扫描工作流文件中的安全问题
  version  显示版本信息
  rules    列出所有内置安全规则

选项:
  --format, -f     输出格式：json、html、markdown、sarif（默认：markdown）
  --output, -o     将输出写入文件而非标准输出
  --severity, -s   最低报告级别：low、medium、high、critical（默认：low）
  --score          在输出中包含安全评分
  --ci             发现问题时返回非零退出码（用于 CI/CD）
  --ignore         逗号分隔的要忽略的规则 ID 列表
  --rules          自定义规则 YAML 文件路径
  --quiet, -q      静默模式，不显示进度信息
  --verbose, -v    显示详细的扫描过程信息
```

### 扫描选项

#### 输出格式

```bash
# JSON 输出（机器可读）
actionguard scan . --format json

# HTML 报告（可视化交互式）
actionguard scan . --format html --output security-report.html

# Markdown 报告（适合 Issue/PR）
actionguard scan . --format markdown --output audit.md

# SARIF 格式（GitHub Code Scanning）
actionguard scan . --format sarif --output results.sarif
```

#### 严重级别过滤

```bash
# 只报告高危和严重问题
actionguard scan . --severity high

# 报告所有问题（默认行为）
actionguard scan . --severity low
```

#### 安全评分

```bash
# 包含安全评分和字母等级
actionguard scan . --score

# 输出示例：
# ╔══════════════════════════════════════╗
# ║  安全评分：72 / 100  [等级 B]       ║
# ╚══════════════════════════════════════╝
```

#### 忽略规则

```bash
# 忽略指定规则
actionguard scan . --ignore AG-001,AG-003,AG-007

# 或使用配置文件
actionguard scan . --ignore-file .actionguard-ignore
```

### CI/CD 集成

#### GitHub Actions 工作流示例

```yaml
# .github/workflows/security-audit.yml
name: 安全审计

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 0 * * 1'  # 每周一自动执行

permissions:
  contents: read
  security-events: write

jobs:
  actionguard:
    name: ActionGuard 安全扫描
    runs-on: ubuntu-latest
    steps:
      - name: 检出代码
        uses: actions/checkout@v4

      - name: 配置 Python 环境
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: 安装 ActionGuard
        run: pip install actionguard

      - name: 执行安全扫描
        run: actionguard scan . --format sarif --output results.sarif --ci --score

      - name: 上传 SARIF 扫描结果
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: 上传 HTML 报告
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-report
          path: security-report.html
```

#### GitLab CI 示例

```yaml
# .gitlab-ci.yml
security-audit:
  stage: test
  image: python:3.12-slim
  before_script:
    - pip install actionguard
  script:
    - actionguard scan . --format json --output report.json --ci
  artifacts:
    reports:
      security_report: report.json
```

### 自定义规则

在仓库根目录创建 `.actionguard-rules.yml` 文件：

```yaml
# .actionguard-rules.yml
version: "1.0"
rules:
  # 强制生产环境工作流使用 SHA 锁定 Action
  - id: ORG-001
    severity: critical
    pattern: "uses:.*@v\\d+"
    message: "生产环境中的 Action 必须通过 commit SHA 锁定版本"
    fix: "将版本标签替换为 commit SHA"
    file_pattern: "prod-*.yml"

  # 禁止使用已知有风险的具体 Action 版本
  - id: ORG-002
    severity: high
    pattern: "uses:.*actions/checkout@v2"
    message: "checkout@v2 已废弃且存在已知安全漏洞"
    fix: "升级到 actions/checkout@v4"

  # 要求工作流变更经过代码审查
  - id: ORG-003
    severity: medium
    pattern: "on:.*push.*paths:.*\\.github/workflows"
    message: "直接 push 修改工作流应经过 PR 审查"
    fix: "使用 pull_request 触发器替代直接 push"
```

使用自定义规则扫描：

```bash
actionguard scan . --rules .actionguard-rules.yml
```

---

## 🔍 安全规则一览

### 🏷️ Action 引用锁定

| 规则 ID | 严重级别 | 规则名称 | CWE |
|---------|---------|---------|-----|
| AG-001 | 🔴 严重 | 未锁定的 Action 引用 | CWE-1357 |
| AG-002 | 🟠 高危 | Action 仅锁定到主版本号 | CWE-1357 |
| AG-003 | 🟡 中危 | Action 锁定到次版本号 | CWE-1357 |
| AG-004 | 🟢 低危 | Action 锁定到补丁版本（建议使用 SHA） | CWE-1357 |

### 🔑 密钥管理

| 规则 ID | 严重级别 | 规则名称 | CWE |
|---------|---------|---------|-----|
| AG-005 | 🔴 严重 | 检测到硬编码的密钥或令牌 | CWE-798 |
| AG-006 | 🟠 高危 | 密钥作为命令行参数传递 | CWE-215 |
| AG-007 | 🟡 中危 | 密钥在 `env` 中引用但未做掩码处理 | CWE-532 |
| AG-008 | 🟡 中危 | 调试日志中可能暴露密钥信息 | CWE-532 |

### 🛡️ 权限控制

| 规则 ID | 严重级别 | 规则名称 | CWE |
|---------|---------|---------|-----|
| AG-009 | 🔴 严重 | 使用了 `permissions: write-all` 过宽权限 | CWE-250 |
| AG-010 | 🟠 高危 | 不必要的 `contents: write` 权限 | CWE-250 |
| AG-011 | 🟡 中危 | 缺少 `permissions` 块（默认拥有全部权限） | CWE-250 |
| AG-012 | 🟡 中危 | `GITHUB_TOKEN` 权限范围过宽 | CWE-250 |

### ⚡ 脚本注入

| 规则 ID | 严重级别 | 规则名称 | CWE |
|---------|---------|---------|-----|
| AG-013 | 🔴 严重 | Shell 命令中使用了不可信输入 | CWE-78 |
| AG-014 | 🟠 高危 | `run` 块中直接使用 `${{ github.event.* }}` 未做转义 | CWE-94 |
| AG-015 | 🟡 中危 | 多行脚本缺少 `set -e` 错误处理 | CWE-754 |

### 📦 供应链安全

| 规则 ID | 严重级别 | 规则名称 | CWE |
|---------|---------|---------|-----|
| AG-016 | 🟠 高危 | 使用了已废弃的 Action 版本 | CWE-1104 |
| AG-017 | 🟡 中危 | 使用了未经验证或低信任度的发布者 Action | CWE-1357 |
| AG-018 | 🟢 低危 | 可复用工作流中的 Action 未锁定到 digest | CWE-1357 |

> **严重级别说明**：🔴 严重 | 🟠 高危 | 🟡 中危 | 🟢 低危

---

## 💡 设计思路与迭代规划

### 为什么选择零依赖？

每一个依赖项都可能成为攻击面，同时也会增加维护负担。通过仅使用 Python 标准库，ActionGuard 获得了以下优势：

- **降低供应链风险** — 没有第三方包可以被入侵
- **简化安装流程** — 任何装有 Python 3.8+ 的系统都能直接运行
- **提升可靠性** — 不存在版本冲突或依赖地狱问题
- **便于审计** — 整个代码库自包含，完全可审查

### 为什么选择 Python？

虽然 Rust（如 `zizmor` 所使用的语言）在性能上有优势，但 ActionGuard 选择 Python 是出于以下考量：

1. **生态亲和性** — Python 是 DevSecOps 领域使用最广泛的语言
2. **代码可读性** — 安全规则应当透明、易于社区审计
3. **性能足够** — YAML 解析和工作流文件的模式匹配并非 CPU 密集型任务
4. **降低贡献门槛** — 让更多开发者能够参与贡献

### 架构概览

```
actionguard/
├── __main__.py          # CLI 入口
├── scanner.py           # 核心扫描引擎
├── rules/               # 内置安全规则
│   ├── __init__.py
│   ├── pinning.py       # Action 引用锁定规则 (AG-001 ~ AG-004)
│   ├── secrets.py       # 密钥管理规则 (AG-005 ~ AG-008)
│   ├── permissions.py   # 权限控制规则 (AG-009 ~ AG-012)
│   ├── injection.py     # 脚本注入规则 (AG-013 ~ AG-015)
│   └── supply.py        # 供应链安全规则 (AG-016 ~ AG-018)
├── formatters/          # 输出格式生成器
│   ├── json.py
│   ├── html.py
│   ├── markdown.py
│   └── sarif.py
├── scorer.py            # 安全评分引擎
├── custom_rules.py      # 自定义 YAML 规则加载器
└── utils.py             # 公共工具函数
```

### 迭代规划

#### v1.1 — 增强报告能力（规划中）
- 交互式终端 UI，支持彩色输出
- 差异感知扫描（仅报告 PR 中的变更）
- 基线文件支持，忽略已知问题

#### v1.2 — 生态扩展（规划中）
- GitLab CI/CD 流水线扫描支持
- Bitbucket Pipelines 扫描支持
- VS Code 扩展，提供实时反馈

#### v2.0 — 智能化层（规划中）
- 基于机器学习的异常检测引擎
- 社区规则共享市场
- 自动修复建议，支持一键应用
- Docker 镜像支持

---

## 📦 安装与部署

### pip 安装

```bash
# 从 PyPI 安装
pip install actionguard

# 升级到最新版本
pip install --upgrade actionguard

# 在虚拟环境中安装（推荐）
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# 或：.venv\Scripts\activate  # Windows
pip install actionguard
```

### Docker（即将支持）

```bash
# 未来的 Docker 支持
docker run --rm -v $(pwd):/workspace ghcr.io/gitstq/actionguard:latest scan /workspace
```

### CI/CD 集成

详见上方 [详细使用指南](#-详细使用指南) 章节，获取完整的 GitHub Actions 和 GitLab CI 集成示例。

### Pre-commit 钩子

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitstq/ActionGuard
    rev: v1.0.0
    hooks:
      - id: actionguard
        args: ['--ci', '--severity', 'medium']
```

---

## 🤝 贡献指南

我们欢迎来自社区的任何贡献！无论是 Bug 修复、新增安全规则、文档改进还是功能建议——每一份贡献都弥足珍贵。

### 如何参与贡献

1. **Fork** 本仓库
2. **创建** 功能分支：`git checkout -b feature/your-feature-name`
3. **编写** 代码并添加测试
4. **运行** 测试套件：`python -m pytest tests/ -v`
5. **提交** 并附上描述性信息：`git commit -m "feat: 新增 ... 规则"`
6. **推送** 到你的分支：`git push origin feature/your-feature-name`
7. **发起** Pull Request

### 提交规范

我们遵循 [Conventional Commits](https://www.conventionalcommits.org/zh-hans/) 规范：

- `feat:` — 新功能
- `fix:` — Bug 修复
- `docs:` — 文档变更
- `test:` — 测试新增或修改
- `refactor:` — 代码重构
- `chore:` — 构建/工具链相关

### 问题反馈

发现了 Bug 或有功能建议？请 [提交 Issue](https://github.com/gitstq/ActionGuard/issues)，并提供以下信息：

- 问题的清晰描述
- 复现步骤
- 期望行为与实际行为
- Python 版本和操作系统

### 开发环境搭建

```bash
git clone https://github.com/gitstq/ActionGuard.git
cd ActionGuard
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest tests/ -v
```

---

## 📄 开源协议

ActionGuard 基于 **MIT 协议** 发布。

```
MIT License

Copyright (c) 2025 gitstq

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<p align="center">
  由 <a href="https://github.com/gitstq">gitstq</a> 用 ❤️ 打造 | MIT 协议
</p>

---

<a name="繁體中文"></a>

# 🛡️ ActionGuard

> **輕量級 GitHub Actions 安全性稽核引擎** — 零依賴、18+ 內建安全規則、多格式報告、安全評分，為你的 CI/CD 管線提供全方位防護。

## 🎉 專案介紹

### ActionGuard 是什麼？

ActionGuard 是一款專為 **GitHub Actions 工作流程檔案**（`.github/workflows/*.yml`）打造的靜態分析工具。它能夠掃描你的 CI/CD 管線，偵測安全設定缺失、供應鏈漏洞以及最佳實務違規——而且完全不需要安裝任何外部依賴。

### 為什麼需要 ActionGuard？

GitHub Actions 已經成為數百萬開源專案與企業級專案的首選 CI/CD 平台。然而，賦予它強大能力的彈性同時也帶來了顯著的安全風險：

- **供應鏈攻擊** — 透過遭入侵的第三方 Action 注入惡意程式碼
- **密碼洩漏** — 環境變數處理不當導致敏感資訊外洩
- **權限提升** — `GITHUB_TOKEN` 權限範圍設定過於寬鬆
- **注入攻擊** — 工作流程觸發器中的不可信使用者輸入被直接執行

現有工具（如 `actionlint`）主要著重於語法正確性檢查。ActionGuard 則填補了一個關鍵的空白——**專注於安全性態勢評估**。

### 我們的差異化優勢

| 特性 | ActionGuard | actionlint | zizmor |
|------|------------|------------|--------|
| 零依賴 | ✅ | ❌ (需要 Go 執行環境) | ❌ (需要 Rust 執行環境) |
| 安全專項規則 | 18+ | 有限 | 較佳 |
| 自訂 YAML 規則 | ✅ | ❌ | ❌ |
| SARIF 輸出 | ✅ | ✅ | ✅ |
| 安全評分 (A-F) | ✅ | ❌ | ❌ |
| 多格式報告 | ✅ | ❌ | ✅ |
| 純 Python 實作 | ✅ | Go | Rust |

### 靈感來源

2024-2025 年間，CI/CD 供應鏈攻擊事件頻傳（包括多起針對知名開源專案的高調入侵事件），凸顯了對輕量級、無依賴安全性稽核工具的迫切需求。ActionGuard 的誕生源自一個信念：**安全性稽核應該像執行一條指令一樣簡單**——無須安裝執行環境、無須複雜設定、零門檻上手。

---

## ✨ 核心特性

### 🔒 18+ 內建安全規則

ActionGuard 內建了一套全面的安全規則體系，涵蓋五大類別：

| 類別 | 規則 | 說明 |
|------|------|------|
| 🏷️ **Action 引用鎖定** | `AG-001` ~ `AG-004` | 偵測未鎖定或鎖定不嚴格的 Action 引用 |
| 🔑 **密碼管理** | `AG-005` ~ `AG-008` | 識別硬編碼密碼與不當的密碼處理方式 |
| 🛡️ **權限控制** | `AG-009` ~ `AG-012` | 標記過於寬鬆的 `permissions` 設定與 `GITHUB_TOKEN` 濫用 |
| ⚡ **腳本注入** | `AG-013` ~ `AG-015` | 偵測 `run` 區塊中的指令注入風險 |
| 📦 **供應鏈安全** | `AG-016` ~ `AG-018` | 檢查存在風險的 Action 版本與不可信來源 |

### 📦 零依賴

ActionGuard 完全基於 Python 標準函式庫撰寫，不需要安裝任何第三方套件。下載即用。

### 📊 多格式報告

根據你的工作流程需求，產出最適合的報告格式：

- **JSON** — 機器可讀，適合程式化處理
- **HTML** — 精美的互動式報告，適合人工審查
- **Markdown** — 方便貼到 Issue、PR 或 Wiki 中
- **SARIF** — 原生支援 [GitHub Code Scanning](https://docs.github.com/zh/code-security/code-scanning)

### 🎯 安全評分

每次掃描都會產生 **0-100 分的安全評分**，並附帶字母等級（A 到 F），讓你一眼就能掌握儲存庫的 CI/CD 安全狀況。

### 📝 自訂 YAML 規則

透過 YAML 檔案定義組織專屬的安全規則，強制執行內部安全策略：

```yaml
# .actionguard-rules.yml
rules:
  - id: CUSTOM-001
    severity: high
    pattern: "pull_request_target.*checkout@v3"
    message: "避免在 pull_request_target 中使用 checkout@v3"
    fix: "鎖定到具體 SHA：uses: actions/checkout@<commit-sha>"
```

### 🔄 CI/CD 整合

只需一個步驟即可將 ActionGuard 接入你現有的 CI/CD 管線。它可與 GitHub Actions、GitLab CI 以及任何支援 Python 的平台無縫整合。

### 🔍 SARIF 支援

將掃描結果直接上傳至 **GitHub Code Scanning**，實現集中式漏洞追蹤與警報管理。

---

## 🚀 快速開始

### 環境需求

- **Python 3.8** 及以上版本（建議使用 Python 3.10+）

### 安裝方式

**方式一：透過 pip 安裝（推薦）**

```bash
pip install actionguard
```

**方式二：從 GitHub 複製**

```bash
git clone https://github.com/gitstq/ActionGuard.git
cd ActionGuard
pip install -e .
```

**方式三：直接下載執行**

```bash
# 下載後直接執行，無須安裝
curl -sL https://raw.githubusercontent.com/gitstq/ActionGuard/main/actionguard/__main__.py -o actionguard.py
python actionguard.py scan .github/workflows/
```

### 快速掃描

```bash
# 掃描目前儲存庫中的所有工作流程檔案
actionguard scan .

# 掃描指定目錄
actionguard scan .github/workflows/

# 產生 HTML 報告
actionguard scan . --format html --output report.html

# 啟用安全評分
actionguard scan . --score

# 在 CI 中對高嚴重性問題回傳非零結束碼
actionguard scan . --ci --severity high
```

---

## 📖 詳細使用指南

### CLI 指令參考

```
actionguard [指令] [選項]

指令:
  scan     掃描工作流程檔案中的安全問題
  version  顯示版本資訊
  rules    列出所有內建安全規則

選項:
  --format, -f     輸出格式：json、html、markdown、sarif（預設：markdown）
  --output, -o     將輸出寫入檔案而非標準輸出
  --severity, -s   最低報告等級：low、medium、high、critical（預設：low）
  --score          在輸出中包含安全評分
  --ci             發現問題時回傳非零結束碼（用於 CI/CD）
  --ignore         逗號分隔的要忽略的規則 ID 清單
  --rules          自訂規則 YAML 檔案路徑
  --quiet, -q      靜默模式，不顯示進度資訊
  --verbose, -v    顯示詳細的掃描過程資訊
```

### 掃描選項

#### 輸出格式

```bash
# JSON 輸出（機器可讀）
actionguard scan . --format json

# HTML 報告（視覺化互動式）
actionguard scan . --format html --output security-report.html

# Markdown 報告（適合 Issue/PR）
actionguard scan . --format markdown --output audit.md

# SARIF 格式（GitHub Code Scanning）
actionguard scan . --format sarif --output results.sarif
```

#### 嚴重等級過濾

```bash
# 只報告高嚴重性和嚴重問題
actionguard scan . --severity high

# 報告所有問題（預設行為）
actionguard scan . --severity low
```

#### 安全評分

```bash
# 包含安全評分與字母等級
actionguard scan . --score

# 輸出範例：
# ╔══════════════════════════════════════╗
# ║  安全評分：72 / 100  [等級 B]       ║
# ╚══════════════════════════════════════╝
```

#### 忽略規則

```bash
# 忽略指定規則
actionguard scan . --ignore AG-001,AG-003,AG-007

# 或使用設定檔
actionguard scan . --ignore-file .actionguard-ignore
```

### CI/CD 整合

#### GitHub Actions 工作流程範例

```yaml
# .github/workflows/security-audit.yml
name: 安全性稽核

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 0 * * 1'  # 每週一自動執行

permissions:
  contents: read
  security-events: write

jobs:
  actionguard:
    name: ActionGuard 安全掃描
    runs-on: ubuntu-latest
    steps:
      - name: 檢出程式碼
        uses: actions/checkout@v4

      - name: 設定 Python 環境
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: 安裝 ActionGuard
        run: pip install actionguard

      - name: 執行安全掃描
        run: actionguard scan . --format sarif --output results.sarif --ci --score

      - name: 上傳 SARIF 掃描結果
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: 上傳 HTML 報告
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-report
          path: security-report.html
```

#### GitLab CI 範例

```yaml
# .gitlab-ci.yml
security-audit:
  stage: test
  image: python:3.12-slim
  before_script:
    - pip install actionguard
  script:
    - actionguard scan . --format json --output report.json --ci
  artifacts:
    reports:
      security_report: report.json
```

### 自訂規則

在儲存庫根目錄建立 `.actionguard-rules.yml` 檔案：

```yaml
# .actionguard-rules.yml
version: "1.0"
rules:
  # 強制生產環境工作流程使用 SHA 鎖定 Action
  - id: ORG-001
    severity: critical
    pattern: "uses:.*@v\\d+"
    message: "生產環境中的 Action 必須透過 commit SHA 鎖定版本"
    fix: "將版本標籤替換為 commit SHA"
    file_pattern: "prod-*.yml"

  # 禁止使用已知有風險的特定 Action 版本
  - id: ORG-002
    severity: high
    pattern: "uses:.*actions/checkout@v2"
    message: "checkout@v2 已棄用且存在已知安全漏洞"
    fix: "升級到 actions/checkout@v4"

  # 要求工作流程變更經過程式碼審查
  - id: ORG-003
    severity: medium
    pattern: "on:.*push.*paths:.*\\.github/workflows"
    message: "直接 push 修改工作流程應經過 PR 審查"
    fix: "使用 pull_request 觸發器替代直接 push"
```

使用自訂規則掃描：

```bash
actionguard scan . --rules .actionguard-rules.yml
```

---

## 🔍 安全規則一覽

### 🏷️ Action 引用鎖定

| 規則 ID | 嚴重等級 | 規則名稱 | CWE |
|---------|---------|---------|-----|
| AG-001 | 🔴 嚴重 | 未鎖定的 Action 引用 | CWE-1357 |
| AG-002 | 🟠 高危 | Action 僅鎖定到主版本號 | CWE-1357 |
| AG-003 | 🟡 中危 | Action 鎖定到次版本號 | CWE-1357 |
| AG-004 | 🟢 低危 | Action 鎖定到修補版本（建議使用 SHA） | CWE-1357 |

### 🔑 密碼管理

| 規則 ID | 嚴重等級 | 規則名稱 | CWE |
|---------|---------|---------|-----|
| AG-005 | 🔴 嚴重 | 偵測到硬編碼的密碼或令牌 | CWE-798 |
| AG-006 | 🟠 高危 | 密碼作為命令列參數傳遞 | CWE-215 |
| AG-007 | 🟡 中危 | 密碼在 `env` 中引用但未做遮罩處理 | CWE-532 |
| AG-008 | 🟡 中危 | 除錯日誌中可能暴露密碼資訊 | CWE-532 |

### 🛡️ 權限控制

| 規則 ID | 嚴重等級 | 規則名稱 | CWE |
|---------|---------|---------|-----|
| AG-009 | 🔴 嚴重 | 使用了 `permissions: write-all` 過寬權限 | CWE-250 |
| AG-010 | 🟠 高危 | 不必要的 `contents: write` 權限 | CWE-250 |
| AG-011 | 🟡 中危 | 缺少 `permissions` 區塊（預設擁有全部權限） | CWE-250 |
| AG-012 | 🟡 中危 | `GITHUB_TOKEN` 權限範圍過於寬鬆 | CWE-250 |

### ⚡ 腳本注入

| 規則 ID | 嚴重等級 | 規則名稱 | CWE |
|---------|---------|---------|-----|
| AG-013 | 🔴 嚴重 | Shell 指令中使用了不可信輸入 | CWE-78 |
| AG-014 | 🟠 高危 | `run` 區塊中直接使用 `${{ github.event.* }}` 未做跳脫 | CWE-94 |
| AG-015 | 🟡 中危 | 多行腳本缺少 `set -e` 錯誤處理 | CWE-754 |

### 📦 供應鏈安全

| 規則 ID | 嚴重等級 | 規則名稱 | CWE |
|---------|---------|---------|-----|
| AG-016 | 🟠 高危 | 使用了已棄用的 Action 版本 | CWE-1104 |
| AG-017 | 🟡 中危 | 使用了未經驗證或低信任度的發布者 Action | CWE-1357 |
| AG-018 | 🟢 低危 | 可重複使用工作流程中的 Action 未鎖定到 digest | CWE-1357 |

> **嚴重等級說明**：🔴 嚴重 | 🟠 高危 | 🟡 中危 | 🟢 低危

---

## 💡 設計理念與迭代規劃

### 為什麼選擇零依賴？

每一個依賴項都可能成為攻擊面，同時也會增加維護負擔。透過僅使用 Python 標準函式庫，ActionGuard 獲得了以下優勢：

- **降低供應鏈風險** — 沒有第三方套件可以被入侵
- **簡化安裝流程** — 任何安裝了 Python 3.8+ 的系統都能直接執行
- **提升可靠性** — 不存在版本衝突或依賴地獄問題
- **便於稽核** — 整個程式碼庫自包含，完全可審查

### 為什麼選擇 Python？

雖然 Rust（如 `zizmor` 所使用的語言）在效能上有優勢，但 ActionGuard 選擇 Python 是基於以下考量：

1. **生態親和性** — Python 是 DevSecOps 領域使用最廣泛的程式語言
2. **程式碼可讀性** — 安全規則應當透明、易於社群稽核
3. **效能足夠** — YAML 解析與工作流程檔案的模式比對並非 CPU 密集型任務
4. **降低貢獻門檻** — 讓更多開發者能夠參與貢獻

### 架構概覽

```
actionguard/
├── __main__.py          # CLI 進入點
├── scanner.py           # 核心掃描引擎
├── rules/               # 內建安全規則
│   ├── __init__.py
│   ├── pinning.py       # Action 引用鎖定規則 (AG-001 ~ AG-004)
│   ├── secrets.py       # 密碼管理規則 (AG-005 ~ AG-008)
│   ├── permissions.py   # 權限控制規則 (AG-009 ~ AG-012)
│   ├── injection.py     # 腳本注入規則 (AG-013 ~ AG-015)
│   └── supply.py        # 供應鏈安全規則 (AG-016 ~ AG-018)
├── formatters/          # 輸出格式產生器
│   ├── json.py
│   ├── html.py
│   ├── markdown.py
│   └── sarif.py
├── scorer.py            # 安全評分引擎
├── custom_rules.py      # 自訂 YAML 規則載入器
└── utils.py             # 共用工具函式
```

### 迭代規劃

#### v1.1 — 增強報告能力（規劃中）
- 互動式終端 UI，支援彩色輸出
- 差異感知掃描（僅報告 PR 中的變更）
- 基線檔案支援，忽略已知問題

#### v1.2 — 生態擴展（規劃中）
- GitLab CI/CD 管線掃描支援
- Bitbucket Pipelines 掃描支援
- VS Code 擴充功能，提供即時回饋

#### v2.0 — 智慧化層（規劃中）
- 基於機器學習的異常偵測引擎
- 社群規則共享市集
- 自動修復建議，支援一鍵套用
- Docker 映像檔支援

---

## 📦 安裝與部署

### pip 安裝

```bash
# 從 PyPI 安裝
pip install actionguard

# 升級到最新版本
pip install --upgrade actionguard

# 在虛擬環境中安裝（推薦）
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# 或：.venv\Scripts\activate  # Windows
pip install actionguard
```

### Docker（即將支援）

```bash
# 未來的 Docker 支援
docker run --rm -v $(pwd):/workspace ghcr.io/gitstq/actionguard:latest scan /workspace
```

### CI/CD 整合

詳見上方 [詳細使用指南](#-詳細使用指南) 章節，取得完整的 GitHub Actions 與 GitLab CI 整合範例。

### Pre-commit 掛鉤

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitstq/ActionGuard
    rev: v1.0.0
    hooks:
      - id: actionguard
        args: ['--ci', '--severity', 'medium']
```

---

## 🤝 貢獻指南

我們歡迎來自社群的任何貢獻！無論是 Bug 修復、新增安全規則、文件改進還是功能建議——每一份貢獻都彌足珍貴。

### 如何參與貢獻

1. **Fork** 此儲存庫
2. **建立** 功能分支：`git checkout -b feature/your-feature-name`
3. **撰寫** 程式碼並新增測試
4. **執行** 測試套件：`python -m pytest tests/ -v`
5. **提交** 並附上描述性資訊：`git commit -m "feat: 新增 ... 規則"`
6. **推送** 到你的分支：`git push origin feature/your-feature-name`
7. **發起** Pull Request

### 提交規範

我們遵循 [Conventional Commits](https://www.conventionalcommits.org/) 規範：

- `feat:` — 新功能
- `fix:` — Bug 修復
- `docs:` — 文件變更
- `test:` — 測試新增或修改
- `refactor:` — 程式碼重構
- `chore:` — 建置/工具鏈相關

### 問題回報

發現了 Bug 或有功能建議？請 [提交 Issue](https://github.com/gitstq/ActionGuard/issues)，並提供以下資訊：

- 問題的清晰描述
- 重現步驟
- 期望行為與實際行為
- Python 版本與作業系統

### 開發環境建置

```bash
git clone https://github.com/gitstq/ActionGuard.git
cd ActionGuard
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest tests/ -v
```

---

## 📄 開源授權

ActionGuard 基於 **MIT 授權條款** 發布。

```
MIT License

Copyright (c) 2025 gitstq

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<p align="center">
  由 <a href="https://github.com/gitstq">gitstq</a> 用 ❤️ 打造 | MIT 授權
</p>
