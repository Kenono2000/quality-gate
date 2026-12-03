# quality-gate: Interview Study Guide

**Contents:** [1. Overview](#1-overview) · [2. How It Works](#2-how-it-works) · [3. Rules](#3-rules) · [4. Usage](#4-usage) · [5. Outputs](#5-outputs) · [6. Interview Q&A](#6-interview-qa) · [7. Roadmap](#7-roadmap)

## 1. Overview

A pip-installable, multi-language **pre-commit and CI quality gate**. It blocks risky code (secrets, unsafe calls, lint errors) before it reaches the repo, and it produces a verifiable proof that the check passed.

- **Languages:** Python, JavaScript/TypeScript, Dart, plus language-agnostic secret checks.
- **Integration:** pre-commit hook, reusable GitHub Actions workflow, or local CLI.
- **Output:** text, JSON, SARIF 2.1.0 (for GitHub Code Scanning), and a signed-style attestation file.
- **Consumers:** `enterprise-rag-pgvector-rbac`, `poc`, and `abyssium-studio`.

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A["Files / git diff"] --> B["Scope check"] --> C["Universal checks<br/>(secrets, conflicts)"]
    C --> D["Language analyzers"] --> E["Report"]
    E --> F["Text / JSON / SARIF"]
    E --> G["Proof file"]
    style A fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style B fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style C fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style D fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style E fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
```

## 2. How It Works

1. **Select files:** from paths, `--staged`, `--commit REF`, or `--diff-base REF`.
2. **Scope check:** reject files outside allowed prefixes.
3. **Universal checks:** secrets, cloud keys, private keys, connection strings, merge-conflict markers.
4. **Language checks:** Python syntax and Ruff; JS/TS `eval()` detection; Dart analysis.
5. **Result:** exit `0` if no blocking findings, otherwise exit `1`.

**Diff-only mode:** in CI, only changed lines are checked, so legacy debt doesn't block new work.

## 3. Rules

| Rule | Severity | Checks |
|---|---|---|
| `GIT-001` | Blocking | Unresolved merge conflict markers |
| `SEC-001` | Blocking | AWS access key IDs |
| `SEC-002` | Blocking | GitHub tokens |
| `SEC-003` | Blocking | Private key PEM headers |
| `SEC-004` | Blocking | AWS secret access keys |
| `SEC-005` | Blocking | Hardcoded API keys or auth tokens |
| `SEC-006` | Blocking | Database URLs with embedded credentials |
| `SCOPE-001` | Blocking | File outside allowed prefixes |
| `PY-SYNTAX` | Blocking | Python syntax errors |
| `RUFF-*` | Blocking | Ruff lint and security findings |
| `JS-001` | Blocking | Unsafe `eval()` in JS/TS |
| `DART-ANALYZE` | Blocking | `dart analyze` errors |

**Suppression:** add `# quality-gate:allow` (or `# gitleaks:allow`) on the same line for false positives.

## 4. Usage

**CLI:**

```bash
quality-gate [paths...] [--staged] [--commit REF] [--diff-base REF] \
  [--allow-prefix PREFIX] [--no-ruff] [--prove PATH] [--json] [--sarif]
```

| Flag | Purpose |
|---|---|
| `--staged` | Check staged changes |
| `--commit REF` | Check one commit |
| `--diff-base REF` | Check everything since a base branch |
| `--allow-prefix` | Restrict to path prefixes (repeatable) |
| `--no-ruff` | Skip Ruff |
| `--prove PATH` | Write attestation JSON |
| `--json` / `--sarif` | Structured output |

**Pre-commit:**

```yaml
repos:
  - repo: https://github.com/Kenono2000/quality-gate
    rev: main
    hooks:
      - id: quality-gate
```

**GitHub Actions:**

```yaml
jobs:
  gate:
    uses: Kenono2000/quality-gate/.github/workflows/reusable-quality-gate.yml@main
    with:
      paths: "."
      diff-only: true
      python-version: "3.11"
      enable-ruff: true
```

**Install locally:**

```bash
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@main"
```

## 5. Outputs

- **Default text:** `[quality-gate] PASSED | files=2 | langs=python,typescript | blocking=0 | warnings=0`
- **`--prove`:** SHA-256 of file paths and contents, timestamp, file count, and pass/fail counts.
- **`--sarif`:** SARIF 2.1.0, so findings appear in GitHub Code Scanning with file and line numbers.

## 6. Interview Q&A

**Q: Why pre-commit and CI, not just one?**
A: They're layered. Pre-commit gives fast local feedback; CI is the enforcement point that can't be bypassed with `--no-verify`.

**Q: Why diff-only mode?**
A: Scanning the whole repo would block every PR on old issues. Diff-only enforces standards on new code and lets teams pay down legacy debt separately.

**Q: How do you avoid false positives on secrets?**
A: Explicit inline suppression on the line, which leaves an audit trail in code review. Blanket ignores aren't supported.

**Q: What does the attestation prove?**
A: It records a hash of the exact files checked, plus the result and timestamp, so a reviewer can confirm the gate ran on the content being merged.

**Q: Why SARIF?**
A: It's the standard format for code scanning, so findings show up natively in GitHub with file and line links.

**Q: What's the security risk of a gate that the AI agent can run?**
A: An agent could add suppressions to hide findings. The planned roadmap addresses this by flagging new suppressions in diffs.

## 7. Roadmap

*Planned, not yet implemented:*

| Feature | Goal |
|---|---|
| Policy files (`--policy`, `.quality-gate.yaml`) | Replace hardcoded scope rules with declarative policy |
| Runtime agent gate (`--stdin`) | Check agent patches before they reach disk |
| `--strict-allow` | Flag new suppressions in diffs |
| Signed attestations | Record caller identity and policy hash in the proof file |
