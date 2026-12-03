# quality-gate
Centralized, multi-language pre-commit and CI quality gate with verifiable `QualityProofAttestation` and SARIF 2.1.0 output.
## Table of Contents
1. [Architecture](#1-architecture)
2. [Centralized Multi-Repo CI Gate](#2-centralized-multi-repo-ci-gate)
3. [Execution Workflow](#3-execution-workflow)
4. [Rules and Languages](#4-rules-and-languages)
5. [CLI Reference](#5-cli-reference)
6. [Usage](#6-usage)
7. [Output Formats](#7-output-formats)
8. [Development](#8-development)
9. [AI Agent Guardrail Improvements](#9-ai-agent-guardrail-improvements)
## 1. Architecture
```mermaid
%%{init: {'theme': 'dark', 'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A["CLI / Git Diff"] --> B["ScopeGuard"] --> C["Universal Checks"]
    C --> D["Language Analyzers"] --> E["QualityReport"]
    E --> F["Text / JSON / SARIF"]
    E --> G["QualityProofAttestation"]
```
### 2. Centralized Multi-Repo CI Gate
| Aspect | Specification |
| :--- | :--- |
| **Architecture** | Standalone pip-installable package, `.pre-commit-hooks.yaml` (`id: quality-gate`), and reusable workflow (`Kenono2000/quality-gate/.github/workflows/reusable-quality-gate.yml@main`) consumed by `enterprise-rag-pgvector-rbac`, `poc`, and `abyssium-studio`. |
| **Multi-Language** | Universal secret/token & merge-conflict detection (`SEC-001..003`, `GIT-001`), Python `ast.parse()` + Ruff (repo `pyproject.toml`/`ruff.toml` or `E,W,F,I,B,S`), JS/TS `eval()` guard, and Dart `dart analyze`. |
| **Diff-Only CI Mode** | `diff-only: true` with `actions/checkout@v5` + `actions/setup-python@v6` (Node 24); runs `--diff-base origin/<base>` on PRs or `--commit HEAD` on pushes so legacy debt does not block new changes. |
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    subgraph Repos ["1. Consumer Repositories"]
        direction TB
        R1["enterprise-rag-pgvector-rbac<br/>(Python)"]
        R2["poc<br/>(Python / Flutter)"]
        R3["abyssium-studio<br/>(React / TS)"]
    end
    R1 --> B{"diff-only<br/>mode?"}
    R2 --> B
    R3 --> B
    B -->|"PR"| C["quality-gate<br/>--diff-base origin/base"]
    B -->|"Push"| D["quality-gate<br/>--commit HEAD"]
    B -->|"Pre-Commit"| E["quality-gate<br/>--staged"]
    C --> F["Universal + Lang Checks<br/>(Python / JS-TS / Dart)"]
    D --> F
    E --> F
    F --> G{"blocking == 0?"}
    G -->|"Yes"| H["Exit 0 +<br/>quality_proof.json"]
    G -->|"No"| I["Exit 1<br/>(Gate Blocked)"]
```
## 3. Execution Workflow
- **Layered Defense (Independent & Complementary):** Pre-commit (`.pre-commit-config.yaml`) and GitHub Actions CI (`.github/workflows/quality-gate.yml`) are independent—either can be used alone, or both together for fast local feedback plus un-bypassable server-side enforcement.
- **Python Call-Chain:**
  1. `quality_gate.cli.main()` parses flags, resolves targets via `git_changed_files()` (`--staged`, `--commit`, `--diff-base`), and loads file contents via `collect_files()` (skipping `SKIP_DIRS`).
  2. `QualityControlPipeline.evaluate_files()` runs `ScopeGuard.check()` (`SCOPE-001`), `_check_universal()` (`GIT-001`, `SEC-001`–`SEC-006` with `ALLOW_INLINE_RE` suppression), and `detect_language()`.
  3. Per-language analyzers run `_check_python_ast()` (`PY-SYNTAX`) and `_check_js_ts()` (`JS-001`), followed by batch external tools `run_ruff()` (`RUFF-*`) and `run_dart_analyze()` (`DART-ANALYZE`).
  4. `main()` optionally writes `build_attestation().to_json()` (`--prove`), prints `report.to_sarif()` (`--sarif`), `report.to_dict()` (`--json`), or text summary, and exits `0` on pass or `1` on blocking findings.
## 4. Rules and Languages
| Scope | Rule ID | Severity | Description |
| :--- | :--- | :--- | :--- |
| Universal | `GIT-001` | `blocking` | Unresolved git merge conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`) with exact line number |
| Universal | `SEC-001` | `blocking` | AWS Access Key ID (`AKIA...`) |
| Universal | `SEC-002` | `blocking` | GitHub personal/OAuth/app tokens (`gh[pousr]_...`) |
| Universal | `SEC-003` | `blocking` | Private key PEM headers (`RSA`, `EC`, `OPENSSH`, generic) |
| Universal | `SEC-004` | `blocking` | AWS Secret Access Key (`aws_secret_access_key` / `aws_secret`) |
| Universal | `SEC-005` | `blocking` | Hardcoded API keys or auth tokens (`api_key`, `secret_key`, `access_token`, `auth_token`) |
| Universal | `SEC-006` | `blocking` | Database connection strings with embedded credentials (`postgres`, `mysql`, `mongodb`, `redis`) |
| Universal | `SCOPE-001` | `blocking` | File path outside `--allow-prefix` boundaries |
| Python | `PY-SYNTAX` | `blocking` | `ast.parse()` syntax validation |
| Python | `RUFF-*` | `blocking` | Ruff lint/security checks (`E,W,F,I,B,S` when no local config exists) |
| JS / TS | `JS-001` | `blocking` | Unsafe `eval()` usage in `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs` |
| Dart | `DART-ANALYZE` | `blocking` | `dart analyze` static analysis for `.dart` files |
**Inline Suppression:** Add `# quality-gate:allow` or `# gitleaks:allow` on the same line to suppress false-positive secret matches.
## 5. CLI Reference
```bash
quality-gate [paths...] [--staged] [--commit REF] [--diff-base REF] [--allow-prefix PREFIX] [--no-ruff] [--prove PATH] [--json] [--sarif]
```
- `paths`: Files or directories to inspect (skips `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, `.dart_tool`, `dist`, `build`).
- `--staged`: Inspect git staged changes (`git diff --cached`).
- `--commit REF`: Inspect files changed in a specific commit.
- `--diff-base REF`: Inspect files changed since `REF...HEAD`.
- `--allow-prefix PREFIX`: Restrict evaluated paths to allowed prefixes (repeatable).
- `--no-ruff`: Skip Ruff checks for Python files.
- `--prove PATH`: Write verifiable `QualityProofAttestation` JSON to `PATH`.
- `--json`: Emit structured JSON report.
- `--sarif`: Emit SARIF 2.1.0 JSON for GitHub Code Scanning.
## 6. Usage
### 1. Pre-commit (`.pre-commit-config.yaml`)
```yaml
repos:
  - repo: https://github.com/Kenono2000/quality-gate
    rev: main
    hooks:
      - id: quality-gate
```
### 2. GitHub Actions CI (`.github/workflows/quality-gate.yml`)
```yaml
name: Quality Gate
on: [push, pull_request]
jobs:
  gate:
    uses: Kenono2000/quality-gate/.github/workflows/reusable-quality-gate.yml@main
    with:
      paths: "."
      diff-only: true
      python-version: "3.11"
      enable-ruff: true
```
### 3. Local CLI and SARIF Upload
Installing the package registers the `quality-gate` console script via `[project.scripts]` (`quality-gate = "quality_gate.cli:main"`) in `pyproject.toml`:
- **Packaging & Wrapper Generation:** `setuptools` writes `entry_points.txt` (`[console_scripts]`) into the built wheel; at install time, `pip`/`uv` generates `.venv\Scripts\quality-gate.exe` (Windows) or `.venv/bin/quality-gate` (Linux/macOS) that invokes `sys.exit(main())` with `sys.argv` and forwards the `0`/`1` exit code.
```bash
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@main"
quality-gate . --prove .pytest_cache/quality_proof.json
quality-gate . --sarif > results.sarif
# Or run directly via uv in a local checkout:
uv run quality-gate .
uv run quality-gate --staged
uv run quality-gate . --no-ruff
uv run quality-gate . --json
```
## 7. Output Formats
- **Human-readable (default):** `[quality-gate] PASSED | files=2 | langs=python,typescript | blocking=0 | warnings=0`
- **Attestation (`--prove`):** SHA-256 hash of sorted file paths and contents, UTC timestamp, file count, languages, and pass/fail counts.
- **SARIF 2.1.0 (`--sarif`):** Standard `runs[].results[]` schema with `error`/`warning` levels and `physicalLocation` line numbers.
## 8. Development
```bash
uv run --extra dev pytest -q
uv run --extra dev ruff check --select E,W,F,I,B,S quality_gate/pipeline.py quality_gate/cli.py tests/test_quality_gate.py
```
- `quality_gate/pipeline.py`: `QualityControlPipeline`, `ScopeGuard`, `QualityReport`, `QualityProofAttestation`, and language/secret analyzers.
- `quality_gate/cli.py`: CLI argument parsing, git diff collection, and report output.
- `tests/test_quality_gate.py`: Unit tests covering secret detection, inline suppression, scope guard, AST/JS checks, SARIF, and attestation.
## 9. AI Agent Guardrail Improvements
Planned enhancements to align `quality-gate` with 2026 AI agent security patterns (Policy-as-Code, runtime pre-execution checks, HITL escalation, and immutable audit trails):
| Pillar | Proposed Improvement | Target Mechanism / Flag | Risk Addressed |
| :--- | :--- | :--- | :--- |
| **Policy-as-Code (PaC)** | Evaluate declarative **OPA/Rego** or **AWS Cedar** policies instead of hardcoded scope rules alone. | Optional `--policy <path>` / `.quality-gate.yaml` returning `allow`, `deny`, or `escalate` verdicts on diffs. | Soft prompt-rule bypasses and per-repo policy drift across consumer repos. |
| **Runtime Agent Gate** | Expose an in-band pre-execution Policy Decision Point (PDP) before agent patches hit disk or git. | `--stdin` / Python library hook + AST/regex rules for unsafe deserialization (`pickle`/`torch.load`), CLI flag injection, ReDoS patterns, and invisible Unicode tags (`U+E0000..U+E007F`). | OWASP ASI01/ASI02/ASI05 runtime tool misuse and unsafe generated code. |
| **HITL &amp; Suppression Control** | Add an `escalate` verdict tier and prevent silent inline suppression by autonomous agents. | `--strict-allow` (flags new `# quality-gate:allow` / `# gitleaks:allow` suppressions in diffs unless accompanied by reason/approver) + `files_hash` approval pinning. | OWASP ASI09/ASI10 trust exploitation and agent self-suppression of `SEC-*` findings. |
| **Immutable Audit Logging** | Bind `QualityProofAttestation` (`--prove`) and SARIF 2.1.0 outputs to non-human identity and policy state. | Record caller/agent ID, delegation chain, policy-bundle hash, and optional signature in `QualityProofAttestation` for continuous GRC telemetry. | EU AI Act (Art. 12/14/50), NIST AI RMF / AASI, and ISO/IEC 42001/42006 evidentiary gaps. |
