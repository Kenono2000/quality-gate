# Setup, CLI, and Commit-Time Performance
[Back to README](../../README.md)
## 1. Setup in a New Repository
All setup steps below are **optional and modular**—adopt any subset:
| Step | What it is | When it runs |
| :--- | :--- | :--- |
| **1.a Pre-Commit Hook** | Auto-run on `git commit` (`.pre-commit-config.yaml`) | On `git commit` (`pre-commit` handles install; no **1.b** needed) |
| **1.b Local or CI Installation** | Install the tool (`pip install ...`) | Setup step if running `quality-gate` manually, in CI, or importing in Python |
| **1.c CLI and CI Usage** | Run the tool (`quality-gate ...`) | On demand in terminal or in CI/PRs (requires **1.b**) |
| **1.d Antigravity Agent Plugin** | AI coding guardrails (`.agents/plugins.json`) | While coding with the AI agent (rules, templates, `PostToolUse` Ruff hook) |
### 1.a Pre-Commit Hook
Add `quality-gate` to `.pre-commit-config.yaml` in your target repository:
```yaml
repos:
  - repo: https://github.com/your-org/quality-gate
    rev: v0.1.0
    hooks:
      - id: quality-gate
```
Install the hook:
```bash
pre-commit install
```
### 1.b Local or CI Installation
Requires Python `>=3.10`. Install with optional Python linting (`ruff>=0.4.0`):
```bash
pip install "quality-gate[python] @ git+https://github.com/your-org/quality-gate.git"
```
For local editable development:
```bash
pip install -e ".[dev]"
```
### 1.c CLI and CI Usage
Run against staged files with a pinned policy bundle and proof attestation:
```bash
quality-gate --staged --policy policy.json --prove .pytest_cache/quality_proof.json
```
Run in CI against a base branch and emit SARIF 2.1.0:
```bash
quality-gate --diff-base origin/main --sarif results.sarif
```
### 1.d Antigravity Agent Plugin
To enable the `python-standards` bundle—which automatically loads all **rules** (`rules/AGENTS.md`), **skills/templates** (`skills/`), and **lifecycle hooks** (`hooks.json`)—add `.agents/plugins.json` to your target repository:
```json
{
  "plugins": [
    {
      "path": "../quality-gate/.agents/plugins/python-standards"
    }
  ]
}
```
## 2. Commit-Time Performance
The gate is optimized to run quickly on every `git commit` (pre-commit hook):
- **Diff-hunk scoping** (`--staged`, `--commit`, `--diff-base`): Only the changed line ranges of each file are inspected (`git diff -U0`). Unchanged lines — including pre-existing secrets — are skipped, so cost scales with the size of the change, not the size of the file. Whole-file mode (`quality-gate --paths .`) still inspects everything.
- **Large/vendored file skipping:** Secret scanning is skipped for files over 512 KB and for minified/lockfile/image/font extensions (`.min.js`, `.lock`, `.map`, `.png`, `.woff2`, etc.).
- **Parallel execution:** Per-file checks (scope guard, secret/conflict regex, Python AST, JS `eval`) run in a process pool (bypassing the GIL) for large/many-file batches, or a thread pool for small batches. Ruff (Python) and Dart subprocesses launch concurrently with the per-file checks instead of waiting for them to finish.
- **Reduced logging:** Per-file "pass" log lines were removed; only findings and a summary counter are emitted.
