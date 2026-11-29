# quality-gate
Centralized, multi-language pre-commit and CI quality gate with verifiable `QualityProofAttestation` output.
## Supported Languages
- **Universal**: Secret/token detection (`AKIA...`, `ghp_...`, private keys), git merge conflict markers, scope guard (`--allow-prefix`).
- **Python**: `ast.parse()` syntax check + Ruff (`E,W,F,I,B,S`).
- **TypeScript / JavaScript**: Unsafe `eval()` detection (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`).
- **Dart / Flutter**: `dart analyze` integration (`.dart`).
## Usage in Any Repository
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
```
### 3. Local CLI
```bash
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@main"
quality-gate . --prove .pytest_cache/quality_proof.json
```
