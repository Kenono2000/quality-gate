# quality-gate
Centralized multi-language pre-commit, CI, and AI-agent runtime guardrail toolkit (`quality_gate/`).
## Quick Start
1. **Install** (`Python >=3.10`):
```bash
pip install "quality-gate[python] @ git+https://github.com/your-org/quality-gate.git"
```
2. **Run on staged files** with a pinned policy bundle and proof attestation:
```bash
quality-gate --staged --policy policy.json --prove .pytest_cache/quality_proof.json
```
3. **Run in CI** against a base branch and emit SARIF 2.1.0:
```bash
quality-gate --diff-base origin/main --sarif results.sarif
```
## Documentation Guide (Diátaxis)
- **[How-To: Setup, CI, and Performance](docs/how-to/setup-and-ci.md)**: Pre-commit hook, local/CI installation, Antigravity agent plugin wiring, and commit-time diff-hunk optimizations.
- **[Reference: Modules, Guardrails, and Rules](docs/reference/rules-and-modules.md)**: Implemented modules (`pipeline.py`, `guardrails.py`, `access_control.py`, `audit.py`, `governance.py`), AST/PEP/RBAC/PII rules, and policy schemas.
- **[Explanation: AI Agent Guardrails and Governance](docs/explanation/ai-governance.md)**: Docker/broker/proxy sandbox design, planned improvements, runtime context switching, and the reusable `python-standards` plugin.
