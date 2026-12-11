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
## AI Agent Guardrails (Dec 2026 Safeguards)
- **Supply-Chain & Unpatched Dependency Gate (`StaticPolicyScanner`, `DependencySupplyChainScanner`):** Blocks `import orjson` (`CVE-2026-120505`/`CVE-2026-120506` RCE & JWT cache poisoning through `orjson<=3.13.0`; migrate to stdlib `json`, `pydantic_core`, or `meteorjson`) and flags compromised MCP releases (`zotero-mcp-server==0.18.1`/`0.18.2`) across Python files, `uv.lock`, `requirements*.txt`, and `pyproject.toml`.
- **Runtime Shell & Egress Relay PEP (`RuntimeToolPEP`):** Blocks bash `${var@P}`/`${var@Q}` parameter transformations (`CVE-2026-149833`), `$()`/backtick command substitutions, chained shell executions, and public sandbox-escape relay hosts (`httpbin.org`, `webhook.site`, `interact.sh`, `bit.ly`, `ngrok.io`) unless explicitly allowlisted in `PolicyBundle.allowed_hosts`.
- **Hidden HTML Context Quarantine (`UntrustedContentSanitizer`):** Detects and neutralizes `display:none`/`visibility:hidden`/`opacity:0`/`data-testid="ai-context"` DOM smuggling and directive-bearing HTML comments in external text.
- **NIST SI RMF 2.0 Human-Override Telemetry (`AuditLogger`):** `record_human_override()` and `override_stats()` emit hash-chained `human_override` audit events aligned with `NIST SP 2400-101.ipd` (Dec 9, 2026).
## Documentation Guide
- **[How-To: Setup, CI, and Performance](docs/how-to/setup-and-ci.md)**: Pre-commit hook, local/CI installation, Antigravity agent plugin wiring, and commit-time diff-hunk optimizations.
- **[Reference: Modules, Guardrails, and Rules](docs/reference/rules-and-modules.md)**: Implemented modules (`pipeline.py`, `guardrails.py`, `access_control.py`, `audit.py`, `governance.py`), AST/PEP/RBAC/PII rules, and policy schemas.
- **[Explanation: AI Agent Guardrails and Governance](docs/explanation/ai-governance.md)**: Docker/broker/proxy sandbox design, planned improvements, runtime context switching, and the reusable `python-standards` plugin.
- **[Reusable FastAPI API Template with Default Auth](.agents/plugins/python-standards/skills/api-template/SKILL.md)**: Bearer-token Google OAuth/Firebase ID-token authentication, strict Pydantic v2 `extra="forbid"` `UserIdentity`, `get_current_user` dependency, fail-closed `REQUIRE_GOOGLE_AUTH` mode, per-route RBAC example, and offline tests — derived from `enterprise-rag-pgvector-rbac/app/auth/`.
- **[Testing Guide](TESTING_GUIDE.md)**: How to copy, configure, run, and lint the `api-template` test case (Part 3), plus what each test proves and how to add tests for new protected routes.
