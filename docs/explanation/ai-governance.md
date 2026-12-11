# AI Agent Guardrail Design and Governance
[Back to README](../../README.md)
## 1. AI Agent Guardrail Design
The AI coding agent runs headless inside a locked-down Docker container (`--network=none --read-only --cap-drop=ALL`, repo mounted `/workspace:ro`). Host `broker.py` mediates tool/OS calls (allowlist, path jail, rate limit) and `proxy.py` mediates outbound LLM/network calls (domain allowlist, SSRF blocking, dummy-token ↔ real-API-key swap).
```bash
docker run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /tmp:noexec,nosuid,size=200m -v "C:\Users\you\repo:/workspace:ro" \
  -e TOOL_BROKER_URL=http://host.docker.internal:8765 -e HTTPS_PROXY=http://host.docker.internal:8080 \
  -e AGENT_TOKEN=agent-sandbox-token quality-gate-agent:latest agent_worker.py
```
**Flow:** `Chat UI → Web Backend → AI Model → broker.py (allowlist/jail) → Docker agent_worker.py → broker.py → Chat UI`.
| Risk | Control |
|------|---------|
| Delete files / `rm -rf` | `--read-only` mount + `broker.py` command allowlist (`shell=False`) |
| Drop database | `broker.py` blocks `dropdb`, `psql -c`, and destructive subcommands |
| Credential / data exfil | `--network=none`, scrubbed env, `proxy.py` domain allowlist & SSRF block |
| Container escape | `--cap-drop=ALL`, `--security-opt=no-new-privileges`, read-only root FS |
## 2. Planned AI Agent Guardrail Improvements
1. **Egress Proxy & Third-Party CLI Proxy (`proxy.py`, `guardrail_addon.py`):** `aiohttp` egress proxy + mitmproxy `CONNECT` addon with domain allowlist, SSRF blocking, and dummy-token ↔ real-API-key swap.
2. **Sandbox Runtime & OS/Tool Broker (`broker.py`):** `bubblewrap`/Docker/AppContainer isolation with `shell=False` command allowlists, path canonicalization jails, and `env -i` credential scrubbing.
3. **MCP Broker Mode:** Expose `broker.py` guarded tools as an MCP server for third-party CLIs, disabling unrestricted built-in shell tools.
## 3. Non-Programming AI Governance and Runtime Context Switching
`quality_gate/governance.py` extends guardrails beyond coding workflows to 5 production scenarios:
- **Customer Support (`ResponsePolicyGuard`):** Blocks baseline (`unauthorized_refund`, `unauthorized_sla`, `unauthorized_discount`) and context-specific promises (`customer_support`, `sales_marketing`, `internal_hr`).
- **Regulated Domains (`DomainComplianceGuard`):** Enforces `healthcare`, `legal`, and `financial` rules with mandatory disclaimers and HITL escalation.
- **Enterprise Data & PII (`PIIScanner`):** Redacts SSNs, credit cards, emails, phone numbers, and MRNs.
- **Autonomous Agents (`UntrustedContentSanitizer`):** Quarantines indirect prompt-injection patterns, hidden HTML `display:none`/`data-testid="ai-context"` blocks, and directive-bearing HTML comments from untrusted external content.
- **Trust & Safety (`ContentModerationGate`):** Screens inputs/outputs for self-harm, hate speech, and fraud.
### Dynamic Context Registration (Code, JSON, API, UI, MCP)
```python
from quality_gate.governance import GovernancePipeline
pipeline = GovernancePipeline()
pipeline.register_context("custom_ops", (("prod_drop", r"\bdrop\s+production\s+database\b"),))
pipeline.load_context_rules("policies/medical_legal_rules.json")
res = pipeline.evaluate_output("I prescribe you 50mg daily.", context="medical", domain="healthcare")
```
- **API:** Expose `POST /governance/contexts/{context}`, `POST /governance/contexts/load`, and `GET /governance/contexts` (admin-RBAC protected); pass `context`/`domain` per request to `evaluate_output()`.
- **UI App:** Provide a session context dropdown (`customer_support`, `sales_marketing`, `internal_hr`, `medical`, `legal`) and an admin policy panel to submit rules or upload JSON bundles (e.g., `policies/medical_legal_rules.json`).
- **MCP:** Expose `register_governance_context`, `load_governance_rules`, and `evaluate_governance` as MCP tools gated by `RolePolicy` / `ApprovalToken` so untrusted agents cannot weaken their own guardrails.
- **RAG Integration:** Pairs with [`enterprise-rag-pgvector-rbac`](../../../enterprise-rag-pgvector-rbac/README.md#1-architecture--ai-governance-cheat-sheet) (`app/services/governance_guard.py`) for in-database RBAC, groundedness verification, and AI provenance headers.
## 4. Reusable Agent Plugin
The `.agents/plugins/python-standards/` directory packages reusable Antigravity rules, skills, and hooks derived from `enterprise-rag-pgvector-rbac`:
- **Components**:
  - `plugin.json`: `python-standards` plugin manifest.
  - `rules/AGENTS.md`: Prompt-level rules for Ruff (`E,W,F,I,B,S`), `uv run` fallback, idempotent `schema.sql`, MDHero-safe Mermaid/TOC, minimal-whitespace Markdown, and `README.md` sync.
  - `skills/python-project-template/SKILL.md`: On-demand templates for `pyproject.toml`, `schema.sql`, `README.md`, and `.agents/plugins.json`.
  - `hooks.json`: `PostToolUse` lifecycle hook running `ruff check --select E,W,F,I,B,S` after `write_file`/`edit_file`.
  - `quality_gate/standards_validator.py` & `tests/test_standards_validator.py`: Deterministic SQL idempotency and repository Markdown validators.
- **4-Layer Deterministic Enforcement**:
  1. **Rules & Skills** (`AGENTS.md`, `SKILL.md`): Guide agent behavior.
  2. **Antigravity Hooks** (`hooks.json`): Run `ruff` automatically after file edits.
  3. **Git Pre-Commit & CI** (`.pre-commit-config.yaml`, `.github/workflows/reusable-quality-gate.yml`): Block non-compliant commits and PRs.
  4. **Runtime Policy-as-Code** (`quality_gate/` + `policies/`): Enforce fail-closed tool guardrails.
- **Consumer Wiring & Updates**:
  - Sibling repositories (such as `D:\src\enterprise-rag-pgvector-rbac`) register the plugin via `.agents/plugins.json` pointing to `../quality-gate/.agents/plugins/python-standards`, or copy/symlink it into `~/.gemini/config/plugins/`.
  - Pull updates via `git -C D:\src\quality-gate pull`, or use a git submodule / `uv` git dependency for portable CI environments.
