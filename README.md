# quality-gate
Centralized multi-language pre-commit, CI, and AI-agent runtime guardrail toolkit (`quality_gate/`).

## Table of Contents
[1. Setup in a New Repository](#1-setup-in-a-new-repository) ([1.a Pre-Commit Hook](#1a-pre-commit-hook) · [1.b Local or CI Installation](#1b-local-or-ci-installation) · [1.c CLI and CI Usage](#1c-cli-and-ci-usage)) | [2. Commit-Time Performance](#2-commit-time-performance) | [3. Implemented Modules](#3-implemented-modules) | [4. Enforced Rules and Guardrails](#4-enforced-rules-and-guardrails) ([4.a AST Static Analysis](#4a-ast-static-analysis) · [4.b Runtime Tool PEP and Policy-as-Code](#4b-runtime-tool-pep-and-policy-as-code) · [4.c Secret and Conflict Checks](#4c-secret-and-conflict-checks) · [4.d Multi-Language Lint and Scope](#4d-multi-language-lint-and-scope) · [4.e Fail-Closed RBAC, TTL-Bound HITL, and OTel Audit](#4e-fail-closed-rbac-ttl-bound-hitl-and-otel-audit)) | [5. AI Agent Guardrail Design](#5-ai-agent-guardrail-design) | [6. Planned AI Agent Guardrail Improvements](#6-planned-ai-agent-guardrail-improvements)
## 1. Setup in a New Repository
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
## 3. Implemented Modules
- `quality_gate/pipeline.py`: `QualityControlPipeline`, `ScopeGuard`, secret/conflict checks, Ruff/Dart hooks, SARIF 2.1.0, `inline_suppressions_count`, and `QualityProofAttestation` (with `policy_hash`).
- `quality_gate/guardrails.py`: Thread-safe `SlidingWindowRateLimiter`, `TokenCircuitBreaker` (with emergency kill switch), `StaticPolicyScanner` (AST + unsafe deserialization + secret checks), `PolicyBundle` (fail-closed JSON policy-as-code with SHA-256 `policy_hash`), and `RuntimeToolPEP` (IPv6/redirect SSRF defense, workspace path jail, output secret redaction & Unicode tag/exfil neutralization).
- `quality_gate/access_control.py`: `RolePolicy` fail-closed (`deny_by_default=True`) role sanitization, impact-tier/taint escalation (`AccessDecision.require_approval`), and TTL-bounded `ApprovalToken` verification (`args_sha256` pinning).
- `quality_gate/audit.py`: Thread-safe `AuditLogger` emitting SHA-256 hash-chained `AuditEvent` JSONL records (including `policy_hash`, `principal_id`, `args_sha256`, `trace_id`, `span_id`) with `extract_otel_context()` and persistent chain resumption across restarts.
- `quality_gate/cli.py`: `quality-gate` CLI supporting `--staged`, `--commit`, `--diff-base`, `--allow-prefix`, `--policy`, `--prove`, `--json`, and `--sarif`.
## 2. Commit-Time Performance
The gate is optimized to run quickly on every `git commit` (pre-commit hook):

- **Diff-hunk scoping** (`--staged`, `--commit`, `--diff-base`): Only the changed line ranges of each file are inspected (`git diff -U0`). Unchanged lines — including pre-existing secrets — are skipped, so cost scales with the size of the change, not the size of the file. Whole-file mode (`quality-gate --paths .`) still inspects everything.
- **Large/vendored file skipping:** Secret scanning is skipped for files over 512 KB and for minified/lockfile/image/font extensions (`.min.js`, `.lock`, `.map`, `.png`, `.woff2`, etc.).
- **Parallel execution:** Per-file checks (scope guard, secret/conflict regex, Python AST, JS `eval`) run in a process pool (bypassing the GIL) for large/many-file batches, or a thread pool for small batches. Ruff (Python) and Dart subprocesses launch concurrently with the per-file checks instead of waiting for them to finish.
- **Reduced logging:** Per-file "pass" log lines were removed; only findings and a summary counter are emitted.

## 4. Enforced Rules and Guardrails
### 4.a AST Static Analysis
Blocks unsafe dynamic execution (`exec`, `eval`, `__import__`) and unsafe deserialization (`pickle`, `dill`, `torch.load` without `weights_only=True`).

### 4.b Runtime Tool PEP & Policy-as-Code
`RuntimeToolPEP` blocks bracketed/IPv4-mapped IPv6 and redirect-chain SSRF (`CVE-2026-148943`, `CVE-2026-77625`), enforces workspace path canonicalization, redacts leaked secrets/invisible Unicode tags in tool outputs (`CVE-2026-148142`), and validates `PolicyBundle` fail-closed (`CVE-2026-65955`) with `policy_hash` pinned into `QualityProofAttestation`.

### 4.c Secret and Conflict Checks
Scans staged or diffed files (and diff hunks) for hardcoded credentials/secrets and unresolved merge conflict markers, tracking `inline_suppressions_count`.

### 4.d Multi-Language Lint and Scope
Runs Ruff (Python) and Dart checks, enforcing `ScopeGuard` (`--allow-prefix`) path boundaries and verifiable `QualityProofAttestation` / SARIF 2.1.0 output.

### 4.e Fail-Closed RBAC, TTL-Bound HITL, and OTel Audit
Enforces `RolePolicy` (`deny_by_default=True`), taint/impact-tier escalation, `args_sha256` + `expires_at` HITL verification (`CVE-2026-82400`), and SHA-256 hash-chained `AuditEvent` records correlated with W3C `TRACEPARENT` / OpenTelemetry spans.
## 5. AI Agent Guardrail Design
### Architecture
The AI coding agent runs headless inside a locked-down Docker container on Windows. The user keeps a normal chatbot web UI on the Windows host; the container never sees the user directly. All tool execution (file edits, shell commands, tests, database access) is mediated by `broker.py` on the host, and all outbound network is mediated by `proxy.py`.

```text
[User] → [Chatbot Web UI on Windows] → [Web Backend on Windows] → [AI Model]
                                                      │
                                                      ▼ (tool request)
                                              [broker.py on Windows]
                                              (allowlist, path jail, rate limit)
                                                      │
                                              localhost:8765 / named pipe
                                                      ▼
                                        [Agent Container in Docker]
                                        --network=none --read-only --cap-drop=ALL
                                        agent_worker.py executes approved commands
                                                      │
                                                      ▼ (result)
                                              [broker.py] → [Web Backend] → [Chatbot UI]
```

### Components
| Component | Location | Role |
|---|---|---|
| Chatbot Web UI | Windows host | Browser/Electron chat interface the user types in |
| Web Backend | Windows host | Receives chats, forwards to AI model, relays tool requests/results |
| AI Model (LLM) | Windows host (local) or cloud | Decides what to do; never runs inside Docker |
| `proxy.py` | Windows host | Egress proxy: domain allowlist, SSRF blocking, dummy-token ↔ real-API-key swap |
| `broker.py` | Windows host | OS/tool broker: command allowlist, path jail, scrubbed env, timeouts, audit |
| Agent Container | Docker Desktop (WSL 2) | Headless `agent_worker.py`; `--network=none --read-only`, repo mounted `:ro` |
| Repo | Windows host | Bind-mounted into container as `/workspace:ro` (read-only) |

### Docker Run Example
```bash
docker run --rm \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --tmpfs /tmp:noexec,nosuid,size=200m \
  -v "C:\Users\you\repo:/workspace:ro" \
  -e TOOL_BROKER_URL=http://host.docker.internal:8765 \
  -e OPENAI_BASE_URL=http://host.docker.internal:8080 \
  -e HTTPS_PROXY=http://host.docker.internal:8080 \
  -e AGENT_TOKEN=agent-sandbox-token \
  -e HOME=/home/agent \
  quality-gate-agent:latest \
  agent_worker.py
```

Key flags:
- `--network=none` — Container has no network interface; cannot reach the internet or host services directly.
- `--read-only` — Container root filesystem cannot be written to.
- `-v "...:/workspace:ro"` — Only the target repo is visible, and it is read-only. The agent cannot delete or modify host files directly.
- `--tmpfs /tmp` — Disposable writable scratch space for build artifacts.
- `host.docker.internal` — Lets the container reach `broker.py` and `proxy.py` on the Windows host.

### Startup Flow
1. Start `broker.py` on Windows (listens on `localhost:8765` or a named pipe).
2. Start `proxy.py` on Windows (egress proxy for LLM API calls).
3. Start the chatbot web UI and web backend on Windows.
4. Launch the agent container with the repo mounted read-only.
5. User sends a message in the chat UI.
6. The AI model requests a tool (e.g., `npm test`).
7. The web backend sends the request to `broker.py`.
8. `broker.py` validates the command, path, and rate limits, then forwards to the container.
9. `agent_worker.py` executes the command inside the sandbox and returns the result.
10. Result flows back: container → `broker.py` → web backend → chat UI → user.

### How Risky Actions Are Prevented
| Risk | Control |
|------|---------|
| Delete files / `rm -rf` | `--read-only` mount blocks all writes at the kernel level; `broker.py` blocks `rm` in the command allowlist |
| Drop database | `broker.py` blocks `dropdb`, `psql -c`, and other destructive subcommands |
| Read host secrets (`~/.ssh`, `~/.aws`) | Not mounted into container; environment is scrubbed of all host credentials |
| Exfiltrate data | `--network=none` + `proxy.py` domain allowlist + private-IP SSRF blocking |
| Container escape | `--cap-drop=ALL`, `--security-opt=no-new-privileges`, read-only root FS |
| Credential leakage | Real API keys never enter the container; dummy token (`agent-sandbox-token`) is used instead |
| Unrestricted shell | `shell=False` in broker; only `ALLOWED_COMMANDS` / subcommands are permitted |

## 6. Planned AI Agent Guardrail Improvements
1. **Runtime Tool PEP (`guardrails.py` — Implemented):** `RuntimeToolPEP` pre/post tool-call enforcement normalizing URLs/redirects/bracketed IPv6 (`CVE-2026-148943`, `CVE-2026-77625`), enforcing workspace path jails, and sanitizing untrusted outputs (`CVE-2026-148142`).
2. **Policy-as-Code (`guardrails.py`, `pipeline.py`, `cli.py` — Implemented):** `PolicyBundle` fail-closed JSON policy validation (`CVE-2026-65955`), `--policy` CLI loading, `policy_hash` pinning in `QualityProofAttestation`, and `inline_suppressions_count` reporting.
3. **Impact-Tiered RBAC & Argument-Bound HITL (`access_control.py` — Implemented):** `AccessDecision` impact-tier/taint escalation (`REQUIRE_APPROVAL`), `args_sha256` pinning, and fail-closed `ApprovalToken` TTL verification (`CVE-2026-82400`).
4. **OTel Correlation (`audit.py` — Implemented):** `AuditEvent` records `policy_hash`, `principal_id`, `args_sha256`, and auto-extracted W3C `trace_id`/`span_id` inside the tamper-evident SHA-256 hash chain.
5. **Egress Proxy & Secret Obfuscation (`proxy.py` — Planned):** `aiohttp` egress/reverse proxy enforcing a domain allowlist (`ALLOWED_HOSTS`), SSRF/private/loopback/cloud-metadata IP blocking, and real-API-key ↔ dummy-token swap so the sandboxed agent never sees host secrets.
6. **Third-Party CLI Proxy (`guardrail_addon.py` — Planned):** mitmproxy addon handling HTTPS `CONNECT` tunnels for Codex / Gemini CLI / Copilot without modifying the CLI, injecting `HTTP_PROXY`/`HTTPS_PROXY`/`NODE_EXTRA_CA_CERTS`/`SSL_CERT_FILE`.
7. **Sandbox Runtime (Docker / bubblewrap / AppContainer — Planned):** Launch scripts running the agent with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges` (Docker/Podman) or `bubblewrap` (Linux), and AppContainer + Job Objects (Windows); bind-mount only `/workspace` plus `/run/guardrail` for the broker socket.
8. **OS/Tool Broker (`broker.py` — Planned):** `shell=False` command/subcommand allowlist (`ALLOWED_COMMANDS`), path canonicalization jail (`Path.resolve().is_relative_to(WORKSPACE_ROOT)`), scrubbed `env`, and strict per-command timeouts for custom agents.
9. **MCP Broker Mode (Planned):** Expose `broker.py` guarded tools as an MCP server for third-party CLIs, disabling their unrestricted built-in shell tools.
10. **Env-Scrubbing Wrapper & Startup Flow (Planned):** `env -i` launch exposing only `PATH`, `HOME`, proxy vars, and dummy tokens (never `~/.ssh`, `~/.aws`, or host `.env`); ordered startup of egress proxy → OS/tool broker → sandboxed agent pointing `OPENAI_BASE_URL`/`HTTPS_PROXY`/`TOOL_BROKER_URL` at the proxy/broker.
