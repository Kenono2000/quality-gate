# quality-gate
Centralized multi-language pre-commit, CI, and AI-agent runtime guardrail toolkit (`quality_gate/`).
## Setup in a New Repository
### 1. Pre-Commit Hook (Recommended)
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
### 2. Local or CI Installation
Requires Python `>=3.10`. Install with optional Python linting (`ruff>=0.4.0`):
```bash
pip install "quality-gate[python] @ git+https://github.com/your-org/quality-gate.git"
```
For local editable development:
```bash
pip install -e ".[dev]"
```
### 3. CLI and CI Usage
Run against staged files with proof attestation:
```bash
quality-gate --staged --prove .pytest_cache/quality_proof.json
```
Run in CI against a base branch and emit SARIF 2.1.0:
```bash
quality-gate --diff-base origin/main --sarif results.sarif
```
## Implemented Modules
- `quality_gate/pipeline.py`: `QualityControlPipeline`, `ScopeGuard`, secret/conflict checks, Ruff/Dart hooks, SARIF 2.1.0, and `QualityProofAttestation`.
- `quality_gate/guardrails.py`: Thread-safe `SlidingWindowRateLimiter`, `TokenCircuitBreaker` (with emergency kill switch), and `StaticPolicyScanner` (AST + unsafe deserialization + secret checks).
- `quality_gate/access_control.py`: `RolePolicy` fail-closed (`deny_by_default=True`) role sanitization and evaluation.
- `quality_gate/audit.py`: Thread-safe `AuditLogger` emitting SHA-256 hash-chained `AuditEvent` JSONL records with persistent chain resumption across restarts.
- `quality_gate/cli.py`: `quality-gate` CLI supporting `--staged`, `--commit`, `--diff-base`, `--allow-prefix`, `--prove`, `--json`, and `--sarif`.
## Enforced Rules and Guardrails
- **AST Static Analysis:** Blocks unsafe dynamic execution (`exec`, `eval`, `__import__`) and unsafe deserialization.
- **Secret and Conflict Checks:** Scans staged or diffed files for hardcoded credentials/secrets and unresolved merge conflict markers.
- **Multi-Language Lint and Scope:** Runs Ruff (Python) and Dart checks, enforcing `ScopeGuard` (`--allow-prefix`) path boundaries and verifiable `QualityProofAttestation` / SARIF 2.1.0 output.
- **Fail-Closed RBAC and Audit:** Enforces `RolePolicy` (`deny_by_default=True`) role sanitization and emits SHA-256 hash-chained `AuditEvent` JSONL records.
## AI Agent Guardrail Design: Proxy / Broker / Docker Worker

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

### Docker Run Example (Windows)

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

## Planned AI Agent Guardrail Improvements

1. **Runtime Tool PEP (`guardrails.py`):** Add pre/post tool-call enforcement normalizing paths/URLs (SSRF & traversal defense) and sanitizing untrusted outputs.
2. **Policy-as-Code (`guardrails.py`, `pipeline.py`):** Externalize rules into a versioned YAML/JSON policy bundle, pin `policy_hash` into `QualityProofAttestation`, and surface `inline_suppressions_count`.
3. **Impact-Tiered RBAC & Argument-Bound HITL (`access_control.py`):** Extend `AccessDecision` with `REQUIRE_APPROVAL`, provenance/taint escalation, and `args_sha256` pinning with fail-closed timeout.
4. **OTel Correlation (`audit.py`):** Record `policy_hash` and `trace_id`/`span_id` per `AuditEvent`.
5. **Egress Proxy & Secret Obfuscation (`proxy.py`):** `aiohttp` egress/reverse proxy enforcing a domain allowlist (`ALLOWED_HOSTS`), SSRF/private/loopback/cloud-metadata IP blocking, and real-API-key ↔ dummy-token swap so the sandboxed agent never sees host secrets.
6. **Third-Party CLI Proxy (`guardrail_addon.py`):** mitmproxy addon handling HTTPS `CONNECT` tunnels for Codex / Gemini CLI / Copilot without modifying the CLI, injecting `HTTP_PROXY`/`HTTPS_PROXY`/`NODE_EXTRA_CA_CERTS`/`SSL_CERT_FILE`.
7. **Sandbox Runtime (Docker / bubblewrap / AppContainer):** Launch scripts running the agent with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges` (Docker/Podman) or `bubblewrap` (Linux), and AppContainer + Job Objects (Windows); bind-mount only `/workspace` plus `/run/guardrail` for the broker socket.
8. **OS/Tool Broker (`broker.py`):** `shell=False` command/subcommand allowlist (`ALLOWED_COMMANDS`), path canonicalization jail (`Path.resolve().is_relative_to(WORKSPACE_ROOT)`), scrubbed `env`, and strict per-command timeouts for custom agents.
9. **MCP Broker Mode:** Expose `broker.py` guarded tools as an MCP server for third-party CLIs, disabling their unrestricted built-in shell tools.
10. **Env-Scrubbing Wrapper & Startup Flow:** `env -i` launch exposing only `PATH`, `HOME`, proxy vars, and dummy tokens (never `~/.ssh`, `~/.aws`, or host `.env`); ordered startup of egress proxy → OS/tool broker → sandboxed agent pointing `OPENAI_BASE_URL`/`HTTPS_PROXY`/`TOOL_BROKER_URL` at the proxy/broker.
