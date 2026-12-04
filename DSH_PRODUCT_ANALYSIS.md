# DeepSeek Harness (DSH) — Product Features & Source Code Analysis

**Installation:** `C:\Users\Ken Wong\AppData\Local\Programs\DSH NEXT\resources\app.asar`  
**Running profile:** `desktop`  
**DSH version:** `0.2.2-rc.5`  
**Repository:** `git+https://github.com/deepseek-ai/deepseek-harness.git`  
**Web GUI URL:** `http://127.0.0.1:64142`  
**Electron Node:** `C:\Users\Ken Wong\AppData\Local\Programs\DSH NEXT\DSH NEXT.exe` (v24.21.0)  
**DSH Home:** `C:\Users\Ken Wong\.dsh`  
**DSH Profile Dir:** `C:\Users\Ken Wong\.dsh\profiles\desktop`

---

## 1. Executive Summary

DeepSeek Harness (DSH) is an extensible, plugin-based AI agent harness built on **Cordis**, a vendored plugin framework. Every feature — model access, tools, sessions, agent loop, UI, settings — is implemented as a Cordis plugin registered through `ctx.<service>` keys. The product ships as a packaged Electron desktop application with an ASAR archive containing ~300 npm packages under the `@deepseek-ai/dsh-*` namespace, plus top-level `dshmarket` and `dsh-community-market` packages.

The CLI (`dsh`) is the sole supported Node application launcher. It boots named **profiles** (`web`, `headless`, `sdk`, `sdk-minimal`, `acp`, `desktop`) composed from ordered **bundle** patch layers. The desktop Electron app owns the reserved `desktop` profile.

---

## 2. Architecture Overview

### 2.1 Cordis Plugin Framework

Cordis is the foundation. Key concepts:

| Concept | Description |
|---|---|
| **Plugin** | An object implementing `Service` — a function with optional `inject` and `apply(ctx)` fields, or a `Service` subclass. |
| **Context** | Repository of services keyed by `ctx.<name>` (e.g. `ctx.tools`, `ctx.llm`, `ctx.sessions`). |
| **Dependency injection** | Plugins declare `inject` requirements; Cordis waits until services exist before activating. |
| **Typed Events** | `emit`, `waterfall`, `parallel`, `serial`, `bail` dispatch modes. |
| **Reversible effects** | Registrations via `ctx.effect()` / `ctx.on()` unwind on unload. |

Source: `docs/cordis-primer.md`, `packages/core/*`

### 2.2 Profiles & Bundles

A **profile** is a named composition in `$DSH_HOME/profiles/<name>` listing ordered bundles plus a `cordis.patch.yml`. A **bundle** is a distribution format for Cordis config rows + code.

Shipped profiles:
- `web` — browser GUI (dsh-base + dsh-web-app)
- `headless` — one-shot runner, no server
- `sdk` — JSON-RPC stdio server for SDK clients
- `sdk-minimal` — standalone bundle, no dsh-base
- `acp` — automation-only ACP stdio server
- `desktop` — reserved, Electron-owned

### 2.3 dsh-base — The Shared Core

Every base-backed profile (`web`, `headless`, `sdk`, `acp`) mounts `dsh-base` as its first layer. It provides:

- **Model access**: `ctx.llm` with DeepSeek adapter, pi-ai twin, retry
- **Tools**: full tool set — file editing, shell, web search, fetch, subagents, goals, tasks
- **Sessions**: event-sourced durable session history (JSONL persistence)
- **Safety**: sandbox policy, approval presets, permission model
- **Storage**: KV storage hub with JSON backend + schema domains
- **Telemetry**: OTel (FEEDBACK_ONLY by default)
- **Agent Teams**: shared task DAG

Source: `packages/bundle/base/cordis.patch.yml` — 60+ Cordis rows

---

## 3. Product Features

### 3.1 Chat / Conversation Interface

**Web GUI** (`dsh --profile web`):
- Three-column AppFrame (sidebar + main chat + right panel)
- Session tree, search, grouping, state dots
- Conversation rendering with historical images, actions, localization
- Work-details modes (Verbose keeps process rows visible)
- Local transcript and steering submissions
- Token usage per turn, completed-turn footer, turn process folding
- Grouped rendering, scroll ownership

**Packages:** `dsh-client-ui-chat`, `dsh-client-ui-conversation`, `dsh-client-ui-layout`, `dsh-client-ui-sidebar`, `dsh-client-ui-session`, `dsh-client-ui-renderer`

### 3.2 Model Access & Providers

Default: DeepSeek (`deepseek-official` / `deepseek-flash` = DeepSeek-V4.1-Flash) via `DEEPSEEK_API_KEY`.

| Feature | Detail |
|---|---|
| Third-party providers | anthropic, openai, moonshotai (Kimi), zai (GLM), openai-codex |
| Custom OpenAI-compatible endpoints | Supported via "Add model provider" |
| Credential storage | `$DSH_HOME/.credentials.yaml` (write-only, never in process env) |
| Model list | Follows DeepSeek published list, refreshes ~10 min, built-in fallback |
| Reasoning effort | Configurable per provider/model |
| Session title | LLM-generated (first-prompt or all-messages provider) |

**Packages:** `dsh-llm`, `dsh-llm-deepseek-api-key`, `dsh-llm-deepseek-account`, `dsh-llm-pi-ai`, `dsh-llm-retry`, `dsh-deepseek-llm-api-extensions`, `dsh-agent-default-model`, `dsh-session-title`, `dsh-session-title-first-prompt-llm`, `dsh-session-title-all-prompts-llm`

### 3.3 Model-Facing Tools (Complete Catalog)

| Tool | Package | Purpose |
|---|---|---|
| `bash` / `pwsh` | `dsh-tool-bash`, `dsh-tool-pwsh` | Shell commands (bash on Unix, pwsh on Windows) |
| `bash` (persistent) / `pwsh` (persistent) | `dsh-tool-bash-persistent`, `dsh-tool-pwsh-persistent` | Owner-isolated persistent PTY shell |
| `read`, `write`, `edit`, `apply_patch` | `dsh-tool-fs` | Filesystem read/write/edit |
| `glob`, `grep` | `dsh-tool-fs-search` | Ripgrep-backed discovery |
| `str_replace_editor` | `dsh-tool-str-replace-editor` | View/create/replace/insert over filesystem |
| `web_search`, `web_fetch` | `dsh-tool-web` | Web search and HTTP(S) fetch |
| `office_render`, `office_convert`, `office_recalculate` | `dsh-tool-office` | Office rendering/conversion/recalculation |
| `subagent`, `subagent_fork` | `dsh-tool-subagent` | Delegate to child agents |
| `list_subagent_models` | `dsh-tool-subagent` | Model route discovery for subagents |
| `interrupt_agent`, `list_agents`, `send_message`, `wait_agent` | `dsh-tool-subagent-control` | Subagent tree control |
| `team_task_create/get/list/update` | `dsh-tool-agent-team` | Agent team task board |
| `todo_write` | `dsh-tool-todo` | Session-owned todo checklist |
| `create_goal`, `get_goal`, `update_goal` | `dsh-tool-goal` | Same-session goal management |
| `schedule_create/edit/list/view` | `dsh-tool-schedule` | Durable reminders across sessions |
| `session_event_read/search/trace`, `session_search/trace` | `dsh-tool-session-query` | Session history search |
| `job_list`, `job_output`, `job_kill` | `dsh-tool-jobs` | Background job control |
| `terminal_open/read/send/close/list/signal` | `dsh-tool-terminal` | Persistent PTY terminals |
| `user_terminal_list/read` | `dsh-terminal-panel` | User terminal access |
| `lsp` | `dsh-tool-lsp` | Language server queries |
| `plugin_manager` | `dsh-plugin-manager` | Plugin/bundle management |
| `plugin_market` | `dsh-plugin-market` | Plugin market browse/install |
| `skill` | `dsh-tool-skill` | Skill loading |
| `cordis_inspect_list/query` | `dsh-tool-cordis` | Runtime inspection (Creator mode) |
| `propose_action` | `dsh-action-cards` | Action cards (experimental) |
| `stagehand_*` (6 tools) | `dsh-experimental-browser-use-stagehand-native` | Browser automation (experimental) |
| `create_worktree` | `dsh-experimental-tool-worktree` | Git worktree (experimental) |
| `subagent_oar` | `dsh-experimental-tool-subagent-oar` | External subagent providers (experimental) |
| `working_directory` | `dsh-tool-working-directory` | Read/change session directory |
| `exit_plan_mode` | `dsh-plan-mode` | Exit plan mode with approval |
| `ask_user_question` | `dsh-tool-ask-user` | Ask human during agent runs |
| `present` | `dsh-tool-present` | Deliver workspace files |

Source: `docs/tool-catalog.md` (generated, verified by `pnpm run verify-tool-catalog`)

### 3.4 Office Document Support

**Skill-based progressive loading:**

| Skill | Name | Purpose |
|---|---|---|
| Office router | `office` | Route tasks, enable `office_render/convert/recalculate` |
| Word | `office-docx` | Create/read/edit/validate .docx via python-docx |
| PowerPoint | `office-pptx` | Create/read/edit/validate .pptx via python-pptx |
| Excel | `office-xlsx` | Read/create/edit/validate .xlsx via openpyxl + pandas |

**Office tools** (`dsh-tool-office`): `office_render` (images), `office_convert` (format), `office_recalculate` (formulas)  
**Office kit** (`dsh-office-kit`): Host rendering via LibreOffice or Node WASM  
**Python env**: `load_workspace_dependencies` tool (`dsh-tool-workspace-dependencies`) returns bundled Python/Node/pnpm paths  
**Legacy formats** (.doc, .xls, .ppt): converted via `office_convert` first

Source: `packages/skill/skill-office/`, `packages/document/tool-office/`, `packages/document/office-kit/`

### 3.5 Subagents & Agent Teams

- **Subagent delegation**: `subagent` (spawn provider) and `subagent_fork` (fork provider, shares KV cache)
- **Subagent backends**: spawn-in-process, fork-in-process, ACP, Claude Code, Codex, DSH SDK, OAR (experimental)
- **Agent Teams**: shared task DAG + change waits, max 256 tasks, per-session opt-in
- **Control tools**: `interrupt_agent`, `list_agents`, `send_message`, `wait_agent`
- **Model selection per subagent**: optional route fields

Source: `packages/subagent/`, `packages/team/agent-team/`

### 3.6 Sessions & Persistence

- **Event-sourced session log**: append-only `SessionEvent` log, single source of truth
- **Durable persistence**: JSONL backend (`dsh-session-persistence-jsonl`)
- **Session query**: SQLite FTS5 (`dsh-session-query-sqlite`), opt-in (`openAt: never` default)
- **Session projections**: merge-extensible state (`ctx.sessionProjections`)
- **Projection cache**: throttled write-behind (`writeEveryEvents: 200`, `writeIntervalMs: 5000`)
- **Session title**: LLM-generated, fallback max 5 words / 40 bytes, max 80 bytes
- **Checkpoints**: durability checkpoints before model requests and tool side effects
- **Fork**: independent session from a stable prefix
- **Export**: Web ZIP export + Markdown copy (`dsh-session-log-export`)

Source: `packages/session/`, `packages/session-query/`, `packages/session-projection/`

### 3.7 Sandbox, Permissions & Approval

| Component | Default | Purpose |
|---|---|---|
| Sandbox mode | `workspace-write` | Confines writes to workspace + temp roots |
| Permission presets | read-only / workspace-write / danger-full-access | Bundled sandbox + approval knobs |
| Approval policy | `ask` (or `never` in danger-full-access) | User approval for risky actions |
| FS observation | disabled | Read-before-edit, version-guarded write (opt-in) |
| Tool timeout | per-tool deadline | `TOOL_TIMEOUT` on deadline exceed |
| Repeat-tool reminder | thresholds [3, 5, 8] | Advisory reminders on identical tool loops |

Source: `dsh-base/cordis.patch.yml`, `packages/sandbox/`, `packages/permission-presets/`, `packages/user-approval/`

### 3.8 Compaction & Spill

- **Token-meter-driven compaction**: automatic summarization (`dsh-compaction-basic`)
- **Human `/compact`**: one reduction below automatic threshold (`dsh-command-compact`)
- **Tool-result pruner**: replay-safe head/middle/tail pruning (threshold 8192 chars)
- **Image offload**: replace over-budget images with placeholders (`dsh-compaction-image-offload`)
- **Spill storage**: token-budgeted tool-result retention with recoverable paths (max 12,500 inline tokens)

Source: `packages/compaction/`, `packages/spill/`

### 3.9 Plugin System

- **Plugin Manager** (`dsh-plugin-manager`): install, enable, disable, retry, compose bundles
- **Plugin Market** (`dsh-plugin-market`): browse configured indexes, search, filter, install
- **Cordis dynamic plugins**: `cordis_define` tool row (Creator mode)
- **HMR**: hot module reload (`dsh-hmr`, enabled for web, disabled for headless/sdk/acp)
- **Config Editor**: live config forms (`dsh-config-editor`)

Source: `packages/boot/plugin-manager/`, `packages/boot/plugin-market/`, `packages/extensions/`

### 3.10 Settings

- **Models**: API keys, provider selection, custom endpoints
- **General**: shell trigger/header chrome, welcome notice
- **Agent loop**: parallel tool-call cap
- **Shell**: command timeout, per-stream output cap
- **Subagent**: recursion depth, parallel capacity, model routes
- **Web search & fetch**: provider menus, result count, API billing
- **Plugin inventory**: read-only Cordis Loader inventory
- **Session log**: upload with DeepSeek API requests
- **Account**: DeepSeek login, platform billing

Source: `packages/settings/`, `packages/client/ui-settings-*`

### 3.11 Experimental Features

| Feature | Package | Description |
|---|---|---|
| Action cards | `dsh-action-cards` | Proposal cards below answers |
| Computer Use (CUA) | `dsh-computer-use` | Computer-use provider registration |
| Browser Use (Playwright/CDP/Stagehand) | `dsh-experimental-browser-use-*` | Browser automation |
| Forge (change requests) | `dsh-experimental-forge` | Code host change requests, GitHub provider |
| Worktree | `dsh-experimental-worktree`, `dsh-experimental-tool-worktree` | Git worktree management |
| Subagent OAR | `dsh-experimental-subagent-oar` | External subagent providers |
| Speech-to-text | `dsh-experimental-speech-to-text`, `dsh-experimental-speech-to-text-sensevoice` | Local transcription |
| Voice input | `dsh-experimental-client-ui-voice-input` | Record speech into conversation |
| PTC runtime Python | `dsh-experimental-ptc-runtime-python` | CPython PTC execution |
| Cot translation | `dsh-experimental-client-ui-cot-translation` | Reasoning translation |
| Stats panel | `dsh-experimental-client-ui-stats` | Per-turn context/timing/cost |
| Inspector | `dsh-experimental-inspector` | CDP hub for Host debugging |
| Session inspector | `dsh-experimental-session-inspector` | Virtualized session log inspector |

Source: `packages/experimental/`

### 3.12 MCP Integration

- **MCP client** (`dsh-mcp-client`): connect to MCP servers, register tools on `ctx.tools`
- **MCP manager** (`dsh-mcp-manager`): settings-driven fleet of mcp-client instances
- **MCP resources** (`dsh-mcp-resources`): scoped resource discovery/reading
- **Browser Use MCP**: Chrome DevTools, Playwright MCP servers (experimental)
- **CUA Driver MCP**: computer use via Cua Driver executable (experimental)
- **MCP memory guide**: `docs/user/guide/mcp-memory.md`

Source: `packages/mcp/`

### 3.13 Web / Network

- **Web seam** (`dsh-web`): search/fetch provider registry
- **DeepSeek Search & Fetch** (`dsh-web-deepseek-api`): API providers
- **Anonymous HTTP fetch** (`dsh-web-fetch-http`): public destinations only
- **DeepSeek search provider** (`dsh-web-search-deepseek`): native web_search
- **Search timeout**: 60s (provider-neutral default 30s)
- **Network proxy**: `docs/user/guide/network-proxy.md`

Source: `packages/web/`

### 3.14 Terminals

- **Persistent PTY** (`dsh-terminal`): owner-scoped, backend registry
- **Bash PTY backend** (`dsh-terminal-bash`): shell over subprocess terminal
- **Terminal tools**: open/read/send/close/list/signal (6 tools)
- **User terminals**: read-only access to user-controlled terminals
- **Sidebar terminals**: interactive shell tabs in right sidebar

Source: `packages/terminal/`, `packages/client/ui-sidebar-terminal/`

### 3.15 Jobs

- **Background job registry** (`dsh-jobs-local`): process-local implementation
- **Job tools**: `job_list`, `job_output`, `job_kill`
- **Background bash**: registers with `ctx.jobs`, collected/stopped via job tools
- **PTY sends**: `terminal_send(run_in_background: true)` registers as job

Source: `packages/jobs/`

### 3.16 LSP (Language Server Protocol)

- **LSP seam** (`dsh-lsp`): provider registry keyed by branded ID
- **LSP stdio** (`dsh-lsp-stdio`): generic stdio language server provider
- **LSP tool** (`dsh-tool-lsp`): goToDefinition/findReferences/goToImplementation/hover

Source: `packages/lsp/`

### 3.17 Telemetry

- **OTel service** (`dsh-otel`): ordinary-event + byte-bounded session-log OTLP channels
- **Session telemetry** (`dsh-session-telemetry-otel`): FEEDBACK_ONLY by default, 4MB max request, gzip compression
- **Host product telemetry** (`dsh-host-product-telemetry-otel`): explicit product usage events

Source: `packages/telemetry/`, `packages/session-telemetry-otel/`

---

## 4. Source Code Structure

### 4.1 Package Groups (from `docs/packages.md`)

| Group | Key Packages |
|---|---|
| **acp** | `dsh-acp`, `dsh-acp-app` |
| **api** | `dsh-api-gateway`, `dsh-api-session-controller`, `dsh-api-settings-controller`, `dsh-api-terminal-controller`, `dsh-api-workspace-controller`, `dsh-api-workspace-files`, `dsh-api-remote-access`, `dsh-api-remotes`, `dsh-api-job-controller` |
| **attachment** | `dsh-attachment-local` |
| **boot** | `dsh-config-editor`, `dsh-hmr`, `dsh-plugin-manager`, `dsh-plugin-market`, `dsh-app-boot` |
| **browser-use** | `dsh-browser-use` |
| **bundle** | `dsh-base`, `dsh-web-app`, `dsh-headless`, `dsh-sdk-app`, `dsh-acp-app`, `dsh-sdk-minimal` |
| **client** | `dsh-client-connection`, `dsh-client-ui-chat`, `dsh-client-ui-layout`, `dsh-client-ui-sidebar`, `dsh-client-ui-settings`, `dsh-client-ui-plugin-manager`, `dsh-client-ui-plugin-market`, ... (30+ UI packages) |
| **compaction** | `dsh-command-compact`, `dsh-compaction-basic`, `dsh-compaction-image-offload`, `dsh-compaction-tool-result-pruner` |
| **computer-use** | `dsh-computer-use` |
| **context** | `dsh-agent-instructions`, `dsh-file-reference-local`, `dsh-session-reference`, `dsh-time-context`, `dsh-tmux-context` |
| **core** | `dsh-agent`, `dsh-agent-loop`, `dsh-agent-tool-presentation`, `dsh-session`, `dsh-system-prompt`, `dsh-tool-executor-native`, `dsh-tool-executor-ptc`, `dsh-tools` |
| **credentials** | `dsh-authorization`, `dsh-credentials-local`, `dsh-deepseek-account` |
| **deliverables** | `dsh-deliverable-file-references`, `dsh-tool-present`, `dsh-workspace-changes` |
| **document** | `dsh-office-kit`, `dsh-tool-office` |
| **experimental** | 35+ experimental packages |
| **extensions** | `dsh-client-ui-cordis`, `dsh-cordis-client-runner`, `dsh-cordis-host-runner`, `dsh-tool-cordis` |
| **feedback** | `dsh-command-feedback`, `dsh-message-feedback` |
| **fs** | `dsh-fs-local`, `dsh-fs-sandbox`, `dsh-fs-observation-policy`, `dsh-tool-fs`, `dsh-tool-fs-search`, `dsh-tool-str-replace-editor` |
| **goal** | `dsh-command-goal`, `dsh-goal`, `dsh-goal-round-driver`, `dsh-tool-goal` |
| **guard** | `dsh-repeat-tool-reminder`, `dsh-tool-call-timeout-policy` |
| **host** | `dsh-host-directory-picker-*`, `dsh-host-frontend-static`, `dsh-host-open-in-app`, `dsh-host-plugin-inventory`, `dsh-host-product-telemetry-otel`, `dsh-host-webserver` |
| **interaction** | `dsh-commands`, `dsh-permission-presets`, `dsh-tool-ask-user`, `dsh-user-approval`, `dsh-user-questions` |
| **jobs** | `dsh-jobs-local`, `dsh-tool-jobs` |
| **llm** | `dsh-llm`, `dsh-llm-deepseek-account`, `dsh-llm-deepseek-api-key`, `dsh-llm-pi-ai`, `dsh-llm-retry`, `dsh-token-meter` |
| **lsp** | `dsh-lsp`, `dsh-lsp-stdio`, `dsh-tool-lsp` |
| **mcp** | `dsh-mcp-client`, `dsh-mcp-manager`, `dsh-mcp-resources` |
| **plan** | `dsh-plan-mode` |
| **preset** | `dsh-agent-preset`, `dsh-agent-preset-registry`, `dsh-persona` |
| **ptc-runtime** | `dsh-ptc-runtime-node` |
| **sandbox** | `dsh-sandbox-local`, `dsh-sandbox-policy` |
| **schedule** | `dsh-schedule`, `dsh-tool-schedule` |
| **sdk** | `dsh-sdk-jsonrpc-server` |
| **session** | `dsh-message-quotes`, `dsh-session-checkpoint-policy`, `dsh-session-log-deepseek`, `dsh-session-persistence-jsonl`, `dsh-session-projection`, `dsh-session-projection-cache`, `dsh-session-stats`, `dsh-session-telemetry-otel`, `dsh-session-title`, `dsh-session-turn-outline`, `dsh-tool-working-directory`, `dsh-working-directory` |
| **session-query** | `dsh-session-log-export`, `dsh-session-query-sqlite` |
| **settings** | `dsh-settings` |
| **shell** | `dsh-bash-local`, `dsh-bash-sandbox`, `dsh-pwsh-local`, `dsh-pwsh-sandbox`, `dsh-shell-env`, `dsh-tool-bash`, `dsh-tool-bash-persistent`, `dsh-tool-pwsh`, `dsh-tool-pwsh-persistent` |
| **skill** | `dsh-skill`, `dsh-skill-filesystem`, `dsh-skill-office`, `dsh-tool-skill`, `dsh-tool-workspace-dependencies` |
| **spill** | `dsh-spill-local`, `dsh-spill-policy` |
| **ssh** | `dsh-fs-ssh`, `dsh-sandbox-ssh`, `dsh-ssh`, `dsh-subprocess-ssh` |
| **storage** | `dsh-storage`, `dsh-storage-domain`, `dsh-storage-json`, `dsh-storage-sqlite` |
| **subagent** | `dsh-subagent`, `dsh-subagent-acp`, `dsh-subagent-claude-code`, `dsh-subagent-codex`, `dsh-subagent-dsh-sdk`, `dsh-subagent-fork-in-process`, `dsh-subagent-spawn-in-process`, `dsh-tool-subagent`, `dsh-tool-subagent-control` |
| **subprocess** | `dsh-subprocess-local` |
| **team** | `dsh-agent-team`, `dsh-tool-agent-team` |
| **telemetry** | `dsh-otel` |
| **terminal** | `dsh-terminal`, `dsh-terminal-bash` |
| **test-support** | `dsh-llm-replay` |
| **todo** | `dsh-tool-todo` |
| **typert** | `dsh-typert-loader` |
| **web** | `dsh-tool-web`, `dsh-web`, `dsh-web-deepseek-api`, `dsh-web-fetch-http`, `dsh-web-search-deepseek` |
| **workflow** | `dsh-tool-workflow`, `dsh-workflow-ptc` |
| **workspace** | `dsh-workspace` |

Total: ~140+ packages in 36 groups.

### 4.2 Key Source Code Patterns

**Tool definition** (`dsh-tools/src/index.ts`):
```ts
import { defineTool } from '@deepseek-ai/dsh-tools'
const tool = defineTool({
  name: 'read',
  description: '...',
  output: {
    schema: z.object({...}),
    render: (val) => {...},
    presentationMeta?: (val) => {...}
  },
  execute: async (args) => {...},
  timeoutMs?: number,
  when?: (ctx) => boolean
})
const disposer = ctx.tools.register(tool)
```

**Agent loop** (`dsh-agent-loop/src/agent.ts`): `ReactLoopAgent` class with phases (idle, maintenance, running), drives turns through model requests → tool execution → session log append.

**Cordis plugin** pattern:
```ts
export class MyPlugin extends Service {
  static inject = ['tools', 'llm']
  apply(ctx) { ... }
}
```

### 4.3 Build & Distribution

- **ASAR archive**: `app.asar` (274 MB) contains all packages
- **Unpacked**: `app.asar.unpacked/` contains packages with native binaries (uv, LibreOffice kit, sherpa-onnx)
- **TypeScript**: all packages are TypeScript, compiled to `lib/`
- **Module system**: ESM (`"type": "module"`)
- **Bundler**: esbuild/SWC-based (via `@swc`)

---

## 5. Key Source Files (by package)

| File | Purpose |
|---|---|
| `packages/bundle/base/cordis.patch.yml` | 60+ Cordis rows — the shared core configuration |
| `packages/core/agent-loop/src/agent.ts` | ReactLoopAgent — main agent driver |
| `packages/core/agent/src/index.ts` | Agent interface, registry, AgentHandle |
| `packages/core/session/src/index.ts` | Event-sourced session store |
| `packages/core/tools/src/index.ts` | Tool registry, `defineTool`, `ctx.tools` |
| `packages/core/system-prompt/src/index.ts` | Prompt assembly, tool schema injection |
| `packages/llm/llm-deepseek-api-key/src/index.ts` | DeepSeek API-key provider |
| `packages/shell/dsh-tool-bash/src/index.ts` | Model-facing bash tool |
| `packages/fs/dsh-tool-fs/src/index.ts` | Model-facing filesystem tools |
| `packages/web/dsh-tool-web/src/index.ts` | Model-facing web search/fetch tools |
| `packages/skill/dsh-tool-skill/src/index.ts` | Model-facing skill loader |
| `packages/subagent/dsh-tool-subagent/src/index.ts` | Model-facing subagent delegation |
| `packages/document/tool-office/src/index.ts` | Office render/convert/recalc tools |
| `packages/document/skill-office/src/index.ts` | Office skill provider |
| `packages/client/ui-chat/src/index.ts` | Web chat UI |
| `packages/client/ui-layout/src/index.ts` | Three-column AppFrame |
| `packages/client/ui-sidebar/src/index.ts` | Session sidebar |
| `packages/client/ui-settings/src/index.ts` | Settings base plugin |
| `packages/boot/plugin-manager/src/index.ts` | Plugin management |
| `packages/boot/plugin-market/src/index.ts` | Plugin market |
| `packages/mcp/dsh-mcp-client/src/index.ts` | MCP client bridge |
| `packages/terminal/dsh-terminal/src/index.ts` | Persistent PTY seam |
| `packages/schedule/dsh-schedule/src/index.ts` | Durable reminders |
| `packages/goal/dsh-goal/src/index.ts` | Same-session goal state |

---

## 6. Configuration Defaults (from dsh-base)

| Setting | Default |
|---|---|
| LLM provider | `deepseek-official` |
| LLM model | `deepseek-flash` |
| Sandbox mode | `workspace-write` |
| Approval policy | `ask` |
| Telemetry mode | `FEEDBACK_ONLY` |
| Session query | `openAt: never` (disabled) |
| FS observation | disabled |
| Tool applyPatch | `false` |
| Tool-result pruner threshold | 8192 chars |
| Spill max inline tokens | 12,500 |
| Compaction writeEveryEvents | 200 |
| Compaction writeIntervalMs | 5000 |
| Agent Teams maxTasks | 256 |
| Repeat-tool thresholds | [3, 5, 8] |
| Search timeout | 60s |
| Title fallback max words | 5 |
| Title max bytes | 80 |

---

## 7. How to Explore Further

### Using the DSH runtime to read ASAR files:
```powershell
# Resolve a package directory
ELECTRON_RUN_AS_NODE=1 "$env:DSH_NODE_EXECUTABLE" -e "
console.log(require.resolve('@deepseek-ai/dsh-agent/package.json', { paths: [process.env.DSH_INSTALL_DIR] }))
" --
```

### CLI commands:
```sh
dsh --profile web              # Start Web GUI
dsh --profile headless "task"  # One-shot agent
dsh --profile sdk              # JSON-RPC stdio server
dsh --profile acp              # ACP automation server
dsh --dump-config              # Dump full Cordis config tree
dsh plugin --profile web add <pkg>  # Add a plugin to a profile
```

### Documentation locations (inside ASAR):
- `docs/architecture.md` — System architecture
- `docs/cordis-primer.md` — Cordis framework primer
- `docs/cordis-tutorial/` — Hands-on Cordis tutorial
- `docs/capability-seams.md` — Service graph
- `docs/tool-catalog.md` — All model-facing tools
- `docs/config-catalog.md` — All plugin config schemas
- `docs/subsystems/core.md` — Core subsystem details
- `docs/user/guide/index.md` — Web UI quickstart
- `docs/user/guide/providers.md` — Model provider configuration

---

## 8. Summary

DSH is a comprehensive, production-grade AI agent harness with:
- **~140+ packages** across 36 functional groups
- **60+ model-facing tools** covering files, shell, web, Office, subagents, sessions, goals, schedules, terminals, jobs, LSP, MCP, skills, workflows, and more
- **Plugin-based architecture** on Cordis with hot-reload and dynamic plugin loading
- **Multiple deployment profiles**: web GUI, headless, SDK, ACP, desktop
- **Enterprise features**: sandboxing, approval policies, permission presets, compaction, telemetry, session persistence, MCP integration
- **Office document support** via Python-based skills with LibreOffice rendering
- **Web GUI** with three-panel layout, session management, settings, plugin marketplace

The product is actively versioned at `0.2.2-rc.5` and the full source is available in the ASAR archive at `C:\Users\Ken Wong\AppData\Local\Programs\DSH NEXT\resources\app.asar`.