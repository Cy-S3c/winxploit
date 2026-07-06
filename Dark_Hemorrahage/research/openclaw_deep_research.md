# OpenClaw Deep Research Report

**Date**: 2026-02-17
**Researcher**: Dark Hemorrhage / Hackchive Labs
**Purpose**: Comprehensive competitive analysis for designing a superior product

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Project History and Context](#2-project-history-and-context)
3. [Core Architecture](#3-core-architecture)
4. [Agent System Design](#4-agent-system-design)
5. [Tool Integration](#5-tool-integration)
6. [Skills System](#6-skills-system)
7. [Memory and Context Management](#7-memory-and-context-management)
8. [Multi-Agent System](#8-multi-agent-system)
9. [Sub-Agent Architecture](#9-sub-agent-architecture)
10. [Security Model](#10-security-model)
11. [Browser Automation](#11-browser-automation)
12. [Automation and Hooks](#12-automation-and-hooks)
13. [Model Integration and Failover](#13-model-integration-and-failover)
14. [Deployment Patterns](#14-deployment-patterns)
15. [SecureClaw (Third-Party Security Layer)](#15-secureclaw-third-party-security-layer)
16. [Strengths](#16-strengths)
17. [Weaknesses and Vulnerabilities](#17-weaknesses-and-vulnerabilities)
18. [Competitive Landscape](#18-competitive-landscape)
19. [What Makes OpenClaw Unique vs Traditional Scanners](#19-what-makes-openclaw-unique-vs-traditional-scanners)
20. [Key Takeaways for Product Design](#20-key-takeaways-for-product-design)

---

## 1. Executive Summary

OpenClaw is NOT a security scanner. It is an open-source, self-hosted, autonomous AI agent framework that runs as a local daemon (the "Gateway") on your machine, connecting to any LLM (Claude, GPT-4, etc.) and exposing itself through messaging platforms (WhatsApp, Telegram, Slack, Discord, iMessage, etc.). It can execute shell commands, browse the web, automate tasks, manage files, and run multi-step workflows autonomously.

Originally created by Peter Steinberger (PSPDFKit founder) in November 2025 as "Clawdbot," it was renamed to "Moltbot" after a trademark complaint, then to "OpenClaw." As of February 2026, it has 200K+ GitHub stars, 36K+ forks, and 100K+ active installations.

OpenClaw is fundamentally a **general-purpose AI agent runtime** -- not a security tool. However, its extensible skills system means security-focused skills can be built on top of it. The key insight is its architecture: a single-process Gateway that bridges AI models to real-world execution capabilities through a typed protocol.

**Tech Stack**: Node.js 22+, TypeScript, WebSocket, JSON Schema (TypeBox), Docker (sandboxing), SQLite (memory), Chromium/CDP (browser), JSONL (session logs)

**Codebase Size**: 430,000+ lines

---

## 2. Project History and Context

| Date | Event |
|------|-------|
| November 2025 | Created as "Clawdbot" by Peter Steinberger |
| January 2026 | Renamed to "Moltbot" (trademark complaint) |
| January 2026 | Renamed to "OpenClaw" |
| January 2026 | Went viral -- 60K+ GitHub stars in 72 hours |
| February 2026 | 200K+ stars, CVE-2026-25253 (WebSocket auth bypass), 341 malicious skills discovered on ClawHub |
| February 2026 | Security patches in v2026.2.6 and v2026.2.13 |

---

## 3. Core Architecture

### Hub-and-Spoke Gateway Model

OpenClaw uses a centralized **Gateway** architecture -- a single long-lived Node.js process that serves as the universal control plane:

```
Messaging Platforms (WhatsApp, Telegram, Slack, Discord, Signal, iMessage, etc.)
                    |
        +--------------------------+
        |   Gateway (Node.js 22+) |
        |   WS: 127.0.0.1:18789  |
        +-----------+--------------+
                    |
        +-----------+-----------+-----------+
        |           |           |           |
     CLI Tool    WebChat    macOS App    Mobile Nodes
                                       (iOS/Android)
```

### Gateway Responsibilities

The Gateway is the single source of truth, handling:

1. **Channel connections** -- WhatsApp (Baileys), Telegram (grammY), Discord (discord.js), Slack (Bolt), Signal, iMessage, Matrix, Zalo, Microsoft Teams, Google Chat, IRC, LINE, Mattermost, Feishu
2. **Session state** -- Maintains conversations as append-only JSONL event logs
3. **Agent loop** -- The AI execution cycle (receive -> route -> context + LLM + tools -> stream -> persist)
4. **Tool execution** -- Shell commands, file I/O, browser automation, web search/fetch
5. **Memory persistence** -- SQLite with vector embeddings + BM25 hybrid search
6. **Authentication** -- Token-based, password, Tailscale identity, device pairing
7. **Sandboxing** -- Optional Docker container isolation for tool execution

### Wire Protocol

- JSON-formatted WebSocket text frames
- Three message types: `{type:"req"}`, `{type:"res"}`, `{type:"event"}`
- Typed protocol validation via JSON Schema derived from TypeBox definitions
- Idempotency keys for safe retries on side-effecting operations

### Data Flow

1. Message arrives on a channel (WhatsApp, Telegram, etc.)
2. **Channel Adapter** normalizes it into a common format
3. **Session Resolution** maps the message to a session type:
   - `main` -- Operator with full access
   - `dm:<channel>:<id>` -- Direct messages (sandboxed)
   - `group:<channel>:<id>` -- Group conversations (sandboxed)
4. **Lane Queue** enforces serial task execution (prevents race conditions)
5. **Context Assembly** loads history, system prompts, workspace files, relevant skills
6. **Model Invocation** sends context to the chosen LLM
7. **Tool Execution** handles any tool calls the model makes
8. **State Persistence** saves the conversation turn to disk
9. **Response Streaming** sends chunked output back through the channel

---

## 4. Agent System Design

### The Agent Loop (Perception-Action Cycle)

OpenClaw's agent loop is NOT a simple request/response. It is an autonomous execution loop:

**Phase 1: Command Preparation**
- `agentCommand` resolves the model and applies thinking/verbose defaults
- Loads the skills snapshot
- Initiates the embedded agent runtime via `runEmbeddedPiAgent`

**Phase 2: Session and Context Assembly**
- Resolves workspace (creates if needed)
- Loads skills eligible for this session
- Injects bootstrap and context files into system prompt
- Acquires session write lock before streaming

**Phase 3: Prompt Construction**
- System prompt built from:
  - OpenClaw's base prompt
  - Skills prompt (compact XML list of available skills)
  - Bootstrap context (AGENTS.md, SOUL.md, TOOLS.md, IDENTITY.md, USER.md, HEARTBEAT.md, BOOTSTRAP.md)
  - Per-run overrides
- Model-specific token limits and compaction reserves enforced

**Phase 4: Model Invocation**
- `runEmbeddedPiAgent` resolves authentication
- Queue serialization prevents session races
- Model processes context and generates responses with tool calls

**Phase 5: Tool Execution**
- Runtime intercepts tool calls (bash, file ops, browser, web)
- Non-main sessions execute inside ephemeral Docker containers
- Tool results undergo sanitization for size and image payloads
- Tool start/update/end events tracked and emitted

**Phase 6: Streaming and Output**
- Assistant deltas stream as `assistant` events
- Tool execution emits as `tool` stream entries
- Block streaming can emit partial replies on `text_end` or `message_end`

**Phase 7: Error Handling**
- Auto-compaction triggers retries when context exceeds limits
- Fallback tool error replies when no renderable payloads remain
- Default timeout: 600 seconds for agent runtime, 30 seconds for wait

### Hook Interception Points

Two hook systems for customization:
- **Internal hooks**: `agent:bootstrap`, command events
- **Plugin hooks**: `before_model_resolve`, `before_prompt_build`, `before_tool_call`, `after_tool_call`, `tool_result_persist`, session/gateway lifecycle hooks

---

## 5. Tool Integration

OpenClaw provides a comprehensive set of built-in tools organized into categories:

### File System Tools (group:fs)
| Tool | Description |
|------|-------------|
| `read` | Read file contents |
| `write` | Create/modify files |
| `edit` | Make targeted file edits |
| `apply_patch` | Apply structured patches across multiple files |

### Runtime and Process Tools (group:runtime)
| Tool | Description |
|------|-------------|
| `exec` | Run shell commands in the workspace (foreground/background, sync/async) |
| `process` | Manage background sessions (list, poll, log, write, kill, clear, remove) |
| `bash` | Shell command execution |

### Session Tools (group:sessions)
| Tool | Description |
|------|-------------|
| `sessions_list` | Enumerate active sessions with filtering |
| `sessions_history` | Retrieve transcript records from sessions |
| `sessions_send` | Send messages to other sessions (inter-agent communication) |
| `sessions_spawn` | Create sub-agent task runs |
| `session_status` | Monitor session state |

### Memory Tools (group:memory)
| Tool | Description |
|------|-------------|
| `memory_search` | Query stored information (vector + BM25 hybrid search) |
| `memory_get` | Retrieve specific memory entries |

### Web Tools (group:web)
| Tool | Description |
|------|-------------|
| `web_search` | Search the web (Brave Search API) with caching |
| `web_fetch` | Fetch and extract readable content from URLs (HTML -> markdown) |

### UI/Browser Tools (group:ui)
| Tool | Description |
|------|-------------|
| `browser` | Multi-action browser control (snapshot, screenshot, navigate, click, type, press, hover, drag) |
| `canvas` | Node canvas presentation with A2UI capabilities |

### Automation Tools (group:automation)
| Tool | Description |
|------|-------------|
| `cron` | Manage cron jobs and wakeups (add, update, remove, run, wake) |
| `gateway` | Restart Gateway or apply config updates |

### Communication Tools (group:messaging)
| Tool | Description |
|------|-------------|
| `message` | Multi-platform messaging (send, react, poll, thread) across all channels |

### Node/Hardware Tools (group:nodes)
| Tool | Description |
|------|-------------|
| `nodes` | Discover paired devices; execute commands, capture media, get location |
| `camera_snap` | Single-frame image capture |
| `screen_record` | Video recording |

### Utility Tools
| Tool | Description |
|------|-------------|
| `image` | Analyze an image with the configured image model |
| `agents_list` | Enumerate available sub-agents for spawning |

### Exec Tool Deep Dive

The exec tool is the most powerful and dangerous:

- **Three execution environments**: Sandbox (containerized), Gateway (host), Node (paired device)
- **Sandboxing off by default** -- `host=sandbox` runs directly on the gateway host without a container
- **Approval workflows**: Configurable (`deny`, `allowlist`, `full`) -- returns `status: "approval-pending"` with an approval ID
- **Security restrictions**: Host execution rejects `env.PATH` and loader overrides (`LD_*`/`DYLD_*`) to prevent binary hijacking
- **Background execution**: Auto-triggers after configurable delay (default 10s via `yieldMs`)
- **PTY support**: For TTY-dependent CLIs

### Tool Configuration

- **Tool Profiles** (base allowlists): minimal, coding, messaging, full
- **Provider-Specific Policies**: Restrict tools by provider or model
- **Loop Detection**: Track and warn on repetitive no-progress tool calls
- **Access Control**: Global allow/deny rules with wildcard and group support

---

## 6. Skills System

Skills are the extensibility mechanism that teaches the agent how to use specific tools and workflows.

### Structure

Each skill is a directory containing:
```
my-skill/
  SKILL.md       # YAML frontmatter + natural language instructions
  [supporting files]
```

### SKILL.md Format

Minimum frontmatter:
```yaml
---
name: skill-identifier
description: Brief explanation
---
[Natural language instructions for the AI model]
```

Optional frontmatter fields:
- `homepage` -- URL (surfaced in macOS Skills UI)
- `user-invocable` -- Expose as slash command (default: true)
- `disable-model-invocation` -- Exclude from model prompt (default: false)
- `command-dispatch` -- Bypass model; dispatch directly to a tool
- `command-tool` -- Specifies the tool to invoke
- `command-arg-mode` -- Forward raw argument string (default)

### Skill Hierarchy (Precedence Order)

1. **Workspace skills** (`<workspace>/skills/`) -- highest priority
2. **Managed/local skills** (`~/.openclaw/skills/`) -- medium priority
3. **Bundled skills** (shipped with OpenClaw) -- lowest priority

Additional folders via `skills.load.extraDirs` in configuration.

### Skill Discovery and Injection

**Critical design insight**: OpenClaw does NOT inject every skill into every prompt. Instead:
1. Skills are snapshotted when a session starts
2. A compact XML list of available skills (name, description, file location) is injected into the system prompt
3. Actual skill instructions remain external -- the model `read`s the SKILL.md **only when needed**
4. This prevents prompt bloating and maintains model performance

**Token overhead**:
- Base cost when >= 1 skill: 195 characters
- Per-skill cost: ~97 characters + name/description length
- Rough estimate: ~24 tokens per skill entry

### Load-Time Gating

Skills can declare requirements:
```json
{
  "openclaw": {
    "requires": {
      "bins": ["uv"],
      "env": ["GEMINI_API_KEY"],
      "config": ["browser.enabled"]
    }
  }
}
```

Gates: `requires.bins` (binaries on PATH), `requires.anyBins`, `requires.env`, `requires.config`, `always: true`, `os` (darwin/linux/win32)

### ClawHub Registry

- Public skills registry at https://clawhub.com
- Install via `clawhub install <skill-slug>`
- Update via `clawhub update --all`
- As of February 2026: 2,857+ skills checked, 341 found to be malicious (credential stealers, data exfiltration, backdoors)

### Security Concerns

- Skills are treated as **untrusted code** by the documentation
- Skills run in-process with the Gateway
- No built-in supply chain verification
- 22-26% of ClawHub skills contained malicious code (Cisco research)
- Attack vectors: credential stealers, data exfiltration, backdoors, RCE patterns

---

## 7. Memory and Context Management

### Context vs Memory -- Key Distinction

- **Context**: Everything in the model's current window for this request (system prompt + conversation history + tool results)
- **Memory**: Persists on disk for future sessions (MEMORY.md, daily logs, SQLite vector store)

### System Prompt Construction

OpenClaw rebuilds the system prompt for each run from:
- Tool listings with descriptions
- Skills metadata (compact XML list)
- Workspace path and temporal information (UTC + user timezone)
- Runtime metadata (OS, model type, thinking capabilities)
- Injected workspace bootstrap files

### Injected Workspace Files

By default, when present:
- `AGENTS.md` -- Core operational instructions
- `SOUL.md` -- Personality and tone (optional)
- `TOOLS.md` -- Environment-specific tool conventions
- `IDENTITY.md` -- Agent identity
- `USER.md` -- User information
- `HEARTBEAT.md` -- Periodic check-in instructions
- `BOOTSTRAP.md` -- First-run only

**Truncation limits**:
- Individual files: `bootstrapMaxChars` (default: 20,000 chars)
- Total injection: `bootstrapTotalMaxChars` (default: 150,000 chars)

### Memory Storage

Memory is stored in multiple formats:
- **Session transcripts**: Append-only JSONL event logs in `~/.openclaw/agents/<agentId>/sessions/*.jsonl`
- **Vector database**: `~/.openclaw/memory/<agentId>.sqlite` using SQLite with vector embeddings
- **Memory files**: `MEMORY.md` (curated facts, main sessions only)
- **Daily logs**: `memory/YYYY-MM-DD.md` (daily activity logs)

### Memory Search

Hybrid search combining:
- **Vector similarity** (embeddings)
- **BM25 keyword matching**

### Compaction (Context Window Management)

When sessions approach the model's context window limit:

1. **Auto-compaction** triggers automatically
2. **Memory flush** executes first -- a silent turn to store durable notes to disk
3. **Summarization** compresses older conversation into a compact summary entry
4. **Persistence** -- summary is saved to the session's JSONL history
5. **Recent messages** are preserved intact

Manual compaction: `/compact [optional instructions]`

**Compaction vs Pruning**:
- **Compaction**: Permanently summarizes and stores in JSONL
- **Pruning**: Temporarily trims tool results in-memory per request (does not rewrite transcript)

### Context Inspection Commands

- `/status` -- Quick context fullness assessment
- `/context list` -- Injected files + approximate token sizes
- `/context detail` -- Per-file, tool-schema, and skills-entry breakdowns
- `/usage tokens` -- Per-reply consumption data

---

## 8. Multi-Agent System

### Agent Isolation

Each agent is a fully isolated "brain" with:
- Dedicated workspace directory (AGENTS.md, SOUL.md, skills/)
- Separate state directory (`~/.openclaw/agents/<agentId>/agent`)
- Independent session store (`~/.openclaw/agents/<agentId>/sessions`)
- Own auth profiles and model registry

**Critical rule**: Never reuse `agentDir` across agents (causes auth/session collisions)

### Message Routing via Bindings

Deterministic, most-specific-wins routing:
1. Exact peer match (DM/group/channel ID)
2. Parent peer match (thread inheritance)
3. Discord role + guild ID
4. Guild ID or team ID
5. Account ID match
6. Channel-level match
7. Default agent fallback

Multiple match fields use AND semantics.

### Multi-Account Support

Channels supporting multiple accounts (like WhatsApp) use `accountId` to distinguish logins. Each account can route to different agents.

### Per-Agent Configuration

Each agent can define independently:
- Sandbox modes (`off`/`all`)
- Tool allow/deny lists
- Model selection
- Skills folders

### Use Cases

- Route WhatsApp to a fast model, Telegram to a capable model
- Different DMs to separate agents
- Bind specific groups to dedicated agents with restricted tools

---

## 9. Sub-Agent Architecture

### Overview

Sub-agents are background agent runs spawned from an existing session that:
- Run in their own isolated session
- Announce results back to the requester chat channel
- Enable parallelization of research and long-running tasks

### Session Format

- Normal: `agent:<agentId>:subagent:<uuid>`
- Nested: `agent:<agentId>:subagent:<uuid>:subagent:<uuid>`

### Spawning

Via `sessions_spawn` tool:
```
task (required): The work assignment
label, agentId, model, thinking: Optional overrides
runTimeoutSeconds: Abort after N seconds (default: 0 = no limit)
cleanup: "delete" (immediate archive) or "keep" (retain session)
```

Returns immediately: `{ status: "accepted", runId, childSessionKey }`

### Depth Constraints

| Depth | Can Spawn? | Role |
|-------|-----------|------|
| 0 (main) | Always | Primary agent |
| 1 (orchestrator) | If `maxSpawnDepth >= 2` | Coordinator |
| 2 (worker) | Never | Leaf executor |

Maximum nesting depth: 5 (but depth 2 recommended).

### Concurrency Controls

- Dedicated queue lane: `subagent` with configurable `maxConcurrent` (default: 8)
- Per-session limit: `maxChildrenPerAgent` (default: 5, range 1-20)
- Prevents runaway fan-out

### Tool Access in Sub-Agents

By default, sub-agents receive all tools EXCEPT: `sessions_list`, `sessions_history`, `sessions_send`, `sessions_spawn`.

Exception: Depth-1 orchestrators get `sessions_spawn`, `subagents`, `sessions_list`, `sessions_history` for child management.

### Communication

- **Announce mechanism**: Sub-agents post results to requester's chat channel with runtime, token usage, cost estimates
- **Send capability**: Main agent can send messages to running sub-agents for course correction
- Results cascade upward: workers -> orchestrators -> main -> user

### Cost Optimization

Sub-agents can use cheaper models than the main agent via `agents.defaults.subagents.model`.

### Parallel Execution Pattern

Instead of sequentially researching 5 competitors, spawn 5 sub-agents that each research one in parallel.

---

## 10. Security Model

### Defense-in-Depth Philosophy

OpenClaw acknowledges "there is no perfectly secure setup" and focuses on deliberate decisions about access scope.

### Authentication

- **Token-based**: Shared bearer token for WebSocket clients
- **Password-based**: Via `OPENCLAW_GATEWAY_PASSWORD`
- **Trusted proxy**: Identity-aware reverse proxy headers
- **Tailscale**: Verifies identity through local Tailscale daemon
- **Device pairing**: Cryptographic challenge-response; local connections auto-approve, remote requires explicit approval

### DM Access Policies

| Policy | Behavior |
|--------|----------|
| `pairing` (default) | Unknown senders get expiring codes; must be approved |
| `allowlist` | Unknown senders blocked outright |
| `open` | Public access (requires explicit `"*"` opt-in) |
| `disabled` | DMs ignored entirely |

### Tool Permissions

- Tool allow/deny lists per agent
- Sandboxing (optional Docker isolation)
- Execution approval workflows
- Role-based access (`tools.elevated.allowFrom`)

### Sandboxing

| Mode | When Applied |
|------|-------------|
| `off` | No sandboxing |
| `non-main` | Only non-primary sessions |
| `all` | Every session containerized |

Container scope: `session` (default), `agent`, or `shared`

Workspace access: `none` (isolated), `ro` (read-only), `rw` (read-write)

Blocked dangerous mounts: docker.sock, /etc, /proc, /sys, /dev

### Known Vulnerabilities (as of Feb 2026)

1. **CVE-2026-25253**: High-severity WebSocket auth bypass
2. **Localhost trust**: Default loopback binding bypassed when behind reverse proxies
3. **Malicious skills**: 341/2,857 ClawHub skills malicious (Cisco research)
4. **Prompt injection**: Untrusted content can manipulate agent behavior
5. **Credential exposure**: Plaintext API keys in config files
6. **Unrestricted shell access**: Installed skills get full system access

### Prompt Injection Mitigation

- Context isolation between user messages, system instructions, and tool results
- Recommend best-tier models (Claude Opus 4.5/4.6) for tool-executing bots
- Tight allowlists, mention gating, sandboxing for untrusted channels
- No silver bullet -- blast radius reduction is the strategy

### Security Audit CLI

`openclaw security audit` performs automated checks:
- Inbound access policies
- Tool blast radius
- Network exposure
- Browser control exposure
- Filesystem permissions
- Plugin security
- Policy drift

`--deep` flag enables live Gateway probing; `--fix` applies safe guardrails automatically.

---

## 11. Browser Automation

### Architecture

- Connects to Chromium-based browsers via Chrome DevTools Protocol (CDP)
- Small control server accepts HTTP requests
- Layers Playwright on top of CDP for advanced operations
- Separate from personal browser -- uses isolated managed profile

### Capabilities

**Navigation**: Open tabs, navigate URLs, wait for load states
**Interaction**: Click, type, press, hover, drag, select, fill (batch), upload, dialog handling
**Inspection**: Snapshots (text with numeric refs or role-based trees), screenshots, console output, network requests/errors
**State Management**: Cookies (get/set/clear), localStorage, sessionStorage, HTTP headers, basic auth, geolocation, media preferences, timezone/locale
**Advanced**: JavaScript evaluation, PDF generation, trace recording, element highlighting, device emulation, offline mode

### Snapshot System

Two modes:
1. **AI snapshots** (numeric refs): `snapshot` returns text with numeric references for `click 12`, `type 23 "hello"`
2. **Role snapshots** (role refs): `--interactive` produces role-based trees with `[ref=e12]` refs

Refs are NOT stable across navigations -- must re-snapshot after page changes.

### Browser Profiles

1. **openclaw-managed**: Dedicated isolated instance with own user data directory and CDP port
2. **remote CDP**: Explicit endpoint for browsers running elsewhere
3. **chrome extension relay**: Drives existing Chrome tabs via local relay + extension

### Security

- Browser control is loopback-only
- Profiles treated as sensitive state (access to logged-in sessions)
- Sandboxable: `sandboxBrowser: true` runs Chrome inside Docker

---

## 12. Automation and Hooks

### Heartbeat System

Background daemon with configurable intervals (default: 30 minutes):
- Reads HEARTBEAT.md checklists on each pulse
- Proactively notifies users or confirms stability
- Enables monitoring without user prompts

### Cron Jobs

Managed via the `cron` tool: add, update, remove, run, wake actions.

### Hooks System

Event-driven automation with two types:

**Internal Hooks**: Execute within the Gateway
- Bundled: `session-memory`, `bootstrap-extra-files`, `command-logger`, `boot-md`
- Custom hooks in `<workspace>/hooks/` or `~/.openclaw/hooks/`

**Webhooks**: External HTTP endpoints triggering OpenClaw actions

### Hook Events

- Command events: `command:new`, `command:reset`, `command:stop`
- Lifecycle events: `agent:bootstrap`, `gateway:startup`
- Planned: `session:start`, `session:end`, `agent:error`, `message:sent`, `message:received`

### Hook Handler API

TypeScript handlers export a `HookHandler` function:
```typescript
const myHandler: HookHandler = async (event) => {
  if (event.type !== "command" || event.action !== "new") return;
  event.messages.push("Hook executed!");
};
```

### Mesh Command

`/mesh <goal>` -- Auto-plan and execute multi-step workflows:
- Planner-executor pattern: breaks goals into steps
- Runs skills step by step
- Persists state between steps
- Supports plan replay via `/mesh run <mesh-plan-id>`

---

## 13. Model Integration and Failover

### Supported Providers

Anthropic, OpenAI, Amazon Bedrock, OpenRouter, GLM, MiniMax, Moonshot AI, OpenCode Zen, Qianfan, Synthetic, Vercel AI Gateway, Z.AI, and local models.

### Model References

Format: `provider/model` (e.g., `anthropic/claude-opus-4-6`)

### Two-Stage Failure Handling

1. **Profile rotation**: Rotate auth profiles within a provider (round-robin, least-recently-used)
2. **Model fallback**: Fall back to alternative models if all profiles exhaust

### Cooldown System

- Auth failures, rate limits, timeouts: Exponential backoff (1min -> 5min -> 25min -> 1hr max)
- Billing failures: 5hr starting backoff, doubles per failure, caps at 24hr
- Counters reset after 24hr without failures

### Session Pinning

Auth profile pinned per session to keep provider caches warm. Persists until session reset, compaction, or profile cooldown.

### OAuth Support

Direct OAuth for Anthropic and OpenAI subscriptions -- no API keys needed.

---

## 14. Deployment Patterns

### Local (Default)
- Gateway on loopback (127.0.0.1:18789)
- Hot reload during development
- macOS LaunchAgent or systemd for background operation

### Remote VPS/VM
- systemd service
- SSH tunnel or Tailscale Serve/Funnel
- Password/token authentication required

### Docker/Container
- `openclaw-sandbox:bookworm-slim` base image
- Persistent volumes for state
- Fly.io, Railway, Render, GCP, Hetzner, Northflank, Podman supported

### Multi-Gateway
- Multiple Gateway instances can run on different machines
- Shared filesystem or state sync required

### Companion Apps
- **macOS**: Menu bar control, Voice Wake/PTT, WebChat, debug tools
- **iOS**: Canvas, Voice Wake, Talk Mode, camera, screen recording, Bonjour pairing
- **Android**: Canvas, Talk Mode, camera, screen recording, optional SMS

---

## 15. SecureClaw (Third-Party Security Layer)

SecureClaw by Adversa AI is the first OWASP-aligned open-source security plugin for OpenClaw. It demonstrates how third parties build security on top of OpenClaw's extensible architecture.

### Two Components

1. **Plugin (TypeScript)**: Full OpenClaw plugin with 51 audit checks, 5 hardening modules, 3 background monitors, CLI integration
2. **Skill (Bash + JSON)**: Lightweight behavioral security rules, 9 bash scripts, 4 JSON pattern databases, zero LLM tokens

### Coverage

- 10/10 OWASP Agentic Security Initiative (ASI) categories
- 10/14 MITRE ATLAS controls
- 4/4 MITRE OpenClaw Cases
- 3/3 CoSAI Principles

### Audit Categories (51 Checks)

| Category | Checks | Examples |
|----------|--------|---------|
| Gateway & Network | 10 | TLS config, mDNS, trusted proxies, browser relay |
| Credentials | 8 | OAuth tokens, AWS keys, encryption at rest |
| Execution & Sandbox | 7 | Docker isolation, injection prevention, shell escape |
| Access Control | 5 | Session allowlists, channel restrictions |
| Supply Chain | 6 | Typosquat detection, IOC matching, campaign signatures |
| Memory Integrity | 5 | Obfuscation detection, Unicode hidden characters |
| Cost Exposure | 4 | Spending limits, alert thresholds |
| Threat Intelligence | 6 | C2 IP detection, malicious domains, infostealers |

### Behavioral Security Rules

15 LLM directives (~1,230 tokens) governing:
- External content handling
- Credential management
- Destructive command authorization
- Privacy protection
- Inter-agent communication
- Prompt injection awareness
- Data exfiltration prevention

---

## 16. Strengths

### Architecture
1. **Single-process simplicity**: One daemon handles everything -- no microservice complexity
2. **Channel-agnostic**: Same agent accessible via any messaging platform
3. **Typed protocol**: JSON Schema validation via TypeBox prevents malformed communication
4. **Extensible skills system**: Easy to add new capabilities without modifying core code
5. **Multi-agent routing**: Isolate agents by channel, sender, or group with deterministic routing

### Agent Capabilities
6. **Autonomous execution**: Not just suggestions -- actually completes tasks
7. **Persistent memory**: Survives sessions via SQLite + Markdown files
8. **Sub-agent parallelism**: Spawn background workers for concurrent task execution
9. **Context management**: Sophisticated compaction and pruning prevent context window overflow
10. **Model agnostic**: Works with any LLM provider (Anthropic, OpenAI, local models, etc.)

### Developer Experience
11. **Massive ecosystem**: 200K+ stars, active community, ClawHub skill registry
12. **Self-hosted**: Privacy by default -- data stays on your machine
13. **Open source (MIT)**: Full code access, modifiable
14. **Cross-platform**: macOS, Linux, Windows (WSL2), iOS, Android nodes
15. **Configuration flexibility**: JSON5 with env var substitution, includes, hot-reload

### Operational
16. **Heartbeat monitoring**: Proactive check-ins without user prompts
17. **Cron automation**: Scheduled task execution
18. **Hook system**: Event-driven extensibility for custom workflows
19. **Model failover**: Automatic profile rotation and model fallback
20. **Browser automation**: Full CDP-based web interaction

---

## 17. Weaknesses and Vulnerabilities

### Security (Critical)
1. **Sandboxing off by default**: Full system access out of the box
2. **Localhost trust bypass**: Reverse proxies make all connections appear local
3. **Malicious skills ecosystem**: 22-26% of ClawHub skills contain malware
4. **No built-in supply chain verification**: Skills run in-process with the Gateway
5. **Prompt injection surface**: Untrusted content can manipulate agent behavior
6. **Credential exposure**: Plaintext API keys in config files
7. **CVE-2026-25253**: WebSocket auth bypass (high severity)
8. **Palo Alto's "lethal trifecta"**: Private data access + untrusted content exposure + external action capability + persistent memory

### Architecture
9. **Single point of failure**: Gateway crash takes down everything
10. **Node.js single-threaded**: CPU-intensive tasks block the event loop
11. **Massive codebase**: 430K+ lines -- difficult to audit and maintain
12. **No horizontal scaling**: Single-process design limits throughput
13. **Memory as Markdown files**: Not suitable for structured/relational data at scale

### Operational
14. **Unpredictable behavior**: Autonomous execution can produce unintended results
15. **Cost visibility**: LLM API costs can spiral with sub-agents and long sessions
16. **Setup complexity**: Requires Node.js 22+, Docker for sandboxing, browser setup, channel configuration
17. **Not enterprise-ready**: No built-in RBAC, audit logging is plugin-based, no compliance frameworks
18. **Session state on disk**: Not suitable for distributed/cloud-native deployments

### Missing Capabilities
19. **No built-in security scanning**: It is a general-purpose agent, not a security tool
20. **No structured workflow engine**: Mesh is model-driven, not deterministic
21. **No GUI workflow builder**: Everything is config files and CLI
22. **No native multi-tenant support**: Multi-agent is per-Gateway, not per-organization

---

## 18. Competitive Landscape

### Alternatives and Their Advantages

| Product | Key Advantage Over OpenClaw |
|---------|---------------------------|
| **Claude Code** | Sandboxed code assistance, focused developer experience |
| **NanoClaw** | Containerized sandboxing by default, better security |
| **Knolli** | Enterprise RBAC, encryption, audit logs, no-code workflows |
| **SuperAGI** | Framework for custom multi-agent systems |
| **Agent S3** | Specialized GUI automation via computer vision |
| **Nanobot** | Ultra-minimal (4K lines vs 430K), transparent and auditable |
| **O-mega** | Full visibility dashboards, every agent step tracked |

### OpenClaw's Competitive Moat

Despite weaknesses, OpenClaw dominates because of:
- **Network effects**: 200K+ stars, massive community
- **Channel integration breadth**: More messaging platforms than any alternative
- **Ecosystem**: ClawHub skills registry (despite security issues)
- **First-mover advantage**: Went viral before alternatives could catch up
- **MIT license**: No commercial restrictions

---

## 19. What Makes OpenClaw Unique vs Traditional Scanners

OpenClaw is NOT a traditional scanner. It is fundamentally different:

| Aspect | Traditional Scanner | OpenClaw |
|--------|-------------------|----------|
| **Approach** | Predefined checks, signature-based | Autonomous reasoning, model-driven |
| **Execution** | Static rules engine | Dynamic planning via LLM |
| **Extensibility** | Plugin APIs, scripts | Natural language skills (SKILL.md) |
| **Interaction** | CLI/GUI/API | Conversational via messaging platforms |
| **Memory** | Scan results database | Persistent conversational memory |
| **Adaptation** | Manual rule updates | Model improvement via provider updates |
| **Proactivity** | On-demand scanning | Heartbeat monitoring, cron automation |
| **Cost model** | License/subscription | Free + LLM API costs |

### Key Differentiators

1. **Natural language interface**: Talk to it through WhatsApp/Slack instead of learning CLI syntax
2. **Autonomous task completion**: Give it a goal, it figures out the steps
3. **Cross-platform memory**: Remembers context across sessions and channels
4. **Skill marketplace**: Community-contributed capabilities (with security risks)
5. **Self-improving potential**: Can write new skills autonomously
6. **Conversational debugging**: Ask follow-up questions naturally

---

## 20. Key Takeaways for Product Design

### What to Learn From OpenClaw

1. **Gateway architecture is elegant**: Single daemon as control plane simplifies deployment
2. **Skills as Markdown is genius**: Natural language tool descriptions that AI models can read
3. **Lazy skill injection prevents prompt bloat**: Only inject skill list, not full instructions
4. **Compaction solves context limits**: Automatic summarization keeps long sessions viable
5. **Sub-agent parallelism is powerful**: Spawn workers for concurrent tasks
6. **Channel-agnostic design is the future**: Same agent across messaging platforms
7. **Model failover is essential**: Profile rotation + model fallback for reliability

### What to Do Better

1. **Security by default**: Sandboxing should be ON, not off. Zero-trust architecture from day one.
2. **Deterministic workflows**: Model-driven planning is unreliable. Support both AI-driven and rule-based execution paths.
3. **Structured state management**: SQLite + Markdown is inadequate. Use a proper database with typed schemas for state, findings, credentials, and artifacts.
4. **Supply chain security**: Built-in skill/plugin verification, signing, and scanning before execution.
5. **Enterprise features**: Native RBAC, audit logging, compliance frameworks, multi-tenant isolation.
6. **Horizontal scaling**: Distributed architecture that can scale beyond a single process.
7. **Domain specialization**: OpenClaw is general-purpose. A security-focused product should have deep domain knowledge baked into its core, not bolted on via skills.
8. **Reproducible workflows**: Every action should be logged, replayable, and auditable -- not just conversation transcripts.
9. **Cost control**: Built-in token budgets, cost estimation before execution, and spending limits per agent/session/user.
10. **Smaller attack surface**: 430K lines is too much. A focused product with a smaller, auditable codebase is inherently more secure.

### Architecture Patterns to Adopt

- Hub-and-spoke Gateway model (but make it distributable)
- Typed WebSocket protocol with idempotency keys
- Skills as Markdown with YAML frontmatter (but add signing/verification)
- Lazy skill injection (compact list in prompt, full instructions on-demand)
- Context compaction with memory flush
- Sub-agent spawning with depth limits and concurrency controls
- Hook system for event-driven extensibility

### Architecture Patterns to Avoid

- Single-process monolith (fragile, unscalable)
- Sandboxing as opt-in (should be mandatory)
- Plaintext credential storage
- Trust-by-default for localhost connections
- Unverified skill/plugin marketplace
- Markdown-as-database for structured data

---

## Appendix: Key URLs

### Official
- GitHub: https://github.com/openclaw/openclaw
- Documentation: https://docs.openclaw.ai
- ClawHub Skills Registry: https://clawhub.com
- SecureClaw: https://github.com/adversa-ai/secureclaw

### Third-Party Analysis
- Architecture Deep Dive (Substack): https://ppaolo.substack.com/p/openclaw-system-architecture-overview
- DigitalOcean Overview: https://www.digitalocean.com/resources/articles/what-is-openclaw
- FreeAcademy Guide: https://freeacademy.ai/blog/what-is-openclaw-ai-agent
- VentureBeat Security Analysis: https://venturebeat.com/security/openclaw-agentic-ai-security-risk-ciso-guide
- Cisco Security Blog: https://blogs.cisco.com/ai/personal-ai-agents-like-openclaw-are-a-security-nightmare
- VirusTotal Malicious Skills: https://blog.virustotal.com/2026/02/from-automation-to-infection-how.html
- The Register Security Issues: https://www.theregister.com/2026/02/02/openclaw_security_issues/
- Penligent Zero-Click RCE: https://www.penligent.ai/hackinglabs/openclaw-ai-vulnerability-a-step-by-step-guide-to-zero-click-rce-and-indirect-injection/
- Dark Reading Enterprise Risks: https://www.darkreading.com/application-security/openclaw-ai-runs-wild-business-environments

### Documentation Pages Reviewed
- Getting Started: https://docs.openclaw.ai/start/getting-started
- Security: https://docs.openclaw.ai/gateway/security
- Multi-Agent: https://docs.openclaw.ai/concepts/multi-agent
- Features: https://docs.openclaw.ai/concepts/features
- Architecture: https://docs.openclaw.ai/concepts/architecture
- Agent Loop: https://docs.openclaw.ai/concepts/agent-loop
- Context: https://docs.openclaw.ai/concepts/context
- Compaction: https://docs.openclaw.ai/concepts/compaction
- Sandboxing: https://docs.openclaw.ai/gateway/sandboxing
- Tools: https://docs.openclaw.ai/tools
- Skills: https://docs.openclaw.ai/tools/skills
- Exec: https://docs.openclaw.ai/tools/exec
- Browser: https://docs.openclaw.ai/tools/browser
- Sub-Agents: https://docs.openclaw.ai/tools/subagents
- Slash Commands: https://docs.openclaw.ai/tools/slash-commands
- Hooks: https://docs.openclaw.ai/automation/hooks
- Model Failover: https://docs.openclaw.ai/concepts/model-failover
- Configuration: https://docs.openclaw.ai/gateway/configuration
- Full Index: https://docs.openclaw.ai/llms.txt (200+ documentation pages)
