# Local DevOps & CI/CD Log Debugger MCP (`log-debugger-mcp`)

A local [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server that connects AI coding agents (Antigravity, Claude Desktop, Cursor, VS Code, etc.) directly to **Docker**, **GitHub Actions**, and **local build/deployment logs** to pull stack traces, correlate failing frames with local source code, redact secrets, diagnose root causes, and propose actionable fixes.

---

## Overview & Problem Solved

When a container crash-loops, a multi-stage Docker build fails, or a GitHub Actions workflow turns red, developers usually spend minutes context-switching across terminals, browser tabs, and log dumps—copying thousands of noisy lines into an AI chat while trying not to paste database passwords or API tokens.

`log-debugger-mcp` eliminates that manual loop by giving your MCP client structured, automated triage tools:

- **Unified log ingestion** across **Docker** (Engine HTTP API over named pipe/Unix socket/TCP with `docker` CLI fallback), **GitHub Actions** (REST API with `GITHUB_TOKEN`/`GH_TOKEN`/`gh` CLI support and automatic `.git/config` repo detection), and **local log files** (auto-discovered and ranked by error density and recency).
- **Signal extraction & deduplication** across 8+ runtimes and toolchains—stripping ANSI codes, timestamps, Docker Compose prefixes, and Docker 8-byte multiplexed stream headers while collapsing repeated crash-loop traces.
- **Container-to-local source correlation**—maps container/runner paths like `/app/src/...`, `/workspace/...`, or `/home/runner/work/<repo>/<repo>/...` back to files in your local workspace so the agent sees the exact offending lines.
- **Built-in secret redaction**—automatically scrubs GitHub PATs, OpenAI/AWS keys, Bearer tokens, credentials in connection URIs, and literal `password`/`secret`/`token` values before returning output.
- **Root-cause diagnosis & fix proposals**—20 built-in DevOps, container, CI/CD, and runtime heuristic rules return prioritized fixes, exact commands, and config patches.

---

## Architecture

Antigravity and other MCP clients spawn `log-debugger-mcp` as a local child process and communicate over **JSON-RPC 2.0 via `stdio`** (`stdin`/`stdout`; server diagnostics are written strictly to `stderr`).

```mermaid
flowchart LR
    Client["Antigravity / MCP Client"] <-->|"JSON-RPC 2.0 over stdio (stdin / stdout)"| Server["log-debugger-mcp (McpServer)"]

    subgraph MCP["log-debugger-mcp Server (dist/index.js)"]
        Server --> Router["Tool / Resource / Prompt Handlers"]

        Router --> DockerConn["Docker Connector (Engine API / CLI + Stream Demux)"]
        Router --> GHConn["GitHub Actions Connector (REST API / gh CLI + Git Remote)"]
        Router --> LocalConn["Local Log Connector (File Discovery + Bounded Tail)"]

        DockerConn --> Pipeline
        GHConn --> Pipeline
        LocalConn --> Pipeline

        subgraph Pipeline["Analysis & Diagnosis Pipeline"]
            Parser["Multi-Language Stack Trace Parser & Deduplicator"]
            Redactor["Secret Redactor & Line Normalizer"]
            Correlator["Container-to-Local Source Correlator"]
            Diagnoser["20-Rule Root-Cause Diagnoser & Fix Generator"]
            Redactor --> Parser --> Diagnoser
            Parser --> Correlator --> Diagnoser
        end
    end

    DockerConn <-->|"npipe / unix socket / DOCKER_HOST / CLI"| DockerDaemon["Docker Daemon"]
    GHConn <-->|"HTTPS REST API"| GitHubAPI["GitHub Actions API"]
    LocalConn <-->|"fs read / dir scan"| LocalFS["Local Logs & Workspace Source"]
    Correlator -.->|"Read snippet around failing line"| LocalFS
```

---

## Exposed MCP Tools & Input Schemas

All tools return human-readable Markdown (or JSON for listing/status tools). Analysis tools also accept `includeJson: true` to append the complete structured `AnalysisReport` payload.

| Tool | Description | Input Schema (`parameter`: type — details) |
| --- | --- | --- |
| `check_environment` | Reports Docker Engine/CLI connectivity, GitHub token & git remote auto-detection, and preview of discovered local logs. | • `workspacePath` (`string`, optional): Local project directory to inspect for git remotes and build logs. |
| `list_failed_containers` | Lists failed, exited (non-zero), restarting, `OOMKilled`, or unhealthy Docker containers (or all containers). | • `onlyFailed` (`boolean`, default `true`): Return only failed/exited/restarting/unhealthy/OOMKilled containers.<br>• `limit` (`integer`, `1..100`, default `20`): Maximum number of containers to return. |
| `debug_docker_container` | Pulls logs and inspect metadata (`ExitCode`, `OOMKilled`, `Health`, `RestartCount`) from a failed or specified container, extracts traces, correlates local source, and proposes fixes. | • `container` (`string`, optional): Container name or ID; defaults to the most recent failed container.<br>• `tail` (`integer`, `10..5000`, default `600`): Trailing log lines to pull.<br>• `since` (`string`, optional): Docker `--since` filter (e.g., `"30m"`, `"2h"`, RFC3339 timestamp).<br>• `workspacePath` (`string`, optional): Local repo root to map container paths (e.g., `/app/src/...`) to source files.<br>• `includeJson` (`boolean`, default `false`): Append structured JSON report. |
| `list_github_workflow_runs` | Lists recent GitHub Actions workflow runs for a repository (auto-detecting `owner/repo` from `.git/config` if omitted). | • `repo` (`string`, optional): `"owner/repo"` slug or GitHub remote URL.<br>• `branch` (`string`, optional): Filter by git branch.<br>• `status` (`string`, optional): Filter by status/conclusion (e.g., `"failure"`, `"completed"`, `"in_progress"`).<br>• `limit` (`integer`, `1..50`, default `10`): Maximum workflow runs to return.<br>• `workspacePath` (`string`, optional): Local git workspace for auto-detecting `owner/repo`. |
| `debug_github_actions` | Pulls failed job logs from the latest failed workflow run (or a specific `runId`), extracts stack traces, correlates local source, and proposes fixes. | • `repo` (`string`, optional): `"owner/repo"` slug or GitHub URL (auto-detected if omitted).<br>• `runId` (`integer > 0`, optional): Specific workflow run ID; defaults to latest failed run.<br>• `jobName` (`string`, optional): Substring filter for a specific job name.<br>• `branch` (`string`, optional): Branch filter when selecting the latest failed run.<br>• `maxTailLines` (`integer`, `50..5000`, default `1500`): Max trailing lines per failed job.<br>• `workspacePath` (`string`, optional): Local repo root for repo auto-detection and source correlation.<br>• `includeJson` (`boolean`, default `false`): Append structured JSON report. |
| `debug_local_logs` | Analyzes a specific local build/deployment log file or scans a directory to discover and diagnose the highest-error log file. | • `logPath` (`string`, optional): Path to a specific log file.<br>• `directory` (`string`, optional): Directory to scan when `logPath` is omitted (defaults to `process.cwd()`).<br>• `discoverOnly` (`boolean`, default `false`): List scored log candidates without full diagnosis.<br>• `tailLines` (`integer`, `20..5000`, default `1500`): Max trailing lines to read (capped at 512 KB).<br>• `workspacePath` (`string`, optional): Project root for source snippet correlation.<br>• `includeJson` (`boolean`, default `false`): Append structured JSON report. |
| `analyze_log_text` | Directly parses stack traces and proposes root-cause fixes for any raw pasted log snippet or piped command output. | • `logText` (`string`, **required**, min length `1`): Raw log text or stack trace.<br>• `sourceLabel` (`string`, default `"Pasted log snippet"`): Descriptive label for the log source.<br>• `exitCode` (`integer`, optional): Known process/container exit code.<br>• `oomKilled` (`boolean`, optional): Known container `OOMKilled` flag.<br>• `workspacePath` (`string`, optional): Project root for source correlation.<br>• `includeJson` (`boolean`, default `false`): Append structured JSON report. |

### Resources & Prompts

- **Resources**:
  - `log-debugger://status` — Live JSON readiness status of Docker, GitHub Actions auth/repo detection, and rule count.
  - `log-debugger://patterns` — JSON catalog of all supported stack-trace parsers and diagnostic rules.
- **Prompts**:
  - `triage_failure` (`source?`: `"docker" | "github_actions" | "local" | "auto"`, `target?`, `workspacePath?`) — Guided end-to-end failure triage workflow.
  - `postmortem_report` (`incidentTitle`, `sourceDetails?`) — Generates a concise blameless incident postmortem from failure logs.

---

## Installation & Build Instructions

### Prerequisites

- **Node.js `>= 20.0.0`** (uses built-in `fetch` and `node:test`)
- Optional: Docker Desktop / `dockerd` for live container debugging
- Optional: `GITHUB_TOKEN` (or `GH_TOKEN` / authenticated `gh` CLI) for GitHub Actions logs

### Install, Build & Test

```bash
cd log_debugger
npm install
npm run build
npm test
```

Available npm scripts:

| Command | Purpose |
| --- | --- |
| `npm run build` | Compiles TypeScript (`src/` → `dist/`) with declarations and source maps. |
| `npm run typecheck` | Runs `tsc --noEmit` without emitting files. |
| `npm test` | Builds and runs all 24 unit + end-to-end MCP tests via `node --test`. |
| `npm run dev` | Runs the MCP server directly from TypeScript via `tsx`. |
| `npm start` | Starts the compiled MCP server (`node dist/index.js`) over `stdio`. |

Quick CLI verification:

```bash
node dist/index.js --version
# log-debugger-mcp v1.0.0
```

---

## `mcp_config.json` Setup

### Antigravity (Global Configuration)

Add `log-debugger` to `~/.gemini/config/mcp_config.json` (on Windows: `C:\Users\<username>\.gemini\config\mcp_config.json`):

```json
{
  "mcpServers": {
    "log-debugger": {
      "command": "node",
      "args": ["D:/projects/Antigravity/log_debugger/dist/index.js"]
    }
  }
}
```

> **Note**: No environment variables are required for Docker (auto-detected via Windows named pipe / Unix socket / CLI), local log debugging, or `analyze_log_text`. If you want to debug private GitHub Actions runs without `gh auth login`, add an `env` block:

```json
{
  "mcpServers": {
    "log-debugger": {
      "command": "node",
      "args": ["D:/projects/Antigravity/log_debugger/dist/index.js"],
      "env": {
        "GITHUB_TOKEN": "ghp_your_token_with_actions_read",
        "DOCKER_HOST": "tcp://127.0.0.1:2375"
      }
    }
  }
}
```

The same `mcpServers` JSON structure also works in Claude Desktop, Cursor, and other stdio-compatible MCP clients.

### Supported Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `GITHUB_TOKEN` / `GH_TOKEN` | Optional | GitHub PAT with `actions:read` (and `repo` for private repos). Automatically falls back to `gh auth token` when GitHub CLI is authenticated. |
| `DOCKER_HOST` | Optional | Overrides default Docker socket (`unix://...`, `npipe://...`, `tcp://...`, `http://...`). |
| `GITHUB_API_URL` | Optional | Custom REST API base URL for GitHub Enterprise Server. |

---

## Real Example Output

Calling `debug_local_logs` on [tests/fixtures/sample_error.log](tests/fixtures/sample_error.log) with `workspacePath: "tests/fixtures/mock_app"`:

```json
{
  "logPath": "D:/projects/Antigravity/log_debugger/tests/fixtures/sample_error.log",
  "workspacePath": "D:/projects/Antigravity/log_debugger/tests/fixtures/mock_app"
}
```

Produces the following real output from `log-debugger-mcp`:

````markdown
# Log Debugger Analysis: D:\projects\Antigravity\log_debugger\tests\fixtures\sample_error.log

- **Source**: `local_file`
- **Summary**: Scanned 51 lines | Found 2 error(s) (2 unique) | 2 diagnosis(es) | Highest Severity: **ERROR**

## Root-Cause Diagnoses & Proposed Fixes

### 1. [ERROR | build-error | confidence: high] docker-build-copy-or-context
**Root Cause**: Docker build failed to locate a file referenced in `COPY`/`ADD` — usually because it is excluded by `.dockerignore`, the Docker build context directory is wrong, or an earlier multi-stage build step did not produce the expected output path.

**Evidence**:
- `ERROR: failed to solve: failed to compute cache key: failed to calculate checksum of ref 8a1f3c::9f4e2a: "/app/dist": not found`

**Proposed Fixes**:
1. **Check `.dockerignore` and build context path** _(confidence: high)_ — Verify the file isn't excluded by `.dockerignore` and that `docker build` is invoked from the repository root (or matches `context:` in `docker-compose.yml`).
   ```bash
   docker build -f Dockerfile .
   ```
1. **Verify multi-stage `--from=builder` output paths** _(confidence: high)_ — Confirm the builder stage outputs artifacts to the exact path referenced in the final stage `COPY --from=builder` instruction.

### 2. [ERROR | runtime-exception | confidence: medium] runtime-null-or-type-error
**Root Cause**: Application code dereferenced a null/undefined/None/nil value at runtime — often triggered by unexpected API payloads, missing config values, or uninitialized state.

**Evidence**:
- `2026-11-19T09:21:19.490Z billing-api | TypeError: Cannot read properties of undefined (reading 'signingSecret')`

**Proposed Fixes**:
1. **Add null/undefined validation at the crash site** _(confidence: high)_ — Inspect the top application stack frame and add defensive checks, optional chaining, or schema validation (e.g. Zod/Pydantic) at input boundaries.

## Local Source Context (Correlated from Stack Frames)

### D:\projects\Antigravity\log_debugger\tests\fixtures\mock_app\src\webhooks\stripe.ts (line 31)
_Mapped from trace path: `/app/src/webhooks/stripe.ts`_
```
    25 | export function noop1(): void {}
    26 | export function noop2(): void {}
    27 | export function noop3(): void {}
    28 | export function noop4(): void {}
    29 |
    30 | export function verifyWebhookConfig(config: AppConfig): string {
>   31 |   const secret = config.stripe!.signingSecret;
    32 |   if (!secret) {
    33 |     throw new Error("Missing Stripe signing secret");
    34 |   }
    35 |   return secret;
    36 | }
```

## Extracted Stack Traces & Errors

### [docker] DockerBuildError — lines 26-37
```
#7 ERROR: failed to calculate checksum of ref 8a1f3c::9f4e2a: "/app/dist": not found
------
 > [stage-1 3/5] COPY --from=builder /app/dist ./dist:
------
Dockerfile:24
--------------------
  22 |     WORKDIR /app
  23 |     COPY --from=builder /app/node_modules ./node_modules
  24 | >>> COPY --from=builder /app/dist ./dist
  25 |     CMD ["node", "dist/server.js"]
--------------------
ERROR: failed to solve: failed to compute cache key: failed to calculate checksum of ref 8a1f3c::9f4e2a: "/app/dist": not found
```

### [nodejs] TypeError — lines 45-48
```
TypeError: Cannot read properties of undefined (reading 'signingSecret')
    at verifyWebhookConfig (/app/src/webhooks/stripe.ts:31:38)
    at async bootstrapWebhooks (/app/src/webhooks/index.ts:14:5)
    at async startServer (/app/src/server.ts:52:3)
```
````

---

## Project Layout

```text
log_debugger/
├── src/
│   ├── index.ts                  # Stdio MCP CLI entrypoint
│   ├── server.ts                 # McpServer tool, resource & prompt registrations
│   ├── types.ts                  # Shared TypeScript interfaces
│   ├── connectors/
│   │   ├── docker.ts             # Docker Engine HTTP API + CLI + stream demuxer
│   │   ├── github.ts             # GitHub Actions REST API + git remote detection
│   │   └── local.ts              # Local log discovery & bounded tail reader
│   ├── analyzer/
│   │   ├── parser.ts             # Multi-language stack trace extractor & deduplicator
│   │   └── diagnoser.ts          # 20-rule root-cause diagnoser & Markdown formatter
│   ├── utils/
│   │   └── text.ts               # ANSI stripping, secret redaction & path correlation
│   └── test/                     # node:test unit & end-to-end MCP suites
├── tests/fixtures/               # Sample Docker, Node.js, and GitHub Actions logs
├── examples/sample-logs/         # Additional sample crash logs
├── package.json
└── tsconfig.json
```
