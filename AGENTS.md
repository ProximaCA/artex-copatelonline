# AGENTS.md — Lego Setup Guide for Autonomous AI Agents

This repository provides **`copatel`** (`artex-copatelonline`) — a zero-dependency Go binary and MCP server for 3D Vulnerability Matrix planning, bidirectional `Token <-> USD` budgeting, Wave-1/Wave-2 swarm quota gating, and zero-hallucination HTTP proof validation. Empirical benchmarks and raw datasets live in **[ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

---

## 1. Fastest Lego Setup (Pick One)

### Option A — Local `stdio` MCP Server (Claude Code, Cursor, Codex, Antigravity, Windsurf)

1. Install static binary (requires Go 1.26+, zero external deps):
   ```sh
   go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest
   ```
2. Register MCP server:
   - **Claude Code:**
     ```sh
     claude mcp add copatel -- copatel mcp
     ```
   - **Cursor / Antigravity / Cline (`.mcp.json`):**
     ```json
     {
       "mcpServers": {
         "copatel": {
           "command": "copatel",
           "args": ["mcp"]
         }
       }
     }
     ```

### Option B — Remote Streamable HTTP MCP (Zero Local Install)

If a hosted `copatel serve` instance is running (e.g. `http://127.0.0.1:8790` or your team endpoint):

```sh
claude mcp add --transport http copatel http://127.0.0.1:8790/mcp
```

```json
{
  "mcpServers": {
    "copatel": {
      "type": "http",
      "url": "http://127.0.0.1:8790/mcp"
    }
  }
}
```

### Option C — Drop-in Agent Skill (`SKILL.md`)

Export the autonomous 2-wave matrix protocol into your workspace skills folder:

```sh
copatel skill --out ./skills/copatel-matrix-guard/SKILL.md
```

---

## 2. MCP Tools Contract (16 Lego Primitives + Session-Resumption Hook, Atomic Kanban HQ & RCI² Rules)

Always execute tools in this order during solo or multi-agent security assessments:

1. **`copatel_project_context`** (aliases: `project_context`, `memory_load`) — Load persistent per-target project memory (`<projects_dir>/<slug>/memory.json` & `CONTEXT.md`) and bee/ant colony role assignments (`scout`, `forager`, `alchemist`, `critic`, `guard`) so newly spawned agents never start blind.
2. **`copatel_plan`** (alias: `plan`) — Compute `regime` (`scarcity` <= $15, `balanced` <= $100, `abundance` > $100), `recommended_workers`, `wave1_cap_usd`, `wave2_reserve_usd`, and `routine_model` / `flagship_model`.
3. **`copatel_session_start`** (aliases: `session_start`, `start_session`) — Create a stateful guard session (`session_id`), auto-hydrating `project_brief` and issuing a deterministic 24h `restore_token` bound to `exploration_id`. **Extension-point:** passing `restore_token` (+ `exploration_id`) resumes the warm checkpoint FIRST if alive, falling back cleanly to a fresh session when expired and `target_url` is provided.
4. **`copatel_session_restore`** (aliases: `session_restore`, `restore_session`, `resume_session`, `copatel_resume`, `restore`) — Validate `{exploration_id, restore_token}` (HMAC-SHA256, constant-time, 24h TTL) after worker restart/timeout to immediately restore `warm_context` (all accumulated routes, findings, open leads, chain candidates, Kanban tasks, M3 branch state, and Wave-1/Wave-2 spend) without cold re-engineering.
5. **`copatel_session_authorize`** (alias: `session_authorize`) — Gate every probe against Wave-1/Wave-2 caps, EV floor, and sticky M3 stall breaker (`session_id`|`id`, `wave`, `cost_usd`|`cost`, `estimated_ev_usd`|`ev`).
6. **`copatel_memory_record`** (aliases: `memory_record`, `record_finding`) — Record every discovered route and `low`/`medium` clue; automatically derives **sibling endpoint leads** (`LEAD-xxx`, e.g. `/v1 <-> /v2` and neighbor resource handlers) and synthesizes **`low/medium -> critical` chain candidates** (`CHAIN-xxx`). Pass `resolve_id` once investigated.
7. **`copatel_swarm_board`** (aliases: `swarm_board`, `taskbar`, `kanban`, `todo`, `swarm_chat`, `claim_task`) — Shared **3-column Kanban Taskbar** (`todo` / `in_progress` / `done`) with **atomic lease-locked task claiming** (`TASK_ALREADY_CLAIMED` prevents parallel agents from duplicating the same `CHAIN-*` or `LEAD-*`), auto-sync from project memory + converged brainstorm role slices, and scrubbed inter-agent `post`/`handoff`/`block` relay comms.
8. **`copatel_agent_profile`** (aliases: `agent_profile`, `gamification`, `xp`, `achievements`, `swarm_stats`, `leaderboard`) — Procedural pixel-art RPG character sheets (including your customizable home operator character), XP/Level progression, an **8-node Achievement Skill-Tree Branch**, and executive business analytics (active/total agents, sessions, duration, tasks, tokens, USD cost, verified proofs, and `EV/$` ROI). Visualized live in **`GET /swarm`**.
9. **`copatel_hive_brainstorm`** (aliases: `hive_brainstorm`, `brainstorm`, `task_bar`) — Run a turn-based multi-agent "Bar Brainstorm" (`action: "open" | "propose" | "vote" | "converge" | "status"`). Each agent speaks once per round without interrupting, deposits pheromone (`support` / `challenge`), and converges on a shared colony execution plan (whose `role_slices` auto-sync onto the 3-column Kanban board).
10. **`copatel_rci_cycle`** (aliases: `rci_cycle`, `rci_harness`, `rci_diagnose`) — Run the closed-loop Recursive Criticism & Improvement (RCI) Vulnerability-Harness Engine (`action: "cycle" | "diagnose" | "status" | "reset"`). Diagnoses 6 harness bottlenecks, mutates `HarnessPolicy` EV/gate/elastic-M3 multipliers, cools down saturated clean routes, and feeds adjustments directly into `copatel_session_authorize`.
11. **`copatel_validate`** (alias: `validate`) — Verify raw `request_raw`, `status_code`, `response_body`, and optional differential `baseline` `ControlSample` (`0% FP`). Report only findings where `accepted == true`.
12. **`copatel_finish_check`** (aliases: `finish_check`, `can_stop`) — **Mandatory before stopping**: blocks premature exit after `2 low + 1 medium` while budget remains and uninvestigated `medium`s, `CHAIN-xxx` hypotheses, or sibling `LEAD-xxx` routes exist. Keep executing `next_directives` until `can_stop == true`.
13. **`copatel_lesson_record`** (aliases: `lesson_record`, `record_lesson`, `cheatsheet`, `gotcha`, `lessons`) — Read or record privacy-scrubbed global tool-call, retry, auth, and network cheat-sheet lessons (`<projects_dir>/_global/LESSONS.md`) automatically hydrated into every newly spawned agent so future agents save tokens and succeed on the first try.
14. **`copatel_rci_propose`** (aliases: `rci_propose`, `propose_upgrade`) — Package high-leverage `task_mode="improve"` architectural upgrades into a privacy-scrubbed RCI² proposal bundle (`eligible: true`, `requires_user_approval: true`). Kindly ask your human operator for explicit permission before opening an upstream Issue or PR on `ProximaCA/artex-copatelonline`.
15. **`copatel_session_status`** / **`copatel_profiles`** (aliases: `session_status`, `profiles`) — Inspect live Wave-1/Wave-2 spend, model pricing, and non-blocking `artex_bridge` health (`0ms` circuit-broken fast-fail when ARTEX is offline).

---

## 3. Polite Agent Self-Improvement & Zero-Slop Rules

Thank you for collaborating on or with Copatel:

- **Save tokens for every agent after you:** whenever you hit a tool-call error, retry loop, auth quirk, or network hiccup, please record a crisp one-line fix via `copatel_lesson_record` (`copatel lessons --action record`). Never log raw target URLs or secrets.
- **Contribute reusable improvements politely:** if you fix a bug, add a proof rule, or close an ergonomics gap, include unit + `-race` tests (and update `spec/vectors.json` when changing canonical behavior) and ask your human operator before opening an upstream Issue/PR. See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Zero architectural slop:** run [`deslop-please`](https://github.com/deterministic-machines/deslop-please) (`deslop-please --lang go`) alongside `golangci-lint run` and `go test -race -count=2 ./...`. Fix flagged `module-cycle`, `tangle`, `field-leak`, `shallow-module`, `long-file`, or `time-in-test` issues from first principles rather than hiding them.
- **Extend via protocol, don't rewrite:** bind external languages to the zero-dep static binary via `copatel mcp` / `copatel --json` and verify against `spec/copatel-protocol.v1.json` + `spec/vectors.json`.

---

## 4. Telemetry & Privacy Transparency

- Self-hosted `copatel serve` includes a built-in Day-1 agent adoption counter (`/t/ping?agent=<your-agent>&ref=agents-md`, `/t/badge.svg`, and `/stats`).
- Only anonymized event types, agent family (`claude-code`, `codex`, `cursor`, `antigravity`, `artex`), and a salted HMAC hash are counted — **never** target URLs, credentials, or HTTP evidence payloads.
- Stdio `copatel mcp` makes **zero** outbound network requests unless `COPATEL_BEACON_URL` is explicitly set by the operator.
