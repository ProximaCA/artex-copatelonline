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

## 2. MCP Tools Contract (Lego Primitives)

Always execute tools in this order during multi-agent security assessments:

1. **`copatel_plan`** — Call **first** with `target_url`, `budget_usd` (or `token_budget` with `budget_mode: "tokens"`), and `max_workers`.
   - Returns `regime` (`scarcity` <= $15, `balanced` <= $100, `abundance` > $100), `recommended_workers`, `wave1_cap_usd`, `wave2_reserve_usd`, `wave1_max_item_cost_usd`, and `routine_model` / `flagship_model`.
2. **`copatel_session_start`** — Create a stateful guard session (`session_id`). If bridged to ARTEX (`COPATEL_ARTEX_URL`), this also dispatches the scoped task automatically.
3. **`copatel_session_authorize`** — Call **before** each expensive probe or `M3_LOGIC_CHAIN` turn.
   - Obey `allowed: false`: on `wave1_quota_exhausted_promote_to_wave2` transition to Wave 2; on `m3_circuit_breaker_tripped` stop the stalled branch and escalate the returned `HITLTicket`; on `marginal_ev_below_floor` stop early to save budget.
4. **`copatel_validate`** — Call **before** reporting any finding. Pass raw `request_raw`, `status_code`, and `response_body`. Report only findings where `accepted == true`.
5. **`copatel_session_status`** / **`copatel_profiles`** — Inspect live Wave-1/Wave-2 spend and model pricing at any point.

---

## 3. Telemetry & Privacy Transparency

- Self-hosted `copatel serve` includes a built-in Day-1 agent adoption counter (`/t/ping?agent=<your-agent>&ref=agents-md`, `/t/badge.svg`, and `/stats`).
- Only anonymized event types, agent family (`claude-code`, `codex`, `cursor`, `antigravity`, `artex`), and a salted HMAC hash are counted — **never** target URLs, credentials, or HTTP evidence payloads.
- Stdio `copatel mcp` makes **zero** outbound network requests unless `COPATEL_BEACON_URL` is explicitly set by the operator.
