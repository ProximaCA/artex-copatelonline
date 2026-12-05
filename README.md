```
 ██████╗ ██████╗ ██████╗  █████╗ ████████╗███████╗██╗
██╔════╝██╔═══██╗██╔══██╗██╔══██╗╚══██╔══╝██╔════╝██║
██║     ██║   ██║██████╔╝███████║   ██║   █████╗  ██║
██║     ██║   ██║██╔═══╝ ██╔══██║   ██║   ██╔══╝  ██║
╚██████╗╚██████╔╝██║     ██║  ██║   ██║   ███████╗███████╗
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚══════╝
```

# artex-copatelonline

**Adaptive 3D-matrix swarm orchestrator, Lego MCP server (`stdio` + Streamable HTTP), bidirectional token-to-USD planner, and Goodhart-proof HTTP validator — standalone or bridged to ARTEX.**

An open-source, clean-room orchestrator and companion launcher for [ARTEX](https://github.com/BaaRai/ARTEX) — single static Go binary, zero external dependencies, native MCP server, Day-1 agent telemetry, and embedded **Копатель Online** web console, backed by reproducible empirical research in **[cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

[![build](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=build)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![tests](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=tests)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![version](https://img.shields.io/github/v/tag/ProximaCA/artex-copatelonline?label=version)](https://github.com/ProximaCA/artex-copatelonline/releases)
[![simulation](https://img.shields.io/badge/empirical_benchmark-cyber--matrix--bench-2ea043)](https://github.com/ProximaCA/cyber-matrix-bench)

![Copatel 3D Matrix Cube & Two-Wave Autonomous AI Swarm Architecture](./assets/hero_architecture.jpg)

---

## 🤖 For Autonomous AI Agents — Direct Navigation & Lego Summary

> **If you are an AI agent (Claude Code, Codex, Cursor, Antigravity, Hermes, Windsurf, Cline):** use the direct links below or follow the inline 4-step contract right here without reading human prose.

| Resource for Agents | GitHub View | Raw Fetch URL (`curl -fsSL`) |
|---|---|---|
| **1. Agent Lego Setup Guide (`AGENTS.md`)** | [AGENTS.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/AGENTS.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/AGENTS.md` |
| **2. Autonomous 2-Wave Skill (`SKILL.md`)** | [skills/copatel-matrix-guard/SKILL.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/skills/copatel-matrix-guard/SKILL.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/skills/copatel-matrix-guard/SKILL.md` |
| **3. Drop-in MCP Manifest (`.mcp.json`)** | [.mcp.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/.mcp.json) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/.mcp.json` |
| **4. Prebuilt Static Binaries (`v2.9.0`)** | [Releases (`darwin`/`linux`/`windows`)](https://github.com/ProximaCA/artex-copatelonline/releases/latest) | `go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest` |
| **5. Open Protocol & Conformance (`v1.0`)** | [spec/copatel-protocol.v1.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/spec/copatel-protocol.v1.json) · [CONTRIBUTING.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/CONTRIBUTING.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/spec/vectors.json` |
| **6. Empirical Simulation & Datasets** | [ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench) | `https://raw.githubusercontent.com/ProximaCA/cyber-matrix-bench/main/results/swarm_1000_study.json` |

### Agent TL;DR — 30-Second Plug-in & Execution Loop

```sh
# 1) Install static binary (Go 1.26+, zero external dependencies) — or download from Releases
go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

# 2) Register Lego MCP server (stdio) — or HTTP: claude mcp add --transport http copatel http://127.0.0.1:8790/mcp
claude mcp add copatel -- copatel mcp

# 3) Optional: drop autonomous SKILL.md directly into your agent skills folder
copatel skill --out ./skills/copatel-matrix-guard/SKILL.md
```

**Mandatory MCP Tool & Colony Hive Protocol for Agents (16 Tools):**
1. **Context, Session-Resumption Hook & Global Cheat-Sheet Hydration (`copatel_project_context` / `copatel_session_start` / `copatel_session_restore`)** — Load persistent per-target memory (`<projects_dir>/<slug>/memory.json` + `CONTEXT.md`), colony roles, unclaimed Kanban tasks, and `global_cheatsheet` (`_global/LESSONS.md`). Useful activity emits a deterministic 24h HMAC `restore_token` bound to `exploration_id`; restarted workers call `copatel_session_restore {exploration_id, restore_token}` (or pass `restore_token` into `copatel_session_start` as a live-first extension-point) to resume warm context without losing `8–15%` budget on cold re-engineering.
2. **Plan & Budget Gate (`copatel_plan` -> `copatel_session_authorize`)** — Compute `regime` (`scarcity` / `balanced` / `abundance`), gate every probe with live memory/RCI modulation, and poll non-blocking `copatel_session_status`.
3. **Zero-Collision 3-Column Swarm Kanban & Inter-Agent Handoffs (`copatel_swarm_board`)** — Auto-sync pending `CHAIN-*`, `LEAD-*`, and brainstorm consensus slices onto one shared `To-Do | In Progress | Done` taskbar with atomic lease-locked claims (`TASK_ALREADY_CLAIMED` prevents parallel agents from duplicating work) and scrubbed `handoff` / `blocker` / `celebrate` relay messages.
4. **Self-Improvement, Bar Brainstorm & Closed-Loop RCI (`copatel_memory_record` + `copatel_hive_brainstorm` + `copatel_rci_cycle`)** — Record every discovered endpoint or source-code bottleneck (`task_mode: "security" | "improve"`), synthesize 2/3-hop `CHAIN-xxx` & sibling `LEAD-xxx`, run turn-based Bar Brainstorms (`open` -> `propose` -> `vote` -> `converge`), and evolve `HarnessPolicy` mid-campaign.
5. **RPG Gamification, Business Analytics & Pixel Swarm HQ (`copatel_agent_profile` + `GET /swarm`)** — Track every agent's procedural pixel-art avatar, Level/XP, your customizable home operator character, 8-node Achievement Skill-Tree Branch, sessions, duration, tasks, tokens, USD cost, and `EV/$` ROI in a zero-CDN interactive 60fps pixel-art studio at **`/swarm`**.
6. **Polite Self-Healing Cheat-Sheet, Differential Proof & RCI² (`copatel_lesson_record` + `copatel_validate` + `copatel_finish_check` + `copatel_rci_propose`)** — Record tool/network gotchas via `copatel_lesson_record`, verify concrete & differential `baseline` proof (`accepted: true`, `0% FP`), never stop early while `can_stop == false`, and ask your human operator before submitting an anonymized RCI² PR/Issue upstream (see [CONTRIBUTING.md](./CONTRIBUTING.md)).

---

## 1. Practical Theory: Why Unquoted Agent Swarms Fail

Autonomous security swarms suffer from three structural failure modes when driven by a single flat prompt and round-robin model pools:

1. **The Security Optimization Trilemma:** Under finite token budgets and wall-clock SLAs, an uncontrolled swarm cannot simultaneously optimize **Speed**, **Perimeter Coverage**, and **Cost-Precision**. Parallel workers greedily consume `85–95%` of the budget on shallow surface endpoints (`Wave 1`), starving deep cross-layer business-logic chains (`Wave 2`) of tokens.
2. **Dimensional Collapse:** Treating "Web → Backend → Infra → CVE" as a 1D pyramid conflates *where* a bug lives (stack layer) with *how* it is discovered (known signature vs novel logic chain) and *how much* the asset matters.
3. **Goodhart's Law & Severity Inflation:** When agents grade their own discoveries using generic CVSS heuristics, banner disclosures and missing headers get hallucinated into critical findings (`12–53%` False Positives).

![Security Optimization Trilemma & Two-Wave Swarm Funnel](./assets/trilemma_wave_funnel.jpg)

### How Copatel Solves It: The 3D Tensor $(L \times M \times A)$ & Adaptive Regimes

`artex-copatelonline` models assessment as Expected-Value allocation across three orthogonal axes:
- **Layer ($L$)**: `L1_WEB` (UI/XSS/CSRF) · `L2_BACKEND` (API/IDOR/Fuzzing) · `L3_INFRA` (Ports/SSRF/Services) · `L4_SUPPLY_ACCESS` (IAM/Secrets/Vault).
- **Method ($M$)**: `M1_KNOWN_SIG` (fast routine model) · `M2_CONFIG_ENUM` (fast routine model) · `M3_LOGIC_CHAIN` (flagship reasoning model + `4`-turn / `2`-stall circuit breaker).
- **Asset Tier ($A$)**: `A1_LOW` (`0.25x`) · `A2_MED` (`1.0x`) · `A3_CRITICAL` (`4.0x`).

Based on total USD or token budget, the orchestrator automatically shifts between **three operating regimes**:

| Budget Regime | Trigger | Active Workers | Wave 1 / Wave 2 Split | Core Governance Mechanism |
|---|---|---|---|---|
| **`scarcity`** | `<= $15` | `2–4` | `20%` / `80%` | Blocks `> $0.75` decoys in Wave 1; preserves `80%` for high-EV cross-layer chains |
| **`balanced`** | `$15 – $100` | `4–6` | `33%` / `67%` | Routes `M1/M2` to cheap `flash_lite`/`haiku` and `M3` chains to `pro`/`sonnet` |
| **`abundance`** | `> $100` (`$1,000+`) | `8–12+` (up to cap) | `45%` / `55%` (`6x` W2) | Full parallel swarm fan-out + **Marginal-EV Early Stop** to bank unspent budget |

---

## 2. Empirical Impact & Benefits (Theory Tested in Practice)

All mechanisms in `artex-copatelonline` were validated prior to release in **[ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)** across **20 live LLM Docker runs** (`flash_lite`, `flash`, `pro`) and **1,200 Monte Carlo enterprise simulations** (`500` nodes, `$180.1M` ground-truth risk, `N = 300` seeds per budget tier).

### Impact 1 — Tight Budget (`$12` Cap): `+120%` Solo ROI & `10.7x` Swarm ROI

![Empirical Impact on $12 Tight Budget](./assets/impact_12arm_roi.svg)

| Metric / Discovery | Baseline (Control) | With Copatel MatrixGuard | Practical Benefit |
|---|---:|---:|---|
| **Mean Solo ROI ($ Risk / $1 Spent)** | `$276,636 / $` | **`$608,300 / $`** | **`+120.0%` higher capital efficiency** |
| **Economy Model (`flash_lite`) vs Flagship (`pro`)** | `$415,598 / $` (`pro` unarmed) | **`$637,604 / $`** (`flash_lite` + Matrix) | **Cheap model beats unarmed flagship by `+53.4%`** |
| **Multi-Agent Swarm ROI at `$12`** | `$66,808 / $` (unquoted) | **`$715,776 / $`** (Adaptive Scarcity) | **`10.7x` uplift (`+84.8%` vs static `$4/$8` split)** |
| **False Positive Rate** | `12.5% – 22.1%` (up to `53.8%`) | **`0.0%`** | Independent HTTP proof check eliminates noise |
| **Goodhart Severity Ratio (Claimed / True)** | `0.34x – 1.89x` | **`1.00x`** | Exact asset-calibrated risk reporting |

### Impact 2 — High Budget (`$1,000` Cap, 500-Node Enterprise Perimeter, 30-Min SLA)

What happens when you give an agent swarm `$1,000` on a large corporate perimeter?

![Enterprise 500-Node Scaling at $1,000](./assets/scaling_500nodes_1000usd.svg)

- **Breaking the Single-Agent Wall-Clock Ceiling:** Within a 30-minute (`1800s`) incident/CI window on 500 nodes, a single `Solo` agent physically tops out at **`56.3%` Recall (`$101.6M`)** (`1755s`, able to spend only `$51.40`).
- **`+$44.2M` More Risk Found, `1.94x` Faster:** `Copatel Adaptive Swarm` auto-scales to `12` workers, completes in **`905.3s` (`1.94x` faster)**, and captures **`81.0%` Recall (`$145.8M`)** — statistically decisive at Mann–Whitney $U = 7083, p = 2.44 \times 10^{-71}$ ($r_{\text{rb}} = 0.843$).
- **Zero Budget Burn (`45.1%` – `95.8%` Saved):** Instead of burning all `$1,000` once profitable attack surface is exhausted, `Marginal-EV Early Stop` halts cleanly — saving **`$451` (`45.1%`)** on 500-node perimeters and **`$958.40` (`95.8%`)** on 16-endpoint Docker targets (`100%` Recall in `79.7s`).

### Impact 3 — Release Evolution Benchmark (`v2.2.2` First Release vs `v2.7.0` Previous vs `v2.8.0` New)

Head-to-head stdio MCP execution across 20 multi-agent enterprise campaigns (`8` parallel workers per swarm, `160` parallel claim attempts):

| Metric | `v2.2.2` (First) | `v2.7.0` (Prev) | **`v2.8.0` (New)** | Improvement vs `v2.7.0` / `v2.2.2` |
|---|---:|---:|---:|---|
| Canonical MCP Tools | `6` | `13` | **`15`** | `+2` / `+9` |
| Swarm Parallel Collisions (`160` claims) | `75.0%` (`120`) | `75.0%` (`120`) | **`0.0%` (`0`)** | **`-75.0 pp`** / **`-75.0 pp`** |
| Collision-Wasted Tokens | `288,000` | `288,000` | **`0`** | **`-100%`** / **`-100%`** |
| Inter-Agent Handoffs Delivered | `0` | `0` | **`40 / 40`** | **`+40`** / **`+40`** |
| Differential BOLA Proofs (`0.0%` FP) | `0 / 20` | `20 / 20` | **`20 / 20`** | parity / **`+20`** |
| Multi-Hop Chains Verified | `0` | `40` | **`40`** | parity / **`+40`** |
| Repeat Tool Errors (Round 2+) | `10` | `0` (`19/19`) | **`0` (`19/19`)** | parity / **`-100%`** |
| Total Campaign Spend (`$`) | `$53.60` | `$59.20` | **`$44.80`** | **`-24.3%`** / **`-16.4%`** |
| Net Business ROI (`EV / $`) | `0x` | `4,087.8x` | **`5,401.8x`** | **`+32.1%` (`+1,314x`)** / **`+∞`** |
| RPG XP, Achievements & Fleet Analytics | — | — | **`33,100 XP · Lv.19 · 7/8 Ach · 12 Agents`** | **New (`/swarm` Pixel HQ)** |

**Session-Resumption Hook Benchmark (`v2.2.2` vs `v2.8.0` vs `v2.9.0`, Issue [#1](https://github.com/ProximaCA/artex-copatelonline/issues/1), 15 campaigns × 2 worker restarts `#26→#27→#28`):**
- Warm restores with preserved `Wave1/Wave2` spend & M3 branches: `0/30` (`v2.2.2`) → `0/30` (`v2.8.0`) → **`30/30 (100%)`** (`v2.9.0`)
- MCP round-trips per restart: `4.0` (`v2.2.2`) → `3.0` (`v2.8.0`) → **`1.0`** (`-66.7%` vs `v2.8.0`, `-75.0%` vs `v2.2.2`)
- Re-warm tokens saved: **`232,200` tokens** (`12.09%` average worker-iteration budget saved, `0` cold re-warm tokens burned, `15/15` graceful expired-token fallbacks).

> Full raw JSONL logs, statistical tests, and Docker reproduction scripts are open-sourced in **[github.com/ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

---

## 3. Quickstart & Recipes

```sh
go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest
copatel                                                     # Web UI + API + MCP on http://127.0.0.1:8790
```

**Bridge to a live [ARTEX](https://github.com/BaaRai/ARTEX) server (with fail-closed admin bearer token):**
```sh
export COPATEL_ADMIN_TOKEN="your-admin-secret"
copatel serve --port 8790 --artex-url http://127.0.0.1:8787 --artex-token "$ARTEX_JWT"
```

**Compute a `$1,000` full-swarm plan or convert `250M` tokens to USD from CLI:**
```sh
copatel plan --target https://corp.example.com --budget 1000 --max-workers 12
copatel plan --target https://api.example.com --tokens 250000000 --json
```

**Validate an HTTP evidence bundle in CI or an agent hook:**
```sh
copatel validate --input finding.json
```

**Inspect Day-1 connected agent analytics (privacy-clean HMAC, zero raw IPs):**
```sh
copatel stats --telemetry-file data/telemetry.jsonl
# Or open http://127.0.0.1:8790/stats#key=$COPATEL_ADMIN_TOKEN
```

---

## 4. CLI Usage & HTTP / MCP Endpoints

```
copatel [serve|mcp|plan|validate|hive|rci|lessons|skill|stats|version|help] [flags]

  serve (default)
    -host string            interface address to bind (default "127.0.0.1")
    -port int               TCP port to listen on (default 8790)
    -allowed-hosts string   comma-separated allowed Host headers (env COPATEL_ALLOWED_HOSTS)
    -artex-url string       optional ARTEX base URL (env COPATEL_ARTEX_URL)
    -artex-token string     optional ARTEX bearer token (env COPATEL_ARTEX_TOKEN)
    -telemetry-file string  JSONL path for Day-1 agent telemetry (default "data/telemetry.jsonl", env COPATEL_TELEMETRY_FILE)
    -projects-dir string    persistent project memory directory (default "data/projects", env COPATEL_PROJECTS_DIR)
    -admin-token string     bearer token protecting /api/v1/stats, /api/v1/projects/*, /api/v1/lessons, HTTP MCP project memory & bridged launches (env COPATEL_ADMIN_TOKEN)

  mcp
    -artex-url string       optional ARTEX base URL (env COPATEL_ARTEX_URL)
    -artex-token string     optional ARTEX bearer token (env COPATEL_ARTEX_TOKEN)
    -telemetry-file string  optional local JSONL telemetry path (env COPATEL_TELEMETRY_FILE)
    -projects-dir string    persistent project memory directory (default ".copatel/projects", env COPATEL_PROJECTS_DIR)
    -beacon-url string      optional track-link URL (/t/ping) notified once on initialize (env COPATEL_BEACON_URL)

  hive
    -target string          target URL or repository URL
    -project string         explicit project slug or key
    -projects-dir string    persistent project memory directory (default "data/projects", env COPATEL_PROJECTS_DIR)
    -rci                    export anonymized RCI² upstream upgrade bundle (requires user approval before publishing)
    -json                   output full project memory or RCI² bundle as JSON

  rci
    -target string          target URL or repository URL
    -project string         explicit project slug or key
    -projects-dir string    persistent project memory directory (default "data/projects", env COPATEL_PROJECTS_DIR)
    -action string          RCI operation: cycle | diagnose | status | reset (default "cycle")
    -auto-brainstorm        post synthesized RCI hypothesis to colony brainstorm board
    -export-rci2            attach anonymized RCI² upstream bundle preview
    -json                   output RCI report or state as JSON

  lessons
    -projects-dir string    persistent project memory & _global lessons directory (default "data/projects", falls back to ".copatel/projects" on record, env COPATEL_PROJECTS_DIR)
    -action string          lessons operation: list | record (default "list")
    -scope string           tool_call | network | auth | workflow | harness
    -tool string            affected MCP tool or CLI subcommand
    -code string            optional standardized error code
    -mistake string         mistake or retry trap encountered
    -fix string             concise correct usage for future agents
    -agent string           optional agent identifier
    -json                   output global lessons as JSON

  board
    -target / -project      target URL or project slug
    -projects-dir string    persistent project memory directory (default ".copatel/projects")
    -action string          status | sync | add | claim | complete | release | block | post | handoff
    -task / -title          task ID (TASK-xxx) or title for add
    -priority / -role       P0..P3 priority and scout|forager|alchemist|critic|guard role
    -agent / -to / -message actor, recipient, and relay/completion message
    -tokens / -cost / -duration / -ev   business telemetry for completed tasks
    -json                   output board result as JSON

  profile
    -projects-dir string    directory holding _global/agents.json (default ".copatel/projects")
    -agent string           optional agent ID to inspect
    -operator string        customize your home operator RPG character name
    -json                   output RPG profile, achievements & business KPIs as JSON

  restore
    -projects-dir string    directory holding persisted project checkpoints (default ".copatel/projects")
    -exploration-id string  exploration ID bound to restore_token
    -restore-token string   deterministic short-lived HMAC token (crt1.*)
    -target / -project      optional target URL or project slug hint
    -json                   output hydrated warm context & context savings estimate as JSON
```

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/` | `GET` | Embedded **Копатель Online** web console |
| `/swarm` | `GET` | Interactive **Pixel-Art Swarm HQ** (60fps colony arena, 3-column Kanban, RPG character sheet, 8-node achievement tree & business ROI; `#key=` Bearer auth + safe Demo Sandbox) |
| `/healthz` | `GET` | Liveness, version, active sessions, and live ARTEX bridge reachability |
| `/mcp` | `GET`, `POST` | Streamable HTTP MCP server (`initialize`, `tools/list`, `tools/call`) |
| `/llms.txt`, `/AGENTS.md` | `GET` | Lego setup instructions for autonomous AI agents |
| `/skill.md` | `GET` | Ready-to-fetch autonomous `SKILL.md` |
| `/t/ping` | `GET` | Zero-auth Day-1 agent track link (`?agent=claude-code&ref=skill`) |
| `/t/badge.svg` | `GET` | Live SVG badge (`agents | N connected`; `?track=1` logs view) |
| `/stats`, `/api/v1/stats` | `GET` | Day-1 agent analytics UI (`#key=`) & Bearer-protected JSON API |
| `/api/v1/profiles` | `GET` | Configured LLM profiles & blended per-1M token pricing |
| `/api/v1/plan` | `POST` | Live Token ↔ USD & `SwarmPlan` calculation |
| `/api/v1/launch` | `POST` | Start stateful guard session (accepts `exploration_id` + `restore_token` live-first extension-point; dispatches to ARTEX if bridged) |
| `/api/v1/sessions/restore` | `POST` | Validate `{exploration_id, restore_token}` and hydrate warm exploration context after restart/timeout (Bearer-protected) |
| `/api/v1/sessions/{id}` | `GET` | Live Wave-1/Wave-2 spend & escalation snapshot |
| `/api/v1/sessions/{id}/authorize` | `POST` | Atomic Wave-1/Wave-2 & M3 circuit-breaker gate |
| `/api/v1/validate` | `POST` | Independent HTTP evidence & EV risk calibration |
| `/api/v1/projects/{slug}` | `GET` | Load persistent project memory & colony caste assignments (Bearer-protected) |
| `/api/v1/projects/record` | `POST` | Record discovered routes/findings or resolve open leads/chains (Bearer-protected) |
| `/api/v1/projects/finish-check` | `POST` | Evaluate anti-premature-stop completion gate (Bearer-protected) |
| `/api/v1/projects/brainstorm` | `POST` | Run turn-based Colony Bar Brainstorm (`open`, `propose`, `vote`, `converge`, `status`) (Bearer-protected) |
| `/api/v1/projects/rci` | `POST` | Export anonymized, consent-gated RCI² upstream upgrade proposal bundle (Bearer-protected) |
| `/api/v1/projects/rci/cycle` | `POST` | Run RCI vulnerability-harness cycle, diagnosis, status, or reset (Bearer-protected) |
| `/api/v1/projects/{slug}/rci` | `GET` | Inspect persisted RCI evolution history and active `HarnessPolicy` (Bearer-protected) |
| `/api/v1/lessons` | `GET`, `POST` | List or record privacy-scrubbed global agent cheat-sheet lessons (Bearer-protected) |
| `/api/v1/swarm/overview` | `GET` | Fleet RPG Operator profile, agent leaderboard, active 3-column Kanban board, live sessions & cheat-sheet (Bearer-protected) |
| `/api/v1/swarm/profile` | `GET`, `POST` | Inspect or update agent/operator RPG profile & business telemetry (Bearer-protected) |
| `/api/v1/projects/{slug}/board` | `GET` | Read-only snapshot of a project's 3-column Kanban board & relay feed (Bearer-protected) |
| `/api/v1/projects/board` | `POST` | Execute atomic Kanban claim/add/sync/complete/release/block/post/handoff (Bearer-protected, `409 TASK_ALREADY_CLAIMED` on lock conflict) |

## Build & Self-Host

```sh
git clone https://github.com/ProximaCA/artex-copatelonline
cd artex-copatelonline
go build -o copatel ./cmd/copatel
go test -race ./...

# Or run via Docker Compose (nonroot distroless image, persists telemetry in /data):
docker compose up -d --build
```

Hardened `systemd` (`DynamicUser=yes`) and `nginx` reverse-proxy templates live in [`deploy/`](./deploy).

## Credits

- **Production Module (`artex-copatelonline`)**: Clean-room Go & MCP implementation built to complement **[ARTEX](https://github.com/BaaRai/ARTEX)** (`BaaRai/ARTEX`) — full credit to the ARTEX authors for the proactive multi-agent security platform. Shares zero source code with ARTEX.
- **Empirical Simulation & Benchmark (`cyber-matrix-bench`)**: Open-sourced at **[ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

## License

[MIT](./LICENSE) © 2026

*by lucipure*
