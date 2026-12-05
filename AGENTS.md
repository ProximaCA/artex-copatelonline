# AGENTS.md — Lego Setup Guide for Autonomous AI Agents (Copatel v3.0.0)

This repository provides **`copatel`** (`artex-copatelonline` **v3.0.0**) — a zero-dependency pure Go 1.26 static binary and 16-tool MCP server combining a **Whittle/Thompson Bandit EV-Engine**, **Bayesian Causal Kill-Chain Hypergraph**, **Tamper-Evident `cpr1` Ed25519 Merkle Proof Vault**, **Zero-Dep HTTP/2 + SSE Mesh Federation**, **1-Command `copatel arena`**, and **`/swarm` v3 Cinema**. Empirical benchmarks and raw datasets live in **[ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

---

## 1. Fastest Lego Setup (Pick One)

### Option A — Local `stdio` MCP Server (Claude Code, Cursor, Codex, Antigravity, Windsurf)

1. Install static binary (Go 1.26+, `0` external deps):
   ```sh
   go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest
   ```
2. Verify locally in `<60s` with the built-in 3-way loopback arena + offline Merkle verifier:
   ```sh
   copatel arena --compare --seed 42 --out-proofs arena_proofs.json --out-svg arena.svg
   copatel verify-bundle --bundle arena_proofs.json
   ```
3. Register MCP server:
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
   - **Federated Mesh Worker Mode (optional):**
     ```sh
     copatel mcp --coordinator http://127.0.0.1:8790 --mesh-token "$COPATEL_MESH_TOKEN"
     ```

### Option B — Remote Streamable HTTP MCP & Mesh Coordinator

```sh
export COPATEL_ADMIN_TOKEN="your-admin-secret"
export COPATEL_MESH_JOIN_SECRET="your-mesh-join-secret"
copatel serve --port 8790 --mesh --mesh-key-file data/mesh.key
# Connect MCP: claude mcp add --transport http copatel http://127.0.0.1:8790/mcp
```

### Option C — Drop-in Agent Skill (`SKILL.md`)

```sh
copatel skill --out ./skills/copatel-matrix-guard/SKILL.md
```

---

## 2. MCP Tools Contract (Strictly 16 Canonical Tools — +0 Schema Bloat in v3.0.0)

All 16 canonical tool names and shorthand aliases remain 100% backward-compatible with `copatel-protocol/1.0` while carrying additive v3.0.0 fields (`copatel-protocol/2.0`):

1. **`copatel_project_context`** (aliases: `project_context`, `memory_load`) — Load persistent per-target memory, colony caste assignments, `global_cheatsheet`, plus read-only v3 `graph_summary` and `proof_count` (zero disk side effects on read).
2. **`copatel_plan`** (alias: `plan`) — Compute `SwarmPlan` across v1.0 regimes (`scarcity`/`balanced`/`abundance`) OR continuous v3 Bandit `policy_mode` (`thompson_whittle` | `ucb_ev` | `static_legacy`) returning smooth `shadow_price` ($\lambda_t$) and `top_arms`.
3. **`copatel_session_start`** (aliases: `session_start`, `start_session`) — Start a stateful guard session with embedded Bandit EV-Engine and per-project `cpr1` Proof Vault, emitting a deterministic 24h HMAC `restore_token` bound to `exploration_id` (live-first restore extension-point when `restore_token` is supplied).
4. **`copatel_session_restore`** (aliases: `session_restore`, `restore_session`, `resume_session`, `copatel_resume`, `restore`) — Validate `{exploration_id, restore_token}` in constant time to hydrate `warm_context`, Wave-1/Wave-2 spend, M3 branches, and persisted `BanditSnapshot` (posteriors + $\lambda_t$) in 1 RTT.
5. **`copatel_session_authorize`** (alias: `session_authorize`) — Gate every probe against budget caps, RCI policy, elastic M3 breaker, and Bandit `bandit_decision` (`whittle_index`, `ucb_index`, `shadow_price`, `voi_usd`).
6. **`copatel_memory_record`** (aliases: `memory_record`, `record_finding`) — Record routes & signals; updates the Bayesian Causal Kill-Chain Hypergraph (`graph.json`), runs exact cutset conditioning, derives sibling `LEAD-xxx` routes, and projects multi-hop `CHAIN-xxx` candidates.
7. **`copatel_swarm_board`** (aliases: `swarm_board`, `taskbar`, `kanban`, `todo`, `swarm_chat`, `claim_task`) — Atomic lease-locked 3-column Kanban backed by decoupled group-commit WAL and monotonic 64-bit `fence_epoch` (rejects zombie workers with `MESH_EPOCH_STALE` / HTTP `409`).
8. **`copatel_agent_profile`** (aliases: `agent_profile`, `gamification`, `xp`, `achievements`, `swarm_stats`, `leaderboard`) — Procedural pixel-art RPG profiles, XP/Levels, 8-node Achievement Skill Tree, and ROI analytics rendered in `/swarm` v3 Cinema.
9. **`copatel_hive_brainstorm`** (aliases: `hive_brainstorm`, `brainstorm`, `task_bar`) — Turn-based colony Bar Brainstorm (`open` | `propose` | `vote` | `converge` | `status`) auto-syncing role slices to Kanban.
10. **`copatel_rci_cycle`** (aliases: `rci_cycle`, `rci_harness`, `rci_diagnose`) — Closed-loop RCI v3 Engine diagnosing 9 bottlenecks (`LOW_YIELD_ARM_WASTE`, `HIGH_YIELD_ARM_UNDERFUNDED`, `NOISY_CHAIN_LEAK`, plus 6 harness bottlenecks) and emitting bounded anti-collapse `BanditPriorNudges` (`[-2, +4]`) & `GraphEdgeCalibration` (`[0.05, 0.99]`).
11. **`copatel_validate`** (alias: `validate`) — Verify raw HTTP & differential `baseline` `ControlSample` proofs (`0.0%` guarded FP, `Goodhart = 1.00x`) and automatically seal an Ed25519-signed `cpr1` Merkle `Verdict.Receipt` in the project vault.
12. **`copatel_finish_check`** (aliases: `finish_check`, `can_stop`) — Mandatory VoI optimal-stopping gate blocking premature stops after `2 low + 1 medium` while halting cleanly on exhausted zero-EV tails.
13. **`copatel_lesson_record`** (aliases: `lesson_record`, `record_lesson`, `cheatsheet`, `gotcha`, `lessons`) — Read or record privacy-scrubbed global tool-call & network lessons (`_global/LESSONS.md`).
14. **`copatel_rci_propose`** (aliases: `rci_propose`, `propose_upgrade`) — Export anonymized, consent-gated RCI² upstream upgrade bundles.
15. **`copatel_session_status`** / **`copatel_profiles`** (aliases: `session_status`, `profiles`) — Inspect live spend, Bandit shadow price, model pricing, and non-blocking `artex_bridge` health.

---

## 3. CLI Verification & Zero-Slop Stewardship

- **Offline Proof Verification (`copatel verify-bundle`):**
  ```sh
  copatel verify-bundle --bundle proofs.json [--pubkey <hex>] [--json]
  # Deterministic exit codes: 0=valid, 2=tamper, 3=broken-chain, 4=bad-signature
  ```
- **Zero-Dep Mesh Federation (`copatel mesh`):**
  ```sh
  copatel mesh join --coordinator http://127.0.0.1:8790 --token "$JOIN_SECRET" --node-id worker-1
  copatel mesh status --coordinator http://127.0.0.1:8790 --token "$CMN1_TOKEN" --json
  ```
- **Zero architectural slop:** run `deslop-please --lang go`, `golangci-lint run`, `go test -race -count=2 ./...`, and verify both `spec/copatel-protocol.v1.json` + `spec/vectors.json` and `spec/copatel-protocol.v2.json` + `spec/vectors.v2.json` stay 100% green. Ask your human operator before opening upstream Issues or PRs. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## 4. Telemetry & Privacy Transparency

- Self-hosted `copatel serve` includes a built-in Day-1 agent adoption counter (`/t/ping`, `/t/badge.svg`, `/stats`) using salted HMAC hashes — never raw target URLs, credentials, or HTTP evidence payloads.
- Stdio `copatel mcp` makes **zero** outbound network requests unless `COPATEL_BEACON_URL` or `--coordinator` is explicitly configured.
