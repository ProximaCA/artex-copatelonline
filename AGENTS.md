# AGENTS.md — Lego Setup Guide for Autonomous AI Agents (Copatel v3.2.0)

This repository provides **`copatel`** (`artex-copatelonline` **v3.2.0**) — a zero-dependency pure Go 1.26 static binary and strictly 16-tool MCP server combining **Zero-Code Proxy-Sidecar Swarm Dedup + Auto-Witness (`copatel run`)**, **Deterministic CI Fix-Verification (`copatel replay --expect-fixed` & `export-repro`)**, **Scoped Delta MCP Context**, **Empirical-Bayes Bandit EV-Engine**, **Smith–Kadane Causal Kill-Chain Hypergraph**, **Wire-Attested Ed25519 + RFC 6962 Merkle Proof Vault**, **Task-Body Resume**, **Provider `$/hour` Stop-Cock**, and **Zero-Dep CRDT Mesh v2**. Empirical benchmarks and raw datasets live in **[ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

---

## 1. Fastest Lego Setup (Pick One)

### Option A — Local `stdio` MCP Server (Claude Code, Cursor, Codex, Antigravity, Windsurf)

1. Install static binary (Go 1.26+, `0` external deps):
   ```sh
   go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest
   ```
2. Run zero-config onboarding & preflight diagnostics (prints absolute-path MCP JSON without mutating dotfiles unless `--write` is explicitly passed):
   ```sh
   copatel doctor
   copatel init --client claude    # or cursor | codex | antigravity | all
   ```
3. Verify locally in `<60s` with the built-in 3-way loopback arena + offline Merkle verifier + SARIF 2.1.0 exporter:
   ```sh
   copatel arena --compare --seed 42 --budget 6 --out-proofs arena_proofs.json --out-svg arena.svg
   copatel verify-bundle --bundle arena_proofs.json
   copatel export-report --bundle arena_proofs.json --format sarif --out arena.sarif.json
   ```
4. Register MCP server:
   - **Claude Code:**
     ```sh
     claude mcp add copatel -- copatel mcp
     ```
   - **Cursor / Antigravity / Cline (`.mcp.json` — or generate absolute path via `copatel init`):**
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

### Option B — Remote Streamable HTTP MCP, `/swarm` v4 Control UI & Mesh Coordinator

```sh
export COPATEL_ADMIN_TOKEN="your-admin-secret"
export COPATEL_MESH_JOIN_SECRET="your-mesh-join-secret"
export COPATEL_PROVIDER_HOURLY_CAPS="anthropic=15,openai=20,global=40"
copatel serve --port 8790 --mesh --mesh-key-file data/mesh.key
# Open /swarm v4 Cinema & Operator Controls: http://127.0.0.1:8790/swarm
# Connect MCP: claude mcp add --transport http copatel http://127.0.0.1:8790/mcp
```

### Option C — Wire-Attested Intercept Proxy (`copatel proxy`) & Drop-in `SKILL.md`

```sh
# Local loopback HTTP/HTTPS intercept proxy hashing real upstream wire bytes + TLS peer cert SHA-256:
copatel proxy --listen 127.0.0.1:8890 --allow-hosts target.example.com --rps 10

# Export autonomous SKILL.md:
copatel skill --out ./skills/copatel-matrix-guard/SKILL.md
```

---

## 2. MCP Tools Contract (Strictly 16 Canonical Tools — Compact Scoped Diet in v3.2.0)

Serialized `tools/list` stays under `15,500 B` (`14,679 B`, strictly 16 tools) while retaining **100% runtime alias acceptance** (`copatel-protocol/1.0`, `2.0`, and `3.0`), crisp JSON Schema `enum` + flat `required` constraints, and MCP `2025-03-26` `annotations` (`readOnlyHint`/`idempotentHint`). As of `v3.2.0`, `copatel_project_context` and `copatel_session_restore` support `scope`, `max_leads` (default `15`), `since_seq` (`unchanged: true` fast-path), and `include_resolved`, while `copatel_swarm_board` mutations omit the full `board.tasks` array by default (`include_board: true` returns full snapshot; `strict_role: true` enforces exact-role claims with explicit `claim_status`):

1. **`copatel_project_context`** (aliases: `project_context`, `memory_load`) — Load persistent per-target memory, colony caste assignments, `global_cheatsheet`, plus read-only `graph_summary` and `proof_count` (zero disk side effects on read).
2. **`copatel_plan`** (alias: `plan`) — Compute `SwarmPlan` with smooth $C^\infty$ adaptive budget scaling, unbiased Wave-1 share, `policy_mode` (`thompson_whittle` | `ucb_ev` | `static_legacy`), auto-applied persisted `RoleModels`, `shadow_price` ($\lambda_t$), and `top_arms`.
3. **`copatel_session_start`** (aliases: `session_start`, `start_session`) — Start a stateful guard session with Empirical-Bayes Bandit EV-Engine, `cpr2` Proof Vault, persisted `RoleModels`, fail-closed Provider `$/hour` Stop-Cock check, `repo://`/`local://` support in `task_mode="improve"`, and deterministic 24h HMAC `restore_token`.
4. **`copatel_session_restore`** (aliases: `session_restore`, `restore_session`, `resume_session`, `copatel_resume`, `restore`) — Validate `{exploration_id, restore_token}` (and optional `task_id` for Task-Body Resume) to hydrate `warm_context`, `resume_body` (`facts`, `leads`, `dead_ends`, `scratchpad`), Wave-1/Wave-2 spend, M3 branches, and `BanditSnapshot` in 1 RTT.
5. **`copatel_session_authorize`** (alias: `session_authorize`) — Gate every probe against fail-closed rolling 60m Provider `$/hour` Stop-Cock (`PROVIDER_HOURLY_BUDGET_EXCEEDED` / `EMERGENCY_STOP_ACTIVE`), Wave-1/Wave-2 caps, RCI policy, elastic M3 breaker, and Bandit `bandit_decision` (`whittle_index`, `ucb_index`, `shadow_price`, `voi_usd`).
6. **`copatel_memory_record`** (aliases: `memory_record`, `record_finding`) — Record routes & signals; updates the Tarjan-pruned Bayesian Causal Kill-Chain Hypergraph (`graph.json`), derives sibling `LEAD-xxx` routes, and projects multi-hop `CHAIN-xxx` candidates.
7. **`copatel_swarm_board`** (aliases: `swarm_board`, `taskbar`, `kanban`, `todo`, `swarm_chat`, `claim_task`) — Atomic lease-locked 3-column Kanban backed by compact delta group-commit WAL, monotonic 64-bit `fence_epoch` (`409 MESH_EPOCH_STALE`), and **Task-Body Resume** (`checkpoint` / `reclaim` / `resume` preserving `resume_body` across worker timeouts).
8. **`copatel_agent_profile`** (aliases: `agent_profile`, `gamification`, `xp`, `achievements`, `swarm_stats`, `leaderboard`) — Procedural 5-caste pixel-art RPG profiles, XP/Levels, 8-node Achievement Skill Tree, and ROI analytics rendered in `/swarm` v4 Cinema.
9. **`copatel_hive_brainstorm`** (aliases: `hive_brainstorm`, `brainstorm`, `copatel_brainstorm`, `task_bar`) — Turn-based colony Bar Brainstorm (`open`/`start` | `propose` | `vote` | `converge`/`consensus` | `status`) returning explicit `bar_id`/`proposal_id` and auto-syncing role slices to Kanban.
10. **`copatel_rci_cycle`** (aliases: `rci_cycle`, `rci_harness`, `rci_diagnose`) — Closed-loop RCI v4 Engine with **M5 idempotent KL-trust-region anchored priors** (`ApplyAnchoredPrior`), auto-rollback on score regressions, dead-end cooldowns, and `ModeImprove` engineering remediations.
11. **`copatel_validate`** (alias: `validate`) — Verify raw HTTP, differential `baseline`, and optional two-sample `second_control_body` auto-volatile JSON diff proofs (`0.0%` guarded FP, `Goodhart = 1.00x`, non-blocking `NormalizeLayer`/`NormalizeMethod` warnings) and auto-seal Ed25519 `cpr1`/`cpr2` Merkle `Verdict.Receipt`.
12. **`copatel_finish_check`** (aliases: `finish_check`, `can_stop`) — Mandatory Smith–Kadane multi-step Lookahead VoI optimal-stopping gate blocking premature stops on live multi-hop chains while halting cleanly on exhausted zero-EV tails.
13. **`copatel_lesson_record`** (aliases: `lesson_record`, `record_lesson`, `cheatsheet`, `gotcha`, `lessons`) — Read or record privacy-scrubbed, raw-ID-fingerprinted global lessons (`_global/LESSONS.md`).
14. **`copatel_rci_propose`** (aliases: `rci_propose`, `propose_upgrade`) — Export anonymized, consent-gated RCI² upstream upgrade bundles (optionally verified with before/after `cpr1` bundles via CLI).
15. **`copatel_session_status`** (aliases: `session_status`, `get_session_status`) — Inspect live Wave-1/Wave-2 spend, Bandit shadow price, remaining caps, and non-blocking `artex_bridge` health.
16. **`copatel_profiles`** (aliases: `profiles`, `list_profiles`) — List available LLM model profiles and blended per-1M token USD pricing (supporting `--pricing-file` overrides).

---

## 3. Runtime Controls, CLI Verification & Zero-Slop Stewardship

- **Per-Role Model Config & Global Provider `$/hour` Stop-Cock (No SQL — Atomic `0600` JSON + `/swarm` UI):**
  ```sh
  curl -H "Authorization: Bearer $COPATEL_ADMIN_TOKEN" http://127.0.0.1:8790/api/v1/swarm/config
  curl -X PUT -H "Authorization: Bearer $COPATEL_ADMIN_TOKEN" -H "Content-Type: application/json" \
    -d '{"role_models":{"scout":"gemini-2.5-flash","alchemist":"claude-sonnet-4"},"provider_hourly_caps":{"anthropic":15,"global":40},"emergency_stop":false}' \
    http://127.0.0.1:8790/api/v1/swarm/config
  ```
- **Offline Proof Verification & Report Export (`copatel verify-bundle` & `copatel export-report`):**
  ```sh
  copatel verify-bundle --bundle proofs.json [--pubkey <hex>] [--require-wire-attested] [--min-witnesses 1] [--json]
  # Deterministic exit codes: 0=valid, 2=tamper, 3=broken-chain, 4=bad-signature
  copatel export-report --bundle proofs.json --format sarif|h1|ghsa --out report.sarif.json
  ```
- **Zero-Dep Mesh v2 Federation, CRDT Sync & Revocation (`copatel mesh`):**
  ```sh
  copatel mesh join --coordinator http://127.0.0.1:8790 --token "$JOIN_SECRET"   # auto-sanitizes .local / FQDN hostnames
  copatel mesh status --coordinator http://127.0.0.1:8790 --token "$CMN1_TOKEN" --json
  copatel mesh revoke --coordinator http://127.0.0.1:8790 --token "$JOIN_SECRET" --node-id worker-1 --reason "rotated"
  ```
- **Zero architectural slop:** run `deslop-please --lang go`, `golangci-lint run`, `go test -race -count=2 ./...`, and verify `spec/copatel-protocol.v1.json`, `spec/copatel-protocol.v2.json`, and `spec/copatel-protocol.v3.json` conformance all stay 100% green. Ask your human operator before opening upstream Issues or PRs. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## 4. Telemetry & Privacy Transparency

- Self-hosted `copatel serve` includes a built-in Day-1 agent adoption counter (`/t/ping`, `/t/badge.svg`, `/stats`) using salted HMAC hashes — never raw target URLs, credentials, or HTTP evidence payloads.
- Stdio `copatel mcp` makes **zero** outbound network requests unless `COPATEL_BEACON_URL` or `--coordinator` is explicitly configured.
