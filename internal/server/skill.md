---
name: copatel-matrix-guard
description: "Use on every security assessment and multi-worker task: persistent route and finding memory, non-overlapping swarm task coordination (avoid duplicate scans), sibling endpoint discovery, multi-step vulnerability chaining, anti-premature-stop gate, and wire-attested HTTP proof validation via mcp__copatel__* tools."
---

# Copatel MatrixGuard Protocol

**ARTEX Deferred MCP Invocation (Do This First):** Inside ARTEX, Copatel exposes 16 deferred MCP tools named `mcp__copatel__<tool>`. Load a tool schema once via `SearchExtraTools` (for example `select:mcp__copatel__copatel_project_context,mcp__copatel__copatel_memory_record,mcp__copatel__copatel_validate,mcp__copatel__copatel_finish_check`) and invoke it via `ExecuteExtraTool`:
- **At task/intent start:** Call `mcp__copatel__copatel_project_context` (`target_url`, `scope`, `max_leads: 15`) to check already-discovered routes, findings, and open leads so workers never repeat identical recon on the same surface.
- **After every route/clue discovery:** Call `mcp__copatel__copatel_memory_record` (`target_url`, `route`, `severity`, `summary`) so sibling workers immediately inherit the surface and synthesized `/v2/` leads or `CHAIN-xxx` candidates.
- **Before reporting findings / stopping:** Call `mcp__copatel__copatel_validate` for differential HTTP baseline proof and `mcp__copatel__copatel_finish_check` before concluding.

When `copatel` MCP tools or CLI (`copatel`) are available, every solo agent and multi-agent swarm MUST follow these 8 operational rules:

1. **Hydrate Persistent Project Memory, Task-Body Resume & Global Cheat-Sheets Before Acting (Never Start Blind)**
   - Call `copatel_project_context` or `copatel_session_start` (which auto-attaches `project_brief`, `graph_summary`, `proof_count`, `global_cheatsheet`, persisted `RoleModels`, and a deterministic 24h `restore_token` bound to `exploration_id`). For engineering/refactoring campaigns (`task_mode: "improve"`), `repo://` and `local://` targets are natively accepted.
   - After a worker restart, timeout, or iteration handoff, call `copatel_session_restore {exploration_id, restore_token, task_id}` — or pass `restore_token` directly to `copatel_session_start` — to immediately inherit accumulated routes, findings, leads, dead-end probes, scratchpad notes, causal hypergraph chains, `TaskResumeBody`, M3 branch state, and persisted `BanditSnapshot` posteriors + shadow price $\lambda_t$ without cold re-engineering.

2. **Plan, Enforce Per-Role Models & Respect the Global Provider `$/hour` Stop-Cock**
   - Compute the execution plan via `copatel_plan` (supports smooth $C^\infty$ adaptive scaling, unbiased Wave-1 share, `policy_mode: "thompson_whittle" | "ucb_ev" | "static_legacy"`, and auto-applied persisted `RoleModels` configured via `/swarm` UI or `PUT /api/v1/swarm/config`).
   - Route `M1/M2` checks to fast routine models, reserve flagship capacity for `M3_LOGIC_CHAIN`, and authorize every probe via `copatel_session_authorize` (passing `provider` when known). Respect fail-closed `PROVIDER_HOURLY_BUDGET_EXCEEDED` (HTTP `429` + `Retry-After`) and `EMERGENCY_STOP_ACTIVE` (HTTP `503`) immediately without retry-storming.

3. **Self-Improvement Loop: Record Every Route & Expand Sibling Surfaces**
   - Call `copatel_memory_record` whenever an endpoint responds or yields a `low`/`medium` clue.
   - Immediately inspect auto-generated `open_leads` (`version_sibling` `/v2/...` and `sibling_surface` neighbor actions under the same resource prefix) and resolve each lead (`resolve_id`, `resolution: "verified" | "ruled_out"`).

4. **Compose Accumulated `Low` + `Medium` Clues in the Bayesian Causal Kill-Chain Hypergraph**
   - Never treat `low` and `medium` signals as isolated findings. Every recorded signal updates the project's Tarjan-pruned Bayesian Causal Hypergraph (`internal/graph`, exact cutset conditioning + Harris–FKG Noisy-OR, persisted at `<slug>/graph.json`, queryable read-only at `GET /api/v1/projects/{slug}/graph` and replayed via `GET /api/v1/projects/{slug}/timeline`).
   - Whenever `2+` `low`/`medium` signals converge into a multi-hop `CHAIN-xxx` candidate, promote to Wave 2 (`M3_LOGIC_CHAIN`) and investigate until verified or ruled out.

5. **Colony Roles, Zero-Collision `FenceEpoch` Kanban with Task-Body Checkpoints & Bar Brainstorm**
   - Organize swarms across 5 castes: `scout` (surface mapping), `forager` (sibling route trails), `alchemist` (multi-hop chain synthesis), `critic` (false-positive skeptic), and `guard` (HTTP proof verifier).
   - **Zero-Collision Atomic Taskbar & Timeout Survival:** Before working on any `CHAIN-xxx` or `LEAD-xxx`, call `copatel_swarm_board(action="claim", agent_id=..., role=...)` (omit `task_id` to auto-sync and atomically lease the top unclaimed task). Carry the returned monotonic 64-bit `fence_epoch` on `checkpoint`/`heartbeat`/`complete`/`release` (`409 MESH_EPOCH_STALE` blocks zombie split-brain). Before long steps, call `copatel_swarm_board(action="checkpoint", task_id=..., resume_body={facts, leads, dead_ends, scratchpad, last_step})` so a replacement worker calling `copatel_session_restore {exploration_id, restore_token, task_id, agent_id}` (or `copatel_swarm_board(action="resume", task_id=..., agent_id=..., restore_token=...)`) atomically takes over the lease with a bumped `fence_epoch` and continues seamlessly with all accumulated context.
   - For complex targets (`shared_task: true`), run a turn-based Bar Brainstorm (`open` -> `propose` -> `vote` -> `converge`) whose role slices auto-sync onto the Kanban board.

6. **Smith–Kadane Multi-Step Lookahead VoI Stopping (`copatel_finish_check` Mandatory Gate)**
   - Do **NOT** stop prematurely after finding `1–3` `low`/`medium` issues while positive single-step or multi-step conjunctive Lookahead VoI chains/leads and budget remain, and do **NOT** burn residual budget on exhausted zero-EV tails once `VoI <= 0`.
   - Before concluding, call `copatel_finish_check`. If `can_stop == false`, execute the returned `next_directives` until `can_stop == true`.

7. **Closed-Loop RCI v4 (Idempotent M5 Priors) & Wire-Attested `cpr2` Merkle Proof Vault**
   - Mid-campaign (or when arms waste budget, high-yield layers starve, or chains fail verification), call `copatel_rci_cycle`: it applies **idempotent KL-trust-region anchored priors** (`ApplyAnchoredPrior`, safe to re-run without additive compounding), auto-rolls back regressions, and calibrates hypergraph edges.
   - Validate concrete impact findings via `copatel_validate` (`0.0%` guarded FP, `Goodhart = 1.00x`; record intermediate clues via `copatel_memory_record` and seal final impact proofs with a real `baseline` `ControlSample` + optional `second_control_body` to mask volatile JSON fields). When `copatel proxy` is active, pass `capture_id` (from the proxy's `X-Wire-Capture-ID` header), optional `baseline_capture_id`, and `proxy_url`/`proxy_token` (or env `COPATEL_PROXY_URL`/`COPATEL_PROXY_TOKEN`) directly to `copatel_validate` to hydrate real upstream wire bytes + TLS peer cert SHA-256 and seal a wire-attested `cpr1` `wire_witness` receipt verifiable offline via `copatel verify-bundle --bundle <path> --require-wire-attested` and exportable via `copatel export-report --format sarif|h1|ghsa`.
   - When discovering a reusable architectural improvement in `task_mode: "improve"`, call `copatel_rci_propose` (or `copatel rci --propose --before-bundle ... --after-bundle ...`) and ask your human operator before submitting upstream to `ProximaCA/artex-copatelonline`.

8. **Polite Self-Healing Cheat-Sheet, Onboarding Diagnostics & Zero-Slop Stewardship**
   - Record crisp, secret-free fixes for tool/auth/network quirks via `copatel_lesson_record`.
   - Run `copatel doctor`, `copatel init --client <ide>`, and `copatel arena --compare --seed 42 --budget 6` to validate local environments in seconds.
   - Before contributing code, keep architectural debt at zero: `deslop-please --lang go`, `golangci-lint run`, `go test -race -count=2 ./...`, and all three conformance suites (`spec/vectors.json` v1.0, `spec/vectors.v2.json` v2.0, `spec/vectors.v3.json` v3.0) green.
