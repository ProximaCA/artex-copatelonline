---
name: copatel-matrix-guard
description: Autonomous 3D Vulnerability Matrix, Bandit EV-Engine, Bayesian Causal Kill-Chain Hypergraph, cpr1 Merkle Proof Vault, Atomic FenceEpoch Kanban, and Copatel Mesh protocol (MCP + CLI, v3.0.0).
---

# Copatel MatrixGuard Protocol

When `copatel` MCP tools or CLI (`copatel`) are available, every solo agent and multi-agent swarm MUST follow these 8 operational rules:

1. **Hydrate Persistent Project Memory, Session-Resumption Hook & Global Cheat-Sheets Before Acting (Never Start Blind)**
   - Call `copatel_project_context` or `copatel_session_start` (which auto-attaches `project_brief`, `graph_summary`, `proof_count`, `global_cheatsheet`, and a deterministic 24h `restore_token` bound to `exploration_id`).
   - After a worker restart, timeout, or iteration handoff, call `copatel_session_restore {exploration_id, restore_token}` — or pass `restore_token` directly to `copatel_session_start` (extension-point takes live restore FIRST, falling back cleanly to fresh start if expired) — to immediately inherit accumulated routes, findings, leads, causal hypergraph chains, Kanban tasks, M3 branch state, and persisted `BanditSnapshot` posteriors + shadow price $\lambda_t$ without cold re-engineering.

2. **Plan & Gate Adaptive Budgets (Bandit EV-Engine + Continuous Shadow Price)**
   - Compute the execution plan via `copatel_plan` (supports `policy_mode: "thompson_whittle" | "ucb_ev" | "static_legacy"` alongside v1.0 regimes `scarcity <= $15`, `balanced <= $100`, `abundance > $100`).
   - Route `M1/M2` checks to fast routine models, reserve flagship reasoning capacity for `M3_LOGIC_CHAIN`, and authorize every probe via `copatel_session_authorize` (which returns `bandit_decision` with `whittle_index`, `ucb_index`, `shadow_price`, and `voi_usd`).

3. **Self-Improvement Loop: Record Every Route & Expand Sibling Surfaces**
   - Call `copatel_memory_record` whenever an endpoint responds or yields a `low`/`medium` clue.
   - Immediately inspect auto-generated `open_leads` (`version_sibling` `/v2/...` and `sibling_surface` neighbor actions under the same resource prefix) and resolve each lead (`resolve_id`, `resolution: "verified" | "ruled_out"`).

4. **Compose Accumulated `Low` + `Medium` Clues in the Bayesian Causal Kill-Chain Hypergraph**
   - Never treat `low` and `medium` signals as isolated findings. Every recorded signal updates the project's Bayesian Causal Hypergraph (`internal/graph`, exact $O(2^{|C|}|\mathcal{H}|)$ cutset conditioning + Harris–FKG Noisy-OR, persisted at `<slug>/graph.json`, queryable read-only at `GET /api/v1/projects/{slug}/graph`).
   - Whenever `2+` `low`/`medium` signals converge into a multi-hop `CHAIN-xxx` candidate, promote to Wave 2 (`M3_LOGIC_CHAIN`) and investigate until verified or ruled out.

5. **Colony Roles, Zero-Collision `FenceEpoch` Kanban (`copatel_swarm_board`) & Bar Brainstorm (`copatel_hive_brainstorm`)**
   - Organize swarms across 5 castes: `scout` (surface mapping), `forager` (sibling route trails), `alchemist` (multi-hop chain synthesis), `critic` (false-positive skeptic), and `guard` (HTTP proof verifier).
   - **Zero-Collision Atomic Taskbar:** Before working on any `CHAIN-xxx` or `LEAD-xxx`, call `copatel_swarm_board(action="claim", agent_id=..., role=...)` (omit `task_id` to auto-sync and atomically lease the top unclaimed task). Carry the returned monotonic 64-bit `fence_epoch` on subsequent `heartbeat`/`complete`/`release` calls (`409 MESH_EPOCH_STALE` prevents zombie-worker split-brain across distributed `copatel mesh` clusters). Use `action="handoff"` / `"post"` for peer comms and `action="complete"` with telemetry to earn RPG XP (`copatel_agent_profile`, `/swarm` v3 Cinema).
   - For complex targets (`shared_task: true`), run a turn-based Bar Brainstorm (`open` -> `propose` -> `vote` -> `converge`) whose role slices auto-sync onto the Kanban board.

6. **Optimal VoI Stopping (`copatel_finish_check` Mandatory Gate)**
   - Do **NOT** stop prematurely after finding `1–3` `low`/`medium` issues while positive-VoI chains/leads and budget remain (`VoI(p) = E[Delta EV(p)] - lambda_t * c(p) > 0`), and do **NOT** burn residual budget on exhausted zero-EV tails once `VoI <= 0`.
   - Before concluding, call `copatel_finish_check`. If `can_stop == false`, execute the returned `next_directives` until `can_stop == true`.

7. **Closed-Loop RCI v3 Evolution & Tamper-Evident `cpr1` Merkle Proof Vault**
   - Mid-campaign (or when arms waste budget, high-yield layers starve, or chains fail verification), call `copatel_rci_cycle`: it diagnoses 9 bottlenecks (`LOW_YIELD_ARM_WASTE`, `HIGH_YIELD_ARM_UNDERFUNDED`, `NOISY_CHAIN_LEAK`, plus 6 harness bottlenecks) and emits bounded anti-collapse `BanditPriorNudges` (`[-2, +4]`) and `GraphEdgeCalibration` (`[0.05, 0.99]`).
   - Validate every candidate finding via `copatel_validate` (`0.0%` guarded FP, `Goodhart = 1.00x`; include `baseline` `ControlSample` for differential BOLA/IDOR and `401/403 -> 200/204` state-mutation proofs). Every accepted finding in a project session automatically seals an Ed25519-signed `cpr1` RFC 6962 Merkle `ProofReceipt` verifiable offline in `<10 ms` via `copatel verify-bundle --bundle <path>` (exit codes `0` valid, `2` tamper, `3` broken chain, `4` bad signature).
   - When discovering a reusable architectural improvement in `task_mode: "improve"`, call `copatel_rci_propose` and ask your human operator before submitting upstream to `ProximaCA/artex-copatelonline`.

8. **Polite Self-Healing Cheat-Sheet, Local Arena & Zero-Slop Stewardship**
   - Record crisp, secret-free fixes for tool/auth/network quirks via `copatel_lesson_record`.
   - Reproduce 3-way benchmarks locally in under 60 seconds with `copatel arena --compare --seed 42`.
   - Before contributing code, keep architectural debt at zero: `deslop-please --lang go`, `golangci-lint run`, `go test -race -count=2 ./...`, and both `spec/vectors.json` (v1.0) and `spec/vectors.v2.json` (v2.0) conformance green.
