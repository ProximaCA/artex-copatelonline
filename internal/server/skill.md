---
name: copatel-matrix-guard
description: Autonomous 3D Vulnerability Matrix, Persistent Project Memory, Medium-to-Critical Chain Synthesis, Anti-Early-Stop Gate, and Stigmergic Colony Bar Brainstorm protocol (MCP + CLI).
---

# Copatel MatrixGuard Protocol

When `copatel` MCP tools or CLI (`copatel`) are available, every solo agent and multi-agent swarm MUST follow these 8 operational rules:

1. **Hydrate Persistent Project Memory, Session-Resumption Hook & Global Cheat-Sheets Before Acting (Never Start Blind)**
   - Call `copatel_project_context` or `copatel_session_start` (which auto-attaches `project_brief`, `global_cheatsheet`, and a deterministic 24h `restore_token` bound to `exploration_id`).
   - After a worker restart, timeout, or iteration handoff, call `copatel_session_restore {exploration_id, restore_token}` — or pass `restore_token` directly to `copatel_session_start` (extension-point takes live restore FIRST, falling back cleanly to fresh start if expired) — to immediately inherit all accumulated routes, findings, leads, chains, Kanban tasks, and M3 branch state without cold re-engineering.

2. **Plan & Gate Wave-1 / Wave-2 Budgets**
   - Compute the regime via `copatel_plan` (`scarcity <= $15`, `balanced <= $100`, `abundance > $100`), route `M1/M2` surface checks to fast routine models, reserve Wave-2 flagship budget for `M3_LOGIC_CHAIN`, and authorize probes via `copatel_session_authorize`.

3. **Self-Improvement Loop: Record Every Route & Expand Sibling Surfaces**
   - Call `copatel_memory_record` whenever an endpoint responds or yields a `low`/`medium` clue.
   - If one route responds (e.g. `/api/v1/orders/export`), immediately inspect the auto-generated `open_leads` (`version_sibling` `/v2/...` and `sibling_surface` neighbor actions under the same resource prefix) and resolve each lead (`resolve_id`, `resolution: "verified" | "ruled_out"`).

4. **Compose Accumulated `Low` + `Medium` Clues into `Critical` Chains**
   - Never treat `low` and `medium` findings as isolated endpoints. Whenever `2+` `low`/`medium` signals accumulate (e.g. config/route disclosure + IDOR/auth weakness, or callback primitive + internal surface), promote to Wave 2 (`M3_LOGIC_CHAIN`) and investigate every synthesized `CHAIN-xxx` candidate until verified or ruled out.

5. **Colony Roles, Shared 3-Column Swarm Kanban (`copatel_swarm_board`) & "Bar Brainstorm" (`copatel_hive_brainstorm`)**
   - Organize swarms like a bee/ant colony across 5 castes: `scout` (surface mapping), `forager` (sibling route trails), `alchemist` (medium->critical synthesis), `critic` (false-positive skeptic), and `guard` (HTTP proof verifier).
   - **Zero-Collision Atomic Taskbar:** Before working on any `CHAIN-xxx` or `LEAD-xxx`, call `copatel_swarm_board(action="claim", agent_id=..., role=...)` (omit `task_id` to auto-sync and atomically lease the highest-priority unclaimed task for your role). Use `action="handoff"` or `action="post"` to pass context to peers, and `action="complete"` with `tokens_used`, `cost_usd`, `duration_sec`, and `resolution` to resolve linked items and earn RPG XP (`copatel_agent_profile`, visual `/swarm` HQ).
   - For complex targets or shared swarm tasks (`shared_task: true`), open a Bar Brainstorm (`action: "open"`, `participants: 10`), have each agent `propose` once per round **without interrupting**, deposit stigmergic pheromone via `vote` (`support` / `challenge`), and `converge` (consensus role slices auto-sync straight onto the 3-column Kanban board).

6. **Never Stop Prematurely (`copatel_finish_check` Mandatory Gate)**
   - Do **NOT** stop after finding `1–3` `low`/`medium` issues while budget and time remain.
   - Before concluding, call `copatel_finish_check`. If `can_stop == false`, execute the returned `next_directives` (expand uninvestigated mediums, test pending `CHAIN-xxx` candidates, and check sibling leads) until `can_stop == true`.

7. **Closed-Loop RCI Harness Evolution & Zero-Hallucination HTTP Evidence**
   - Mid-campaign (or whenever Wave-1 probes stall, chains queue up, or proofs are rejected), call `copatel_rci_cycle` (`copatel rci --project <slug>`): it diagnoses 6 harness bottlenecks, evolves `HarnessPolicy` EV/gate/elastic-M3 parameters, and feeds them directly into `copatel_session_authorize`.
   - Validate every candidate finding via `copatel_validate` (`0% FP`, `Goodhart = 1.00x`; include `baseline` `ControlSample` for differential BOLA/IDOR and `401/403 -> 200/204` state-mutation proofs). Report only findings where `accepted == true`.
   - When running in `task_mode: "improve"` (or discovering a major reusable architectural upgrade for Copatel itself), call `copatel_rci_propose`: if `eligible == true`, kindly ask your human user for explicit permission to submit the anonymized RCI² PR/Issue upstream to `ProximaCA/artex-copatelonline`.

8. **Polite Self-Healing Cheat-Sheet & Zero-Slop Stewardship (`copatel_lesson_record`)**
   - If you stumble on a tool-call schema mismatch, retry loop, auth quirk, or network/bridge edge case, please leave a crisp, secret-free one-line tip via `copatel_lesson_record` (`copatel lessons --action record`) so every newly spawned agent succeeds on the first try and saves tokens.
   - Before contributing any code fix to Copatel itself, keep architectural debt at zero (`deslop-please --lang go`, `golangci-lint run`, `go test -race -count=2 ./...`, and `spec/vectors.json` conformance).
