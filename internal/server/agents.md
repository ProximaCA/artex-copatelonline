# Copatel v3.0.0 Agent Lego Quickstart (/llms.txt & /AGENTS.md)

Install static binary (Go 1.26+, 0 external deps):
  go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

Verify locally in <60s (1-command 3-way loopback arena + offline Merkle verification):
  copatel arena --compare --seed 42 --out-proofs proofs.json --out-svg arena.svg
  copatel verify-bundle --bundle proofs.json

Connect stdio MCP:
  claude mcp add copatel -- copatel mcp

Or connect Streamable HTTP MCP:
  POST /mcp (JSON-RPC 2.0: initialize, tools/list, tools/call)

Strictly 16 Canonical MCP Tools (shorthand aliases accepted, +0 schema bloat in v3.0.0):
  - copatel_project_context (project_context): Load persistent <projects_dir>/<slug>/ memory, causal graph summary, proof_count, colony roles & global_cheatsheet
  - copatel_plan (plan): Adaptive Swarm Matrix + Token <-> USD calculator (supports policy_mode: thompson_whittle | ucb_ev | static_legacy + smooth dual shadow_price)
  - copatel_session_start (session_start): Start stateful Wave-1/Wave-2 session with Bandit EV-Engine + Proof Vault + deterministic 24h restore_token (live-first restore extension-point)
  - copatel_session_restore (session_restore, resume_session, restore): Validate HMAC restore_token and hydrate warm context + BanditSnapshot (posteriors & lambda_t) + M3 branches in 1 RTT
  - copatel_session_authorize (session_authorize): Memory, RCI & Bandit-modulated pre-probe gate returning Whittle/UCB-EV index, shadow_price, VoIUSD & elastic M3 breaker
  - copatel_memory_record (memory_record): Record routes & signals -> update Bayesian Causal Kill-Chain Hypergraph (exact cutset conditioning) & synthesize CHAIN-*/LEAD-* candidates
  - copatel_swarm_board (swarm_board, taskbar, kanban, claim_task): Atomic lease-locked 3-column Kanban with monotonic 64-bit fence_epoch (409 MESH_EPOCH_STALE split-brain guard) + group-commit WAL
  - copatel_agent_profile (agent_profile, gamification, xp, leaderboard): Procedural pixel-art RPG profiles, XP/Levels, 8-node Achievement Tree & business ROI analytics
  - copatel_hive_brainstorm (brainstorm): Turn-based 10-agent Bar Brainstorm (open/propose/vote/converge) without interrupting
  - copatel_rci_cycle (rci_cycle): Closed-loop RCI Engine (9 bottlenecks incl. LOW_YIELD_ARM_WASTE, HIGH_YIELD_ARM_UNDERFUNDED, NOISY_CHAIN_LEAK -> bounded Bandit prior nudges & Graph edge calibration)
  - copatel_finish_check (finish_check): Mandatory VoI optimal-stopping gate (blocks premature stops after 2L+1M while positive-VoI chains/leads remain; halts cleanly on exhausted tails)
  - copatel_validate (validate): Verify concrete & differential HTTP exploit proof (0.0% guarded FP, Goodhart 1.00x) and auto-seal cpr1 Ed25519 Merkle ProofReceipt
  - copatel_lesson_record (cheatsheet, gotcha, lessons): Record or list privacy-scrubbed global tool-call & network cheat-sheet hints for future agents
  - copatel_rci_propose (rci_propose): Export anonymized, user-approved RCI² upstream upgrade proposal bundle
  - copatel_session_status (session_status): Non-blocking Wave-1/Wave-2 spend, Bandit shadow price, and artex_bridge status
  - copatel_profiles (profiles): List LLM profiles & per-1M token rates

Visual Command Center & Mesh:
  GET /swarm — Modular /swarm v3 Cinema (60fps Pixel Colony + Live Causal Kill-Chain Graph + SSE /api/v1/swarm/stream + 1-click 15s WebM & 1200x675 PNG Proof Card export)
  copatel serve --mesh --mesh-key-file /data/mesh.key — Zero-dep HTTP/2 + SSE federated coordinator (cmn1.* header-only HMAC auth)
  copatel mesh join / status — Federate remote workers without Redis, Kafka, or Docker

Polite Agent Rule:
  Record tool/network gotchas via copatel_lesson_record so future agents save tokens on turn 1. Keep PRs zero-slop (deslop-please --lang go, golangci-lint run, go test -race -count=2 ./...) and ask your human operator before publishing upstream.
