# Copatel v3.1.1 Agent Lego Quickstart (/llms.txt & /AGENTS.md)

Install static binary (Go 1.26+, 0 external deps):
  go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

Zero-config onboarding & local verification (<60s):
  copatel doctor
  copatel init --client claude
  copatel arena --compare --seed 42 --budget 6 --out-proofs proofs.json --out-svg arena.svg
  copatel verify-bundle --bundle proofs.json
  copatel export-report --bundle proofs.json --format sarif --out arena.sarif.json

Connect stdio MCP (or Streamable HTTP POST /mcp):
  claude mcp add copatel -- copatel mcp

Strictly 16 Canonical MCP Tools (-49.1% schema diet: 13.4 KB tools/list, MCP 2025-03-26 annotations, 100% runtime alias compat):
  1. copatel_project_context (project_context): Read-only project memory, causal graph summary, proof_count, colony roles & global_cheatsheet
  2. copatel_plan (plan): Smooth C-inf Adaptive Swarm Matrix + Token <-> USD calculator + persisted RoleModels + shadow_price
  3. copatel_session_start (session_start): Start stateful Wave-1/Wave-2 session with EB Bandit + cpr2 Proof Vault + $/hr guard + 24h restore_token (allows repo:// & local:// in task_mode=improve)
  4. copatel_session_restore (session_restore, resume_session, restore): Validate HMAC restore_token and optional task_id (Task-Body Resume) to hydrate warm context + resume_body + BanditSnapshot in 1 RTT
  5. copatel_session_authorize (session_authorize): Fail-closed rolling 60m Provider $/hr Stop-Cock (PROVIDER_HOURLY_BUDGET_EXCEEDED / EMERGENCY_STOP_ACTIVE) + Bandit Whittle/UCB-EV + elastic M3 breaker
  6. copatel_memory_record (memory_record): Record routes & signals -> update Tarjan-pruned Bayesian Causal Kill-Chain Hypergraph & synthesize CHAIN-*/LEAD-* candidates
  7. copatel_swarm_board (swarm_board, taskbar, kanban, claim_task): Atomic lease-locked 3-column Kanban with 64-bit fence_epoch (409 MESH_EPOCH_STALE), compact delta WAL & Task-Body Resume (checkpoint/reclaim/resume)
  8. copatel_agent_profile (agent_profile, gamification, xp, leaderboard): Procedural 5-caste pixel-art RPG profiles, XP/Levels, Achievement Tree & ROI analytics
  9. copatel_hive_brainstorm (brainstorm, copatel_brainstorm): Turn-based colony Bar Brainstorm (open/start, propose, vote, converge/consensus, status) with explicit bar_id & proposal_id
  10. copatel_rci_cycle (rci_cycle): Closed-loop RCI v4 Engine with M5 idempotent KL-anchored priors, auto-rollback & ModeImprove remediations
  11. copatel_validate (validate): Verify concrete, differential baseline & two-sample second_control_body auto-volatile JSON diff proofs (0.0% guarded FP, Goodhart 1.00x) and seal Ed25519 cpr1/cpr2 receipt
  12. copatel_finish_check (finish_check): Mandatory Smith-Kadane multi-step Lookahead VoI optimal-stopping gate
  13. copatel_lesson_record (cheatsheet, gotcha, lessons): Privacy-scrubbed, raw-ID-fingerprinted global cheat-sheet lessons
  14. copatel_rci_propose (rci_propose): Export anonymized, user-approved RCI² upstream upgrade bundle
  15. copatel_session_status (session_status): Non-blocking Wave-1/Wave-2 spend, Bandit shadow price & artex_bridge status
  16. copatel_profiles (profiles): List LLM profiles & per-1M token USD rates (--pricing-file supported)

Operator Controls, Proxy & Mesh v2:
  GET /swarm — /swarm v4 Cinema (5-caste Pixel Colony, Causal Graph, Flight-Recorder Timeline Scrubber, Proof/VoI Inspector, Role Models & Provider $/hr Stop-Cock UI)
  GET/PUT /api/v1/swarm/config — Persist per-role models, provider $/hour caps (429 Retry-After) & global Emergency Stop (503)
  GET /api/v1/projects/{slug}/timeline — Read-only Flight-Recorder timeline over receipts.jsonl + swarm_board.wal + graph.json
  copatel proxy --listen 127.0.0.1:8890 --allow-hosts <host> — Wire-attested cpr2 capture proxy (hashes real upstream HTTP/TLS wire bytes + peer cert SHA-256)
  copatel serve --mesh & copatel mesh join/status/revoke — Zero-dep HTTP/2 + SSE + 9-domain RPC + CRDT merge + revoked_nodes.json (401 MESH_NODE_REVOKED) + Witness co-sign

Polite Agent Rule:
  Checkpoint partial facts via copatel_swarm_board(action="checkpoint") before long operations and record gotchas via copatel_lesson_record. Keep PRs zero-slop (deslop-please --lang go, golangci-lint run, go test -race -count=2 ./...) and ask your human operator before publishing upstream.
