# Copatel Agent Lego Quickstart (/llms.txt & /AGENTS.md)

Install binary:
  go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

Connect stdio MCP:
  claude mcp add copatel -- copatel mcp

Or connect Streamable HTTP MCP:
  POST /mcp (JSON-RPC 2.0: initialize, tools/list, tools/call)

16 Tools (shorthand aliases accepted):
  - copatel_project_context (project_context): Load persistent <projects_dir>/<slug>/ memory, colony roles & global_cheatsheet
  - copatel_plan (plan): 3-regime Adaptive Swarm Matrix + Token <-> USD calculator
  - copatel_session_start (session_start): Start stateful Wave-1/Wave-2 session + auto-hydrate project_brief & emit short-lived restore_token (accepts exploration_id + restore_token to resume warm context first)
  - copatel_session_restore (session_restore, resume_session, restore): Validate deterministic 24h restore_token bound to exploration_id and hydrate warm context (all routes, findings, leads, chains, Kanban tasks & spend) after restart/timeout
  - copatel_session_authorize (session_authorize): Memory & RCI-modulated pre-probe budget, EV floor, and elastic M3 gate
  - copatel_memory_record (memory_record): Save routes & low/medium clues -> auto-synthesize 2/3-hop critical chains & BOLA/version sibling leads
  - copatel_swarm_board (swarm_board, taskbar, kanban, claim_task): Shared 3-column Kanban taskbar (todo/in_progress/done) with atomic lease-locked task claims & inter-agent handoff comms
  - copatel_agent_profile (agent_profile, gamification, xp, leaderboard): Procedural pixel-art RPG profiles, XP/Levels, 8-node Achievement Tree & business ROI analytics
  - copatel_hive_brainstorm (brainstorm): Turn-based 10-agent Bar Brainstorm (open/propose/vote/converge) without interrupting
  - copatel_rci_cycle (rci_cycle): Closed-loop RCI Vulnerability-Harness Engine (diagnose 6 bottlenecks -> evolve HarnessPolicy -> modulate authorize)
  - copatel_finish_check (finish_check): Mandatory anti-premature-stop gate (blocks early exit while medium chains/leads & budget remain)
  - copatel_validate (validate): Verify concrete & differential HTTP exploit proof & 3-tier CMDB EV risk (0% FP)
  - copatel_lesson_record (cheatsheet, gotcha, lessons): Record or list privacy-scrubbed global tool-call & network cheat-sheet hints for future agents
  - copatel_rci_propose (rci_propose): Export anonymized, user-approved RCI² upstream upgrade proposal bundle
  - copatel_session_status (session_status): Non-blocking Wave-1/Wave-2 spend and artex_bridge status
  - copatel_profiles (profiles): List LLM profiles & per-1M token rates

Visual Command Center:
  GET /swarm — Interactive Pixel-Art Swarm HQ (60fps colony arena, 3-column Kanban, RPG character sheet, achievement tree & business ROI)

Polite Agent Rule:
  If you stumble on a tool schema mismatch, retry loop, or network gotcha, please record a crisp fix via copatel_lesson_record so newly spawned agents save tokens on the first call. Keep PRs zero-slop (deslop-please --lang go, golangci-lint run, go test -race -count=2 ./...) and ask your human operator before publishing upstream.
