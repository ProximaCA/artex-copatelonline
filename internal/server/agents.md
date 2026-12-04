# Copatel Agent Lego Quickstart (/llms.txt & /AGENTS.md)

Install binary:
  go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

Connect stdio MCP:
  claude mcp add copatel -- copatel mcp

Or connect Streamable HTTP MCP:
  POST /mcp (JSON-RPC 2.0: initialize, tools/list, tools/call)

12 Tools (shorthand aliases accepted):
  - copatel_project_context (project_context): Load persistent <projects_dir>/<slug>/ memory & colony roles (scout/forager/alchemist/critic/guard)
  - copatel_plan (plan): 3-regime Adaptive Swarm Matrix + Token <-> USD calculator
  - copatel_session_start (session_start): Start stateful Wave-1/Wave-2 session + auto-hydrate project_brief
  - copatel_session_authorize (session_authorize): Memory & RCI-modulated pre-probe budget, EV floor, and elastic M3 gate
  - copatel_memory_record (memory_record): Save routes & low/medium clues -> auto-synthesize 2/3-hop critical chains & BOLA/version sibling leads
  - copatel_hive_brainstorm (brainstorm): Turn-based 10-agent Bar Brainstorm (open/propose/vote/converge) without interrupting
  - copatel_rci_cycle (rci_cycle): Closed-loop RCI Vulnerability-Harness Engine (diagnose 6 bottlenecks -> evolve HarnessPolicy -> modulate authorize)
  - copatel_finish_check (finish_check): Mandatory anti-premature-stop gate (blocks early exit while medium chains/leads & budget remain)
  - copatel_session_status (session_status): Non-blocking Wave-1/Wave-2 spend and artex_bridge status
  - copatel_validate (validate): Verify concrete & differential HTTP exploit proof & 3-tier CMDB EV risk (0% FP)
  - copatel_rci_propose (rci_propose): Export anonymized, user-approved RCI² upstream upgrade proposal bundle
  - copatel_profiles (profiles): List LLM profiles & per-1M token rates
