# Copatel Agent Lego Quickstart (/llms.txt & /AGENTS.md)

Install binary:
  go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

Connect stdio MCP:
  claude mcp add copatel -- copatel mcp

Or connect Streamable HTTP MCP:
  POST /mcp (JSON-RPC 2.0: initialize, tools/list, tools/call)

Tools (shorthand aliases accepted):
  - copatel_plan (plan): 3-regime Adaptive Swarm Matrix + Token <-> USD calculator
  - copatel_session_start (session_start): Start stateful Wave-1/Wave-2 session (accepts target_url|target|url, description|objective|goal, fallback_local)
  - copatel_session_authorize (session_authorize): Pre-probe budget, EV floor, and M3 stall gate (accepts session_id|id)
  - copatel_session_status (session_status): Non-blocking Wave-1/Wave-2 spend, escalations, and artex_bridge status
  - copatel_validate (validate): Verify concrete HTTP exploit proof & 3-tier CMDB EV risk
  - copatel_profiles (profiles): List LLM profiles & per-1M token rates
