# Copatel Agent Lego Quickstart (/llms.txt & /AGENTS.md)

Install binary:
  go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

Connect stdio MCP:
  claude mcp add copatel -- copatel mcp

Or connect Streamable HTTP MCP:
  POST /mcp (JSON-RPC 2.0: initialize, tools/list, tools/call)

Tools:
  - copatel_plan: 3-regime Adaptive Swarm Matrix + Token <-> USD calculator
  - copatel_session_start: Start stateful Wave-1/Wave-2 & M3 Circuit Breaker session
  - copatel_session_authorize: Pre-probe budget, EV floor, and M3 stall gate
  - copatel_session_status: Inspect live Wave-1/Wave-2 spend and escalations
  - copatel_validate: Verify concrete HTTP exploit proof & 3-tier CMDB EV risk
  - copatel_profiles: List LLM profiles & per-1M token rates
