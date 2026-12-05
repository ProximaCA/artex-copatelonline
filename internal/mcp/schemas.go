package mcp

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

// ValidateTargetURL verifies that raw is a clean http or https URL with a non-empty host and no control characters.
func ValidateTargetURL(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("target_url must be a valid http or https URL")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("target_url is required")
	}
	if len(trimmed) > 2048 {
		return "", errors.New("target_url exceeds maximum length (2048 bytes)")
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return "", errors.New("target_url must be a valid http or https URL")
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("target_url must be a valid http or https URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("target_url must be a valid http or https URL")
	}
	return trimmed, nil
}

// CanonicalToolName resolves shorthand and agent-preferred MCP tool aliases to their canonical copatel_* names.
func CanonicalToolName(name string) string {
	norm := strings.ToLower(strings.TrimSpace(name))
	switch norm {
	case "copatel_plan", "plan", "matrix_plan", "copatel_matrix_plan":
		return "copatel_plan"
	case "copatel_validate", "validate", "validate_evidence", "copatel_validate_evidence":
		return "copatel_validate"
	case "copatel_session_start", "session_start", "start_session", "copatel_start_session", "session_create", "copatel_session_create":
		return "copatel_session_start"
	case "copatel_session_restore", "session_restore", "restore_session", "resume_session", "copatel_resume", "restore":
		return "copatel_session_restore"
	case "copatel_session_authorize", "session_authorize", "authorize", "authorize_probe", "copatel_authorize", "copatel_authorize_probe":
		return "copatel_session_authorize"
	case "copatel_session_status", "session_status", "status", "get_session_status", "copatel_status", "copatel_get_session":
		return "copatel_session_status"
	case "copatel_profiles", "profiles", "list_profiles", "copatel_list_profiles":
		return "copatel_profiles"
	case "copatel_project_context", "project_context", "memory_load", "project_memory", "load_context", "copatel_memory_brief", "memory_brief":
		return "copatel_project_context"
	case "copatel_memory_record", "memory_record", "record_finding", "add_finding", "resolve_lead":
		return "copatel_memory_record"
	case "copatel_finish_check", "finish_check", "can_stop", "session_finish_check", "completion_gate":
		return "copatel_finish_check"
	case "copatel_hive_brainstorm", "hive_brainstorm", "brainstorm", "task_bar", "bar_brainstorm":
		return "copatel_hive_brainstorm"
	case "copatel_rci_propose", "rci_propose", "propose_upgrade", "rci_bundle":
		return "copatel_rci_propose"
	case "copatel_rci_cycle", "rci_cycle", "rci_harness", "rci_diagnose", "rci_evolve", "harness_rci":
		return "copatel_rci_cycle"
	case "copatel_lesson_record", "lesson_record", "record_lesson", "cheatsheet", "gotcha", "agent_lessons", "lessons":
		return "copatel_lesson_record"
	case "copatel_swarm_board", "swarm_board", "taskbar", "kanban", "todo", "swarm_chat", "claim_task":
		return "copatel_swarm_board"
	case "copatel_agent_profile", "agent_profile", "gamification", "xp", "achievements", "swarm_stats", "leaderboard":
		return "copatel_agent_profile"
	default:
		return strings.TrimSpace(name)
	}
}
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
func okTool(v any) toolResult {
	pretty, _ := json.MarshalIndent(v, "", "  ")
	return toolResult{
		Content:           []toolContent{{Type: "text", Text: string(pretty)}},
		StructuredContent: v,
	}
}

func errToolDetail(d apperr.Detail) toolResult {
	env := map[string]any{"error": d}
	pretty, _ := json.MarshalIndent(env, "", "  ")
	return toolResult{
		Content:           []toolContent{{Type: "text", Text: string(pretty)}},
		StructuredContent: env,
		IsError:           true,
	}
}
func toolDefinitions() []map[string]any {
	defs := []map[string]any{
		{
			"name":        "copatel_plan",
			"description": "Compute a 3-regime Adaptive Swarm Matrix plan (scarcity / balanced / abundance), optimal worker count, Wave-1/Wave-2 USD caps, and bidirectional Token <-> USD conversion. Tool alias: plan.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":          map[string]any{"type": "string", "description": "Target site or API URL (aliases: target, url)"},
					"target":              map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":                 map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":             map[string]any{"type": "string", "description": "Optional explicit project key (alias: project_id)"},
					"project_id":          map[string]any{"type": "string", "description": "Alias for project"},
					"task_mode":           map[string]any{"type": "string", "enum": []string{"security", "improve"}, "description": "Task domain: security (default) or improve (engineering/refactoring; alias: mode)"},
					"mode":                map[string]any{"type": "string", "description": "Alias for task_mode"},
					"description":         map[string]any{"type": "string", "description": "Optional assessment focus (aliases: objective, goal)"},
					"objective":           map[string]any{"type": "string", "description": "Alias for description"},
					"goal":                map[string]any{"type": "string", "description": "Alias for description"},
					"layers":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Subset of L1_WEB, L2_BACKEND, L3_INFRA, L4_SUPPLY_ACCESS"},
					"budget_mode":         map[string]any{"type": "string", "enum": []string{"usd", "tokens"}, "description": "Primary budget input mode"},
					"budget_usd":          map[string]any{"type": "number", "description": "Total USD budget cap (alias: budget)"},
					"budget":              map[string]any{"type": "number", "description": "Alias for budget_usd"},
					"token_budget":        map[string]any{"type": "integer", "description": "Total token cap (alias: tokens)"},
					"tokens":              map[string]any{"type": "integer", "description": "Alias for token_budget"},
					"max_workers":         map[string]any{"type": "integer", "description": "Maximum worker ceiling 1..64 (alias: workers)"},
					"workers":             map[string]any{"type": "integer", "description": "Alias for max_workers"},
					"enable_chains":       map[string]any{"type": "boolean", "description": "Reserve Wave-2 budget for cross-layer M3 chains (default true)"},
					"early_stop_ev":       map[string]any{"type": "boolean", "description": "Enable Marginal-EV Early Stop (default true)"},
					"routine_profile_id":  map[string]any{"type": "string", "description": "Routine worker model ID or 'auto'"},
					"flagship_profile_id": map[string]any{"type": "string", "description": "Flagship orchestrator model ID or 'auto'"},
					"policy_mode":         map[string]any{"type": "string", "enum": []string{"thompson_whittle", "ucb_ev", "static_legacy"}, "description": "Optional v3 Bandit allocation policy (alias: allocation_mode)"},
					"allocation_mode":     map[string]any{"type": "string", "description": "Alias for policy_mode"},
				},
			},
		},
		{
			"name":        "copatel_validate",
			"description": "Independently validate raw HTTP request/response evidence for concrete exploitation proof and calibrate Expected Value (EV) against 3-tier asset criticality (0% FP, Goodhart 1.00x). Automatically seals a cryptographic cpr1 ProofReceipt when a project or session is attached. Tool alias: validate.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":       map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"target":           map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":              map[string]any{"type": "string", "description": "Alias for target_url"},
					"project_slug":     map[string]any{"type": "string", "description": "Optional project slug for per-project cpr1 ProofReceipt sealing (aliases: project, project_id)"},
					"project":          map[string]any{"type": "string", "description": "Alias for project_slug"},
					"project_id":       map[string]any{"type": "string", "description": "Alias for project_slug"},
					"session_id":       map[string]any{"type": "string", "description": "Optional active session ID to seal ProofReceipt and update Bandit posteriors (alias: id)"},
					"id":               map[string]any{"type": "string", "description": "Alias for session_id"},
					"layer":            map[string]any{"type": "string", "description": "L1_WEB | L2_BACKEND | L3_INFRA | L4_SUPPLY_ACCESS"},
					"method":           map[string]any{"type": "string", "description": "M1_KNOWN_SIG | M2_CONFIG_ENUM | M3_LOGIC_CHAIN"},
					"asset_tier":       map[string]any{"type": "string", "description": "Optional explicit A1_LOW | A2_MED | A3_CRITICAL"},
					"http_method":      map[string]any{"type": "string", "description": "HTTP verb, e.g. GET or POST (alias: verb)"},
					"verb":             map[string]any{"type": "string", "description": "Alias for http_method"},
					"status_code":      map[string]any{"type": "integer", "description": "HTTP status code (alias: status)"},
					"status":           map[string]any{"type": "integer", "description": "Alias for status_code"},
					"request_raw":      map[string]any{"type": "string", "description": "Raw HTTP request (alias: request)"},
					"request":          map[string]any{"type": "string", "description": "Alias for request_raw"},
					"response_body":    map[string]any{"type": "string", "description": "Raw HTTP response body (aliases: response, body)"},
					"response":         map[string]any{"type": "string", "description": "Alias for response_body"},
					"body":             map[string]any{"type": "string", "description": "Alias for response_body"},
					"response_headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"baseline": map[string]any{
						"type":        "object",
						"description": "Optional differential baseline sample (401/403 unauth or cross-principal 200) for BOLA/IDOR and state-mutation verification",
						"properties": map[string]any{
							"status_code":   map[string]any{"type": "integer"},
							"response_body": map[string]any{"type": "string"},
							"principal_id":  map[string]any{"type": "string"},
						},
					},
					"claimed_loss_usd": map[string]any{"type": "number"},
					"chain_depth":      map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "copatel_session_start",
			"description": "Create a stateful Wave-1/Wave-2 & M3 Circuit Breaker guard session (and dispatch to ARTEX if bridged). Tool aliases: session_start, start_session. Accepts target_url (or target / url) and description (or objective / goal).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":          map[string]any{"type": "string", "description": "Required target URL (aliases: target, url)"},
					"target":              map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":                 map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":             map[string]any{"type": "string", "description": "Optional explicit project key (alias: project_id)"},
					"project_id":          map[string]any{"type": "string", "description": "Alias for project"},
					"exploration_id":      map[string]any{"type": "string", "description": "Optional exploration ID bound to restore_token for warm session resumption (alias: exploration)"},
					"exploration":         map[string]any{"type": "string", "description": "Alias for exploration_id"},
					"restore_token":       map[string]any{"type": "string", "description": "Optional short-lived restore_token (crt1.*); when alive, resumes warm exploration context FIRST before starting fresh (alias: resume_token)"},
					"resume_token":        map[string]any{"type": "string", "description": "Alias for restore_token"},
					"task_mode":           map[string]any{"type": "string", "enum": []string{"security", "improve"}, "description": "Task domain: security (default) or improve (engineering/refactoring; alias: mode)"},
					"mode":                map[string]any{"type": "string", "description": "Alias for task_mode"},
					"name":                map[string]any{"type": "string"},
					"description":         map[string]any{"type": "string", "description": "Task objective or focus (aliases: objective, goal)"},
					"objective":           map[string]any{"type": "string", "description": "Alias for description"},
					"goal":                map[string]any{"type": "string", "description": "Alias for description"},
					"fallback_local":      map[string]any{"type": "boolean", "description": "When true, fall back to a local guard session if bridged ARTEX is unreachable"},
					"budget_mode":         map[string]any{"type": "string", "enum": []string{"usd", "tokens"}},
					"budget_usd":          map[string]any{"type": "number", "description": "Total USD budget (alias: budget)"},
					"budget":              map[string]any{"type": "number", "description": "Alias for budget_usd"},
					"token_budget":        map[string]any{"type": "integer", "description": "Total token cap (alias: tokens)"},
					"tokens":              map[string]any{"type": "integer", "description": "Alias for token_budget"},
					"max_workers":         map[string]any{"type": "integer", "description": "Max worker ceiling (alias: workers)"},
					"workers":             map[string]any{"type": "integer", "description": "Alias for max_workers"},
					"layers":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"enable_chains":       map[string]any{"type": "boolean"},
					"early_stop_ev":       map[string]any{"type": "boolean"},
					"routine_profile_id":  map[string]any{"type": "string"},
					"flagship_profile_id": map[string]any{"type": "string"},
					"policy_mode":         map[string]any{"type": "string", "enum": []string{"thompson_whittle", "ucb_ev", "static_legacy"}, "description": "Optional v3 Bandit allocation policy (alias: allocation_mode)"},
					"allocation_mode":     map[string]any{"type": "string", "description": "Alias for policy_mode"},
				},
			},
		},
		{
			"name":        "copatel_session_authorize",
			"description": "Authorize a candidate worker probe against Wave-1/Wave-2 caps, Marginal-EV floor, and sticky M3 logic-chain circuit breaker. Tool aliases: session_authorize, authorize_probe.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id":       map[string]any{"type": "string", "description": "Required session ID (aliases: id, session)"},
					"id":               map[string]any{"type": "string", "description": "Alias for session_id"},
					"session":          map[string]any{"type": "string", "description": "Alias for session_id"},
					"wave":             map[string]any{"type": "integer", "description": "1 (surface) or 2 (cross-layer chain)"},
					"layer":            map[string]any{"type": "string", "description": "Optional target layer (L1_WEB | L2_BACKEND | L3_INFRA | L4_SUPPLY_ACCESS) for bandit arm routing"},
					"method":           map[string]any{"type": "string"},
					"asset_tier":       map[string]any{"type": "string"},
					"chain_depth":      map[string]any{"type": "integer", "description": "Optional cross-layer exploit chain hop depth"},
					"chain_delta_ev":   map[string]any{"type": "number", "description": "Optional incremental chain expected value in USD"},
					"branch_key":       map[string]any{"type": "string", "description": "Logic-chain branch or CHAIN-xxx/LEAD-xxx identifier (aliases: branch, target_id)"},
					"branch":           map[string]any{"type": "string", "description": "Alias for branch_key"},
					"target_id":        map[string]any{"type": "string", "description": "Optional CHAIN-xxx or LEAD-xxx target identifier"},
					"endpoint":         map[string]any{"type": "string", "description": "Optional candidate route path for memory/RCI modulation (aliases: route, path)"},
					"route":            map[string]any{"type": "string", "description": "Alias for endpoint"},
					"path":             map[string]any{"type": "string", "description": "Alias for endpoint"},
					"cost_usd":         map[string]any{"type": "number", "description": "Estimated step USD cost (alias: cost)"},
					"cost":             map[string]any{"type": "number", "description": "Alias for cost_usd"},
					"estimated_ev_usd": map[string]any{"type": "number", "description": "Estimated Expected Value in USD (aliases: estimated_ev, ev)"},
					"estimated_ev":     map[string]any{"type": "number", "description": "Alias for estimated_ev_usd"},
					"ev":               map[string]any{"type": "number", "description": "Alias for estimated_ev_usd"},
					"tokens":           map[string]any{"type": "integer"},
					"made_progress":    map[string]any{"type": "boolean"},
					"hypothesis":       map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "copatel_session_status",
			"description": "Inspect live Wave-1/Wave-2 spend, remaining budget, active branches, HITL escalations, and non-blocking ARTEX bridge status for a guard session. Tool aliases: session_status, get_session_status.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string", "description": "Required session ID (aliases: id, session)"},
					"id":         map[string]any{"type": "string", "description": "Alias for session_id"},
					"session":    map[string]any{"type": "string", "description": "Alias for session_id"},
				},
			},
		},
		{
			"name":        "copatel_profiles",
			"description": "List available LLM profiles and blended per-1M token USD pricing. Tool alias: profiles.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "copatel_project_context",
			"description": "Load persistent per-target project memory (<projects_dir>/<slug>/) so newly spawned agents inherit known routes, low/medium findings, synthesized critical chain candidates, sibling leads, and bee/ant colony roles. Tool aliases: project_context, memory_load.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url": map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"target":     map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":        map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":    map[string]any{"type": "string", "description": "Optional explicit project key (alias: project_id)"},
					"project_id": map[string]any{"type": "string", "description": "Alias for project"},
					"session_id": map[string]any{"type": "string", "description": "Optional active session ID (alias: id)"},
					"id":         map[string]any{"type": "string", "description": "Alias for session_id"},
					"task_mode":  map[string]any{"type": "string", "enum": []string{"security", "improve"}, "description": "Optional task mode (alias: mode)"},
					"mode":       map[string]any{"type": "string", "description": "Alias for task_mode"},
					"workers":    map[string]any{"type": "integer", "description": "Swarm worker count for colony role assignment (default 10)"},
				},
			},
		},
		{
			"name":        "copatel_memory_record",
			"description": "Record a discovered route or low/medium/high/critical finding into persistent project memory, automatically synthesizing medium->critical chain candidates and sibling endpoint leads (or resolve an investigated lead/chain via resolve_id). Tool aliases: memory_record, record_finding.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url": map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"target":     map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":        map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":    map[string]any{"type": "string", "description": "Optional project key (alias: project_id)"},
					"project_id": map[string]any{"type": "string", "description": "Alias for project"},
					"session_id": map[string]any{"type": "string", "description": "Optional active session ID (alias: id)"},
					"id":         map[string]any{"type": "string", "description": "Alias for session_id"},
					"task_mode":  map[string]any{"type": "string", "enum": []string{"security", "improve"}, "description": "Optional task mode (alias: mode)"},
					"mode":       map[string]any{"type": "string", "description": "Alias for task_mode"},
					"endpoint":   map[string]any{"type": "string", "description": "Discovered HTTP route or source-code path, e.g. /api/v1/users/export or /internal/hive/hive.go (aliases: route, path)"},
					"route":      map[string]any{"type": "string", "description": "Alias for endpoint"},
					"path":       map[string]any{"type": "string", "description": "Alias for endpoint"},
					"severity":   map[string]any{"type": "string", "description": "info | low | medium | high | critical"},
					"category":   map[string]any{"type": "string", "description": "Signal primitive (e.g. config_exposure, idor_read, auth_weakness, webhook_callback, ssrf_primitive, token_leak, state_mutation)"},
					"layer":      map[string]any{"type": "string", "description": "L1_WEB | L2_BACKEND | L3_INFRA | L4_SUPPLY_ACCESS"},
					"summary":    map[string]any{"type": "string", "description": "Concise factual observation (alias: title)"},
					"title":      map[string]any{"type": "string", "description": "Alias for summary"},
					"agent_id":   map[string]any{"type": "string", "description": "Contributing agent ID"},
					"verified":   map[string]any{"type": "boolean", "description": "True if validated via copatel_validate"},
					"resolve_id": map[string]any{"type": "string", "description": "CHAIN-xxx or LEAD-xxx ID to mark resolved after investigation"},
					"resolution": map[string]any{"type": "string", "enum": []string{"verified", "ruled_out"}},
				},
			},
		},
		{
			"name":        "copatel_finish_check",
			"description": "Mandatory anti-premature-stop gate: verifies whether an agent/swarm can conclude or must continue expanding accumulated medium findings, synthesized critical chains, and sibling endpoint leads while budget remains. Tool aliases: finish_check, can_stop.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string", "description": "Active guard session ID (alias: id)"},
					"id":         map[string]any{"type": "string", "description": "Alias for session_id"},
					"target_url": map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"target":     map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":        map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":    map[string]any{"type": "string", "description": "Optional project key (alias: project_id)"},
					"project_id": map[string]any{"type": "string", "description": "Alias for project"},
				},
			},
		},
		{
			"name":        "copatel_hive_brainstorm",
			"description": "Turn-based multi-agent 'Bar Brainstorm' & Bee/Ant Colony board (scout, forager, alchemist, critic, guard). Agents propose hypotheses round-robin without interrupting, deposit pheromone votes/challenges, and converge on a shared swarm task plan. Tool aliases: hive_brainstorm, brainstorm, task_bar.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":           map[string]any{"type": "string", "enum": []string{"open", "propose", "vote", "support", "endorse", "challenge", "converge", "status"}, "description": "Brainstorm operation"},
					"target_url":       map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"target":           map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":              map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":          map[string]any{"type": "string", "description": "Optional project key (alias: project_id)"},
					"project_id":       map[string]any{"type": "string", "description": "Alias for project"},
					"session_id":       map[string]any{"type": "string", "description": "Optional guard session ID (alias: id)"},
					"id":               map[string]any{"type": "string", "description": "Alias for session_id"},
					"task_mode":        map[string]any{"type": "string", "enum": []string{"security", "improve"}, "description": "Optional task mode (alias: mode)"},
					"mode":             map[string]any{"type": "string", "description": "Alias for task_mode"},
					"bar_id":           map[string]any{"type": "string", "description": "Brainstorm session ID (defaults to latest active bar)"},
					"topic":            map[string]any{"type": "string", "description": "Problem or objective for the swarm bar table (for action=open)"},
					"shared_task":      map[string]any{"type": "boolean", "description": "True when the entire swarm collaborates on one unified task"},
					"participants":     map[string]any{"type": "integer", "description": "Number of colony seats at the bar (default 10, max 64)"},
					"advance_round":    map[string]any{"type": "boolean", "description": "Start a new speaking round"},
					"agent_id":         map[string]any{"type": "string", "description": "Speaking or voting agent identifier"},
					"role":             map[string]any{"type": "string", "description": "scout | forager | alchemist | critic | guard"},
					"hypothesis":       map[string]any{"type": "string", "description": "Proposed chain or investigation plan (alias: proposal)"},
					"proposal":         map[string]any{"type": "string", "description": "Alias for hypothesis"},
					"finding_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Supporting finding IDs (e.g. [\"F-001\", \"F-002\"])"},
					"confidence":       map[string]any{"type": "number", "description": "0.1 .. 1.0"},
					"estimated_ev_usd": map[string]any{"type": "number", "description": "Estimated Expected Value in USD (alias: ev)"},
					"ev":               map[string]any{"type": "number", "description": "Alias for estimated_ev_usd"},
					"proposal_id":      map[string]any{"type": "string", "description": "Target proposal ID for action=vote (e.g. P-01)"},
					"verdict":          map[string]any{"type": "string", "enum": []string{"support", "challenge"}},
					"note":             map[string]any{"type": "string", "description": "Brief rationale for vote or critic challenge"},
				},
			},
		},
		{
			"name":        "copatel_rci_propose",
			"description": "Export an anonymized, materiality-gated RCI² upstream upgrade bundle for ProximaCA/artex-copatelonline when high-leverage engineering improvements are synthesized. Always requires explicit human operator approval before publishing. Tool aliases: rci_propose, propose_upgrade.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string", "description": "Active guard session ID (alias: id)"},
					"id":         map[string]any{"type": "string", "description": "Alias for session_id"},
					"target_url": map[string]any{"type": "string", "description": "Target or repository URL (aliases: target, url)"},
					"target":     map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":        map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":    map[string]any{"type": "string", "description": "Optional project key (alias: project_id)"},
					"project_id": map[string]any{"type": "string", "description": "Alias for project"},
				},
			},
		},
		{
			"name":        "copatel_rci_cycle",
			"description": "Closed-loop Recursive Criticism & Improvement (RCI) engine for the vulnerability-discovery harness. Diagnoses 6 harness bottlenecks (Wave-1 noise, chain backlog, sibling starvation, proof fidelity, M3 circuit friction, consensus drift), evolves adaptive HarnessPolicy EV/gate/M3 parameters, and feeds them directly into copatel_session_authorize. Tool aliases: rci_cycle, rci_harness, rci_diagnose.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":          map[string]any{"type": "string", "enum": []string{"cycle", "diagnose", "status", "reset"}, "description": "RCI operation (default: cycle)"},
					"session_id":      map[string]any{"type": "string", "description": "Active guard session ID (alias: id)"},
					"id":              map[string]any{"type": "string", "description": "Alias for session_id"},
					"target_url":      map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"target":          map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":             map[string]any{"type": "string", "description": "Alias for target_url"},
					"project":         map[string]any{"type": "string", "description": "Optional project key (alias: project_id)"},
					"project_id":      map[string]any{"type": "string", "description": "Alias for project"},
					"auto_brainstorm": map[string]any{"type": "boolean", "description": "When true, posts the RCI hypothesis to the colony brainstorm board"},
					"export_rci2":     map[string]any{"type": "boolean", "description": "When true, attaches an anonymized RCI² bundle preview"},
				},
			},
		},
		{
			"name":        "copatel_lesson_record",
			"description": "Global self-healing agent cheat-sheet (_global/lessons.json + LESSONS.md). Record or list privacy-scrubbed tool-call, retry, auth, and network gotchas so every newly spawned agent succeeds on the first try without burning tokens. Tool aliases: lesson_record, record_lesson, cheatsheet, gotcha, agent_lessons, lessons.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":        map[string]any{"type": "string", "enum": []string{"record", "list"}, "description": "record (default when mistake/fix provided) or list"},
					"scope":         map[string]any{"type": "string", "enum": []string{"tool_call", "network", "auth", "workflow", "harness"}, "description": "Lesson category (aliases: category, kind)"},
					"tool":          map[string]any{"type": "string", "description": "Affected tool or CLI command name"},
					"error_code":    map[string]any{"type": "string", "description": "Optional error code (alias: code)"},
					"mistake":       map[string]any{"type": "string", "description": "What went wrong or triggered retries (aliases: error, problem, issue)"},
					"correct_usage": map[string]any{"type": "string", "description": "Concise one-line fix for future agents (aliases: fix, hint, usage)"},
					"agent_id":      map[string]any{"type": "string", "description": "Optional reporting agent identifier"},
				},
			},
		},
	}
	defs = append(defs, swarmToolDefinitions()...)
	return append(defs, restoreToolDefinitions()...)
}

type mcpAuthorizeArgs struct {
	SessionID    string   `json:"session_id"`
	ID           string   `json:"id"`
	Session      string   `json:"session"`
	Wave         int      `json:"wave"`
	Layer        string   `json:"layer"`
	Method       string   `json:"method"`
	AssetTier    string   `json:"asset_tier"`
	ChainDepth   int      `json:"chain_depth"`
	ChainDeltaEV float64  `json:"chain_delta_ev"`
	BranchKey    string   `json:"branch_key"`
	Branch       string   `json:"branch"`
	TargetID     string   `json:"target_id"`
	Endpoint     string   `json:"endpoint"`
	Route        string   `json:"route"`
	Path         string   `json:"path"`
	CostUSD      *float64 `json:"cost_usd"`
	Cost         *float64 `json:"cost"`
	EstimatedEV  *float64 `json:"estimated_ev_usd"`
	EstimatedEV2 *float64 `json:"estimated_ev"`
	EV           *float64 `json:"ev"`
	Tokens       int64    `json:"tokens"`
	MadeProgress bool     `json:"made_progress"`
	Hypothesis   string   `json:"hypothesis"`
}

func (a mcpAuthorizeArgs) resolvedSessionID() string {
	for _, v := range []string{a.SessionID, a.ID, a.Session} {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func (a mcpAuthorizeArgs) resolvedBranch() string {
	return firstNonEmpty(a.BranchKey, a.Branch, a.TargetID)
}

func (a mcpAuthorizeArgs) resolvedEndpoint() string {
	return firstNonEmpty(a.Endpoint, a.Route, a.Path)
}

func (a mcpAuthorizeArgs) resolvedCost() float64 {
	if a.CostUSD != nil {
		return *a.CostUSD
	}
	if a.Cost != nil {
		return *a.Cost
	}
	return 0
}

func (a mcpAuthorizeArgs) resolvedEV() float64 {
	if a.EstimatedEV != nil {
		return *a.EstimatedEV
	}
	if a.EstimatedEV2 != nil {
		return *a.EstimatedEV2
	}
	if a.EV != nil {
		return *a.EV
	}
	return 0
}

func isValidPolicyModeArg(mode bandit.PolicyMode) bool {
	switch bandit.PolicyMode(strings.ToLower(strings.TrimSpace(string(mode)))) {
	case "", bandit.PolicyThompsonWhittle, bandit.PolicyUCBEV, bandit.PolicyStaticLegacy:
		return true
	default:
		return false
	}
}
