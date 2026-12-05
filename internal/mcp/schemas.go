package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const sessionStartBudgetProbeUSD = 1e-6

var (
	enumLayers      = []string{"L1_WEB", "L2_BACKEND", "L3_INFRA", "L4_SUPPLY_ACCESS"}
	enumMethods     = []string{"M1_KNOWN_SIG", "M2_CONFIG_ENUM", "M3_LOGIC_CHAIN"}
	enumAssetTiers  = []string{"A1_LOW", "A2_MED", "A3_CRITICAL"}
	enumTaskModes   = []string{"security", "improve"}
	enumPolicyModes = []string{"thompson_whittle", "ucb_ev", "static_legacy"}
	enumBudgetModes = []string{"usd", "tokens"}
	enumRoles       = []string{"scout", "forager", "alchemist", "critic", "guard"}
	enumProviders   = []string{"anthropic", "openai", "google", "deepseek", "xai", "local", "global"}
	enumSeverities  = []string{"info", "low", "medium", "high", "critical"}

	canonicalToolNames = []string{
		"copatel_plan",
		"copatel_validate",
		"copatel_session_start",
		"copatel_session_restore",
		"copatel_session_authorize",
		"copatel_session_status",
		"copatel_profiles",
		"copatel_project_context",
		"copatel_memory_record",
		"copatel_finish_check",
		"copatel_hive_brainstorm",
		"copatel_rci_propose",
		"copatel_rci_cycle",
		"copatel_lesson_record",
		"copatel_swarm_board",
		"copatel_agent_profile",
	}

	validHTTPMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
)

func readOnlyAnnotations() map[string]any {
	return map[string]any{"readOnlyHint": true, "idempotentHint": true}
}

func statefulAnnotations() map[string]any {
	return map[string]any{"readOnlyHint": false, "destructiveHint": false}
}

// ValidateTargetURL verifies that raw is a clean http or https URL with a non-empty host and no control characters.
func ValidateTargetURL(raw string) (string, error) {
	return ValidateTargetURLForMode(raw, "")
}

// ValidateTargetURLForMode validates target_url, allowing repo:// and local:// schemes when taskMode is improve.
func ValidateTargetURLForMode(raw, taskMode string) (string, error) {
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
	if err != nil {
		return "", errors.New("target_url must be a valid http or https URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https":
		if parsed.Host == "" || parsed.Hostname() == "" {
			return "", errors.New("target_url must be a valid http or https URL")
		}
		return trimmed, nil
	case "repo", "local":
		if !strings.EqualFold(strings.TrimSpace(taskMode), hive.ModeImprove) {
			return "", errors.New("target_url must be a valid http or https URL")
		}
		targetRef := strings.Trim(parsed.Host+parsed.Path, "/")
		if targetRef == "" || strings.Contains(targetRef, "\\") || hasPathTraversalSegment(targetRef) {
			return "", errors.New("target_url repo:// or local:// path is invalid")
		}
		return trimmed, nil
	default:
		return "", errors.New("target_url must be a valid http or https URL")
	}
}

func hasPathTraversalSegment(ref string) bool {
	for _, seg := range strings.Split(ref, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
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
	case "copatel_hive_brainstorm", "copatel_brainstorm", "hive_brainstorm", "brainstorm", "task_bar", "bar_brainstorm":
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

func unknownToolHint(raw string) string {
	if best := suggestClosestTool(raw); best != "" {
		return fmt.Sprintf("Did you mean %q? Call tools/list for all 16 canonical tools.", best)
	}
	return "Call tools/list to inspect all 16 canonical copatel_* tools."
}

func suggestClosestTool(raw string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" || len(norm) > 64 {
		return ""
	}
	stripped := strings.TrimPrefix(norm, "copatel_")
	bestName := ""
	bestDist := 999
	for _, cand := range canonicalToolNames {
		candSuffix := strings.TrimPrefix(cand, "copatel_")
		d := min(editDistance(norm, cand), editDistance(stripped, candSuffix))
		if d < bestDist {
			bestDist = d
			bestName = cand
		}
	}
	limit := max(3, min(6, len(stripped)/2))
	if bestDist <= limit {
		return bestName
	}
	return ""
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = min(prev[j]+1, min(curr[j-1]+1, prev[j-1]+cost))
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func extractSlugAlias(rawArgs json.RawMessage) string {
	var aux struct {
		Slug        string `json:"slug"`
		ProjectSlug string `json:"project_slug"`
	}
	_ = json.Unmarshal(rawArgs, &aux)
	return firstNonEmpty(aux.ProjectSlug, aux.Slug)
}

func normalizePlanRequestAliases(rawArgs json.RawMessage, req *planner.PlanRequest) string {
	var aux struct {
		Slug        string `json:"slug"`
		ProjectSlug string `json:"project_slug"`
		Mode        string `json:"mode"`
		TaskMode    string `json:"task_mode"`
		Provider    string `json:"provider"`
	}
	_ = json.Unmarshal(rawArgs, &aux)
	if strings.TrimSpace(req.Project) == "" {
		req.Project = firstNonEmpty(aux.ProjectSlug, aux.Slug)
	}
	if rawMode := strings.ToLower(strings.TrimSpace(aux.Mode)); rawMode != "" {
		if isKnownPolicyMode(rawMode) {
			if strings.TrimSpace(string(req.PolicyMode)) == "" {
				req.PolicyMode = bandit.PolicyMode(rawMode)
			}
			if strings.TrimSpace(aux.TaskMode) == "" && strings.EqualFold(strings.TrimSpace(req.TaskMode), rawMode) {
				req.TaskMode = ""
			}
		}
	}
	return strings.TrimSpace(aux.Provider)
}

func isKnownPolicyMode(mode string) bool {
	switch bandit.PolicyMode(mode) {
	case bandit.PolicyThompsonWhittle, bandit.PolicyUCBEV, bandit.PolicyStaticLegacy:
		return true
	default:
		return false
	}
}

func inferHTTPMethodFromRaw(requestRaw string) string {
	trimmed := strings.TrimSpace(requestRaw)
	if trimmed == "" {
		return ""
	}
	firstLine, _, _ := strings.Cut(trimmed, "\n")
	firstLine = strings.TrimSpace(strings.TrimSuffix(firstLine, "\r"))
	verb, rest, ok := strings.Cut(firstLine, " ")
	if !ok || strings.TrimSpace(rest) == "" {
		return ""
	}
	upper := strings.ToUpper(strings.TrimSpace(verb))
	if slices.Contains(validHTTPMethods, upper) {
		return upper
	}
	return ""
}

func normalizeValidateBundle(bundle *validator.EvidenceBundle, secondControlAlias string) []string {
	if strings.TrimSpace(bundle.HTTPMethod) == "" {
		bundle.HTTPMethod = inferHTTPMethodFromRaw(bundle.RequestRaw)
	}
	if strings.TrimSpace(bundle.SecondControlBody) == "" && strings.TrimSpace(secondControlAlias) != "" {
		bundle.SecondControlBody = secondControlAlias
	}
	var warnings []string
	if normLayer, w := validator.NormalizeLayer(bundle.Layer); normLayer != "" {
		bundle.Layer = normLayer
		if w != "" {
			warnings = append(warnings, w)
		}
	} else if w != "" {
		warnings = append(warnings, w)
	}
	if normMethod, w := validator.NormalizeMethod(bundle.Method); normMethod != "" {
		bundle.Method = normMethod
		if w != "" {
			warnings = append(warnings, w)
		}
	} else if w != "" {
		warnings = append(warnings, w)
	}
	return warnings
}

func mergeUniqueWarnings(existing, extra []string) []string {
	if len(extra) == 0 {
		return existing
	}
	out := make([]string, 0, len(existing)+len(extra))
	for _, w := range extra {
		if w != "" && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	for _, w := range existing {
		if w != "" && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

func (s *Server) applyRuntimeRoleModels(req *planner.PlanRequest, httpReq *http.Request) {
	if s == nil || s.cfg.Hive == nil || req == nil || !s.canAccessProject(httpReq) {
		return
	}
	cfg, err := s.cfg.Hive.GetRuntimeConfig()
	if err != nil || len(cfg.RoleModels) == 0 {
		return
	}
	explicitRoutine := strings.TrimSpace(req.RoutineProfileID) != "" && !strings.EqualFold(strings.TrimSpace(req.RoutineProfileID), "auto")
	explicitFlagship := strings.TrimSpace(req.FlagshipProfileID) != "" && !strings.EqualFold(strings.TrimSpace(req.FlagshipProfileID), "auto")

	merged := make(map[string]string, len(cfg.RoleModels)+len(req.RoleModels))
	defaultModel := ""
	for k, v := range cfg.RoleModels {
		nk := strings.ToLower(strings.TrimSpace(k))
		nv := strings.TrimSpace(v)
		if nk == "" || nv == "" {
			continue
		}
		if nk == "default" {
			defaultModel = nv
			continue
		}
		if explicitRoutine && (nk == "wave1" || nk == hive.RoleScout || nk == hive.RoleForager || nk == hive.RoleGuard) {
			continue
		}
		if explicitFlagship && (nk == "wave2" || nk == hive.RoleAlchemist || nk == hive.RoleCritic) {
			continue
		}
		merged[nk] = nv
	}
	maps.Copy(merged, req.RoleModels)
	if defaultModel != "" && strings.TrimSpace(merged["default"]) == "" {
		hasRoutineKey := merged["wave1"] != "" || merged[hive.RoleScout] != "" || merged[hive.RoleForager] != "" || merged[hive.RoleGuard] != ""
		hasFlagshipKey := merged["wave2"] != "" || merged[hive.RoleAlchemist] != "" || merged[hive.RoleCritic] != ""
		switch {
		case !explicitRoutine && !explicitFlagship:
			merged["default"] = defaultModel
		case !explicitRoutine && !hasRoutineKey:
			merged["wave1"] = defaultModel
		case !explicitFlagship && !hasFlagshipKey:
			merged["wave2"] = defaultModel
		}
	}
	if len(merged) > 0 {
		req.RoleModels = merged
	}
}

func resolveBudgetProvider(provider string) string {
	trimmed := strings.TrimSpace(provider)
	if trimmed == "" {
		return "global"
	}
	return hive.NormalizeProvider(trimmed)
}

func (s *Server) enforceProviderHourlyBudget(provider string, estCostUSD float64) *toolResult {
	if s == nil || s.cfg.Hive == nil {
		return nil
	}
	prov := resolveBudgetProvider(provider)
	chk, err := s.cfg.Hive.CheckProviderBudgetErr(prov, estCostUSD, time.Now().UTC())
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, hive.ErrEmergencyStopActive):
		res := errToolDetailWithMeta(
			apperr.New("EMERGENCY_STOP_ACTIVE", "global emergency stop is active", "Disable emergency_stop via PUT /api/v1/swarm/config or /swarm UI before continuing.", false),
			map[string]any{"provider_budget": chk},
		)
		return &res
	case errors.Is(err, hive.ErrProviderHourlyBudgetExceeded):
		msg := fmt.Sprintf("provider %s hourly budget exceeded (retry after %ds)", chk.Provider, chk.RetryAfterSec)
		res := errToolDetailWithMeta(
			apperr.New("PROVIDER_HOURLY_BUDGET_EXCEEDED", msg, "Wait retry_after_sec seconds, switch provider, or raise provider_hourly_caps.", true),
			map[string]any{"retry_after_sec": chk.RetryAfterSec, "provider_budget": chk},
		)
		return &res
	default:
		res := errToolDetailWithMeta(
			apperr.New("RUNTIME_CONFIG_STORAGE_ERROR", "runtime config or provider budget ledger is unreadable", "Repair _global/swarm_config.json or _global/provider_budget.json.", false),
			map[string]any{"provider_budget": chk},
		)
		return &res
	}
}

func okTool(v any) toolResult {
	compact, _ := json.Marshal(v)
	return toolResult{
		Content:           []toolContent{{Type: "text", Text: string(compact)}},
		StructuredContent: v,
	}
}

func errToolDetail(d apperr.Detail) toolResult {
	return errToolDetailWithMeta(d, nil)
}

func errToolDetailWithMeta(d apperr.Detail, extra map[string]any) toolResult {
	env := map[string]any{"error": d}
	for k, v := range extra {
		env[k] = v
	}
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
			"description": "Compute a 3-regime Adaptive Swarm Matrix plan (scarcity/balanced/abundance), worker count, Wave-1/Wave-2 caps, and Token<->USD conversion.",
			"annotations": readOnlyAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":          map[string]any{"type": "string", "description": "Target URL"},
					"project":             map[string]any{"type": "string", "description": "Project slug"},
					"task_mode":           map[string]any{"type": "string", "enum": enumTaskModes, "description": "Task domain"},
					"description":         map[string]any{"type": "string", "description": "Assessment focus"},
					"layers":              map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": enumLayers}},
					"budget_mode":         map[string]any{"type": "string", "enum": enumBudgetModes},
					"budget_usd":          map[string]any{"type": "number", "description": "Total USD budget"},
					"token_budget":        map[string]any{"type": "integer", "description": "Total token cap"},
					"max_workers":         map[string]any{"type": "integer", "description": "Worker cap (1..64)"},
					"enable_chains":       map[string]any{"type": "boolean", "description": "Reserve Wave-2 chain budget"},
					"early_stop_ev":       map[string]any{"type": "boolean", "description": "Enable marginal-EV stop"},
					"routine_profile_id":  map[string]any{"type": "string", "description": "Routine model ID or auto"},
					"flagship_profile_id": map[string]any{"type": "string", "description": "Flagship model ID or auto"},
					"role_models":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Per-role model overrides"},
					"policy_mode":         map[string]any{"type": "string", "enum": enumPolicyModes, "description": "Bandit allocation policy"},
				},
			},
		},
		{
			"name":        "copatel_validate",
			"description": "Validate HTTP evidence (or proxy wire capture_id), calibrate EV, and seal a cpr1/wire-attested ProofReceipt.",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":                map[string]any{"type": "string"},
					"project_slug":              map[string]any{"type": "string", "description": "Project slug for receipt sealing"},
					"session_id":                map[string]any{"type": "string", "description": "Active session ID"},
					"capture_id":                map[string]any{"type": "string", "description": "Wire proxy capture ID (cap-...) for cryptographic wire_witness sealing"},
					"baseline_capture_id":       map[string]any{"type": "string", "description": "Optional wire proxy baseline capture ID"},
					"second_control_capture_id": map[string]any{"type": "string", "description": "Optional second control wire capture ID for dynamic-field masking"},
					"proxy_url":                 map[string]any{"type": "string", "description": "Loopback proxy URL (defaults to COPATEL_PROXY_URL)"},
					"proxy_token":               map[string]any{"type": "string", "description": "Proxy bearer token (defaults to COPATEL_PROXY_TOKEN)"},
					"layer":                     map[string]any{"type": "string", "enum": enumLayers},
					"method":                    map[string]any{"type": "string", "enum": enumMethods},
					"asset_tier":                map[string]any{"type": "string", "enum": enumAssetTiers},
					"http_method":               map[string]any{"type": "string", "description": "HTTP verb (inferred from request_raw if omitted)"},
					"status_code":               map[string]any{"type": "integer"},
					"request_raw":               map[string]any{"type": "string"},
					"response_body":             map[string]any{"type": "string"},
					"response_headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"baseline":                  map[string]any{"type": "object", "properties": map[string]any{"status_code": map[string]any{"type": "integer"}, "response_body": map[string]any{"type": "string"}, "principal_id": map[string]any{"type": "string"}}},
					"second_control_body":       map[string]any{"type": "string", "description": "Second control body for dynamic-field differential masking"},
					"claimed_loss_usd":          map[string]any{"type": "number"},
					"chain_depth":               map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "copatel_session_start",
			"description": "Start a stateful Wave-1/Wave-2 guard session (hydrating project memory and checking provider $/hr caps; auto-resumes when restore_token is alive).",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":          map[string]any{"type": "string", "description": "Target URL (http/https; repo:// or local:// in improve mode)"},
					"project":             map[string]any{"type": "string"},
					"exploration_id":      map[string]any{"type": "string"},
					"restore_token":       map[string]any{"type": "string", "description": "Optional crt1.* token to resume warm context first"},
					"task_mode":           map[string]any{"type": "string", "enum": enumTaskModes},
					"name":                map[string]any{"type": "string"},
					"description":         map[string]any{"type": "string"},
					"fallback_local":      map[string]any{"type": "boolean"},
					"budget_mode":         map[string]any{"type": "string", "enum": enumBudgetModes},
					"budget_usd":          map[string]any{"type": "number"},
					"token_budget":        map[string]any{"type": "integer"},
					"max_workers":         map[string]any{"type": "integer"},
					"layers":              map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": enumLayers}},
					"enable_chains":       map[string]any{"type": "boolean"},
					"early_stop_ev":       map[string]any{"type": "boolean"},
					"routine_profile_id":  map[string]any{"type": "string"},
					"flagship_profile_id": map[string]any{"type": "string"},
					"role_models":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"policy_mode":         map[string]any{"type": "string", "enum": enumPolicyModes},
					"provider":            map[string]any{"type": "string", "enum": enumProviders, "description": "Provider key for $/hr stop-cock check (default global)"},
				},
			},
		},
		{
			"name":        "copatel_session_authorize",
			"description": "Authorize a worker probe against Wave-1/Wave-2 caps, marginal-EV floor, M3 circuit breaker, and provider $/hr stop-cock.",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"session_id"},
				"properties": map[string]any{
					"session_id":       map[string]any{"type": "string"},
					"wave":             map[string]any{"type": "integer", "enum": []int{1, 2}},
					"layer":            map[string]any{"type": "string", "enum": enumLayers},
					"method":           map[string]any{"type": "string", "enum": enumMethods},
					"asset_tier":       map[string]any{"type": "string", "enum": enumAssetTiers},
					"chain_depth":      map[string]any{"type": "integer"},
					"chain_delta_ev":   map[string]any{"type": "number"},
					"branch_key":       map[string]any{"type": "string"},
					"endpoint":         map[string]any{"type": "string"},
					"cost_usd":         map[string]any{"type": "number"},
					"estimated_ev_usd": map[string]any{"type": "number"},
					"tokens":           map[string]any{"type": "integer"},
					"made_progress":    map[string]any{"type": "boolean"},
					"hypothesis":       map[string]any{"type": "string"},
					"provider":         map[string]any{"type": "string", "enum": enumProviders, "description": "Provider key for $/hr spend tracking (default global)"},
				},
			},
		},
		{
			"name":        "copatel_session_status",
			"description": "Inspect live Wave-1/Wave-2 spend, remaining budget, active branches, HITL tickets, and ARTEX bridge status.",
			"annotations": readOnlyAnnotations(),
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"session_id"},
				"properties": map[string]any{
					"session_id":   map[string]any{"type": "string"},
					"include_arms": map[string]any{"type": "boolean", "description": "Include full 36-arm bandit table (default false)"},
				},
			},
		},
		{
			"name":        "copatel_profiles",
			"description": "List available LLM profiles and blended per-1M token USD pricing.",
			"annotations": readOnlyAnnotations(),
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "copatel_project_context",
			"description": "Load persistent project memory, known routes, findings, synthesized chains, sibling leads, graph summary, and colony roles.",
			"annotations": readOnlyAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":       map[string]any{"type": "string"},
					"project":          map[string]any{"type": "string"},
					"session_id":       map[string]any{"type": "string"},
					"task_mode":        map[string]any{"type": "string", "enum": enumTaskModes},
					"workers":          map[string]any{"type": "integer"},
					"include_resolved": map[string]any{"type": "boolean"},
					"scope":            map[string]any{"type": "string"},
					"max_leads":        map[string]any{"type": "integer"},
					"since_seq":        map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "copatel_memory_record",
			"description": "Record a discovered route or finding into persistent project memory, synthesize chains/leads, or resolve a lead/chain via resolve_id.",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url": map[string]any{"type": "string"},
					"project":    map[string]any{"type": "string"},
					"session_id": map[string]any{"type": "string"},
					"task_mode":  map[string]any{"type": "string", "enum": enumTaskModes},
					"endpoint":   map[string]any{"type": "string"},
					"severity":   map[string]any{"type": "string", "enum": enumSeverities},
					"category":   map[string]any{"type": "string"},
					"layer":      map[string]any{"type": "string", "enum": enumLayers},
					"summary":    map[string]any{"type": "string"},
					"agent_id":   map[string]any{"type": "string"},
					"verified":   map[string]any{"type": "boolean"},
					"resolve_id": map[string]any{"type": "string"},
					"resolution": map[string]any{"type": "string", "enum": []string{"verified", "ruled_out"}},
				},
			},
		},
		{
			"name":        "copatel_finish_check",
			"description": "Anti-premature-stop gate verifying whether the swarm can conclude or must expand pending chains, mediums, and sibling leads.",
			"annotations": readOnlyAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"target_url": map[string]any{"type": "string"},
					"project":    map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "copatel_hive_brainstorm",
			"description": "Turn-based colony brainstorm board: open tables, propose hypotheses round-robin, vote/challenge, and converge into tasks.",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"action"},
				"properties": map[string]any{
					"action":           map[string]any{"type": "string", "enum": []string{"open", "propose", "vote", "support", "endorse", "challenge", "converge", "status"}},
					"target_url":       map[string]any{"type": "string"},
					"project":          map[string]any{"type": "string"},
					"session_id":       map[string]any{"type": "string"},
					"task_mode":        map[string]any{"type": "string", "enum": enumTaskModes},
					"bar_id":           map[string]any{"type": "string"},
					"topic":            map[string]any{"type": "string"},
					"shared_task":      map[string]any{"type": "boolean"},
					"participants":     map[string]any{"type": "integer"},
					"advance_round":    map[string]any{"type": "boolean"},
					"agent_id":         map[string]any{"type": "string"},
					"role":             map[string]any{"type": "string", "enum": enumRoles},
					"hypothesis":       map[string]any{"type": "string"},
					"finding_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"confidence":       map[string]any{"type": "number"},
					"estimated_ev_usd": map[string]any{"type": "number"},
					"proposal_id":      map[string]any{"type": "string"},
					"verdict":          map[string]any{"type": "string", "enum": []string{"support", "challenge"}},
					"note":             map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "copatel_rci_propose",
			"description": "Export an anonymized, materiality-gated RCI2 upstream upgrade bundle requiring human approval before publishing.",
			"annotations": readOnlyAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"target_url": map[string]any{"type": "string"},
					"project":    map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "copatel_rci_cycle",
			"description": "Closed-loop RCI engine diagnosing harness bottlenecks and evolving adaptive HarnessPolicy parameters.",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":          map[string]any{"type": "string", "enum": []string{"cycle", "diagnose", "status", "reset"}},
					"session_id":      map[string]any{"type": "string"},
					"target_url":      map[string]any{"type": "string"},
					"project":         map[string]any{"type": "string"},
					"auto_brainstorm": map[string]any{"type": "boolean"},
					"export_rci2":     map[string]any{"type": "boolean"},
				},
			},
		},
		{
			"name":        "copatel_lesson_record",
			"description": "Record or list privacy-scrubbed global agent lessons (_global/lessons.json) so new agents avoid repeated tool-call mistakes.",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":        map[string]any{"type": "string", "enum": []string{"record", "list"}},
					"scope":         map[string]any{"type": "string", "enum": []string{"tool_call", "network", "auth", "workflow", "harness"}},
					"tool":          map[string]any{"type": "string"},
					"error_code":    map[string]any{"type": "string"},
					"mistake":       map[string]any{"type": "string"},
					"correct_usage": map[string]any{"type": "string"},
					"agent_id":      map[string]any{"type": "string"},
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
	Provider     string   `json:"provider"`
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

type mcpBrainstormResponse struct {
	hive.BarSession
	ProposalID string `json:"proposal_id,omitempty"`
}

func buildBrainstormResponse(bar hive.BarSession, in hive.BrainstormInput) mcpBrainstormResponse {
	if bar.BarID == "" {
		bar.BarID = bar.ID
	}
	if !strings.EqualFold(strings.TrimSpace(in.Action), "open") {
		bar.Seats = nil
	}
	propID := firstNonEmpty(bar.LastProposalID, in.ProposalID)
	if propID == "" && bar.Consensus != nil {
		propID = bar.Consensus.WinningProposalID
	}
	if propID == "" && len(bar.Proposals) > 0 {
		propID = bar.Proposals[len(bar.Proposals)-1].ID
	}
	return mcpBrainstormResponse{
		BarSession: bar,
		ProposalID: propID,
	}
}
