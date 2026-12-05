package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func (s *Server) executeTool(ctx context.Context, name string, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = []byte("{}")
	}

	switch name {
	case "copatel_plan":
		var req planner.PlanRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass a valid JSON object matching copatel_plan inputSchema.", false))
		}
		if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		}
		if !isValidPolicyModeArg(req.PolicyMode) {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid policy_mode: "+string(req.PolicyMode), "Use thompson_whittle, ucb_ev, or static_legacy.", false))
		}
		plan := planner.Compute(req, s.fetchPool(ctx))
		return okTool(plan)

	case "copatel_validate":
		var bundle validator.EvidenceBundle
		if err := json.Unmarshal(rawArgs, &bundle); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass a valid JSON object matching copatel_validate inputSchema.", false))
		}
		var meta struct {
			ProjectSlug string `json:"project_slug"`
			Project     string `json:"project"`
			ProjectID   string `json:"project_id"`
			SessionID   string `json:"session_id"`
			ID          string `json:"id"`
		}
		_ = json.Unmarshal(rawArgs, &meta)
		var (
			evalOpts    validator.EvalOptions
			sess        *validator.Session
			projSlug    string
			meshProofSl string
		)
		if s.canAccessProject(httpReq) {
			sid := firstNonEmpty(meta.SessionID, meta.ID)
			if sid != "" {
				var ok bool
				sess, ok = s.cfg.Registry.Get(sid)
				if !ok {
					return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or omit session_id.", false))
				}
				_, projSlug = sess.TargetProject()
				evalOpts.ExplorationID = sess.Exploration()
			}
			explicitProj := firstNonEmpty(meta.ProjectSlug, meta.Project, meta.ProjectID)
			if explicitProj != "" {
				projSlug = explicitProj
			}
			if s.cfg.RCI != nil {
				var slugs []string
				if projSlug != "" {
					slugs = append(slugs, hive.SlugifyTarget("", projSlug))
				}
				slugs = append(slugs, hive.SlugifyTarget(bundle.TargetURL, ""))
				if s.cfg.Hive != nil {
					slugs = append(slugs, s.cfg.Hive.MatchingProjectSlugs(bundle.TargetURL)...)
				}
				for _, slug := range slugs {
					if pol, ok := s.cfg.RCI.ActivePolicy(slug); ok && pol.RequireBaselineProof {
						evalOpts.RequireBaselineProof = true
						break
					}
				}
			}
			if s.cfg.MeshClient != nil {
				meshProofSl = projSlug
				if meshProofSl == "" && strings.TrimSpace(bundle.TargetURL) != "" {
					meshProofSl = hive.SlugifyTarget(bundle.TargetURL, "")
				}
			} else if s.cfg.Hive != nil {
				vaultSlug := projSlug
				if vaultSlug == "" && bundle.TargetURL != "" {
					if matched := s.cfg.Hive.MatchingProjectSlugs(bundle.TargetURL); len(matched) > 0 {
						vaultSlug = matched[0]
					}
				}
				if vaultSlug != "" {
					v, vErr := s.cfg.Hive.OpenProofVault(vaultSlug)
					if vErr != nil {
						if explicitProj != "" {
							return errToolDetail(apperr.New(apperr.CodeInvalidArgument, vErr.Error(), "Provide a valid project_slug without path traversal.", false))
						}
					} else if v != nil {
						canonSlug := hive.SlugifyTarget("", vaultSlug)
						evalOpts.ProofVault = v
						evalOpts.ProjectSlug = canonSlug
						if evalOpts.ExplorationID == "" {
							evalOpts.ExplorationID = hive.DefaultExplorationID(canonSlug)
						}
					}
				}
			}
		}
		var verdict validator.Verdict
		if sess != nil {
			verdict = sess.EvaluateWithOptions(bundle, evalOpts)
		} else {
			verdict = validator.EvaluateWithOptions(bundle, evalOpts)
		}
		if s.cfg.MeshClient != nil && s.canAccessProject(httpReq) && meshProofSl != "" {
			rec, meshErr := s.syncMeshProofAppend(ctx, meshProofSl, bundle, verdict)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
			verdict.Receipt = rec
		}
		if s.cfg.Hive != nil && s.canAccessProject(httpReq) {
			if err := s.cfg.Hive.RecordProofVerdict(bundle.TargetURL, verdict.Accepted, verdict.Reason); err != nil {
				s.recordEvent(httpReq, "hive_persist_error", "", "validate")
			}
			if verdict.Accepted {
				actSlug := hive.SlugifyTarget(bundle.TargetURL, projSlug)
				s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
					Role:           hive.RoleGuard,
					ProjectSlug:    actSlug,
					Status:         "working",
					VerifiedProofs: 1,
				})
				_ = s.refreshUsefulCheckpoint(ctx, httpReq, firstNonEmpty(meta.SessionID, meta.ID), bundle.TargetURL, projSlug, "", "verified HTTP proof")
			}
		}
		return okTool(verdict)

	case "copatel_session_start":
		if s.cfg.Bridge != nil && s.cfg.Bridge.Enabled() && !s.canUseBridge(httpReq) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to dispatch tasks to bridged ARTEX server", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var req planner.PlanRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass a valid JSON object with target_url (or alias target/url) or restore_token.", false))
		}
		if strings.TrimSpace(req.RestoreToken) != "" && !s.canAccessProject(httpReq) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to restore a session over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		}
		if !isValidPolicyModeArg(req.PolicyMode) {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid policy_mode: "+string(req.PolicyMode), "Use thompson_whittle, ucb_ev, or static_legacy.", false))
		}
		if strings.TrimSpace(req.TargetURL) != "" {
			cleanTarget, targetErr := ValidateTargetURL(req.TargetURL)
			if targetErr != nil {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, targetErr.Error(), "Provide an http:// or https:// target URL with a non-empty host.", false))
			}
			req.TargetURL = cleanTarget
		}
		// Extension-point: if restore_token is provided and alive, resume warm context FIRST.
		restoredRes, handled, fallbackReason := s.tryRestoreInSessionStart(ctx, req, httpReq)
		if handled {
			return restoredRes
		}
		if strings.TrimSpace(req.TargetURL) == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url is required", "Provide target_url (aliases target or url are also accepted).", false))
		}
		var (
			pool []planner.ModelProfile
			res  bridge.LaunchResult
		)
		if s.cfg.Bridge != nil && s.cfg.Bridge.Enabled() {
			var err error
			pool, err = s.cfg.Bridge.FetchProfiles(ctx)
			if err != nil {
				d := apperr.ClassifyBridgeError(err, false)
				if !req.FallbackLocal {
					return errToolDetail(d)
				}
				plan := planner.Compute(req, planner.DefaultCatalog())
				sess := s.cfg.Registry.Create(plan)
				bs := s.cfg.Bridge.ProbeSessionBridge(ctx, false, "")
				res.ARTEXBridge = &bs
				s.finalizeLaunchedSession(ctx, sess, req, plan, &res, fallbackReason, httpReq)
				return okTool(res)
			}
			plan := planner.Compute(req, pool)
			taskID, err := s.cfg.Bridge.DispatchTask(ctx, req.Name, req, plan)
			if err != nil {
				d := apperr.ClassifyBridgeError(err, true)
				if !req.FallbackLocal {
					return errToolDetail(d)
				}
				sess := s.cfg.Registry.Create(plan)
				bs := s.cfg.Bridge.ProbeSessionBridge(ctx, false, "")
				res.ARTEXBridge = &bs
				s.finalizeLaunchedSession(ctx, sess, req, plan, &res, fallbackReason, httpReq)
				return okTool(res)
			}
			sess := s.cfg.Registry.Create(plan)
			sess.SetARTEXTask(taskID)
			nowUTC := time.Now().UTC().Format(time.RFC3339)
			res.DispatchedToARTEX = true
			res.TaskID = taskID
			res.ARTEXBridge = &validator.BridgeStatus{
				Configured:   true,
				Connected:    true,
				Degraded:     false,
				Status:       "connected",
				TaskID:       taskID,
				TaskState:    "dispatched",
				CheckedAtUTC: nowUTC,
			}
			s.finalizeLaunchedSession(ctx, sess, req, plan, &res, fallbackReason, httpReq)
			return okTool(res)
		}
		plan := planner.Compute(req, planner.DefaultCatalog())
		sess := s.cfg.Registry.Create(plan)
		s.finalizeLaunchedSession(ctx, sess, req, plan, &res, fallbackReason, httpReq)
		return okTool(res)

	case "copatel_session_restore":
		return s.executeSessionRestoreTool(ctx, rawArgs, httpReq)

	case "copatel_session_authorize":
		var req mcpAuthorizeArgs
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass a valid JSON object with session_id (or id), wave, cost_usd, and estimated_ev_usd.", false))
		}
		sid := req.resolvedSessionID()
		if sid == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingSessionID, "session_id is required", "Provide session_id (aliases id or session are also accepted).", false))
		}
		sess, ok := s.cfg.Registry.Get(sid)
		if !ok {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start.", false))
		}
		branch := req.resolvedBranch()
		ep := req.resolvedEndpoint()
		if s.canAccessProject(httpReq) {
			targetURL, projSlug, pctx := s.buildAuthorizeContext(sess, req.Wave, req.Method, branch, ep)
			applyAuthorizeProbeOverrides(&pctx, req)
			dec := sess.AuthorizeWithContext(req.Wave, req.Method, req.AssetTier, branch, req.resolvedCost(), req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis, pctx)
			if s.cfg.Hive != nil && (targetURL != "" || projSlug != "") {
				s.cfg.Hive.RecordProbeOutcome(targetURL, projSlug, ep, dec.Wave, dec.Allowed)
			}
			if dec.Allowed {
				toks := int(min(max(int64(0), req.Tokens), int64(math.MaxInt32)))
				s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
					ProjectSlug: projSlug,
					Status:      "working",
					TokensUsed:  toks,
					CostUSD:     req.resolvedCost(),
				})
			}
			if dec.Allowed || dec.Escalation != nil {
				summary := "authorized probe spend"
				if dec.Escalation != nil {
					summary = "m3 circuit breaker tripped"
				}
				_ = s.refreshUsefulCheckpoint(ctx, httpReq, sid, targetURL, projSlug, "", summary)
			}
			return okTool(dec)
		}
		var pctx validator.ProbeContext
		applyAuthorizeProbeOverrides(&pctx, req)
		dec := sess.AuthorizeWithContext(req.Wave, req.Method, req.AssetTier, branch, req.resolvedCost(), req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis, pctx)
		return okTool(dec)

	case "copatel_session_status":
		var req struct {
			SessionID string `json:"session_id"`
			ID        string `json:"id"`
			Session   string `json:"session"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass a valid JSON object with session_id (or id).", false))
		}
		sid := strings.TrimSpace(req.SessionID)
		if sid == "" {
			sid = strings.TrimSpace(req.ID)
		}
		if sid == "" {
			sid = strings.TrimSpace(req.Session)
		}
		if sid == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingSessionID, "session_id is required", "Provide session_id (aliases id or session are also accepted).", false))
		}
		sess, ok := s.cfg.Registry.Get(sid)
		if !ok {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start.", false))
		}
		snap := sess.Snapshot()
		if !s.canAccessProject(httpReq) {
			snap.ProjectSlug = ""
		}
		dispatched, taskID := sess.ARTEXTask()
		var bs validator.BridgeStatus
		if s.cfg.Bridge != nil {
			bs = s.cfg.Bridge.ProbeSessionBridge(ctx, dispatched, taskID)
		} else {
			bs = validator.BridgeStatus{
				Configured:   false,
				Connected:    false,
				Degraded:     false,
				Status:       "standalone",
				CheckedAtUTC: time.Now().UTC().Format(time.RFC3339),
			}
		}
		snap.ARTEXBridge = &bs
		return okTool(snap)

	case "copatel_profiles":
		configured := s.cfg.Bridge != nil && s.cfg.Bridge.Enabled()
		var (
			pool []planner.ModelProfile
			err  error
		)
		if configured {
			pctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
			pool, err = s.cfg.Bridge.FetchProfiles(pctx)
			cancel()
			if err != nil || len(pool) == 0 {
				pool = planner.DefaultCatalog()
			}
		} else {
			pool = planner.DefaultCatalog()
		}
		out := map[string]any{
			"artex_configured": configured,
			"artex_connected":  configured && err == nil,
			"profiles":         pool,
		}
		if err != nil {
			d := apperr.ClassifyBridgeError(err, false)
			out["bridge_error"] = err.Error()
			out["bridge_error_code"] = d.Code
		}
		return okTool(out)

	case "copatel_project_context":
		if httpReq != nil && (s.cfg.ProjectAuth == nil || !s.cfg.ProjectAuth(httpReq)) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to access project memory over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var req struct {
			Project   string `json:"project"`
			ProjectID string `json:"project_id"`
			TaskMode  string `json:"task_mode"`
			Mode      string `json:"mode"`
			TargetURL string `json:"target_url"`
			Target    string `json:"target"`
			URL       string `json:"url"`
			SessionID string `json:"session_id"`
			ID        string `json:"id"`
			Workers   int    `json:"workers"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass target_url (or target/project/session_id).", false))
		}
		sid := firstNonEmpty(req.SessionID, req.ID)
		targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID), sid)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if targetURL == "" && proj == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url (or target/project/session_id) to load project memory.", false))
		}
		explicitMode := firstNonEmpty(req.TaskMode, req.Mode)
		pm, err := s.cfg.Hive.LoadOrInitWithMode(targetURL, proj, explicitMode)
		if err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Verify COPATEL_PROJECTS_DIR permissions.", false))
		}
		workers := req.Workers
		if workers <= 0 {
			workers = 10
		}
		mode := firstNonEmpty(explicitMode, pm.EffectiveMode())
		out := map[string]any{
			"memory":            pm,
			"colony_roles":      hive.AssignColonyRolesForMode(workers, mode),
			"global_cheatsheet": s.cfg.Hive.TopCheatsheetLines(8),
		}
		if s.cfg.MeshClient != nil {
			gSum, hasGraph, meshErr := s.syncMeshGraphGet(ctx, pm.ProjectSlug)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
			if hasGraph {
				out["graph_summary"] = gSum
			}
			proofCount, proofErr := s.syncMeshProofCount(ctx, pm.ProjectSlug)
			if proofErr != nil {
				return errToolDetail(*proofErr)
			}
			out["proof_count"] = proofCount
			out["mesh_federated"] = true
		} else {
			if _, gSum, gErr := s.cfg.Hive.ProjectGraph(pm.ProjectSlug); gErr == nil {
				out["graph_summary"] = gSum
			}
			if recs, pErr := s.cfg.Hive.ListProofReceipts(pm.ProjectSlug); pErr == nil {
				out["proof_count"] = len(recs)
			}
		}
		return okTool(out)

	case "copatel_memory_record":
		if httpReq != nil && (s.cfg.ProjectAuth == nil || !s.cfg.ProjectAuth(httpReq)) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to modify project memory over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var in hive.RecordInput
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass target_url (or project/session_id) plus finding or resolve_id fields.", false))
		}
		var sessMissed bool
		in.TargetURL, in.Project, sessMissed = s.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if in.TargetURL == "" && in.Project == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url (or target/project/session_id).", false))
		}
		recRes, err := s.cfg.Hive.Record(in)
		if err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Check memory record inputs.", false))
		}
		xpDelta := 0
		chainsVerified := 0
		if recRes.RecordedFinding != nil && (recRes.FindingCreated || recRes.FindingUpgraded) {
			xpDelta += hive.FindingXP(recRes.RecordedFinding.Severity)
		}
		normRes := strings.ToLower(strings.TrimSpace(in.Resolution))
		if recRes.ResolutionChanged &&
			strings.HasPrefix(strings.ToUpper(recRes.ResolvedItemID), "CHAIN-") &&
			(normRes == "verified" || normRes == "confirmed" || normRes == "accepted") {
			chainsVerified = 1
			xpDelta += hive.ChainVerifiedXP
		}
		if xpDelta > 0 || chainsVerified > 0 {
			s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
				AgentID:        in.AgentID,
				ProjectSlug:    recRes.ProjectSlug,
				Status:         "working",
				ChainsVerified: chainsVerified,
				XPDelta:        xpDelta,
			})
		}
		if recRes.RecordedFinding != nil || recRes.ResolvedItemID != "" || len(recRes.NewLeads) > 0 || len(recRes.NewChains) > 0 {
			recRes.SessionResume = s.refreshUsefulCheckpoint(ctx, httpReq, in.SessionID, in.TargetURL, recRes.ProjectSlug, in.TaskMode, "recorded findings/leads")
		}
		return okTool(recRes)

	case "copatel_finish_check":
		if httpReq != nil && (s.cfg.ProjectAuth == nil || !s.cfg.ProjectAuth(httpReq)) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var req struct {
			Project   string `json:"project"`
			ProjectID string `json:"project_id"`
			TargetURL string `json:"target_url"`
			Target    string `json:"target"`
			URL       string `json:"url"`
			SessionID string `json:"session_id"`
			ID        string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass session_id (or id) or target_url.", false))
		}
		sid := firstNonEmpty(req.SessionID, req.ID)
		targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID), sid)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if targetURL == "" && proj == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "Pass session_id (or target_url) to evaluate completion readiness.", false))
		}
		var budget hive.SessionBudgetState
		if sid != "" {
			if sess, ok := s.cfg.Registry.Get(sid); ok {
				snap := sess.Snapshot()
				budget = hive.SessionBudgetState{
					Attached:       true,
					TotalBudgetUSD: snap.Plan.TotalBudgetUSD,
					RemainingUSD:   snap.RemainingTotal,
					Wave2SpentUSD:  snap.Wave2SpentUSD,
					EnableChains:   snap.Plan.EnableChains,
				}
			}
		}
		verdict, err := s.cfg.Hive.EvaluateFinishGate(targetURL, proj, budget)
		if err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Verify project identifier.", false))
		}
		return okTool(verdict)

	case "copatel_hive_brainstorm":
		if httpReq != nil && (s.cfg.ProjectAuth == nil || !s.cfg.ProjectAuth(httpReq)) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var in hive.BrainstormInput
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass action (open|propose|vote|converge|status) and target_url/project/session_id.", false))
		}
		var sessMissed bool
		in.TargetURL, in.Project, sessMissed = s.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if in.TargetURL == "" && in.Project == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url, project, or session_id for the brainstorm board.", false))
		}
		bar, err := s.cfg.Hive.Brainstorm(in)
		if err != nil {
			switch {
			case errors.Is(err, hive.ErrBrainstormNotFound):
				return errToolDetail(apperr.New(apperr.CodeBrainstormNotFound, err.Error(), "Call copatel_hive_brainstorm with action=\"open\" first.", false))
			case errors.Is(err, hive.ErrAlreadySpokeInRound):
				return errToolDetail(apperr.New(apperr.CodeAlreadySpokeInRound, err.Error(), "Wait for other colony seats to speak or set advance_round=true to start the next round.", false))
			default:
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Check brainstorm parameters.", false))
			}
		}
		return okTool(bar)

	case "copatel_rci_propose":
		if httpReq != nil && (s.cfg.ProjectAuth == nil || !s.cfg.ProjectAuth(httpReq)) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var req struct {
			Project   string `json:"project"`
			ProjectID string `json:"project_id"`
			TargetURL string `json:"target_url"`
			Target    string `json:"target"`
			URL       string `json:"url"`
			SessionID string `json:"session_id"`
			ID        string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass session_id, project, or target_url.", false))
		}
		sid := firstNonEmpty(req.SessionID, req.ID)
		targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID), sid)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if targetURL == "" && proj == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "Provide session_id, target_url, or project.", false))
		}
		bundle, err := s.cfg.Hive.ExportRCIBundle(targetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) {
				return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record engineering improvement signals in task_mode=improve first.", false))
			}
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Verify project identifier.", false))
		}
		return okTool(bundle)

	case "copatel_rci_cycle":
		if !s.canAccessProject(httpReq) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var req struct {
			Action         string `json:"action"`
			Project        string `json:"project"`
			ProjectID      string `json:"project_id"`
			TargetURL      string `json:"target_url"`
			Target         string `json:"target"`
			URL            string `json:"url"`
			SessionID      string `json:"session_id"`
			ID             string `json:"id"`
			AutoBrainstorm bool   `json:"auto_brainstorm"`
			ExportRCI2     bool   `json:"export_rci2"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass session_id, project, or target_url.", false))
		}
		sid := firstNonEmpty(req.SessionID, req.ID)
		targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID), sid)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if targetURL == "" && proj == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "Provide session_id, target_url, or project.", false))
		}
		var (
			activeSess *validator.Session
			snapPtr    *validator.SessionSnapshot
		)
		if sid != "" {
			if sess, ok := s.cfg.Registry.Get(sid); ok {
				activeSess = sess
				snap := sess.Snapshot()
				snapPtr = &snap
			}
		}
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "cycle"
		}
		slug := hive.SlugifyTarget(targetURL, proj)
		switch action {
		case "status":
			st, err := s.cfg.RCI.Status(slug)
			if err != nil {
				if errors.Is(err, rci.ErrStateNotFound) {
					return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run copatel_rci_cycle with action=\"cycle\" first.", false))
				}
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			}
			return okTool(st)
		case "reset":
			st, err := s.cfg.RCI.Reset(slug)
			if err != nil {
				if errors.Is(err, rci.ErrStateNotFound) {
					return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run copatel_rci_cycle with action=\"cycle\" first.", false))
				}
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			}
			if activeSess != nil {
				_ = activeSess.RebalanceWaveCaps(0)
				_ = s.refreshUsefulCheckpoint(ctx, httpReq, sid, targetURL, slug, "", "reset RCI wave caps")
			}
			return okTool(st)
		case "diagnose":
			pm, err := s.cfg.Hive.LoadExisting(targetURL, proj)
			if err != nil {
				if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
					pm = hive.ProjectMemory{ProjectSlug: slug, TargetURL: targetURL}
				} else if errors.Is(err, hive.ErrProjectNotFound) {
					return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id.", false))
				} else {
					return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
				}
			}
			return okTool(rci.Diagnose(pm, snapPtr))
		case "cycle":
			pm, err := s.cfg.Hive.LoadExisting(targetURL, proj)
			if err != nil {
				if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
					pm, err = s.cfg.Hive.LoadOrInitWithMode(targetURL, proj, "")
				}
				if err != nil {
					if errors.Is(err, hive.ErrProjectNotFound) {
						return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id first.", false))
					}
					return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
				}
			}
			rep, err := s.cfg.RCI.Cycle(rci.CycleInput{
				Memory:     pm,
				Session:    snapPtr,
				ExportRCI2: req.ExportRCI2,
			})
			if err != nil {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			}
			if activeSess != nil {
				updatedPlan := activeSess.RebalanceWaveCaps(pm.Stats.PendingChains)
				if pm.Stats.PendingChains > 0 && updatedPlan.EnableChains {
					rep.RebalancedPlan = &updatedPlan
				}
			}
			s.applyRCIPolicyToProject(pm.ProjectSlug, rep.Policy)
			if req.AutoBrainstorm {
				rci.PostCycleBrainstorm(s.cfg.Hive, s.cfg.RCI, targetURL, proj, &rep)
			}
			s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
				Role:        hive.RoleAlchemist,
				ProjectSlug: pm.ProjectSlug,
				Status:      "working",
				RCICycles:   1,
			})
			_ = s.refreshUsefulCheckpoint(ctx, httpReq, sid, targetURL, pm.ProjectSlug, pm.TaskMode, "completed RCI cycle")
			return okTool(rep)
		default:
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid action: "+req.Action, "Expected cycle, diagnose, status, or reset.", false))
		}

	case "copatel_lesson_record":
		if !s.canAccessProject(httpReq) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var in hive.LessonInput
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass action (list|record) or mistake/correct_usage fields.", false))
		}
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if action == "" {
			if strings.TrimSpace(in.Mistake) == "" && strings.TrimSpace(in.CorrectUsage) == "" {
				action = "list"
			} else {
				action = "record"
			}
		}
		switch action {
		case "list":
			lessons, err := s.cfg.Hive.ListLessons()
			if err != nil {
				return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check global lessons storage.", false))
			}
			return okTool(map[string]any{
				"lessons":    lessons,
				"cheatsheet": s.cfg.Hive.TopCheatsheetLines(10),
			})
		case "record":
			in.AutoCaptured = false
			saved, err := s.cfg.Hive.RecordLesson(in)
			if err != nil {
				if errors.Is(err, hive.ErrLessonStorage) {
					return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check global lessons storage.", false))
				}
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Provide mistake (or error) and correct_usage (or fix/hint).", false))
			}
			s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
				AgentID:            in.AgentID,
				Role:               hive.RoleCritic,
				Status:             "working",
				LessonsContributed: 1,
			})
			return okTool(map[string]any{
				"lesson":     saved,
				"cheatsheet": s.cfg.Hive.TopCheatsheetLines(10),
			})
		default:
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid action: "+in.Action, "Expected list or record.", false))
		}

	case "copatel_swarm_board":
		return s.executeSwarmBoardTool(ctx, rawArgs, httpReq)

	case "copatel_agent_profile":
		return s.executeAgentProfileTool(rawArgs, httpReq)

	default:
		return errToolDetail(apperr.New(apperr.CodeUnknownTool, "unknown tool: "+name, "Available tools: copatel_plan, copatel_session_start, copatel_session_restore, copatel_session_authorize, copatel_session_status, copatel_validate, copatel_profiles, copatel_project_context, copatel_memory_record, copatel_finish_check, copatel_hive_brainstorm, copatel_rci_propose, copatel_rci_cycle, copatel_lesson_record, copatel_swarm_board, copatel_agent_profile.", false))
	}
}
func (s *Server) canAccessProject(httpReq *http.Request) bool {
	return httpReq == nil || (s.cfg.ProjectAuth != nil && s.cfg.ProjectAuth(httpReq))
}

func (s *Server) canUseBridge(httpReq *http.Request) bool {
	return httpReq == nil || (s.cfg.AdminAuth != nil && s.cfg.AdminAuth(httpReq))
}

func (s *Server) buildAuthorizeContext(sess *validator.Session, wave int, method, branchKey, endpoint string) (string, string, validator.ProbeContext) {
	targetURL, projSlug := sess.TargetProject()
	var pmPtr *hive.ProjectMemory
	if s.cfg.Hive != nil && (targetURL != "" || projSlug != "") {
		if loaded, err := s.cfg.Hive.LoadExisting(targetURL, projSlug); err == nil {
			pmPtr = &loaded
			if projSlug == "" {
				projSlug = loaded.ProjectSlug
			}
		}
	}
	var polPtr *rci.HarnessPolicy
	if s.cfg.RCI != nil && projSlug != "" {
		if pol, ok := s.cfg.RCI.ActivePolicy(projSlug); ok {
			polPtr = &pol
		}
	}
	return targetURL, projSlug, rci.BuildProbeContext(pmPtr, polPtr, wave, method, branchKey, endpoint)
}

func (s *Server) attachProjectBrief(sess *validator.Session, req planner.PlanRequest, plan planner.SwarmPlan, httpReq *http.Request) *hive.ProjectBrief {
	slug := hive.SlugifyTarget(req.TargetURL, req.Project)
	sess.SetTargetProject(req.TargetURL, slug)
	if s.cfg.Hive == nil {
		return nil
	}
	if httpReq != nil && (s.cfg.ProjectAuth == nil || !s.cfg.ProjectAuth(httpReq)) {
		return nil
	}
	brief := s.cfg.Hive.BriefForSession(req.TargetURL, req.Project, plan.RecommendedWorkers, req.TaskMode, req.Description)
	return &brief
}

func (s *Server) resolveProjectTarget(targetURL, project, sessionID string) (string, string, bool) {
	cleanTarget := strings.TrimSpace(targetURL)
	cleanProj := strings.TrimSpace(project)
	cleanSID := strings.TrimSpace(sessionID)
	if cleanTarget == "" && cleanProj == "" && cleanSID != "" {
		sess, ok := s.cfg.Registry.Get(cleanSID)
		if !ok {
			return "", "", true
		}
		cleanTarget, cleanProj = sess.TargetProject()
	}
	return cleanTarget, cleanProj, false
}
func (s *Server) fetchPool(ctx context.Context) []planner.ModelProfile {
	if s.cfg.Bridge != nil && s.cfg.Bridge.Enabled() {
		return s.cfg.Bridge.FetchProfilesCached(ctx)
	}
	return planner.DefaultCatalog()
}

func (s *Server) fetchPoolForRequest(ctx context.Context, httpReq *http.Request) []planner.ModelProfile {
	if s.cfg.Bridge != nil && s.cfg.Bridge.Enabled() && s.canUseBridge(httpReq) {
		return s.cfg.Bridge.FetchProfilesCached(ctx)
	}
	return planner.DefaultCatalog()
}
