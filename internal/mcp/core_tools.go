package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"os"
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
		normalizePlanRequestAliases(rawArgs, &req)
		if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		}
		if !isValidPolicyModeArg(req.PolicyMode) {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid policy_mode: "+string(req.PolicyMode), "Use thompson_whittle, ucb_ev, or static_legacy.", false))
		}
		s.applyRuntimeRoleModels(&req, httpReq)
		plan := planner.Compute(req, s.fetchPool(ctx))
		return okTool(plan)

	case "copatel_validate":
		var bundle validator.EvidenceBundle
		if err := json.Unmarshal(rawArgs, &bundle); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass a valid JSON object matching copatel_validate inputSchema.", false))
		}
		var meta struct {
			ProjectSlug            string `json:"project_slug"`
			Project                string `json:"project"`
			ProjectID              string `json:"project_id"`
			Slug                   string `json:"slug"`
			SessionID              string `json:"session_id"`
			ID                     string `json:"id"`
			SecondControl          string `json:"second_control"`
			CaptureID              string `json:"capture_id"`
			WireCaptureID          string `json:"wire_capture_id"`
			ProxyCaptureID         string `json:"proxy_capture_id"`
			BaselineCaptureID      string `json:"baseline_capture_id"`
			SecondControlCaptureID string `json:"second_control_capture_id"`
			ProxyURL               string `json:"proxy_url"`
			ProxyToken             string `json:"proxy_token"`
		}
		_ = json.Unmarshal(rawArgs, &meta)
		var evalOpts validator.EvalOptions
		wireAttested := false
		if capID := firstNonEmpty(meta.CaptureID, meta.WireCaptureID, meta.ProxyCaptureID); capID != "" {
			wireAttested = true
			if !s.canAccessProject(httpReq) {
				return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to resolve wire proxy captures over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
			}
			if strings.TrimSpace(meta.BaselineCaptureID) == "" && bundle.Baseline != nil && (bundle.Baseline.StatusCode != 0 || strings.TrimSpace(bundle.Baseline.ResponseBody) != "") {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "wire-attested validation requires baseline_capture_id instead of inline baseline status_code/response_body", "Capture the baseline exchange through copatel proxy and pass baseline_capture_id.", false))
			}
			if strings.TrimSpace(bundle.SecondControlBody) != "" || strings.TrimSpace(meta.SecondControl) != "" {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "wire-attested validation requires second_control_capture_id instead of inline second_control_body", "Capture the second control exchange through copatel proxy and pass second_control_capture_id.", false))
			}
			pURL, pTok, rErr := validator.ResolveWireProxyTarget(meta.ProxyURL, meta.ProxyToken, os.Getenv("COPATEL_PROXY_URL"), os.Getenv("COPATEL_PROXY_TOKEN"))
			if rErr != nil {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, rErr.Error(), "Configure COPATEL_PROXY_URL and COPATEL_PROXY_TOKEN (or pass loopback proxy_url + proxy_token when unpinned).", false))
			}
			wireBundle, ww, pErr := validator.FetchWireEvidenceWithSecondControl(ctx, pURL, pTok, capID, meta.BaselineCaptureID, meta.SecondControlCaptureID, bundle.Layer, bundle.Method)
			if pErr != nil {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, pErr.Error(), "Ensure copatel proxy is running locally and COPATEL_PROXY_URL / COPATEL_PROXY_TOKEN (or proxy_url / proxy_token) are configured.", false))
			}
			if bundle.AssetTier != "" {
				wireBundle.AssetTier = bundle.AssetTier
			}
			if bundle.ClaimedLossUSD > 0 {
				wireBundle.ClaimedLossUSD = bundle.ClaimedLossUSD
			}
			if bundle.ChainDepth > 0 {
				wireBundle.ChainDepth = bundle.ChainDepth
			}
			if bundle.Baseline != nil && wireBundle.Baseline != nil && wireBundle.Baseline.PrincipalID == "" && bundle.Baseline.PrincipalID != "" {
				wireBundle.Baseline.PrincipalID = bundle.Baseline.PrincipalID
			}
			bundle = wireBundle
			evalOpts.WireWitness = ww
		}
		secondAlias := meta.SecondControl
		if wireAttested {
			secondAlias = ""
		}
		normWarnings := normalizeValidateBundle(&bundle, secondAlias)
		var (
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
			explicitProj := firstNonEmpty(meta.ProjectSlug, meta.Project, meta.ProjectID, meta.Slug)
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
		verdict.Warnings = mergeUniqueWarnings(verdict.Warnings, normWarnings)
		if s.cfg.MeshClient != nil && s.canAccessProject(httpReq) && meshProofSl != "" {
			rec, meshErr := s.syncMeshProofAppend(ctx, meshProofSl, bundle, verdict, evalOpts.WireWitness)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
			verdict.Receipt = rec
		}
		if s.cfg.Hive != nil && s.canAccessProject(httpReq) {
			if err := s.cfg.Hive.RecordProofVerdictForProject(bundle.TargetURL, projSlug, verdict.Accepted, verdict.Reason); err != nil {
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
		provider := normalizePlanRequestAliases(rawArgs, &req)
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
			cleanTarget, targetErr := ValidateTargetURLForMode(req.TargetURL, req.TaskMode)
			if targetErr != nil {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, targetErr.Error(), "Provide an http:// or https:// target URL (or repo:///local:// in improve mode).", false))
			}
			req.TargetURL = cleanTarget
		}
		if deny := s.enforceProviderHourlyBudget(provider, sessionStartBudgetProbeUSD); deny != nil {
			return *deny
		}
		s.applyRuntimeRoleModels(&req, httpReq)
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
				plan := planner.Compute(req, bridge.DefaultProfiles())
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
		plan := planner.Compute(req, bridge.DefaultProfiles())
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
		costUSD := req.resolvedCost()
		if deny := s.enforceProviderHourlyBudget(req.Provider, costUSD); deny != nil {
			return *deny
		}
		branch := req.resolvedBranch()
		ep := req.resolvedEndpoint()
		if s.canAccessProject(httpReq) {
			targetURL, projSlug, pctx := s.buildAuthorizeContext(sess, req.Wave, req.Method, branch, ep)
			applyAuthorizeProbeOverrides(&pctx, req)
			dec := sess.AuthorizeWithContext(req.Wave, req.Method, req.AssetTier, branch, costUSD, req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis, pctx)
			if s.cfg.Hive != nil && (targetURL != "" || projSlug != "") {
				s.cfg.Hive.RecordProbeOutcome(targetURL, projSlug, ep, dec.Wave, dec.Allowed)
			}
			if dec.Allowed {
				if s.cfg.Hive != nil && costUSD > 0 {
					_ = s.cfg.Hive.RecordProviderSpend(resolveBudgetProvider(req.Provider), costUSD, time.Now().UTC())
				}
				toks := int(min(max(int64(0), req.Tokens), int64(math.MaxInt32)))
				s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
					ProjectSlug: projSlug,
					Status:      "working",
					TokensUsed:  toks,
					CostUSD:     costUSD,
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
		if costUSD > 0 && s.cfg.Hive != nil {
			activeCaps, capErr := s.cfg.Hive.HasActiveHourlyCaps()
			if capErr != nil {
				return errToolDetail(apperr.New("RUNTIME_CONFIG_STORAGE_ERROR", "runtime config or provider budget ledger is unreadable", "Repair _global/swarm_config.json or _global/provider_budget.json.", false))
			}
			if activeCaps {
				return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to authorize paid probes while provider hourly caps are active", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
			}
		}
		var pctx validator.ProbeContext
		applyAuthorizeProbeOverrides(&pctx, req)
		dec := sess.AuthorizeWithContext(req.Wave, req.Method, req.AssetTier, branch, costUSD, req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis, pctx)
		return okTool(dec)

	case "copatel_session_status":
		var req struct {
			SessionID   string `json:"session_id"`
			ID          string `json:"id"`
			Session     string `json:"session"`
			IncludeArms bool   `json:"include_arms"`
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
		if !req.IncludeArms {
			compactSessionBanditArms(&snap)
		}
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
				pool = bridge.DefaultProfiles()
			}
		} else {
			pool = bridge.DefaultProfiles()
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
			Project         string `json:"project"`
			ProjectID       string `json:"project_id"`
			ProjectSlug     string `json:"project_slug"`
			Slug            string `json:"slug"`
			TaskMode        string `json:"task_mode"`
			Mode            string `json:"mode"`
			TargetURL       string `json:"target_url"`
			Target          string `json:"target"`
			URL             string `json:"url"`
			SessionID       string `json:"session_id"`
			ID              string `json:"id"`
			Workers         int    `json:"workers"`
			IncludeResolved bool   `json:"include_resolved"`
			Scope           string `json:"scope"`
			MaxLeads        int    `json:"max_leads"`
			SinceSeq        int    `json:"since_seq"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass target_url (or target/project/slug/session_id).", false))
		}
		sid := firstNonEmpty(req.SessionID, req.ID)
		targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID, req.ProjectSlug, req.Slug), sid)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if targetURL == "" && proj == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url (or target/project/session_id) to load project memory.", false))
		}
		if req.MaxLeads < 0 || req.SinceSeq < 0 {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "max_leads and since_seq must be non-negative", "Pass max_leads >= 0 and since_seq >= 0.", false))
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
		memView, openTotal, openTrunc := scopeAndDietProjectMemory(pm, req.Scope, req.MaxLeads, req.IncludeResolved)
		out := map[string]any{
			"memory":            memView,
			"colony_roles":      hive.AssignColonyRolesForMode(workers, mode),
			"global_cheatsheet": s.cfg.Hive.TopCheatsheetLines(8),
		}
		if strings.TrimSpace(req.Scope) != "" {
			out["scope"] = strings.TrimSpace(req.Scope)
		}
		if openTrunc > 0 {
			out["open_leads_total"] = openTotal
			out["open_leads_truncated"] = openTrunc
		}
		var proofCount int
		if s.cfg.MeshClient != nil {
			gSum, hasGraph, meshErr := s.syncMeshGraphGet(ctx, pm.ProjectSlug)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
			if hasGraph {
				out["graph_summary"] = gSum
			}
			pc, proofErr := s.syncMeshProofCount(ctx, pm.ProjectSlug)
			if proofErr != nil {
				return errToolDetail(*proofErr)
			}
			proofCount = pc
			out["proof_count"] = proofCount
			out["mesh_federated"] = true
			if crdtSynced, _ := s.syncMeshCRDTBestEffort(ctx, pm.ProjectSlug); crdtSynced {
				out["crdt_synced"] = true
			}
		} else {
			if _, gSum, gErr := s.cfg.Hive.ProjectGraph(pm.ProjectSlug); gErr == nil {
				out["graph_summary"] = gSum
			}
			if recs, pErr := s.cfg.Hive.ListProofReceipts(pm.ProjectSlug); pErr == nil {
				proofCount = len(recs)
				out["proof_count"] = proofCount
			}
		}
		ctxSeq := computeContextSeq(pm, req.Scope, req.MaxLeads, req.IncludeResolved, proofCount)
		if req.SinceSeq > 0 && req.SinceSeq == ctxSeq {
			return okTool(map[string]any{
				"unchanged":   true,
				"context_seq": ctxSeq,
				"proof_count": proofCount,
				"memory": map[string]any{
					"project_slug": pm.ProjectSlug,
					"target_url":   pm.TargetURL,
					"task_mode":    pm.EffectiveMode(),
					"stats":        pm.Stats,
					"updated_utc":  pm.UpdatedUTC,
				},
			})
		}
		out["context_seq"] = ctxSeq
		return okTool(out)

	case "copatel_memory_record":
		if httpReq != nil && (s.cfg.ProjectAuth == nil || !s.cfg.ProjectAuth(httpReq)) {
			return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to modify project memory over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
		}
		var in hive.RecordInput
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass target_url (or project/slug/session_id) plus finding or resolve_id fields.", false))
		}
		if strings.TrimSpace(in.Project) == "" {
			in.Project = extractSlugAlias(rawArgs)
		}
		var sessMissed bool
		in.TargetURL, in.Project, sessMissed = s.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
		if sessMissed {
			return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
		}
		if in.TargetURL == "" && in.Project == "" {
			return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url (or target/project/slug/session_id).", false))
		}
		var recRes hive.RecordResult
		if s.cfg.MeshClient != nil {
			var meshErr *apperr.Detail
			recRes, meshErr = s.syncMeshMemoryRecord(ctx, in)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
		} else {
			var err error
			recRes, err = s.cfg.Hive.Record(in)
			if err != nil {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Check memory record inputs.", false))
			}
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
			Project     string `json:"project"`
			ProjectID   string `json:"project_id"`
			ProjectSlug string `json:"project_slug"`
			Slug        string `json:"slug"`
			TargetURL   string `json:"target_url"`
			Target      string `json:"target"`
			URL         string `json:"url"`
			SessionID   string `json:"session_id"`
			ID          string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass session_id (or id) or target_url.", false))
		}
		sid := firstNonEmpty(req.SessionID, req.ID)
		targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID, req.ProjectSlug, req.Slug), sid)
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
		if s.cfg.MeshClient != nil {
			verdict, meshErr := s.syncMeshMemoryFinish(ctx, targetURL, proj, budget)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
			return okTool(verdict)
		}
		verdict, err := s.cfg.Hive.EvaluateFinishGate(targetURL, proj, budget)
		if err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Verify project identifier.", false))
		}
		return okTool(verdict)

	case "copatel_hive_brainstorm":
		return s.executeHiveBrainstormTool(ctx, rawArgs, httpReq)

	case "copatel_rci_propose":
		return s.executeRCIProposeTool(rawArgs, httpReq)

	case "copatel_rci_cycle":
		return s.executeRCICycleTool(ctx, rawArgs, httpReq)

	case "copatel_lesson_record":
		return s.executeLessonRecordTool(ctx, rawArgs, httpReq)

	case "copatel_swarm_board":
		return s.executeSwarmBoardTool(ctx, rawArgs, httpReq)

	case "copatel_agent_profile":
		return s.executeAgentProfileTool(rawArgs, httpReq)

	default:
		return errToolDetail(apperr.New(apperr.CodeUnknownTool, "unknown tool: "+name, unknownToolHint(name), false))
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
	return bridge.DefaultProfiles()
}

const defaultMaxMCPPendingLeads = 15

func computeContextSeq(pm hive.ProjectMemory, scope string, maxLeads int, includeResolved bool, proofCount int) int {
	raw, _ := json.Marshal(struct {
		Memory          hive.ProjectMemory `json:"m"`
		Scope           string             `json:"s"`
		MaxLeads        int                `json:"l"`
		IncludeResolved bool               `json:"r"`
		ProofCount      int                `json:"p"`
	}{
		Memory:          pm,
		Scope:           strings.ToLower(strings.TrimSpace(scope)),
		MaxLeads:        maxLeads,
		IncludeResolved: includeResolved,
		ProofCount:      proofCount,
	})
	sum := sha256.Sum256(raw)
	seq := int(binary.BigEndian.Uint32(sum[:4]) & 0x7fffffff)
	if seq == 0 {
		seq = 1
	}
	return seq
}

func matchesScopeFilter(scopeLower string, values ...string) bool {
	if scopeLower == "" {
		return true
	}
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), scopeLower) {
			return true
		}
	}
	return false
}

func scopeAndDietProjectMemory(pm hive.ProjectMemory, scope string, maxLeads int, includeResolved bool) (hive.ProjectMemory, int, int) {
	scopeLower := strings.ToLower(strings.TrimSpace(scope))
	if !includeResolved {
		if len(pm.OpenLeads) > 0 {
			pending := make([]hive.OpenLead, 0, len(pm.OpenLeads))
			for _, l := range pm.OpenLeads {
				if l.Status == "pending" {
					pending = append(pending, l)
				}
			}
			pm.OpenLeads = pending
		}
		if len(pm.Chains) > 0 {
			pending := make([]hive.ChainCandidate, 0, len(pm.Chains))
			for _, c := range pm.Chains {
				if c.Status == "pending" {
					pending = append(pending, c)
				}
			}
			pm.Chains = pending
		}
	}
	if scopeLower != "" {
		if len(pm.KnownRoutes) > 0 {
			kept := make([]string, 0, len(pm.KnownRoutes))
			for _, r := range pm.KnownRoutes {
				if matchesScopeFilter(scopeLower, r) {
					kept = append(kept, r)
				}
			}
			pm.KnownRoutes = kept
		}
		keptFindingIDs := make(map[string]struct{})
		if len(pm.Findings) > 0 {
			kept := make([]hive.FindingSignal, 0, len(pm.Findings))
			for _, f := range pm.Findings {
				if matchesScopeFilter(scopeLower, f.Endpoint, f.Summary) {
					kept = append(kept, f)
					keptFindingIDs[f.ID] = struct{}{}
				}
			}
			pm.Findings = kept
		}
		if len(pm.OpenLeads) > 0 {
			kept := make([]hive.OpenLead, 0, len(pm.OpenLeads))
			for _, l := range pm.OpenLeads {
				if matchesScopeFilter(scopeLower, l.SuggestedPath, l.ResourceScope) {
					kept = append(kept, l)
				}
			}
			pm.OpenLeads = kept
		}
		if len(pm.DeadEnds) > 0 {
			kept := make([]hive.DeadEndProbe, 0, len(pm.DeadEnds))
			for _, d := range pm.DeadEnds {
				if matchesScopeFilter(scopeLower, d.Endpoint, d.Reason) {
					kept = append(kept, d)
				}
			}
			pm.DeadEnds = kept
		}
		if len(pm.Chains) > 0 {
			kept := make([]hive.ChainCandidate, 0, len(pm.Chains))
			for _, c := range pm.Chains {
				match := matchesScopeFilter(scopeLower, c.Title)
				if !match {
					for _, fid := range c.SourceFindings {
						if _, ok := keptFindingIDs[fid]; ok {
							match = true
							break
						}
					}
				}
				if match {
					kept = append(kept, c)
				}
			}
			pm.Chains = kept
		}
	}
	totalLeads := len(pm.OpenLeads)
	truncated := 0
	limit := maxLeads
	if limit == 0 && !includeResolved {
		limit = defaultMaxMCPPendingLeads
	}
	if limit > 0 && len(pm.OpenLeads) > limit {
		truncated = len(pm.OpenLeads) - limit
		pm.OpenLeads = pm.OpenLeads[:limit]
	}
	return pm, totalLeads, truncated
}

func (s *Server) fetchPoolForRequest(ctx context.Context, httpReq *http.Request) []planner.ModelProfile {
	if s.cfg.Bridge != nil && s.cfg.Bridge.Enabled() && s.canUseBridge(httpReq) {
		return s.cfg.Bridge.FetchProfilesCached(ctx)
	}
	return bridge.DefaultProfiles()
}
