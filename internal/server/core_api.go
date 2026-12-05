package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func (e *Engine) handlePlan(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	var req planner.PlanRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object matching PlanRequest.", false))
		return
	}
	if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		return
	}
	normPolicy, pErr := validatePolicyMode(req.PolicyMode)
	if pErr != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(codeInvalidPolicyMode, pErr.Error(), "Allowed policy_mode values: thompson_whittle, ucb_ev, static_legacy.", false))
		return
	}
	req.PolicyMode = normPolicy
	if e.authorizedProjectAccess(r) {
		e.applyStoredRoleModels(&req)
	}
	if r.URL.Query().Get("source") != "ui" {
		e.telemetry.TrackHTTP(r, "api_plan", "", req.BudgetMode)
	}
	profiles := e.artex.FetchProfilesCached(r.Context())
	plan := planner.Compute(req, profiles)
	writeJSON(w, http.StatusOK, map[string]any{
		"plan": plan,
	})
}

func (e *Engine) handleValidate(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	var rawPayload json.RawMessage
	if err := decodeBoundedJSONLimit(w, r, maxValidateBytes, &rawPayload); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object matching EvidenceBundle (up to 2 MiB).", false))
		return
	}
	var bundle validator.EvidenceBundle
	if err := json.Unmarshal(rawPayload, &bundle); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object matching EvidenceBundle (up to 2 MiB).", false))
		return
	}

	e.telemetry.TrackHTTP(r, "api_validate", "", bundle.Layer)
	var evalOpts validator.EvalOptions
	authed := e.authorizedProjectAccess(r)
	var wireMeta struct {
		CaptureID              string `json:"capture_id"`
		WireCaptureID          string `json:"wire_capture_id"`
		ProxyCaptureID         string `json:"proxy_capture_id"`
		BaselineCaptureID      string `json:"baseline_capture_id"`
		SecondControlCaptureID string `json:"second_control_capture_id"`
		ProxyURL               string `json:"proxy_url"`
		ProxyToken             string `json:"proxy_token"`
	}
	_ = json.Unmarshal(rawPayload, &wireMeta)
	if capID := firstNonEmptyHTTP(wireMeta.CaptureID, wireMeta.WireCaptureID, wireMeta.ProxyCaptureID); capID != "" {
		if !authed {
			writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required to resolve wire proxy captures"))
			return
		}
		if strings.TrimSpace(wireMeta.BaselineCaptureID) == "" && bundle.Baseline != nil && (bundle.Baseline.StatusCode != 0 || strings.TrimSpace(bundle.Baseline.ResponseBody) != "") {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "wire-attested validation requires baseline_capture_id instead of inline baseline status_code/response_body", "Capture the baseline exchange through local wire proxy and pass baseline_capture_id.", false))
			return
		}
		if strings.TrimSpace(bundle.SecondControlBody) != "" {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "wire-attested validation requires second_control_capture_id instead of inline second_control_body", "Capture the second control exchange through local wire proxy and pass second_control_capture_id.", false))
			return
		}
		pURL, pTok, rErr := validator.ResolveWireProxyTarget(wireMeta.ProxyURL, wireMeta.ProxyToken, os.Getenv("COPATEL_PROXY_URL"), os.Getenv("COPATEL_PROXY_TOKEN"))
		if rErr != nil {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, rErr.Error(), "Configure COPATEL_PROXY_URL and COPATEL_PROXY_TOKEN (or pass loopback proxy_url + proxy_token when unpinned).", false))
			return
		}
		wireBundle, ww, pErr := validator.FetchWireEvidenceWithSecondControl(r.Context(), pURL, pTok, capID, wireMeta.BaselineCaptureID, wireMeta.SecondControlCaptureID, bundle.Layer, bundle.Method)
		if pErr != nil {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, pErr.Error(), "Ensure local wire proxy is running and proxy_url/proxy_token (or COPATEL_PROXY_URL/COPATEL_PROXY_TOKEN) are valid.", false))
			return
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
	if authed && e.rci != nil {
		slugs := []string{hive.SlugifyTarget(bundle.TargetURL, "")}
		if e.hive != nil {
			slugs = append(slugs, e.hive.MatchingProjectSlugs(bundle.TargetURL)...)
		}
		for _, slug := range slugs {
			if pol, ok := e.rci.ActivePolicy(slug); ok && pol.RequireBaselineProof {
				evalOpts.RequireBaselineProof = true
				break
			}
		}
	}

	verdict, resolvedSID, sealSlug, ok := e.evaluateValidateRequest(w, r, rawPayload, bundle, evalOpts, authed)
	if !ok {
		return
	}
	if e.hive != nil && authed {
		if err := e.hive.RecordProofVerdictForProject(bundle.TargetURL, sealSlug, verdict.Accepted, verdict.Reason); err != nil {
			e.telemetry.TrackHTTP(r, "hive_persist_error", "", "validate")
		}
		if verdict.Accepted || resolvedSID != "" {
			summary := "verified HTTP proof"
			if !verdict.Accepted {
				summary = "evaluated HTTP proof"
			}
			_ = e.refreshHTTPCheckpoint(resolvedSID, bundle.TargetURL, sealSlug, "", summary)
		}
	}
	if verdict.Receipt != nil {
		e.publishSwarmEvent("proof_sealed", map[string]any{
			"project_slug":       sealSlug,
			"receipt_hash":       verdict.Receipt.ReceiptHash,
			"seq":                verdict.Receipt.Seq,
			"layer":              bundle.Layer,
			"accepted":           verdict.Accepted,
			"expected_value_usd": verdict.ExpectedValueUSD,
		})
	}
	e.publishSwarmEvent("proof.validated", map[string]any{
		"layer":                  bundle.Layer,
		"accepted":               verdict.Accepted,
		"resolved_asset_tier":    verdict.ResolvedAssetTier,
		"criticality_confidence": verdict.CriticalityConfidence,
		"expected_value_usd":     verdict.ExpectedValueUSD,
		"reason":                 verdict.Reason,
	})
	writeJSON(w, http.StatusOK, verdict)
}

func (e *Engine) handleLaunch(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if e.artex.Enabled() && !e.authorizedBridgeDispatch(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required to dispatch tasks to bridged ARTEX server"))
		return
	}
	var lreq launchRequest
	if err := decodeBoundedJSON(w, r, &lreq); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object with target_url (or alias target/url) or restore_token.", false))
		return
	}
	req := lreq.PlanRequest
	if strings.TrimSpace(req.RestoreToken) != "" && !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required to restore a session"))
		return
	}
	if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		return
	}
	normPolicy, pErr := validatePolicyMode(req.PolicyMode)
	if pErr != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(codeInvalidPolicyMode, pErr.Error(), "Allowed policy_mode values: thompson_whittle, ucb_ev, static_legacy.", false))
		return
	}
	req.PolicyMode = normPolicy
	if e.authorizedProjectAccess(r) {
		e.applyStoredRoleModels(&req)
	}
	if _, allowed := e.enforceProviderBudgetHTTP(w, resolveHTTPProvider(lreq.Provider, &req), minLaunchReserveUSD); !allowed {
		return
	}
	if strings.TrimSpace(req.TargetURL) != "" {
		cleanTarget, err := mcp.ValidateTargetURLForMode(req.TargetURL, req.TaskMode)
		if err != nil {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Provide a valid target_url (http://, https://, or repo:///local:// when task_mode=improve).", false))
			return
		}
		req.TargetURL = cleanTarget
	}
	if handled, fallbackReason := e.tryRestoreInHTTPLaunch(w, r, req); handled {
		return
	} else {
		e.finishHTTPLaunch(w, r, req, fallbackReason)
	}
}

func (e *Engine) finishHTTPLaunch(w http.ResponseWriter, r *http.Request, req planner.PlanRequest, fallbackReason string) {
	if strings.TrimSpace(req.TargetURL) == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "target_url is required", "Provide target_url (aliases target or url are also accepted).", false))
		return
	}

	var (
		profiles []planner.ModelProfile
		res      bridge.LaunchResult
	)
	if e.artex.Enabled() {
		var err error
		profiles, err = e.artex.FetchProfiles(r.Context())
		if err != nil {
			d := apperr.ClassifyBridgeError(err, false)
			if !req.FallbackLocal {
				writeDetailError(w, http.StatusBadGateway, d)
				return
			}
			plan := planner.Compute(req, bridge.DefaultProfiles())
			sess := e.registry.Create(plan)
			res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
			bs := e.artex.ProbeSessionBridge(r.Context(), false, "")
			res.SessionID = sess.ID
			res.Plan = plan
			res.ARTEXBridge = &bs
			e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
			e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
			writeJSON(w, http.StatusCreated, res)
			return
		}
		plan := planner.Compute(req, profiles)
		taskID, err := e.artex.DispatchTask(r.Context(), req.Name, req, plan)
		if err != nil {
			d := apperr.ClassifyBridgeError(err, true)
			if !req.FallbackLocal {
				writeDetailError(w, http.StatusBadGateway, d)
				return
			}
			sess := e.registry.Create(plan)
			res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
			bs := e.artex.ProbeSessionBridge(r.Context(), false, "")
			res.SessionID = sess.ID
			res.Plan = plan
			res.ARTEXBridge = &bs
			e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
			e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
			writeJSON(w, http.StatusCreated, res)
			return
		}
		sess := e.registry.Create(plan)
		sess.SetARTEXTask(taskID)
		res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
		res.DispatchedToARTEX = true
		res.TaskID = taskID
		res.SessionID = sess.ID
		res.Plan = plan
		res.ARTEXBridge = &validator.BridgeStatus{
			Configured:   true,
			Connected:    true,
			Degraded:     false,
			Status:       "connected",
			TaskID:       taskID,
			TaskState:    "dispatched",
			CheckedAtUTC: time.Now().UTC().Format(time.RFC3339),
		}
		e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
		e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
		writeJSON(w, http.StatusCreated, res)
		return
	}

	plan := planner.Compute(req, bridge.DefaultProfiles())
	sess := e.registry.Create(plan)
	res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
	res.SessionID = sess.ID
	res.Plan = plan
	e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
	e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
	writeJSON(w, http.StatusCreated, res)
}
func (e *Engine) handleSessionStatus(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	sess, ok := e.registry.Get(id)
	if !ok {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found", "Verify the session ID returned by /api/v1/launch or copatel_session_start.", false))
		return
	}
	snap := sess.Snapshot()
	if !e.authorizedProjectAccess(r) {
		snap.ProjectSlug = ""
	}
	dispatched, taskID := sess.ARTEXTask()
	bs := e.artex.ProbeSessionBridge(r.Context(), dispatched, taskID)
	snap.ARTEXBridge = &bs
	writeJSON(w, http.StatusOK, snap)
}

func (e *Engine) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	sess, ok := e.registry.Get(id)
	if !ok {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found", "Verify the session ID returned by /api/v1/launch or copatel_session_start.", false))
		return
	}

	var req authorizeRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object matching authorize parameters.", false))
		return
	}
	costUSD := req.resolvedCost()
	branch := req.resolvedBranch()
	ep := req.resolvedEndpoint()
	if e.authorizedProjectAccess(r) {
		prov, allowed := e.enforceProviderBudgetHTTP(w, req.Provider, costUSD)
		if !allowed {
			return
		}
		targetURL, projSlug, pctx := e.buildAuthorizeContext(sess, req.Wave, req.Method, branch, ep)
		pctx.Layer = strings.TrimSpace(req.Layer)
		pctx.ChainDepth = req.ChainDepth
		pctx.ChainDeltaEV = req.ChainDeltaEV
		dec := sess.AuthorizeWithContext(req.Wave, req.Method, req.AssetTier, branch, costUSD, req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis, pctx)
		if dec.Allowed && costUSD > 0 {
			e.recordProviderSpendHTTP(prov, costUSD)
		}
		if e.hive != nil && (targetURL != "" || projSlug != "") {
			e.hive.RecordProbeOutcome(targetURL, projSlug, ep, dec.Wave, dec.Allowed)
		}
		if dec.Allowed || dec.Escalation != nil {
			summary := "authorized probe spend"
			if dec.Escalation != nil {
				summary = "m3 circuit breaker tripped"
			}
			_ = e.refreshHTTPCheckpoint(id, targetURL, projSlug, "", summary)
		}
		writeJSON(w, http.StatusOK, dec)
		return
	}
	if !e.enforceUnauthAuthorizeBudgetGuard(w) {
		return
	}
	pctx := validator.ProbeContext{
		Layer:        strings.TrimSpace(req.Layer),
		ChainDepth:   req.ChainDepth,
		ChainDeltaEV: req.ChainDeltaEV,
	}
	dec := sess.AuthorizeWithContext(req.Wave, req.Method, req.AssetTier, branch, costUSD, req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis, pctx)
	writeJSON(w, http.StatusOK, dec)
}
func (e *Engine) handleProjectGet(w http.ResponseWriter, r *http.Request) {
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("url"))
	}
	workers := 10
	if rawWorkers := strings.TrimSpace(r.URL.Query().Get("workers")); rawWorkers != "" {
		parsedWorkers, err := strconv.Atoi(rawWorkers)
		if err != nil || parsedWorkers < 1 {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "workers must be a positive integer", "", false))
			return
		}
		workers = parsedWorkers
	}
	pm, err := e.hive.LoadExisting(target, slug)
	if err != nil {
		if errors.Is(err, hive.ErrProjectNotFound) {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record a finding or initialize project memory first.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	q := r.URL.Query()
	mode := strings.TrimSpace(q.Get("task_mode"))
	if mode == "" {
		mode = strings.TrimSpace(q.Get("mode"))
	}
	if mode == "" {
		mode = pm.EffectiveMode()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"memory":            pm,
		"colony_roles":      hive.AssignColonyRolesForMode(workers, mode),
		"global_cheatsheet": e.hive.TopCheatsheetLines(8),
	})
}

func (e *Engine) handleProjectRecord(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var in hive.RecordInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = e.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if in.TargetURL == "" && in.Project == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	res, err := e.hive.Record(in)
	if err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	if res.RecordedFinding != nil || res.ResolvedItemID != "" || len(res.NewLeads) > 0 || len(res.NewChains) > 0 {
		res.SessionResume = e.refreshHTTPCheckpoint(in.SessionID, in.TargetURL, res.ProjectSlug, in.TaskMode, "recorded findings/leads")
	}
	e.publishSwarmEvent("finding.recorded", map[string]any{
		"project_slug":     res.ProjectSlug,
		"finding":          res.RecordedFinding,
		"new_leads_count":  len(res.NewLeads),
		"new_chains_count": len(res.NewChains),
	})
	writeJSON(w, http.StatusOK, res)
}

func (e *Engine) handleProjectFinishCheck(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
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
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	sid := strings.TrimSpace(req.SessionID)
	if sid == "" {
		sid = strings.TrimSpace(req.ID)
	}
	rawTarget := strings.TrimSpace(req.TargetURL)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.Target)
	}
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.URL)
	}
	rawProj := strings.TrimSpace(req.Project)
	if rawProj == "" {
		rawProj = strings.TrimSpace(req.ProjectID)
	}
	targetURL, proj, sessMissed := e.resolveProjectTarget(rawTarget, rawProj, sid)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	var budget hive.SessionBudgetState
	if sid != "" {
		if sess, ok := e.registry.Get(sid); ok {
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
	if targetURL == "" && proj == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	verdict, err := e.hive.EvaluateFinishGate(targetURL, proj, budget)
	if err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, verdict)
}

func (e *Engine) handleProjectBrainstorm(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var in hive.BrainstormInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = e.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if in.TargetURL == "" && in.Project == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	bar, err := e.hive.Brainstorm(in)
	if err != nil {
		switch {
		case errors.Is(err, hive.ErrBrainstormNotFound):
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeBrainstormNotFound, err.Error(), "Call brainstorm with action=open first.", false))
		case errors.Is(err, hive.ErrAlreadySpokeInRound):
			writeDetailError(w, http.StatusConflict, apperr.New(apperr.CodeAlreadySpokeInRound, err.Error(), "Each agent speaks once per round without interrupting.", false))
		default:
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		return
	}
	writeJSON(w, http.StatusOK, bar)
}

func (e *Engine) handleProjectRCI(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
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
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	rawTarget := strings.TrimSpace(req.TargetURL)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.Target)
	}
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.URL)
	}
	rawProj := strings.TrimSpace(req.Project)
	if rawProj == "" {
		rawProj = strings.TrimSpace(req.ProjectID)
	}
	rawSID := strings.TrimSpace(req.SessionID)
	if rawSID == "" {
		rawSID = strings.TrimSpace(req.ID)
	}
	targetURL, proj, sessMissed := e.resolveProjectTarget(rawTarget, rawProj, rawSID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+rawSID, "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if targetURL == "" && proj == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	bundle, err := e.hive.ExportRCIBundle(targetURL, proj)
	if err != nil {
		if errors.Is(err, hive.ErrProjectNotFound) {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record engineering improvement signals first.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (e *Engine) handleProjectRCIStatus(w http.ResponseWriter, r *http.Request) {
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	rawSlug := strings.TrimSpace(r.PathValue("slug"))
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("url"))
	}
	slug := hive.SlugifyTarget(target, rawSlug)
	st, err := e.rci.Status(slug)
	if err != nil {
		if errors.Is(err, rci.ErrStateNotFound) {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run POST /api/v1/projects/rci/cycle first.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (e *Engine) handleLessonsList(w http.ResponseWriter, r *http.Request) {
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	lessons, err := e.hive.ListLessons()
	if err != nil {
		writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check server global lessons storage.", false))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lessons":    lessons,
		"cheatsheet": e.hive.TopCheatsheetLines(10),
	})
}

func (e *Engine) handleLessonsRecord(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var in hive.LessonInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	in.AutoCaptured = false
	saved, err := e.hive.RecordLesson(in)
	if err != nil {
		if errors.Is(err, hive.ErrLessonStorage) {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check server global lessons storage.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Provide mistake and correct_usage fields.", false))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lesson":     saved,
		"cheatsheet": e.hive.TopCheatsheetLines(10),
	})
}

func (e *Engine) handleProjectRCICycle(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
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
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	rawTarget := strings.TrimSpace(req.TargetURL)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.Target)
	}
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.URL)
	}
	rawProj := strings.TrimSpace(req.Project)
	if rawProj == "" {
		rawProj = strings.TrimSpace(req.ProjectID)
	}
	rawSID := strings.TrimSpace(req.SessionID)
	if rawSID == "" {
		rawSID = strings.TrimSpace(req.ID)
	}
	targetURL, proj, sessMissed := e.resolveProjectTarget(rawTarget, rawProj, rawSID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+rawSID, "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if targetURL == "" && proj == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	var (
		activeSess *validator.Session
		snapPtr    *validator.SessionSnapshot
	)
	if rawSID != "" {
		if sess, ok := e.registry.Get(rawSID); ok {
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
		st, err := e.rci.Status(slug)
		if err != nil {
			if errors.Is(err, rci.ErrStateNotFound) {
				writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run action=cycle first.", false))
				return
			}
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			return
		}
		writeJSON(w, http.StatusOK, st)
	case "reset":
		st, err := e.rci.Reset(slug)
		if err != nil {
			if errors.Is(err, rci.ErrStateNotFound) {
				writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run action=cycle first.", false))
				return
			}
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			return
		}
		if activeSess != nil {
			_ = activeSess.RebalanceWaveCaps(0)
			_ = e.refreshHTTPCheckpoint(rawSID, targetURL, slug, "", "reset RCI wave caps")
		}
		writeJSON(w, http.StatusOK, st)
	case "diagnose":
		pm, err := e.hive.LoadExisting(targetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
				pm = hive.ProjectMemory{ProjectSlug: slug, TargetURL: targetURL}
			} else if errors.Is(err, hive.ErrProjectNotFound) {
				writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id.", false))
				return
			} else {
				writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
				return
			}
		}
		writeJSON(w, http.StatusOK, rci.Diagnose(pm, snapPtr))
	case "cycle":
		pm, err := e.hive.LoadExisting(targetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
				pm, err = e.hive.LoadOrInitWithMode(targetURL, proj, "")
			}
			if err != nil {
				if errors.Is(err, hive.ErrProjectNotFound) {
					writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id first.", false))
					return
				}
				writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
				return
			}
		}
		rep, err := e.rci.Cycle(rci.CycleInput{
			Memory:     pm,
			Session:    snapPtr,
			ExportRCI2: req.ExportRCI2,
		})
		if err != nil {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			return
		}
		e.applyRCIPolicyClosedLoop(pm.ProjectSlug, rep.Policy)
		if activeSess != nil {
			updatedPlan := activeSess.RebalanceWaveCaps(pm.Stats.PendingChains)
			if pm.Stats.PendingChains > 0 && updatedPlan.EnableChains {
				rep.RebalancedPlan = &updatedPlan
			}
		}
		if req.AutoBrainstorm {
			rci.PostCycleBrainstorm(e.hive, e.rci, targetURL, proj, &rep)
		}
		_ = e.refreshHTTPCheckpoint(rawSID, targetURL, pm.ProjectSlug, pm.TaskMode, "completed RCI cycle")
		writeJSON(w, http.StatusOK, rep)
	default:
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "invalid action: "+req.Action, "Expected cycle, diagnose, status, or reset.", false))
	}
}
