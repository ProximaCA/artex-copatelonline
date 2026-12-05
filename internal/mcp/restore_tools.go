package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

// RestoreSessionOptions configures optional plan overrides when restoring a warm session.
type RestoreSessionOptions struct {
	BudgetUSD       float64
	TokenBudget     int64
	Layers          []string
	EnableChains    bool
	EnableChainsSet bool
	EarlyStopEV     bool
	EarlyStopEVSet  bool
}

type mcpSessionRestoreArgs struct {
	ExplorationID string  `json:"exploration_id"`
	Exploration   string  `json:"exploration"`
	RestoreToken  string  `json:"restore_token"`
	ResumeToken   string  `json:"resume_token"`
	Token         string  `json:"token"`
	TargetURL     string  `json:"target_url"`
	Target        string  `json:"target"`
	URL           string  `json:"url"`
	Project       string  `json:"project"`
	ProjectID     string  `json:"project_id"`
	BudgetUSD     float64 `json:"budget_usd"`
	Budget        float64 `json:"budget"`
	TokenBudget   int64   `json:"token_budget"`
	Tokens        int64   `json:"tokens"`
	MaxWorkers    int     `json:"max_workers"`
	Workers       int     `json:"workers"`
	AgentID       string  `json:"agent_id"`
	Agent         string  `json:"agent"`
	Role          string  `json:"role"`
}

func (a mcpSessionRestoreArgs) resolvedExplorationID() string {
	return firstNonEmpty(a.ExplorationID, a.Exploration)
}

func (a mcpSessionRestoreArgs) resolvedRestoreToken() string {
	return firstNonEmpty(a.RestoreToken, a.ResumeToken, a.Token)
}

func (a mcpSessionRestoreArgs) resolvedTargetURL() string {
	return firstNonEmpty(a.TargetURL, a.Target, a.URL)
}

func (a mcpSessionRestoreArgs) resolvedProject() string {
	return firstNonEmpty(a.Project, a.ProjectID)
}

func (a mcpSessionRestoreArgs) resolvedBudgetUSD() float64 {
	if a.BudgetUSD > 0 {
		return a.BudgetUSD
	}
	return a.Budget
}

func (a mcpSessionRestoreArgs) resolvedTokenBudget() int64 {
	if a.TokenBudget > 0 {
		return a.TokenBudget
	}
	return a.Tokens
}

func (a mcpSessionRestoreArgs) resolvedWorkers() int {
	if a.MaxWorkers > 0 {
		return a.MaxWorkers
	}
	return a.Workers
}

func (s *Server) executeSessionRestoreTool(ctx context.Context, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var req mcpSessionRestoreArgs
	if err := json.Unmarshal(rawArgs, &req); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass exploration_id and restore_token returned by copatel_session_start or useful activity.", false))
	}
	if req.BudgetUSD < 0 || req.Budget < 0 || req.TokenBudget < 0 || req.Tokens < 0 || req.MaxWorkers < 0 || req.Workers < 0 {
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
	}
	targetURL := req.resolvedTargetURL()
	if targetURL != "" {
		cleanTarget, targetErr := ValidateTargetURL(targetURL)
		if targetErr != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, targetErr.Error(), "Provide an http:// or https:// target URL with a non-empty host.", false))
		}
		targetURL = cleanTarget
	}
	expID := req.resolvedExplorationID()
	tok := req.resolvedRestoreToken()
	if expID == "" {
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "exploration_id is required", "Pass exploration_id alongside restore_token.", false))
	}
	if tok == "" {
		return errToolDetail(apperr.New(apperr.CodeInvalidRestoreToken, "restore_token is required", "Pass the short-lived restore_token issued during prior activity.", false))
	}
	res, err := s.restoreWarmSession(ctx, hive.RestoreInput{
		ExplorationID: expID,
		RestoreToken:  tok,
		TargetURL:     targetURL,
		Project:       req.resolvedProject(),
		Workers:       req.resolvedWorkers(),
	}, RestoreSessionOptions{
		BudgetUSD:   req.resolvedBudgetUSD(),
		TokenBudget: req.resolvedTokenBudget(),
	}, firstNonEmpty(req.AgentID, req.Agent), req.Role, httpReq)
	if err != nil {
		return errToolDetail(classifyRestoreError(err))
	}
	return okTool(res)
}

// tryRestoreInSessionStart implements the session_start extension-point:
// if restore_token is present and alive, restore warm context FIRST; otherwise fall back cleanly when target_url is supplied.
func (s *Server) tryRestoreInSessionStart(ctx context.Context, req planner.PlanRequest, httpReq *http.Request) (toolResult, bool, string) {
	tok := strings.TrimSpace(req.RestoreToken)
	if tok == "" {
		return toolResult{}, false, ""
	}
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to restore a session over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false)), true, ""
	}
	expID := strings.TrimSpace(req.ExplorationID)
	if expID == "" && (strings.TrimSpace(req.TargetURL) != "" || strings.TrimSpace(req.Project) != "") {
		expID = hive.DefaultExplorationID(hive.SlugifyTarget(req.TargetURL, req.Project))
	}
	if expID == "" {
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "exploration_id is required when restoring without target_url", "Pass exploration_id with restore_token, or provide target_url for fallback start.", false)), true, ""
	}

	res, err := s.restoreWarmSession(ctx, hive.RestoreInput{
		ExplorationID: expID,
		RestoreToken:  tok,
		TargetURL:     req.TargetURL,
		Project:       req.Project,
		Workers:       req.MaxWorkers,
	}, RestoreSessionOptions{
		BudgetUSD:       req.BudgetUSD,
		TokenBudget:     req.TokenBudget,
		Layers:          req.Layers,
		EnableChains:    req.EnableChains,
		EnableChainsSet: req.EnableChainsSet,
		EarlyStopEV:     req.EarlyStopEV,
		EarlyStopEVSet:  req.EarlyStopEVSet,
	}, "", hive.RoleScout, httpReq)
	if err == nil {
		return okTool(res), true, ""
	}
	if strings.TrimSpace(req.TargetURL) != "" {
		return toolResult{}, false, RestoreFallbackCode(err)
	}
	return errToolDetail(classifyRestoreError(err)), true, ""
}

func (s *Server) restoreWarmSession(
	ctx context.Context,
	in hive.RestoreInput,
	opts RestoreSessionOptions,
	agentID, role string,
	httpReq *http.Request,
) (bridge.LaunchResult, error) {
	fetchProfiles := func(c context.Context) []planner.ModelProfile {
		return s.fetchPoolForRequest(c, httpReq)
	}
	var (
		res            bridge.LaunchResult
		hasSavedBandit bool
		err            error
	)
	if s.cfg.MeshClient != nil {
		res, hasSavedBandit, err = restoreWarmSessionWithLoader(ctx, s.cfg.Hive, s.cfg.Registry, in, opts, fetchProfiles, true, func(ri hive.RestoreInput) (hive.RestoreResult, error) {
			return s.syncMeshRestore(ctx, ri)
		})
	} else {
		res, hasSavedBandit, err = restoreWarmSessionWithLoader(ctx, s.cfg.Hive, s.cfg.Registry, in, opts, fetchProfiles, false, s.cfg.Hive.VerifyAndRestoreCheckpoint)
	}
	if err != nil {
		return bridge.LaunchResult{}, err
	}
	if !hasSavedBandit {
		if sess, ok := s.cfg.Registry.Get(res.SessionID); ok && sess != nil {
			s.applyActiveRCIPolicyToSession(sess, res.WarmContext.ProjectSlug)
		}
	}
	s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
		AgentID:          agentID,
		Role:             role,
		ProjectSlug:      res.WarmContext.ProjectSlug,
		Status:           "working",
		SessionsLaunched: 1,
	})
	return res, nil
}

// RestoreWarmSession verifies a restore checkpoint, computes or reuses its SwarmPlan with chains/EV flags intact,
// atomically binds the new SessionID, and registers the restored guard Session.
func RestoreWarmSession(
	ctx context.Context,
	store *hive.Store,
	reg *validator.Registry,
	in hive.RestoreInput,
	opts RestoreSessionOptions,
	fetchProfiles func(context.Context) []planner.ModelProfile,
) (bridge.LaunchResult, error) {
	if store == nil {
		return bridge.LaunchResult{}, errors.New("hive store is not configured")
	}
	res, _, err := restoreWarmSessionWithLoader(ctx, store, reg, in, opts, fetchProfiles, false, store.VerifyAndRestoreCheckpoint)
	return res, err
}

func restoreWarmSessionWithLoader(
	ctx context.Context,
	store *hive.Store,
	reg *validator.Registry,
	in hive.RestoreInput,
	opts RestoreSessionOptions,
	fetchProfiles func(context.Context) []planner.ModelProfile,
	federated bool,
	loadRestore func(hive.RestoreInput) (hive.RestoreResult, error),
) (bridge.LaunchResult, bool, error) {
	if !federated && store == nil {
		return bridge.LaunchResult{}, false, errors.New("hive store is not configured")
	}
	if reg == nil {
		return bridge.LaunchResult{}, false, errors.New("session registry is not configured")
	}
	newSessID := validator.NewSessionID()
	in.NewSessionID = newSessID

	restored, err := loadRestore(in)
	if err != nil {
		return bridge.LaunchResult{}, false, err
	}
	hasSavedBandit := restored.Checkpoint.BanditSnapshot != nil ||
		(restored.Checkpoint.SessionState != nil && restored.Checkpoint.SessionState.BanditSnapshot != nil)

	var (
		plan           planner.SwarmPlan
		st             validator.SessionRestoreState
		needsStateSync bool
	)
	hasSavedPlan := restored.Checkpoint.SessionState != nil && restored.Checkpoint.SessionState.Plan.TotalBudgetUSD > 0
	hasOverride := opts.BudgetUSD > 0 || opts.TokenBudget > 0 || len(opts.Layers) > 0 || opts.EnableChainsSet || opts.EarlyStopEVSet
	if !hasOverride && hasSavedPlan {
		plan = restored.Checkpoint.SessionState.Plan
		st = ValidatorStateFromCheckpoint(restored.Checkpoint)
	} else {
		enableChains := true
		earlyStopEV := true
		var activeLayers []string
		if hasSavedPlan {
			savedPlan := restored.Checkpoint.SessionState.Plan
			enableChains = savedPlan.EnableChains
			earlyStopEV = savedPlan.EarlyStopEV
			activeLayers = slices.Clone(savedPlan.ActiveLayers)
		}
		if opts.EnableChainsSet {
			enableChains = opts.EnableChains
		}
		if opts.EarlyStopEVSet {
			earlyStopEV = opts.EarlyStopEV
		}
		if len(opts.Layers) > 0 {
			activeLayers = slices.Clone(opts.Layers)
		}
		budgetUSD := opts.BudgetUSD
		tokenBudget := opts.TokenBudget
		if budgetUSD <= 0 && tokenBudget <= 0 && hasSavedPlan {
			budgetUSD = restored.Checkpoint.SessionState.Plan.TotalBudgetUSD
		}
		planReq := planner.PlanRequest{
			TargetURL:    restored.TargetURL,
			Project:      restored.ProjectSlug,
			TaskMode:     restored.TaskMode,
			Layers:       activeLayers,
			EnableChains: enableChains,
			EarlyStopEV:  earlyStopEV,
			BudgetUSD:    budgetUSD,
			TokenBudget:  tokenBudget,
			MaxWorkers:   in.Workers,
		}
		if tokenBudget > 0 && budgetUSD <= 0 {
			planReq.BudgetMode = "tokens"
		}
		if planReq.BudgetUSD <= 0 && planReq.TokenBudget <= 0 {
			planReq.BudgetUSD = 50
		}
		var profiles []planner.ModelProfile
		if fetchProfiles != nil {
			profiles = fetchProfiles(ctx)
		}
		plan = planner.Compute(planReq, profiles)
		st = validator.SessionRestoreState{
			TargetURL:     restored.TargetURL,
			ProjectSlug:   restored.ProjectSlug,
			ExplorationID: restored.ExplorationID,
			Plan:          plan,
		}
		if restored.Checkpoint.SessionState != nil || restored.Checkpoint.BanditSnapshot != nil {
			prior := ValidatorStateFromCheckpoint(restored.Checkpoint)
			// Keep M3 branch history and learned Bandit posteriors so restored workers retain adaptation across crashes.
			st.Branches = prior.Branches
			st.PolicyMode = prior.PolicyMode
			st.BanditSnapshot = prior.BanditSnapshot
			if opts.BudgetUSD <= 0 && opts.TokenBudget <= 0 && hasSavedPlan {
				st.Wave1Spent = prior.Wave1Spent
				st.Wave2Spent = prior.Wave2Spent
			}
		}
		needsStateSync = true
	}

	sess := validator.NewRestoredSession(newSessID, plan, st)
	if !federated && store != nil {
		if v, vErr := store.OpenProofVault(restored.ProjectSlug); vErr == nil && v != nil {
			sess.AttachProofVault(v, restored.ProjectSlug, restored.ExplorationID)
		}
		if needsStateSync {
			savedState := SavedStateFromValidator(sess.ExportRestoreState())
			if err := store.PersistRestoredSessionState(restored.ProjectSlug, restored.ExplorationID, newSessID, savedState); err != nil {
				return bridge.LaunchResult{}, false, err
			}
		}
	}
	reg.Put(sess.ID, sess)

	briefCopy := restored.Brief
	warmCopy := restored.WarmContext
	savCopy := restored.Savings
	return bridge.LaunchResult{
		SessionID:            sess.ID,
		ExplorationID:        restored.ExplorationID,
		RestoreToken:         restored.Hook.RestoreToken,
		RestoreExpiresUTC:    restored.Hook.ExpiresUTC,
		Restored:             true,
		ResumedFromSessionID: restored.ResumedFromSessionID,
		Iteration:            restored.Hook.Iteration,
		Plan:                 plan,
		ProjectBrief:         &briefCopy,
		WarmContext:          &warmCopy,
		ContextSavings:       &savCopy,
	}, hasSavedBandit, nil
}

func (s *Server) finalizeLaunchedSession(
	ctx context.Context,
	sess *validator.Session,
	req planner.PlanRequest,
	plan planner.SwarmPlan,
	res *bridge.LaunchResult,
	fallbackReason string,
	httpReq *http.Request,
) {
	brief := s.attachProjectBrief(sess, req, plan, httpReq)
	res.SessionID = sess.ID
	res.Plan = plan
	res.ProjectBrief = brief
	res.RestoreFallbackReason = fallbackReason

	slug := hive.SlugifyTarget(req.TargetURL, req.Project)
	expID := strings.TrimSpace(req.ExplorationID)
	if expID == "" {
		expID = hive.DefaultExplorationID(slug)
	}
	sess.SetExplorationID(expID)
	if strings.TrimSpace(string(req.PolicyMode)) != "" {
		sess.SetPolicyMode(req.PolicyMode)
	}
	s.applyActiveRCIPolicyToSession(sess, slug)

	if s.canAccessProject(httpReq) {
		if s.cfg.MeshClient == nil && s.cfg.Hive != nil {
			if v, vErr := s.cfg.Hive.OpenProofVault(slug); vErr == nil && v != nil {
				sess.AttachProofVault(v, slug, expID)
			}
		}
		savedState := SavedStateFromValidator(sess.ExportRestoreState())
		chkIn := hive.CheckpointInput{
			ExplorationID:   expID,
			TargetURL:       req.TargetURL,
			Project:         slug,
			TaskMode:        req.TaskMode,
			SessionID:       sess.ID,
			ActivitySummary: "session started",
			SessionState:    &savedState,
			BanditSnapshot:  savedState.BanditSnapshot,
		}
		var (
			hook hive.RestoreHook
			err  error
		)
		if s.cfg.MeshClient != nil {
			hook, err = s.syncMeshCheckpoint(ctx, chkIn)
		} else if s.cfg.Hive != nil {
			hook, err = s.cfg.Hive.UpsertCheckpoint(chkIn)
		} else {
			err = errors.New("checkpoint store unavailable")
		}
		if err == nil {
			res.ExplorationID = hook.ExplorationID
			res.RestoreToken = hook.RestoreToken
			res.RestoreExpiresUTC = hook.ExpiresUTC
			res.Iteration = hook.Iteration
		}
		s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
			Role:             hive.RoleScout,
			ProjectSlug:      slug,
			Status:           "working",
			SessionsLaunched: 1,
		})
	}
}

func (s *Server) refreshUsefulCheckpoint(
	ctx context.Context,
	httpReq *http.Request,
	sessionID, targetURL, project, taskMode, summary string,
) *hive.RestoreHook {
	if !s.canAccessProject(httpReq) {
		return nil
	}
	if s.cfg.MeshClient != nil {
		chkIn, ok := buildCheckpointInput(s.cfg.Registry, sessionID, targetURL, project, taskMode, summary)
		if !ok {
			return nil
		}
		hook, err := s.syncMeshCheckpoint(ctx, chkIn)
		if err != nil {
			return nil
		}
		return &hook
	}
	if s.cfg.Hive == nil {
		return nil
	}
	return RefreshSessionCheckpoint(s.cfg.Hive, s.cfg.Registry, sessionID, targetURL, project, taskMode, summary)
}

func buildCheckpointInput(
	reg *validator.Registry,
	sessionID, targetURL, project, taskMode, summary string,
) (hive.CheckpointInput, bool) {
	var (
		expID      string
		savedState *hive.SavedSessionState
	)
	if sid := strings.TrimSpace(sessionID); sid != "" && reg != nil {
		if sess, ok := reg.Get(sid); ok && sess != nil {
			snap := sess.ExportRestoreState()
			expID = snap.ExplorationID
			st := SavedStateFromValidator(snap)
			savedState = &st
			if targetURL == "" {
				targetURL = snap.TargetURL
			}
			if project == "" {
				project = snap.ProjectSlug
			}
		}
	}
	if strings.TrimSpace(targetURL) == "" && strings.TrimSpace(project) == "" {
		return hive.CheckpointInput{}, false
	}
	var banditSnap *bandit.Snapshot
	if savedState != nil {
		banditSnap = savedState.BanditSnapshot
	}
	return hive.CheckpointInput{
		ExplorationID:   expID,
		TargetURL:       targetURL,
		Project:         project,
		TaskMode:        taskMode,
		SessionID:       sessionID,
		ActivitySummary: summary,
		SessionState:    savedState,
		BanditSnapshot:  banditSnap,
	}, true
}

// RefreshSessionCheckpoint atomically exports live guard Session state (single lock acquisition) and refreshes the exploration checkpoint.
func RefreshSessionCheckpoint(
	store *hive.Store,
	reg *validator.Registry,
	sessionID, targetURL, project, taskMode, summary string,
) *hive.RestoreHook {
	if store == nil {
		return nil
	}
	var (
		expID      string
		savedState *hive.SavedSessionState
	)
	if sid := strings.TrimSpace(sessionID); sid != "" && reg != nil {
		if sess, ok := reg.Get(sid); ok && sess != nil {
			snap := sess.ExportRestoreState()
			expID = snap.ExplorationID
			st := SavedStateFromValidator(snap)
			savedState = &st
			if targetURL == "" {
				targetURL = snap.TargetURL
			}
			if project == "" {
				project = snap.ProjectSlug
			}
		}
	}
	if strings.TrimSpace(targetURL) == "" && strings.TrimSpace(project) == "" {
		return nil
	}
	var banditSnap *bandit.Snapshot
	if savedState != nil {
		banditSnap = savedState.BanditSnapshot
	}
	hook, err := store.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID:   expID,
		TargetURL:       targetURL,
		Project:         project,
		TaskMode:        taskMode,
		SessionID:       sessionID,
		ActivitySummary: summary,
		SessionState:    savedState,
		BanditSnapshot:  banditSnap,
	})
	if err != nil {
		return nil
	}
	return &hook
}

// SavedStateFromValidator converts a validator.SessionRestoreState snapshot into a persistable hive.SavedSessionState.
func SavedStateFromValidator(st validator.SessionRestoreState) hive.SavedSessionState {
	out := hive.SavedSessionState{
		SessionID:          st.SessionID,
		Plan:               st.Plan,
		InitialWave1CapUSD: st.InitialWave1CapUSD,
		InitialWave1Share:  st.InitialWave1Share,
		Wave1SpentUSD:      st.Wave1Spent,
		Wave2SpentUSD:      st.Wave2Spent,
		BanditSnapshot:     cloneBanditSnap(st.BanditSnapshot),
	}
	if len(st.Branches) > 0 {
		out.Branches = make(map[string]hive.SavedBranchState, len(st.Branches))
		for k, b := range st.Branches {
			out.Branches[k] = hive.SavedBranchState{
				Turns:      b.Turns,
				Tokens:     b.Tokens,
				Stalled:    b.Stalled,
				Tripped:    b.Tripped,
				Hypotheses: b.Hypotheses,
			}
		}
	}
	return out
}

// ValidatorStateFromCheckpoint reconstructs a validator.SessionRestoreState from a loaded ExplorationCheckpoint.
func ValidatorStateFromCheckpoint(cp hive.ExplorationCheckpoint) validator.SessionRestoreState {
	out := validator.SessionRestoreState{
		TargetURL:     cp.TargetURL,
		ProjectSlug:   cp.ProjectSlug,
		ExplorationID: cp.ExplorationID,
	}
	if cp.SessionState != nil {
		out.SessionID = cp.SessionState.SessionID
		out.Plan = cp.SessionState.Plan
		out.InitialWave1CapUSD = cp.SessionState.InitialWave1CapUSD
		out.InitialWave1Share = cp.SessionState.InitialWave1Share
		out.Wave1Spent = cp.SessionState.Wave1SpentUSD
		out.Wave2Spent = cp.SessionState.Wave2SpentUSD
		if len(cp.SessionState.Branches) > 0 {
			out.Branches = make(map[string]validator.BranchRestoreState, len(cp.SessionState.Branches))
			for k, b := range cp.SessionState.Branches {
				out.Branches[k] = validator.BranchRestoreState{
					Turns:      b.Turns,
					Tokens:     b.Tokens,
					Stalled:    b.Stalled,
					Tripped:    b.Tripped,
					Hypotheses: b.Hypotheses,
				}
			}
		}
		if cp.SessionState.BanditSnapshot != nil {
			out.BanditSnapshot = cloneBanditSnap(cp.SessionState.BanditSnapshot)
			out.PolicyMode = cp.SessionState.BanditSnapshot.Mode
		}
	}
	if cp.BanditSnapshot != nil {
		out.BanditSnapshot = cloneBanditSnap(cp.BanditSnapshot)
		out.PolicyMode = cp.BanditSnapshot.Mode
	}
	if out.PolicyMode == "" && out.Plan.PolicyMode != "" {
		out.PolicyMode = out.Plan.PolicyMode
	}
	return out
}

func cloneBanditSnap(src *bandit.Snapshot) *bandit.Snapshot {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Arms = slices.Clone(src.Arms)
	return &cp
}

func classifyRestoreError(err error) apperr.Detail {
	switch {
	case errors.Is(err, hive.ErrRestoreTokenExpired):
		return apperr.New(apperr.CodeRestoreTokenExpired, err.Error(), "Pass target_url on copatel_session_start to start a new session with automatic project memory hydration.", false)
	case errors.Is(err, hive.ErrInvalidRestoreToken):
		return apperr.New(apperr.CodeInvalidRestoreToken, err.Error(), "Pass the exact restore_token returned for this exploration_id, or provide target_url on copatel_session_start.", false)
	case errors.Is(err, hive.ErrExplorationNotFound):
		return apperr.New(apperr.CodeExplorationNotFound, err.Error(), "Initialize an exploration checkpoint with copatel_session_start(target_url=...) first.", false)
	case errors.Is(err, hive.ErrCheckpointStorage):
		return apperr.New(apperr.CodeInternalError, err.Error(), "Check project checkpoint storage directory permissions.", false)
	default:
		return apperr.New(apperr.CodeInvalidArgument, err.Error(), "Pass exploration_id and restore_token.", false)
	}
}

// RestoreFallbackCode maps a restore failure error into a machine-readable fallback reason code.
func RestoreFallbackCode(err error) string {
	switch {
	case errors.Is(err, hive.ErrRestoreTokenExpired):
		return "restore_token_expired"
	case errors.Is(err, hive.ErrInvalidRestoreToken):
		return "invalid_restore_token"
	case errors.Is(err, hive.ErrExplorationNotFound):
		return "exploration_not_found"
	default:
		return "restore_unavailable"
	}
}

func restoreToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "copatel_session_restore",
			"description": "Session-Resumption Hook: validate a deterministic short-lived restore_token (24h default) bound to exploration_id and immediately restore warm campaign context (all accumulated routes, findings, open leads, chain candidates, Kanban tasks, M3 branch state, and Wave-1/Wave-2 spend) after worker restart or timeout without cold re-engineering. Also supported as an automatic fallback extension-point inside copatel_session_start. Tool aliases: session_restore, restore_session, resume_session, copatel_resume, restore.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"exploration_id": map[string]any{"type": "string", "description": "Exploration identifier bound to restore_token (alias: exploration)"},
					"exploration":    map[string]any{"type": "string", "description": "Alias for exploration_id"},
					"restore_token":  map[string]any{"type": "string", "description": "Deterministic short-lived HMAC token (crt1.*) issued during session_start or useful activity (aliases: resume_token, token)"},
					"resume_token":   map[string]any{"type": "string", "description": "Alias for restore_token"},
					"token":          map[string]any{"type": "string", "description": "Alias for restore_token"},
					"target_url":     map[string]any{"type": "string", "description": "Optional target URL hint (aliases: target, url)"},
					"project":        map[string]any{"type": "string", "description": "Optional project slug hint (alias: project_id)"},
					"budget_usd":     map[string]any{"type": "number", "description": "Optional fresh USD budget override for the resumed iteration (alias: budget)"},
					"token_budget":   map[string]any{"type": "integer", "description": "Optional fresh token budget override (alias: tokens)"},
					"max_workers":    map[string]any{"type": "integer", "description": "Optional worker ceiling (alias: workers)"},
					"agent_id":       map[string]any{"type": "string", "description": "Optional resuming worker agent ID (alias: agent)"},
					"role":           map[string]any{"type": "string", "enum": []string{"scout", "forager", "alchemist", "critic", "guard"}, "description": "Optional worker colony role"},
				},
				"required": []string{"exploration_id", "restore_token"},
			},
		},
	}
}
