// Package bridge connects Copatel Online to a running ARTEX instance over its public HTTP API.
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	maxBridgeResponseBytes = 4 << 20 // 4 MiB
	defaultFetchTimeout    = 900 * time.Millisecond
	defaultCachedTimeout   = 450 * time.Millisecond
	defaultProbeTimeout    = 350 * time.Millisecond
	defaultDispatchTimeout = 2500 * time.Millisecond
	defaultBreakerCooldown = 5 * time.Second
)

// Client communicates with an external ARTEX HTTP server when configured, guarded by a fast-fail circuit breaker.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client

	mu             sync.Mutex
	cooldown       time.Duration
	openUntil      time.Time
	lastErrCode    string
	lastErrMsg     string
	cachedProfiles []planner.ModelProfile
}

// NewClient constructs an ARTEX API client with bounded dial/header timeouts and a circuit breaker.
func NewClient(baseURL, token string) *Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   500 * time.Millisecond,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   600 * time.Millisecond,
		ResponseHeaderTimeout: 1200 * time.Millisecond,
		ExpectContinueTimeout: 250 * time.Millisecond,
	}
	return &Client{
		baseURL:  strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:    strings.TrimSpace(token),
		cooldown: defaultBreakerCooldown,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   defaultDispatchTimeout,
		},
	}
}

// SetBreakerCooldown overrides the open-circuit fast-fail window duration.
func (c *Client) SetBreakerCooldown(d time.Duration) {
	if c == nil || d < 0 {
		return
	}
	c.mu.Lock()
	c.cooldown = d
	c.mu.Unlock()
}

// Login exchanges ARTEX credentials at POST /api/auth/login for a session JWT and stores it on the client.
func (c *Client) Login(ctx context.Context, username, password string) (string, error) {
	if !c.Enabled() {
		return "", errors.New("artex bridge is not configured")
	}
	if strings.TrimSpace(password) == "" {
		return "", errors.New("artex login password is required")
	}
	user := strings.TrimSpace(username)
	if user == "" {
		user = "ARTEX"
	}
	raw, err := json.Marshal(map[string]string{
		"username": user,
		"password": password,
	})
	if err != nil {
		return "", err
	}
	lctx, cancel := withMaxTimeout(ctx, defaultDispatchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(lctx, http.MethodPost, c.baseURL+"/api/auth/login", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("artex /api/auth/login status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var res struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&res); err != nil {
		return "", err
	}
	tok := strings.TrimSpace(res.Token)
	if tok == "" {
		return "", errors.New("artex /api/auth/login returned empty token")
	}
	c.mu.Lock()
	c.token = tok
	c.mu.Unlock()
	return tok, nil
}

// Enabled reports whether a remote ARTEX endpoint is configured.
func (c *Client) Enabled() bool {
	return c != nil && c.baseURL != ""
}

type artexProfilesEnvelope struct {
	Profiles []struct {
		ID          json.RawMessage `json:"id"`
		Name        string          `json:"name"`
		Model       string          `json:"model"`
		PriceInput  float64         `json:"price_input_per_m"`
		PriceOutput float64         `json:"price_output_per_m"`
	} `json:"profiles"`
}

// FetchProfiles loads configured LLM profiles from /api/llm/profiles on the target ARTEX instance.
func (c *Client) FetchProfiles(ctx context.Context) ([]planner.ModelProfile, error) {
	return c.fetchProfiles(ctx, defaultFetchTimeout)
}

func (c *Client) fetchProfiles(callerCtx context.Context, maxWait time.Duration) ([]planner.ModelProfile, error) {
	if !c.Enabled() {
		return DefaultProfiles(), nil
	}
	if callerCtx != nil && callerCtx.Err() != nil {
		return nil, callerCtx.Err()
	}
	if err := c.checkCircuitOpen(); err != nil {
		return nil, err
	}

	start := time.Now()
	fctx, cancel := withMaxTimeout(callerCtx, maxWait)
	defer cancel()

	req, err := http.NewRequestWithContext(fctx, http.MethodGet, c.baseURL+"/api/llm/profiles", nil)
	if err != nil {
		return nil, err
	}
	c.attachAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if shouldTripOnTransportErr(callerCtx, start, min(maxWait, defaultProbeTimeout)) {
			c.recordFailure(err, false)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		statusErr := fmt.Errorf("artex /api/llm/profiles status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		if shouldTripOnHTTPStatus(resp.StatusCode) {
			c.recordFailure(statusErr, false)
		}
		return nil, statusErr
	}

	var env artexProfilesEnvelope
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxBridgeResponseBytes))
	dec.UseNumber()
	if err := dec.Decode(&env); err != nil {
		return nil, err
	}
	if len(env.Profiles) == 0 {
		def := DefaultProfiles()
		c.recordSuccess(def)
		return def, nil
	}

	out := make([]planner.ModelProfile, 0, len(env.Profiles))
	for _, p := range env.Profiles {
		idStr, err := parseRawID(p.ID)
		if err != nil {
			continue
		}
		out = append(out, planner.ModelProfile{
			ID:              idStr,
			Name:            p.Name,
			Model:           p.Model,
			InputPerMillion: p.PriceInput,
			OutPerMillion:   p.PriceOutput,
			FromCatalog:     p.PriceInput <= 0 && p.PriceOutput <= 0,
		})
	}
	if len(out) == 0 {
		def := DefaultProfiles()
		c.recordSuccess(def)
		return def, nil
	}
	c.recordSuccess(out)
	return out, nil
}

// FetchProfilesCached returns live ARTEX profiles when healthy or falls back in 0ms to cached/catalog profiles when the circuit breaker is open.
func (c *Client) FetchProfilesCached(ctx context.Context) []planner.ModelProfile {
	if !c.Enabled() {
		return DefaultProfiles()
	}
	c.mu.Lock()
	open := time.Now().Before(c.openUntil)
	var cached []planner.ModelProfile
	if len(c.cachedProfiles) > 0 {
		cached = append([]planner.ModelProfile(nil), c.cachedProfiles...)
	}
	c.mu.Unlock()

	if open {
		if len(cached) > 0 {
			return cached
		}
		return DefaultProfiles()
	}

	profs, err := c.fetchProfiles(ctx, defaultCachedTimeout)
	if err == nil && len(profs) > 0 {
		return profs
	}
	if len(cached) > 0 {
		return cached
	}
	return DefaultProfiles()
}

// ProbeSessionBridge performs a non-blocking health and task-state check for session_status, fast-failing in 0ms when the breaker is open.
func (c *Client) ProbeSessionBridge(ctx context.Context, dispatched bool, taskID string) validator.BridgeStatus {
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	if !c.Enabled() {
		return validator.BridgeStatus{
			Configured:   false,
			Connected:    false,
			Degraded:     false,
			Status:       "standalone",
			CheckedAtUTC: nowUTC,
		}
	}

	cleanTask := strings.TrimSpace(taskID)

	c.mu.Lock()
	if time.Now().Before(c.openUntil) {
		code := c.lastErrCode
		if code == "" {
			code = apperr.CodeARTEXUnreachable
		}
		lastMsg := c.lastErrMsg
		c.mu.Unlock()
		return validator.BridgeStatus{
			Configured:   true,
			Connected:    false,
			Degraded:     true,
			Status:       degradedStatusForCode(code),
			TaskID:       cleanTask,
			ErrorCode:    code,
			LastError:    lastMsg,
			CheckedAtUTC: nowUTC,
		}
	}
	c.mu.Unlock()

	if ctx != nil && ctx.Err() != nil {
		d := apperr.ClassifyBridgeError(ctx.Err(), false)
		return degradedBridgeStatus(cleanTask, d.Code, ctx.Err().Error(), nowUTC)
	}

	start := time.Now()
	pctx, cancel := withMaxTimeout(ctx, defaultProbeTimeout)
	defer cancel()

	if dispatched && cleanTask != "" {
		endpoint := c.baseURL + "/api/tasks/" + url.PathEscape(cleanTask)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, endpoint, nil)
		if err != nil {
			d := apperr.ClassifyBridgeError(err, false)
			return degradedBridgeStatus(cleanTask, d.Code, err.Error(), nowUTC)
		}
		c.attachAuth(req)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			var d apperr.Detail
			if shouldTripOnTransportErr(ctx, start, defaultProbeTimeout) {
				d = c.recordFailure(err, false)
			} else {
				d = apperr.ClassifyBridgeError(err, false)
			}
			return degradedBridgeStatus(cleanTask, d.Code, err.Error(), nowUTC)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode == http.StatusNotFound {
			c.recordSuccess(nil)
			return validator.BridgeStatus{
				Configured:   true,
				Connected:    true,
				Degraded:     false,
				Status:       "connected",
				TaskID:       cleanTask,
				TaskState:    "not_found",
				CheckedAtUTC: nowUTC,
			}
		}
		if resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			statusErr := fmt.Errorf("artex /api/tasks/%s status %d: %s", cleanTask, resp.StatusCode, strings.TrimSpace(string(body)))
			var d apperr.Detail
			if shouldTripOnHTTPStatus(resp.StatusCode) {
				d = c.recordFailure(statusErr, false)
			} else {
				d = apperr.ClassifyBridgeError(statusErr, false)
			}
			return degradedBridgeStatus(cleanTask, d.Code, statusErr.Error(), nowUTC)
		}

		taskState := "dispatched"
		var payload map[string]any
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&payload); err == nil {
			if st, ok := payload["status"].(string); ok && strings.TrimSpace(st) != "" {
				taskState = strings.TrimSpace(st)
			} else if st, ok := payload["state"].(string); ok && strings.TrimSpace(st) != "" {
				taskState = strings.TrimSpace(st)
			}
		}
		c.recordSuccess(nil)
		return validator.BridgeStatus{
			Configured:   true,
			Connected:    true,
			Degraded:     false,
			Status:       "connected",
			TaskID:       cleanTask,
			TaskState:    taskState,
			CheckedAtUTC: nowUTC,
		}
	}

	if _, err := c.fetchProfiles(ctx, defaultProbeTimeout); err != nil {
		d := apperr.ClassifyBridgeError(err, false)
		return degradedBridgeStatus(cleanTask, d.Code, err.Error(), nowUTC)
	}
	return validator.BridgeStatus{
		Configured:   true,
		Connected:    true,
		Degraded:     false,
		Status:       "connected",
		TaskID:       cleanTask,
		CheckedAtUTC: nowUTC,
	}
}

// LaunchResult summarizes a task created either locally as a session or remotely in ARTEX.
type LaunchResult struct {
	DispatchedToARTEX     bool                         `json:"dispatched_to_artex"`
	TaskID                string                       `json:"task_id"`
	SessionID             string                       `json:"session_id"`
	ExplorationID         string                       `json:"exploration_id,omitempty"`
	RestoreToken          string                       `json:"restore_token,omitempty"`
	RestoreExpiresUTC     string                       `json:"restore_expires_utc,omitempty"`
	Restored              bool                         `json:"restored,omitempty"`
	ResumedFromSessionID  string                       `json:"resumed_from_session_id,omitempty"`
	RestoreFallbackReason string                       `json:"restore_fallback_reason,omitempty"`
	Iteration             int                          `json:"iteration,omitempty"`
	Plan                  planner.SwarmPlan            `json:"plan"`
	ARTEXBridge           *validator.BridgeStatus      `json:"artex_bridge,omitempty"`
	ProjectBrief          *hive.ProjectBrief           `json:"project_brief,omitempty"`
	WarmContext           *hive.WarmContext            `json:"warm_context,omitempty"`
	ContextSavings        *hive.ContextSavingsEstimate `json:"context_savings,omitempty"`
}

// DispatchTask submits a task using upstream ARTEX public POST /api/tasks fields.
func (c *Client) DispatchTask(ctx context.Context, name string, req planner.PlanRequest, plan planner.SwarmPlan) (string, error) {
	if !c.Enabled() {
		return "", errors.New("artex bridge is not configured")
	}

	cleanTarget := strings.TrimSpace(req.TargetURL)
	if strings.ContainsAny(req.TargetURL, "\r\n") {
		return "", errors.New("target_url must be a valid http or https URL")
	}
	parsedTarget, err := url.Parse(cleanTarget)
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Host == "" {
		return "", errors.New("target_url must be a valid http or https URL")
	}
	if ctx != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err := c.checkCircuitOpen(); err != nil {
		return "", err
	}

	host := parsedTarget.Host
	name = singleLineText(name)
	if name == "" {
		name = host
	}
	cleanDesc := strings.TrimSpace(req.Description)
	cleanFocus := singleLineText(cleanDesc)

	routingLine := fmt.Sprintf("routine=%s | flagship=%s", plan.RoutineModel, plan.FlagshipModel)
	if len(plan.RoleModels) > 0 {
		roleKeys := make([]string, 0, len(plan.RoleModels))
		for k := range plan.RoleModels {
			roleKeys = append(roleKeys, k)
		}
		slices.Sort(roleKeys)
		parts := make([]string, 0, len(roleKeys))
		for _, k := range roleKeys {
			ck := singleLineText(k)
			cv := singleLineText(plan.RoleModels[k])
			if ck != "" && cv != "" {
				parts = append(parts, ck+"="+cv)
			}
		}
		if len(parts) > 0 {
			routingLine += " | roles(" + strings.Join(parts, ", ") + ")"
		}
	}

	goalContract := fmt.Sprintf(
		"[Execution Matrix Contract]\nTarget: %s\nRegime: %s | Workers: %d/%d | Budget: $%.2f (%d tokens)\nWave1 Cap: $%.2f (gate <= $%.2f) | Wave2 Reserve: $%.2f | Layers: %s\nRouting: %s\nFocus: %s",
		parsedTarget.String(),
		plan.Regime,
		plan.RecommendedWorkers,
		plan.MaxWorkersCap,
		plan.TotalBudgetUSD,
		plan.TokenBudget,
		plan.Wave1CapUSD,
		plan.Wave1MaxItemCostUSD,
		plan.Wave2ReserveUSD,
		strings.Join(plan.ActiveLayers, ", "),
		routingLine,
		cleanFocus,
	)

	payload := map[string]any{
		"name":              name,
		"description":       cleanDesc,
		"goal":              goalContract,
		"seed_first_intent": true,
		"coverage_enabled":  true,
	}
	if profileIDs := c.resolveProfileIDs(plan.FlagshipModel, plan.RoutineModel); len(profileIDs) > 0 {
		payload["llm_profile_ids"] = profileIDs
		if len(profileIDs) > 1 {
			payload["llm_rotate"] = true
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	start := time.Now()
	dctx, cancel := withMaxTimeout(ctx, defaultDispatchTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(dctx, http.MethodPost, c.baseURL+"/api/tasks", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	c.attachAuth(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		if shouldTripOnTransportErr(ctx, start, defaultProbeTimeout) {
			c.recordFailure(err, true)
		}
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		statusErr := fmt.Errorf("artex /api/tasks status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		if shouldTripOnHTTPStatus(resp.StatusCode) {
			c.recordFailure(statusErr, true)
		}
		return "", statusErr
	}

	var created struct {
		ID json.RawMessage `json:"id"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxBridgeResponseBytes))
	dec.UseNumber()
	if err := dec.Decode(&created); err != nil {
		return "", err
	}
	id, err := parseRawID(created.ID)
	if err != nil {
		return "", err
	}
	c.recordSuccess(nil)
	return id, nil
}

func (c *Client) checkCircuitOpen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !time.Now().Before(c.openUntil) {
		return nil
	}
	if c.lastErrCode == apperr.CodeARTEXTimeout {
		if c.lastErrMsg != "" {
			return fmt.Errorf("%w: %s", context.DeadlineExceeded, c.lastErrMsg)
		}
		return context.DeadlineExceeded
	}
	if c.lastErrMsg != "" {
		return errors.New(c.lastErrMsg)
	}
	return errors.New("artex circuit breaker open")
}

func shouldTripOnTransportErr(callerCtx context.Context, start time.Time, minWindow time.Duration) bool {
	if callerCtx == nil {
		return true
	}
	if errors.Is(callerCtx.Err(), context.Canceled) {
		return false
	}
	if errors.Is(callerCtx.Err(), context.DeadlineExceeded) && time.Since(start) < minWindow {
		return false
	}
	return true
}

func shouldTripOnHTTPStatus(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || statusCode >= http.StatusInternalServerError
}

func (c *Client) recordSuccess(profiles []planner.ModelProfile) {
	c.mu.Lock()
	c.openUntil = time.Time{}
	c.lastErrCode = ""
	c.lastErrMsg = ""
	if len(profiles) > 0 {
		c.cachedProfiles = append([]planner.ModelProfile(nil), profiles...)
	}
	c.mu.Unlock()
}

func (c *Client) recordFailure(err error, duringDispatch bool) apperr.Detail {
	d := apperr.ClassifyBridgeError(err, duringDispatch)
	c.mu.Lock()
	if c.cooldown > 0 {
		c.openUntil = time.Now().Add(c.cooldown)
	}
	c.lastErrCode = d.Code
	c.lastErrMsg = err.Error()
	c.mu.Unlock()
	return d
}

func degradedStatusForCode(code string) string {
	if code == apperr.CodeARTEXTimeout {
		return "degraded_timeout"
	}
	return "degraded_offline"
}

func degradedBridgeStatus(taskID, code, errMsg, nowUTC string) validator.BridgeStatus {
	if code == "" {
		code = apperr.CodeARTEXUnreachable
	}
	return validator.BridgeStatus{
		Configured:   true,
		Connected:    false,
		Degraded:     true,
		Status:       degradedStatusForCode(code),
		TaskID:       taskID,
		ErrorCode:    code,
		LastError:    errMsg,
		CheckedAtUTC: nowUTC,
	}
}

func withMaxTimeout(ctx context.Context, maxWait time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= maxWait {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, maxWait)
}

func parseRawID(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", errors.New("missing resource id in ARTEX response")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		if strings.TrimSpace(s) == "" {
			return "", errors.New("empty resource id in ARTEX response")
		}
		return s, nil
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil && num.String() != "" {
		return num.String(), nil
	}
	return "", errors.New("unsupported resource id format in ARTEX response")
}

func (c *Client) resolveProfileIDs(models ...string) []int64 {
	c.mu.Lock()
	profs := append([]planner.ModelProfile(nil), c.cachedProfiles...)
	c.mu.Unlock()
	if len(profs) == 0 {
		return nil
	}
	var ids []int64
	seen := make(map[int64]struct{}, len(models))
	for _, want := range models {
		w := strings.TrimSpace(want)
		if w == "" {
			continue
		}
		for _, p := range profs {
			if !strings.EqualFold(strings.TrimSpace(p.Model), w) {
				continue
			}
			id, err := strconv.ParseInt(strings.TrimSpace(p.ID), 10, 64)
			if err != nil || id <= 0 {
				continue
			}
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				ids = append(ids, id)
			}
			break
		}
	}
	return ids
}

func (c *Client) attachAuth(req *http.Request) {
	c.mu.Lock()
	tok := c.token
	c.mu.Unlock()
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
}

func singleLineText(s string) string {
	replaced := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(s))
	return strings.Join(strings.Fields(replaced), " ")
}
