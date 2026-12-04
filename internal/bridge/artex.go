// Package bridge connects Copatel Online to a running ARTEX instance over its public HTTP API.
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

const maxBridgeResponseBytes = 4 << 20 // 4 MiB

// Client communicates with an external ARTEX HTTP server when configured.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// NewClient constructs an ARTEX API client for baseURL and optional bearer token.
func NewClient(baseURL, token string) *Client {
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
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
	if !c.Enabled() {
		return planner.DefaultCatalog(), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/llm/profiles", nil)
	if err != nil {
		return nil, err
	}
	c.attachAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("artex /api/llm/profiles status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var env artexProfilesEnvelope
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxBridgeResponseBytes))
	dec.UseNumber()
	if err := dec.Decode(&env); err != nil {
		return nil, err
	}
	if len(env.Profiles) == 0 {
		return planner.DefaultCatalog(), nil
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
		return planner.DefaultCatalog(), nil
	}
	return out, nil
}

// LaunchResult summarizes a task created either locally as a session or remotely in ARTEX.
type LaunchResult struct {
	DispatchedToARTEX bool              `json:"dispatched_to_artex"`
	TaskID            string            `json:"task_id"`
	SessionID         string            `json:"session_id"`
	Plan              planner.SwarmPlan `json:"plan"`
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

	host := parsedTarget.Host
	name = singleLineText(name)
	if name == "" {
		name = "Copatel · " + host
	}
	cleanDesc := strings.TrimSpace(req.Description)
	cleanFocus := singleLineText(cleanDesc)

	goalContract := fmt.Sprintf(
		"[Copatel Matrix Contract]\nTarget: %s\nRegime: %s | Workers: %d/%d | Budget: $%.2f (%d tokens)\nWave1 Cap: $%.2f (gate <= $%.2f) | Wave2 Reserve: $%.2f | Layers: %s\nRouting: routine=%s | flagship=%s\nFocus: %s",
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
		plan.RoutineModel,
		plan.FlagshipModel,
		cleanFocus,
	)

	payload := map[string]any{
		"name":              name,
		"description":       cleanDesc,
		"goal":              goalContract,
		"seed_first_intent": true,
		"coverage_enabled":  true,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/tasks", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	c.attachAuth(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("artex /api/tasks status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var created struct {
		ID json.RawMessage `json:"id"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxBridgeResponseBytes))
	dec.UseNumber()
	if err := dec.Decode(&created); err != nil {
		return "", err
	}
	return parseRawID(created.ID)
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

func (c *Client) attachAuth(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}

func singleLineText(s string) string {
	replaced := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(s))
	return strings.Join(strings.Fields(replaced), " ")
}
