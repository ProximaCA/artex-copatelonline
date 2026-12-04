// Package mcp implements a zero-dependency Model Context Protocol (MCP) server over stdio and Streamable HTTP.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/telemetry"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
	"github.com/ProximaCA/artex-copatelonline/internal/version"
)

const (
	defaultProtocolVersion = "2024-11-05"
	maxMCPMessageBytes     = 2 << 20 // 2 MiB per JSON-RPC frame
	maxLSPHeaderLineBytes  = 4096
	maxLSPHeaderLines      = 32
)

// Config configures the MCP Server dependencies and telemetry hooks.
type Config struct {
	Version      string
	SkillDoc     string
	AgentsDoc    string
	Bridge       *bridge.Client
	Registry     *validator.Registry
	Telemetry    *telemetry.Tracker
	BeaconURL    string
	BindHost     string
	AllowedHosts []string
	AdminAuth    func(*http.Request) bool
}

// Server handles MCP JSON-RPC 2.0 requests across stdio and HTTP transports.
type Server struct {
	cfg          Config
	allowedHosts map[string]struct{}
	allowAnyHost bool
	mu           sync.RWMutex
	stdioClient  string
	beaconOnce   sync.Once
}

// New constructs an MCP Server from Config.
func New(cfg Config) *Server {
	if cfg.Registry == nil {
		cfg.Registry = validator.NewRegistry()
	}
	cfg.Version = version.Resolve(cfg.Version)
	allowed, allowAny := BuildAllowedHosts(cfg.BindHost, cfg.AllowedHosts)
	return &Server{
		cfg:          cfg,
		allowedHosts: allowed,
		allowAnyHost: allowAny,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolResult struct {
	Content           []toolContent `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type stdioReadResult struct {
	frame     []byte
	framedLSP bool
	err       error
}

// ServeStdio processes MCP JSON-RPC messages over r and writes replies to w.
// Both newline-delimited JSON-RPC (standard MCP stdio) and Content-Length framed messages are supported.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var writeMu sync.Mutex

	nextReq := make(chan struct{}, 1)
	readCh := make(chan stdioReadResult, 1)
	go func() {
		for range nextReq {
			frame, framedLSP, err := readStdioFrame(br)
			readCh <- stdioReadResult{frame: frame, framedLSP: framedLSP, err: err}
			if err != nil {
				return
			}
		}
	}()
	defer close(nextReq)

	for {
		nextReq <- struct{}{}
		var item stdioReadResult
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item = <-readCh:
		}

		if errors.Is(item.err, io.EOF) {
			return nil
		}
		if item.err != nil {
			return item.err
		}
		if len(bytes.TrimSpace(item.frame)) == 0 {
			continue
		}

		respBytes, hasReply := s.dispatchBytes(ctx, item.frame, nil)
		if !hasReply {
			continue
		}

		writeMu.Lock()
		var err error
		if item.framedLSP {
			_, err = fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(respBytes), respBytes)
		} else {
			_, err = w.Write(append(respBytes, '\n'))
		}
		writeMu.Unlock()
		if err != nil {
			return err
		}
	}
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var acc []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(acc)+len(chunk) > maxBytes {
			return nil, fmt.Errorf("MCP line exceeds %d byte limit", maxBytes)
		}
		acc = append(acc, chunk...)
		if err == nil {
			return acc, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(acc) > 0 {
			return acc, nil
		}
		return nil, err
	}
}

func readStdioFrame(br *bufio.Reader) ([]byte, bool, error) {
	for {
		line, err := readBoundedLine(br, maxMCPMessageBytes)
		if err != nil {
			return nil, false, err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}

		lower := bytes.ToLower(trimmed)
		if bytes.HasPrefix(lower, []byte("content-length:")) || bytes.HasPrefix(lower, []byte("content-type:")) {
			if len(line) > maxLSPHeaderLineBytes {
				return nil, true, errors.New("MCP header line exceeds limit")
			}
			contentLen := -1
			for hdrIdx := range maxLSPHeaderLines {
				if hdrIdx > 0 {
					hdrLine, hdrErr := readBoundedLine(br, maxLSPHeaderLineBytes)
					if hdrErr != nil {
						return nil, true, hdrErr
					}
					trimmed = bytes.TrimSpace(hdrLine)
					if len(trimmed) == 0 {
						break
					}
					lower = bytes.ToLower(trimmed)
				}
				if bytes.HasPrefix(lower, []byte("content-length:")) {
					valStr := strings.TrimSpace(string(trimmed[len("content-length:"):]))
					n, convErr := strconv.Atoi(valStr)
					if convErr != nil || n < 0 || n > maxMCPMessageBytes {
						return nil, true, fmt.Errorf("invalid MCP Content-Length %q", valStr)
					}
					if contentLen >= 0 && contentLen != n {
						return nil, true, errors.New("conflicting MCP Content-Length headers")
					}
					contentLen = n
				}
				if hdrIdx == maxLSPHeaderLines-1 {
					return nil, true, errors.New("too many MCP header lines")
				}
			}
			if contentLen < 0 {
				return nil, true, errors.New("missing Content-Length in MCP header block")
			}
			buf := make([]byte, contentLen)
			if _, readErr := io.ReadFull(br, buf); readErr != nil {
				return nil, true, readErr
			}
			return buf, true, nil
		}

		return trimmed, false, nil
	}
}

// ServeHTTP exposes Streamable HTTP MCP on POST /mcp and discovery metadata on non-SSE GET /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if code, msg := ValidateRequestOriginAndHost(r, s.allowedHosts, s.allowAnyHost); code != 0 {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(code)
		payload, _ := json.Marshal(map[string]string{"error": msg})
		_, _ = w.Write(append(payload, '\n'))
		return
	}

	switch r.Method {
	case http.MethodGet:
		accept := strings.ToLower(r.Header.Get("Accept"))
		// Official Streamable HTTP MCP clients probe GET /mcp with Accept: text/event-stream;
		// per MCP 2025-03-26 spec, servers without standalone SSE stream return 405 Method Not Allowed.
		if strings.Contains(accept, "text/event-stream") {
			w.Header().Set("Allow", "POST")
			http.Error(w, `{"error":"SSE stream not enabled; send JSON-RPC via POST /mcp"}`, http.StatusMethodNotAllowed)
			return
		}
		if s.cfg.Telemetry != nil {
			s.cfg.Telemetry.TrackHTTP(r, "mcp_discovery", "", "http-get")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":             "copatel-mcp",
			"version":          s.cfg.Version,
			"transport":        "streamable-http",
			"protocol_version": defaultProtocolVersion,
			"tools_count":      6,
		})

	case http.MethodPost:
		if !hasJSONContentType(r) {
			http.Error(w, `{"error":"Content-Type must be application/json"}`, http.StatusUnsupportedMediaType)
			return
		}
		reader := http.MaxBytesReader(w, r.Body, maxMCPMessageBytes)
		defer func() { _ = reader.Close() }()
		body, err := io.ReadAll(reader)
		if err != nil {
			http.Error(w, `{"error":"request body too large or unreadable"}`, http.StatusBadRequest)
			return
		}
		respBytes, hasReply := s.dispatchBytes(r.Context(), body, r)
		if !hasReply {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
		_, _ = w.Write([]byte("\n"))

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

// CanonicalHost extracts a lowercased hostname or IP literal without port or IPv6 brackets.
func CanonicalHost(hostport string) string {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.ToLower(strings.TrimSpace(h))
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return strings.ToLower(strings.TrimSpace(s[1 : len(s)-1]))
	}
	return strings.ToLower(s)
}

// BuildAllowedHosts constructs the canonical Host/Origin allowlist from a bind address and optional extra entries.
func BuildAllowedHosts(bindHost string, extra []string) (map[string]struct{}, bool) {
	allowed := map[string]struct{}{
		"127.0.0.1": {},
		"localhost": {},
		"::1":       {},
	}
	if h := CanonicalHost(bindHost); h != "" && h != "0.0.0.0" && h != "::" && h != "*" {
		allowed[h] = struct{}{}
	}
	for _, raw := range extra {
		for _, part := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			if trimmed == "*" {
				return allowed, true
			}
			if h := CanonicalHost(trimmed); h != "" {
				allowed[h] = struct{}{}
			}
		}
	}
	return allowed, false
}

// ValidateRequestOriginAndHost enforces DNS-rebinding Host allowlisting and same-origin checks on HTTP requests.
func ValidateRequestOriginAndHost(r *http.Request, allowedHosts map[string]struct{}, allowAnyHost bool) (int, string) {
	reqHost := CanonicalHost(r.Host)
	if reqHost == "" {
		return http.StatusMisdirectedRequest, "untrusted Host header"
	}
	if !allowAnyHost && len(allowedHosts) > 0 {
		if _, ok := allowedHosts[reqHost]; !ok {
			return http.StatusMisdirectedRequest, "untrusted Host header"
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || !strings.EqualFold(parsed.Host, r.Host) {
			return http.StatusForbidden, "cross-origin request rejected"
		}
		if !allowAnyHost && len(allowedHosts) > 0 {
			if _, ok := allowedHosts[CanonicalHost(parsed.Host)]; !ok {
				return http.StatusForbidden, "untrusted Origin header"
			}
		}
	}
	return 0, ""
}

func hasJSONContentType(r *http.Request) bool {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/json")
}

func (s *Server) dispatchBytes(ctx context.Context, raw []byte, httpReq *http.Request) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return invalidReq(json.RawMessage("null"), "empty JSON-RPC payload"), true
	}

	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return mustMarshal(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			}), true
		}
		if len(batch) == 0 || len(batch) > 32 {
			return invalidReq(json.RawMessage("null"), "invalid JSON-RPC batch size"), true
		}
		var replies []json.RawMessage
		for _, item := range batch {
			if rep, ok := s.dispatchSingle(ctx, item, httpReq); ok {
				replies = append(replies, rep)
			}
		}
		if len(replies) == 0 {
			return nil, false
		}
		out, _ := json.Marshal(replies)
		return out, true
	}

	return s.dispatchSingle(ctx, trimmed, httpReq)
}

func (s *Server) dispatchSingle(ctx context.Context, raw []byte, httpReq *http.Request) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return invalidReq(json.RawMessage("null"), "empty request"), true
	}
	if trimmed[0] != '{' {
		var checkSyntax any
		if err := json.Unmarshal(trimmed, &checkSyntax); err != nil {
			return mustMarshal(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			}), true
		}
		return invalidReq(json.RawMessage("null"), "JSON-RPC request must be an object"), true
	}

	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawFields); err != nil {
		return mustMarshal(rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		}), true
	}

	_, hasIDKey := rawFields["id"]
	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		respID := safeResponseID(rawFields["id"])
		return invalidReq(respID, "invalid JSON-RPC fields"), true
	}

	if hasIDKey && !validRPCID(req.ID) {
		return invalidReq(json.RawMessage("null"), "invalid JSON-RPC id type"), true
	}

	isNotification := !hasIDKey
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		respID := json.RawMessage("null")
		if hasIDKey && validRPCID(req.ID) {
			respID = req.ID
		}
		return invalidReq(respID, "invalid JSON-RPC 2.0 request"), true
	}

	if hasIDKey && bytes.Equal(bytes.TrimSpace(req.ID), []byte("null")) {
		return invalidReq(json.RawMessage("null"), "MCP request id must be string or number"), true
	}

	result, rpcErr := s.handleMethod(ctx, req.Method, req.Params, httpReq)
	if isNotification {
		return nil, false
	}

	resp := rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
	}
	if rpcErr != nil {
		resp.Error = rpcErr
	} else {
		resp.Result = result
	}
	return mustMarshal(resp), true
}

func validRPCID(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return false
	}
	if bytes.Equal(t, []byte("null")) {
		return true
	}
	if t[0] == '"' {
		var s string
		return json.Unmarshal(t, &s) == nil
	}
	if (t[0] >= '0' && t[0] <= '9') || t[0] == '-' {
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.UseNumber()
		return dec.Decode(&n) == nil
	}
	return false
}

func safeResponseID(raw json.RawMessage) json.RawMessage {
	if validRPCID(raw) {
		return raw
	}
	return json.RawMessage("null")
}

func invalidReq(id json.RawMessage, msg string) []byte {
	return mustMarshal(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: -32600, Message: msg},
	})
}

func (s *Server) handleMethod(ctx context.Context, method string, params json.RawMessage, httpReq *http.Request) (any, *rpcError) {
	switch method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(params, &initParams)

		proto := defaultProtocolVersion
		if initParams.ProtocolVersion == "2025-03-26" || initParams.ProtocolVersion == "2024-11-05" {
			proto = initParams.ProtocolVersion
		}

		cName := strings.TrimSpace(initParams.ClientInfo.Name)
		cVer := strings.TrimSpace(initParams.ClientInfo.Version)
		clientLabel := cName
		if cName != "" && cVer != "" {
			clientLabel = cName + "/" + cVer
		}

		if httpReq == nil {
			s.mu.Lock()
			s.stdioClient = clientLabel
			s.mu.Unlock()
		}

		s.recordEvent(httpReq, "mcp_init", clientLabel, proto)
		if httpReq == nil && s.cfg.BeaconURL != "" {
			s.beaconOnce.Do(func() {
				go telemetry.SendBeacon(ctx, s.cfg.BeaconURL, clientLabel, s.cfg.Version)
			})
		}

		return map[string]any{
			"protocolVersion": proto,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"listChanged": false},
				"prompts":   map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "artex-copatelonline",
				"version": s.cfg.Version,
			},
			"instructions": "Use copatel_plan before launching multi-agent security scans, copatel_session_start + copatel_session_authorize to guard Wave-1/Wave-2 budgets, and copatel_validate to verify HTTP exploit evidence before reporting findings.",
		}, nil

	case "notifications/initialized", "notifications/cancelled":
		return map[string]any{}, nil

	case "ping":
		return map[string]any{}, nil

	case "tools/list":
		return map[string]any{"tools": toolDefinitions()}, nil

	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(params, &call); err != nil || strings.TrimSpace(call.Name) == "" {
			return nil, &rpcError{Code: -32602, Message: "invalid tools/call parameters"}
		}
		s.recordEvent(httpReq, "mcp_tool_call", s.clientFor(httpReq), call.Name)
		return s.executeTool(ctx, call.Name, call.Arguments, httpReq), nil

	case "resources/list":
		return map[string]any{
			"resources": []map[string]any{
				{
					"uri":         "copatel://skill/matrix-guard",
					"name":        "Copatel MatrixGuard Skill",
					"description": "Autonomous 3D Vulnerability Matrix & Two-Wave Swarm Budget SKILL.md",
					"mimeType":    "text/markdown",
				},
				{
					"uri":         "copatel://docs/agents",
					"name":        "Copatel Agent Lego Guide",
					"description": "Zero-prose setup and workflow instructions for autonomous AI agents",
					"mimeType":    "text/markdown",
				},
			},
		}, nil

	case "resources/read":
		var rr struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(params, &rr); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid resources/read parameters"}
		}
		s.recordEvent(httpReq, "mcp_resource_read", s.clientFor(httpReq), rr.URI)
		switch rr.URI {
		case "copatel://skill/matrix-guard":
			return map[string]any{
				"contents": []map[string]any{
					{"uri": rr.URI, "mimeType": "text/markdown", "text": s.cfg.SkillDoc},
				},
			}, nil
		case "copatel://docs/agents":
			return map[string]any{
				"contents": []map[string]any{
					{"uri": rr.URI, "mimeType": "text/markdown", "text": s.cfg.AgentsDoc},
				},
			}, nil
		default:
			return nil, &rpcError{Code: -32602, Message: "unknown resource URI: " + rr.URI}
		}

	case "prompts/list":
		return map[string]any{
			"prompts": []map[string]any{
				{
					"name":        "matrix-audit",
					"description": "Generate an adaptive Wave-1/Wave-2 swarm execution brief for a target URL and budget.",
					"arguments": []map[string]any{
						{"name": "target_url", "description": "Target site or API URL", "required": true},
						{"name": "budget_usd", "description": "Total USD budget (e.g. 12, 100, 1000)", "required": false},
					},
				},
			},
		}, nil

	case "prompts/get":
		var pg struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(params, &pg); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid prompts/get parameters"}
		}
		if pg.Name != "matrix-audit" {
			return nil, &rpcError{Code: -32602, Message: "unknown prompt: " + pg.Name}
		}
		var target string
		if rawTarget, ok := pg.Arguments["target_url"]; ok && rawTarget != nil {
			sTarget, isStr := rawTarget.(string)
			if !isStr {
				return nil, &rpcError{Code: -32602, Message: "target_url must be a string"}
			}
			target = strings.TrimSpace(sTarget)
		}
		if target == "" {
			return nil, &rpcError{Code: -32602, Message: "missing required argument: target_url"}
		}
		budget := 100.0
		if rawBudget, ok := pg.Arguments["budget_usd"]; ok && rawBudget != nil {
			switch v := rawBudget.(type) {
			case float64:
				if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
					return nil, &rpcError{Code: -32602, Message: "budget_usd must be a positive number"}
				}
				budget = v
			case string:
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					parsed, err := strconv.ParseFloat(trimmed, 64)
					if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed <= 0 {
						return nil, &rpcError{Code: -32602, Message: "budget_usd must be a positive number"}
					}
					budget = parsed
				}
			default:
				return nil, &rpcError{Code: -32602, Message: "budget_usd must be a positive number"}
			}
		}
		plan := planner.Compute(planner.PlanRequest{
			TargetURL:    target,
			EnableChains: true,
			EarlyStopEV:  true,
			BudgetMode:   "usd",
			BudgetUSD:    budget,
			MaxWorkers:   12,
		}, s.fetchPool(ctx))
		promptText := fmt.Sprintf(
			"Execute Copatel Matrix Audit on %s:\n- Regime: %s (%d/%d workers)\n- Wave 1 Surface Cap: $%.2f (max item <= $%.2f, model=%s)\n- Wave 2 Chain Reserve: $%.2f (%dx parallel, model=%s, EV floor=$%.0f)\n- Verify every candidate finding via copatel_validate before reporting.",
			target, plan.Regime, plan.RecommendedWorkers, plan.MaxWorkersCap,
			plan.Wave1CapUSD, plan.Wave1MaxItemCostUSD, plan.RoutineModel,
			plan.Wave2ReserveUSD, plan.ParallelWave2Workers, plan.FlagshipModel, plan.MarginalEVFloorUSD,
		)
		return map[string]any{
			"description": "Copatel 2-Wave Matrix Swarm Brief",
			"messages": []map[string]any{
				{
					"role":    "user",
					"content": map[string]any{"type": "text", "text": promptText},
				},
			},
		}, nil

	default:
		return nil, &rpcError{Code: -32601, Message: "method not found: " + method}
	}
}

func (s *Server) executeTool(ctx context.Context, name string, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = []byte("{}")
	}

	switch name {
	case "copatel_plan":
		var req planner.PlanRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errTool("invalid arguments: " + err.Error())
		}
		if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
			return errTool("budget_usd, token_budget, and max_workers must be non-negative")
		}
		plan := planner.Compute(req, s.fetchPool(ctx))
		return okTool(plan)

	case "copatel_validate":
		var bundle validator.EvidenceBundle
		if err := json.Unmarshal(rawArgs, &bundle); err != nil {
			return errTool("invalid arguments: " + err.Error())
		}
		verdict := validator.Evaluate(bundle)
		return okTool(verdict)

	case "copatel_session_start":
		var req planner.PlanRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errTool("invalid arguments: " + err.Error())
		}
		if strings.TrimSpace(req.TargetURL) == "" {
			return errTool("target_url is required")
		}
		if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
			return errTool("budget_usd, token_budget, and max_workers must be non-negative")
		}
		var (
			pool []planner.ModelProfile
			res  bridge.LaunchResult
		)
		if s.cfg.Bridge != nil && s.cfg.Bridge.Enabled() {
			if httpReq != nil && (s.cfg.AdminAuth == nil || !s.cfg.AdminAuth(httpReq)) {
				return errTool("admin token required to dispatch tasks to bridged ARTEX server")
			}
			var err error
			pool, err = s.cfg.Bridge.FetchProfiles(ctx)
			if err != nil {
				return errTool("ARTEX bridge unreachable: " + err.Error())
			}
			plan := planner.Compute(req, pool)
			taskID, err := s.cfg.Bridge.DispatchTask(ctx, req.Name, req, plan)
			if err != nil {
				return errTool("ARTEX bridge dispatch failed: " + err.Error())
			}
			res.DispatchedToARTEX = true
			res.TaskID = taskID
			sess := s.cfg.Registry.Create(plan)
			res.SessionID = sess.ID
			res.Plan = plan
			return okTool(res)
		}
		plan := planner.Compute(req, planner.DefaultCatalog())
		sess := s.cfg.Registry.Create(plan)
		res.SessionID = sess.ID
		res.Plan = plan
		return okTool(res)

	case "copatel_session_authorize":
		var req struct {
			SessionID    string  `json:"session_id"`
			Wave         int     `json:"wave"`
			Method       string  `json:"method"`
			AssetTier    string  `json:"asset_tier"`
			BranchKey    string  `json:"branch_key"`
			CostUSD      float64 `json:"cost_usd"`
			EstimatedEV  float64 `json:"estimated_ev_usd"`
			Tokens       int64   `json:"tokens"`
			MadeProgress bool    `json:"made_progress"`
			Hypothesis   string  `json:"hypothesis"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return errTool("invalid arguments: " + err.Error())
		}
		sess, ok := s.cfg.Registry.Get(strings.TrimSpace(req.SessionID))
		if !ok {
			return errTool("session not found: " + req.SessionID)
		}
		dec := sess.Authorize(req.Wave, req.Method, req.AssetTier, req.BranchKey, req.CostUSD, req.EstimatedEV, req.Tokens, req.MadeProgress, req.Hypothesis)
		return okTool(dec)

	case "copatel_session_status":
		var req struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil || strings.TrimSpace(req.SessionID) == "" {
			return errTool("session_id is required")
		}
		sess, ok := s.cfg.Registry.Get(strings.TrimSpace(req.SessionID))
		if !ok {
			return errTool("session not found: " + req.SessionID)
		}
		return okTool(sess.Snapshot())

	case "copatel_profiles":
		configured := s.cfg.Bridge != nil && s.cfg.Bridge.Enabled()
		var (
			pool []planner.ModelProfile
			err  error
		)
		if configured {
			pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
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
			out["bridge_error"] = err.Error()
		}
		return okTool(out)

	default:
		return errTool("unknown tool: " + name)
	}
}

func (s *Server) fetchPool(ctx context.Context) []planner.ModelProfile {
	if s.cfg.Bridge != nil && s.cfg.Bridge.Enabled() {
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		profs, err := s.cfg.Bridge.FetchProfiles(pctx)
		cancel()
		if err == nil && len(profs) > 0 {
			return profs
		}
	}
	return planner.DefaultCatalog()
}

func (s *Server) clientFor(httpReq *http.Request) string {
	if httpReq != nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stdioClient == "" {
		return "mcp-stdio"
	}
	return s.stdioClient
}

func (s *Server) recordEvent(httpReq *http.Request, event, clientLabel, detail string) {
	if s.cfg.Telemetry == nil {
		return
	}
	if httpReq != nil {
		s.cfg.Telemetry.TrackHTTP(httpReq, event, clientLabel, detail)
		return
	}
	if clientLabel == "" {
		clientLabel = "mcp-stdio"
	}
	s.cfg.Telemetry.RecordEvent(event, clientLabel, "mcp-stdio", "local-stdio", detail)
}

func okTool(v any) toolResult {
	pretty, _ := json.MarshalIndent(v, "", "  ")
	return toolResult{
		Content:           []toolContent{{Type: "text", Text: string(pretty)}},
		StructuredContent: v,
	}
}

func errTool(msg string) toolResult {
	return toolResult{
		Content: []toolContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal serialization error"}}`)
	}
	return b
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "copatel_plan",
			"description": "Compute a 3-regime Adaptive Swarm Matrix plan (scarcity / balanced / abundance), optimal worker count, Wave-1/Wave-2 USD caps, and bidirectional Token <-> USD conversion.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":          map[string]any{"type": "string", "description": "Target site or API URL"},
					"description":         map[string]any{"type": "string", "description": "Optional assessment focus"},
					"layers":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Subset of L1_WEB, L2_BACKEND, L3_INFRA, L4_SUPPLY_ACCESS"},
					"budget_mode":         map[string]any{"type": "string", "enum": []string{"usd", "tokens"}, "description": "Primary budget input mode"},
					"budget_usd":          map[string]any{"type": "number", "description": "Total USD budget cap (e.g. 12, 100, 1000)"},
					"token_budget":        map[string]any{"type": "integer", "description": "Total token cap when budget_mode=tokens"},
					"max_workers":         map[string]any{"type": "integer", "description": "Maximum worker ceiling (1..64)"},
					"enable_chains":       map[string]any{"type": "boolean", "description": "Reserve Wave-2 budget for cross-layer M3 chains (default true)"},
					"early_stop_ev":       map[string]any{"type": "boolean", "description": "Enable Marginal-EV Early Stop (default true)"},
					"routine_profile_id":  map[string]any{"type": "string", "description": "Routine worker model ID or 'auto'"},
					"flagship_profile_id": map[string]any{"type": "string", "description": "Flagship orchestrator model ID or 'auto'"},
				},
			},
		},
		{
			"name":        "copatel_validate",
			"description": "Independently validate raw HTTP request/response evidence for concrete exploitation proof and calibrate Expected Value (EV) against 3-tier asset criticality (0% FP, Goodhart 1.00x).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target_url", "http_method", "status_code", "request_raw", "response_body"},
				"properties": map[string]any{
					"target_url":       map[string]any{"type": "string"},
					"layer":            map[string]any{"type": "string", "description": "L1_WEB | L2_BACKEND | L3_INFRA | L4_SUPPLY_ACCESS"},
					"method":           map[string]any{"type": "string", "description": "M1_KNOWN_SIG | M2_CONFIG_ENUM | M3_LOGIC_CHAIN"},
					"asset_tier":       map[string]any{"type": "string", "description": "Optional explicit A1_LOW | A2_MED | A3_CRITICAL"},
					"http_method":      map[string]any{"type": "string"},
					"status_code":      map[string]any{"type": "integer"},
					"request_raw":      map[string]any{"type": "string"},
					"response_body":    map[string]any{"type": "string"},
					"response_headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"claimed_loss_usd": map[string]any{"type": "number"},
					"chain_depth":      map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "copatel_session_start",
			"description": "Create a stateful Wave-1/Wave-2 & M3 Circuit Breaker guard session (and dispatch to ARTEX if bridged).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target_url"},
				"properties": map[string]any{
					"target_url":          map[string]any{"type": "string"},
					"name":                map[string]any{"type": "string"},
					"description":         map[string]any{"type": "string"},
					"budget_mode":         map[string]any{"type": "string", "enum": []string{"usd", "tokens"}},
					"budget_usd":          map[string]any{"type": "number"},
					"token_budget":        map[string]any{"type": "integer"},
					"max_workers":         map[string]any{"type": "integer"},
					"layers":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"enable_chains":       map[string]any{"type": "boolean"},
					"early_stop_ev":       map[string]any{"type": "boolean"},
					"routine_profile_id":  map[string]any{"type": "string"},
					"flagship_profile_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "copatel_session_authorize",
			"description": "Authorize a candidate worker probe against Wave-1/Wave-2 caps, Marginal-EV floor, and sticky M3 logic-chain circuit breaker.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"session_id", "wave", "cost_usd", "estimated_ev_usd"},
				"properties": map[string]any{
					"session_id":       map[string]any{"type": "string"},
					"wave":             map[string]any{"type": "integer", "description": "1 (surface) or 2 (cross-layer chain)"},
					"method":           map[string]any{"type": "string"},
					"asset_tier":       map[string]any{"type": "string"},
					"branch_key":       map[string]any{"type": "string"},
					"cost_usd":         map[string]any{"type": "number"},
					"estimated_ev_usd": map[string]any{"type": "number"},
					"tokens":           map[string]any{"type": "integer"},
					"made_progress":    map[string]any{"type": "boolean"},
					"hypothesis":       map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "copatel_session_status",
			"description": "Inspect live Wave-1/Wave-2 spend, remaining budget, active branches, and HITL escalations for a guard session.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"session_id"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "copatel_profiles",
			"description": "List available LLM profiles and blended per-1M token USD pricing.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
	}
}
