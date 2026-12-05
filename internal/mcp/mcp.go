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

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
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
	Hive         *hive.Store
	RCI          *rci.Engine
	Telemetry    *telemetry.Tracker
	BeaconURL    string
	BindHost     string
	AllowedHosts []string
	AdminAuth    func(*http.Request) bool
	ProjectAuth  func(*http.Request) bool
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
	if cfg.Hive == nil {
		cfg.Hive, _ = hive.NewStore("")
	}
	if cfg.RCI == nil {
		cfg.RCI = rci.NewEngine(cfg.Hive.BaseDir())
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

		var err error
		if item.framedLSP {
			_, err = fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(respBytes), respBytes)
		} else {
			_, err = w.Write(append(respBytes, '\n'))
		}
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
		writeHTTPMCPError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}

	switch r.Method {
	case http.MethodGet:
		accept := strings.ToLower(r.Header.Get("Accept"))
		// Official Streamable HTTP MCP clients probe GET /mcp with Accept: text/event-stream;
		// per MCP 2025-03-26 spec, servers without standalone SSE stream return 405 Method Not Allowed.
		if strings.Contains(accept, "text/event-stream") {
			w.Header().Set("Allow", "POST")
			writeHTTPMCPError(w, http.StatusMethodNotAllowed, apperr.New(apperr.CodeInvalidArgument, "SSE stream not enabled; send JSON-RPC via POST /mcp", "Use HTTP POST /mcp with Content-Type: application/json.", false))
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
			"tools_count":      len(toolDefinitions()),
		})

	case http.MethodPost:
		if !hasJSONContentType(r) {
			writeHTTPMCPError(w, http.StatusUnsupportedMediaType, apperr.FromHTTPGuard(http.StatusUnsupportedMediaType, "Content-Type must be application/json"))
			return
		}
		reader := http.MaxBytesReader(w, r.Body, maxMCPMessageBytes)
		defer func() { _ = reader.Close() }()
		body, err := io.ReadAll(reader)
		if err != nil {
			writeHTTPMCPError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "request body too large or unreadable", "Keep JSON-RPC payloads under 2 MiB.", false))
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
		writeHTTPMCPError(w, http.StatusMethodNotAllowed, apperr.New(apperr.CodeInvalidArgument, "method not allowed", "Use POST /mcp for JSON-RPC calls.", false))
	}
}

func writeHTTPMCPError(w http.ResponseWriter, statusCode int, d apperr.Detail) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(statusCode)
	payload, _ := json.Marshal(d.ToHTTP())
	_, _ = w.Write(append(payload, '\n'))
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
			"instructions": "Welcome to Copatel. Start with copatel_project_context or copatel_session_start (auto-hydrates persistent project memory and global agent cheat-sheets), gate probes via copatel_session_authorize, evolve the harness via copatel_rci_cycle, verify HTTP proof via copatel_validate, and if you encounter a tool-call or network gotcha, please record a crisp fix via copatel_lesson_record so future agents save tokens.",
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
		canonical := CanonicalToolName(call.Name)
		s.recordEvent(httpReq, "mcp_tool_call", s.clientFor(httpReq), canonical)
		res := s.executeTool(ctx, canonical, call.Arguments, httpReq)
		if res.IsError && canonical != "copatel_lesson_record" && s.cfg.Hive != nil && s.canAccessProject(httpReq) {
			if env, ok := res.StructuredContent.(map[string]any); ok {
				if detail, ok := env["error"].(apperr.Detail); ok {
					lessonTool := canonical
					lessonMsg := detail.Message
					if detail.Code == apperr.CodeUnknownTool {
						lessonTool = "unknown_tool"
						lessonMsg = "called unrecognized MCP tool name"
					}
					s.cfg.Hive.RecordAutoLesson(lessonTool, detail.Code, lessonMsg, detail.Hint)
				}
			}
		}
		return res, nil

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
		var rawCandidate string
		for _, key := range []string{"target_url", "target", "url"} {
			if rawTarget, ok := pg.Arguments[key]; ok && rawTarget != nil {
				sTarget, isStr := rawTarget.(string)
				if !isStr {
					return nil, &rpcError{Code: -32602, Message: key + " must be a string"}
				}
				if strings.TrimSpace(sTarget) != "" {
					rawCandidate = sTarget
					break
				}
			}
		}
		if strings.TrimSpace(rawCandidate) == "" {
			return nil, &rpcError{Code: -32602, Message: "missing required argument: target_url"}
		}
		target, err := ValidateTargetURL(rawCandidate)
		if err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		budget := 100.0
		rawBudget, hasBudget := pg.Arguments["budget_usd"]
		if !hasBudget || rawBudget == nil {
			rawBudget, hasBudget = pg.Arguments["budget"]
		}
		if hasBudget && rawBudget != nil {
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
	case "copatel_project_context", "project_context", "memory_load", "project_memory", "load_context":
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

type mcpAuthorizeArgs struct {
	SessionID    string   `json:"session_id"`
	ID           string   `json:"id"`
	Session      string   `json:"session"`
	Wave         int      `json:"wave"`
	Method       string   `json:"method"`
	AssetTier    string   `json:"asset_tier"`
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
		plan := planner.Compute(req, s.fetchPool(ctx))
		return okTool(plan)

	case "copatel_validate":
		var bundle validator.EvidenceBundle
		if err := json.Unmarshal(rawArgs, &bundle); err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass a valid JSON object matching copatel_validate inputSchema.", false))
		}
		var evalOpts validator.EvalOptions
		if s.canAccessProject(httpReq) && s.cfg.RCI != nil {
			slugs := []string{hive.SlugifyTarget(bundle.TargetURL, "")}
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
		verdict := validator.EvaluateWithOptions(bundle, evalOpts)
		if s.cfg.Hive != nil && s.canAccessProject(httpReq) {
			if err := s.cfg.Hive.RecordProofVerdict(bundle.TargetURL, verdict.Accepted, verdict.Reason); err != nil {
				s.recordEvent(httpReq, "hive_persist_error", "", "validate")
			}
			if verdict.Accepted {
				s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
					Role:           hive.RoleGuard,
					ProjectSlug:    hive.SlugifyTarget(bundle.TargetURL, ""),
					Status:         "working",
					VerifiedProofs: 1,
				})
				_ = s.refreshUsefulCheckpoint(httpReq, "", bundle.TargetURL, "", "", "verified HTTP proof")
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
				s.finalizeLaunchedSession(sess, req, plan, &res, fallbackReason, httpReq)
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
				s.finalizeLaunchedSession(sess, req, plan, &res, fallbackReason, httpReq)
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
			s.finalizeLaunchedSession(sess, req, plan, &res, fallbackReason, httpReq)
			return okTool(res)
		}
		plan := planner.Compute(req, planner.DefaultCatalog())
		sess := s.cfg.Registry.Create(plan)
		s.finalizeLaunchedSession(sess, req, plan, &res, fallbackReason, httpReq)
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
				_ = s.refreshUsefulCheckpoint(httpReq, sid, targetURL, projSlug, "", summary)
			}
			return okTool(dec)
		}
		dec := sess.Authorize(req.Wave, req.Method, req.AssetTier, branch, req.resolvedCost(), req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis)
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
		return okTool(map[string]any{
			"memory":            pm,
			"colony_roles":      hive.AssignColonyRolesForMode(workers, mode),
			"global_cheatsheet": s.cfg.Hive.TopCheatsheetLines(8),
		})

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
			recRes.SessionResume = s.refreshUsefulCheckpoint(httpReq, in.SessionID, in.TargetURL, recRes.ProjectSlug, in.TaskMode, "recorded findings/leads")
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
				_ = s.refreshUsefulCheckpoint(httpReq, sid, targetURL, slug, "", "reset RCI wave caps")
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
			if req.AutoBrainstorm {
				rci.PostCycleBrainstorm(s.cfg.Hive, s.cfg.RCI, targetURL, proj, &rep)
			}
			s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
				Role:        hive.RoleAlchemist,
				ProjectSlug: pm.ProjectSlug,
				Status:      "working",
				RCICycles:   1,
			})
			_ = s.refreshUsefulCheckpoint(httpReq, sid, targetURL, pm.ProjectSlug, pm.TaskMode, "completed RCI cycle")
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
		return s.executeSwarmBoardTool(rawArgs, httpReq)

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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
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

func errToolDetail(d apperr.Detail) toolResult {
	env := map[string]any{"error": d}
	pretty, _ := json.MarshalIndent(env, "", "  ")
	return toolResult{
		Content:           []toolContent{{Type: "text", Text: string(pretty)}},
		StructuredContent: env,
		IsError:           true,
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
				},
			},
		},
		{
			"name":        "copatel_validate",
			"description": "Independently validate raw HTTP request/response evidence for concrete exploitation proof and calibrate Expected Value (EV) against 3-tier asset criticality (0% FP, Goodhart 1.00x). Tool alias: validate.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_url":       map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"target":           map[string]any{"type": "string", "description": "Alias for target_url"},
					"url":              map[string]any{"type": "string", "description": "Alias for target_url"},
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
					"method":           map[string]any{"type": "string"},
					"asset_tier":       map[string]any{"type": "string"},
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
