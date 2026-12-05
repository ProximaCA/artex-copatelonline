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

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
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
	MeshClient   *mesh.Client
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
func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal serialization error"}}`)
	}
	return b
}
