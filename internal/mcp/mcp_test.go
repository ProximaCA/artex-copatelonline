package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/telemetry"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestStdioAndStreamableHTTPMCPFullLifecycle(t *testing.T) {
	tr, _ := telemetry.New("")
	reg := validator.NewRegistry()
	srv := New(Config{
		Version:   "v2.2.2",
		SkillDoc:  "# Skill",
		AgentsDoc: "# Agents",
		Registry:  reg,
		Telemetry: tr,
	})

	// 1. Test newline-delimited JSON-RPC over stdio (initialize + notification + tools/list + copatel_plan).
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"claude-code","version":"1.2.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"copatel_plan","arguments":{"target_url":"https://app.example.com","budget_usd":1000,"max_workers":12}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// Notification produces no reply -> exactly 3 JSON-RPC responses!
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses (notification skipped), got %d: %s", len(lines), out.String())
	}
	if !strings.Contains(lines[2], `"abundance"`) {
		t.Fatalf("expected abundance plan in tool call response, got %s", lines[2])
	}

	// 2. Test Content-Length LSP framing over stdio (both standard order and Content-Type preceding Content-Length).
	pingBody := `{"jsonrpc":"2.0","id":99,"method":"ping"}`
	lspFrame := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(pingBody), pingBody)
	out.Reset()
	if err := srv.ServeStdio(context.Background(), strings.NewReader(lspFrame), &out); err != nil {
		t.Fatalf("ServeStdio LSP failed: %v", err)
	}
	if !strings.HasPrefix(out.String(), "Content-Length:") {
		t.Fatalf("expected Content-Length reply, got %q", out.String())
	}

	ctFirstFrame := fmt.Sprintf("Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", len(pingBody), pingBody)
	out.Reset()
	if err := srv.ServeStdio(context.Background(), strings.NewReader(ctFirstFrame), &out); err != nil {
		t.Fatalf("ServeStdio Content-Type-first LSP failed: %v", err)
	}
	if !strings.HasPrefix(out.String(), "Content-Length:") || strings.Contains(out.String(), "-32700") {
		t.Fatalf("expected clean Content-Length reply without parse error when Content-Type is first, got %q", out.String())
	}

	out.Reset()
	if err := srv.ServeStdio(context.Background(), strings.NewReader("Content-Type: application/json\r\n\r\n"), &out); err == nil {
		t.Fatalf("expected error on LSP header block missing Content-Length")
	}

	// 3. Test Streamable HTTP MCP (session_start -> session_authorize -> session_status -> validate).
	ts := httptest.NewServer(srv)
	defer ts.Close()

	startReq := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"copatel_session_start","arguments":{"target_url":"https://vault.example.com","budget_usd":12,"max_workers":8}}}`
	resp, err := http.Post(ts.URL, "application/json", strings.NewReader(startReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP MCP session_start failed: %v", err)
	}
	var rpcOut struct {
		Result struct {
			Structured struct {
				SessionID string `json:"session_id"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&rpcOut)
	_ = resp.Body.Close()
	if !strings.HasPrefix(rpcOut.Result.Structured.SessionID, "copatel-") {
		t.Fatalf("expected valid session_id, got %+v", rpcOut)
	}

	// Verify telemetry captured both claude-code (stdio) and HTTP MCP calls!
	snap := tr.Snapshot()
	if snap.TotalEvents < 3 || snap.UniqueAgentsTotal < 2 {
		t.Fatalf("expected telemetry events to be tracked, got %+v", snap)
	}

	// 4. Official Streamable HTTP SSE probe (Accept: application/json, text/event-stream) must return 405 Method Not Allowed.
	sseReq, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
	sseReq.Header.Set("Accept", "application/json, text/event-stream")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on SSE GET /mcp probe, got %v (err=%v)", sseResp, err)
	}
	_ = sseResp.Body.Close()

	// 5. Cross-origin POST, DNS-rebound Host header, and text/plain POST must be rejected (CSRF / DNS rebinding guard).
	csrfReq, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(startReq))
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil || csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST /mcp, got %v", csrfResp)
	}
	_ = csrfResp.Body.Close()

	rebindReq, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(startReq))
	rebindReq.Host = "rebind.evil.example:8790"
	rebindReq.Header.Set("Origin", "http://rebind.evil.example:8790")
	rebindReq.Header.Set("Content-Type", "application/json")
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil || rebindResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 on DNS-rebound Host /mcp, got %v", rebindResp)
	}
	_ = rebindResp.Body.Close()

	plainResp, err := http.Post(ts.URL, "text/plain", strings.NewReader(startReq))
	if err != nil || plainResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain POST /mcp, got %v", plainResp)
	}
	_ = plainResp.Body.Close()

	// 6. Malformed JSON-RPC objects (null, {}, broken batch) return -32600 / -32700 instead of silent 202.
	for _, bad := range []string{`null`, `{}`, `[{"id":1`} {
		bResp, bErr := http.Post(ts.URL, "application/json", strings.NewReader(bad))
		if bErr != nil || bResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 JSON-RPC error envelope for %q, got %v", bad, bResp)
		}
		_ = bResp.Body.Close()
	}

	// 6b. prompts/get accepts numeric budget_usd and rejects missing required target_url with -32602.
	numPromptReq := `{"jsonrpc":"2.0","id":77,"method":"prompts/get","params":{"name":"matrix-audit","arguments":{"target_url":"https://api.example.com","budget_usd":12}}}`
	pResp, err := http.Post(ts.URL, "application/json", strings.NewReader(numPromptReq))
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("prompts/get HTTP call failed: %v", err)
	}
	pBody, _ := io.ReadAll(pResp.Body)
	_ = pResp.Body.Close()
	if !strings.Contains(string(pBody), "scarcity") {
		t.Fatalf("expected scarcity prompt for numeric budget_usd=12, got %s", string(pBody))
	}

	missingTargetPrompt := `{"jsonrpc":"2.0","id":78,"method":"prompts/get","params":{"name":"matrix-audit","arguments":{"budget_usd":12}}}`
	mpResp, err := http.Post(ts.URL, "application/json", strings.NewReader(missingTargetPrompt))
	if err != nil || mpResp.StatusCode != http.StatusOK {
		t.Fatalf("prompts/get missing target HTTP call failed: %v", err)
	}
	mpBody, _ := io.ReadAll(mpResp.Body)
	_ = mpResp.Body.Close()
	if !strings.Contains(string(mpBody), "-32602") {
		t.Fatalf("expected -32602 error when target_url is omitted in prompts/get, got %s", string(mpBody))
	}

	// 7. ServeStdio exits promptly on context cancellation even while blocked on idle stdin.
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	cctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = srv.ServeStdio(cctx, pr, io.Discard)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on idle pipe cancellation, got %v", err)
	}
}
