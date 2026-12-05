package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/cli/proxy"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/hive/lessons"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestWireProxyEndToEndValidateAndHeaderHygiene(t *testing.T) {
	var upstreamSawCopatelHeader atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if strings.Contains(strings.ToLower(k), "copatel") || strings.EqualFold(k, "x-wire-capture-id") {
				upstreamSawCopatelHeader.Store(true)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/invoices/1002" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"invoice_id":1002,"tenant":"globex-b","owner_email":"cfo@globex-b.example","iban":"DE89370400440532013000","total_usd":48900}`))
			return
		}
		if r.URL.Path == "/api/v1/invoices/1001" && r.Header.Get("Authorization") == "Bearer tenant-a-token" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"invoice_id":1001,"tenant":"acme-a","owner_email":"billing@acme-a.example","total_usd":120}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"authentication required"}`))
	}))
	defer upstream.Close()

	p, err := proxy.New(proxy.Config{
		ListenAddr:    "127.0.0.1:0",
		AdminToken:    "wire-tok-test",
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	addr, err := p.Start()
	if err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer func() { _ = p.Close() }()

	proxyURL := "http://" + addr
	pParsed, _ := url.Parse(proxyURL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pParsed)}}

	reqBase, _ := http.NewRequest(http.MethodGet, upstream.URL+"/api/v1/invoices/1001", nil)
	reqBase.Header.Set("X-Copatel-Test-Leak", "must-strip")
	respBase, err := client.Do(reqBase)
	if err != nil {
		t.Fatalf("GET baseline: %v", err)
	}
	_, _ = io.ReadAll(respBase.Body)
	_ = respBase.Body.Close()
	baseCapID := respBase.Header.Get("X-Wire-Capture-ID")
	if !strings.HasPrefix(baseCapID, "cap-") {
		t.Fatalf("expected X-Wire-Capture-ID header, got %q", baseCapID)
	}

	reqExp, _ := http.NewRequest(http.MethodGet, upstream.URL+"/api/v1/invoices/1002", nil)
	reqExp.Header.Set("Authorization", "Bearer tenant-a-token")
	respExp, err := client.Do(reqExp)
	if err != nil {
		t.Fatalf("GET exploit: %v", err)
	}
	_, _ = io.ReadAll(respExp.Body)
	_ = respExp.Body.Close()
	expCapID := respExp.Header.Get("X-Wire-Capture-ID")
	if !strings.HasPrefix(expCapID, "cap-") || expCapID == baseCapID {
		t.Fatalf("expected distinct exploit capture id, got %q", expCapID)
	}
	if upstreamSawCopatelHeader.Load() {
		t.Fatalf("upstream received internal X-Copatel-* or X-Wire-Capture-ID header")
	}

	hv, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	srv := New(Config{Hive: hv, Registry: validator.NewRegistry()})

	// 1. Validate via MCP using capture_id + baseline_capture_id -> seals wire-attested receipt!
	args, _ := json.Marshal(map[string]any{
		"project_slug":        "wire-e2e",
		"layer":               "L2_BACKEND",
		"method":              "M2_CONFIG_ENUM",
		"capture_id":          expCapID,
		"baseline_capture_id": baseCapID,
		"proxy_url":           proxyURL,
		"proxy_token":         "wire-tok-test",
	})
	res := srv.executeTool(context.Background(), "copatel_validate", args, nil)
	if res.IsError {
		t.Fatalf("copatel_validate with wire capture failed: %+v", res)
	}
	var verdict validator.Verdict
	rawV, _ := json.Marshal(res.StructuredContent)
	_ = json.Unmarshal(rawV, &verdict)
	if !verdict.Accepted || verdict.Receipt == nil || verdict.Receipt.WireWitness == nil {
		t.Fatalf("expected accepted verdict with WireWitness, got %+v", verdict)
	}
	if verdict.Receipt.WireWitness.CaptureSource != proof.CaptureSourceProxyWire || verdict.Receipt.WireWitness.CaptureID != expCapID {
		t.Fatalf("unexpected wire witness: %+v", verdict.Receipt.WireWitness)
	}
	if verdict.Receipt.WireWitness.BaselineCaptureID != baseCapID {
		t.Fatalf("expected baseline capture id %q, got %+v", baseCapID, verdict.Receipt.WireWitness)
	}

	// 1b. Same-status 200 vs 200 cross-tenant BOLA via capture_id + baseline_capture_id + baseline.principal_id.
	reqOwn, _ := http.NewRequest(http.MethodGet, upstream.URL+"/api/v1/invoices/1001", nil)
	reqOwn.Header.Set("Authorization", "Bearer tenant-a-token")
	respOwn, err := client.Do(reqOwn)
	if err != nil {
		t.Fatalf("GET own invoice: %v", err)
	}
	_, _ = io.ReadAll(respOwn.Body)
	_ = respOwn.Body.Close()
	ownCapID := respOwn.Header.Get("X-Wire-Capture-ID")

	bolaArgs, _ := json.Marshal(map[string]any{
		"project_slug":        "wire-e2e",
		"layer":               "L2_BACKEND",
		"method":              "M2_CONFIG_ENUM",
		"capture_id":          expCapID,
		"baseline_capture_id": ownCapID,
		"baseline":            map[string]any{"principal_id": "acme-a"},
		"proxy_url":           proxyURL,
		"proxy_token":         "wire-tok-test",
	})
	bolaRes := srv.executeTool(context.Background(), "copatel_validate", bolaArgs, nil)
	if bolaRes.IsError {
		t.Fatalf("copatel_validate 200-vs-200 BOLA failed: %+v", bolaRes)
	}
	var bolaVerdict validator.Verdict
	rawBV, _ := json.Marshal(bolaRes.StructuredContent)
	_ = json.Unmarshal(rawBV, &bolaVerdict)
	if !bolaVerdict.Accepted || bolaVerdict.Receipt == nil || bolaVerdict.Receipt.WireWitness == nil {
		t.Fatalf("expected 200-vs-200 BOLA accepted with WireWitness, got %+v", bolaVerdict)
	}

	// Verify offline proof bundle with --require-wire-attested AND white-label report hygiene.
	vault, err := hv.OpenProofVault("wire-e2e")
	if err != nil {
		t.Fatalf("OpenProofVault: %v", err)
	}
	bundle, err := vault.ExportBundle(true)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	rep := proof.VerifyBundleWithOptions(bundle, proof.VerifyOptions{RequireWireAttested: true})
	if !rep.Verified || rep.WireAttestedCount != 2 {
		t.Fatalf("VerifyBundleWithOptions(RequireWireAttested): rep=%+v", rep)
	}
	sarifRaw, err := proof.ExportSARIF(bundle)
	if err != nil {
		t.Fatalf("ExportSARIF: %v", err)
	}
	sarifLower := strings.ToLower(string(sarifRaw))
	for _, forbidden := range []string{"proximaca", "copatel"} {
		if strings.Contains(sarifLower, forbidden) {
			t.Fatalf("SARIF export leaked branding token %q: %s", forbidden, string(sarifRaw))
		}
	}

	// 2. SSRF defense: non-loopback proxy_url MUST be rejected.
	badArgs, _ := json.Marshal(map[string]any{
		"capture_id":  expCapID,
		"proxy_url":   "http://169.254.169.254:80",
		"proxy_token": "wire-tok-test",
	})
	if badRes := srv.executeTool(context.Background(), "copatel_validate", badArgs, nil); !badRes.IsError {
		t.Fatalf("expected non-loopback proxy_url to be rejected")
	}

	// 3. Attestation integrity: inline forged baseline MUST be rejected when capture_id has no baseline_capture_id.
	forgedArgs, _ := json.Marshal(map[string]any{
		"capture_id":  expCapID,
		"proxy_url":   proxyURL,
		"proxy_token": "wire-tok-test",
		"baseline":    map[string]any{"status_code": 403, "response_body": `{"error":"forged"}`},
	})
	if forgedRes := srv.executeTool(context.Background(), "copatel_validate", forgedArgs, nil); !forgedRes.IsError {
		t.Fatalf("expected inline forged baseline without baseline_capture_id to be rejected")
	}

	// 4. Token pinning: when COPATEL_PROXY_URL is pinned, caller proxy_url override MUST be rejected.
	t.Setenv("COPATEL_PROXY_URL", proxyURL)
	t.Setenv("COPATEL_PROXY_TOKEN", "wire-tok-test")
	overrideArgs, _ := json.Marshal(map[string]any{
		"capture_id": expCapID,
		"proxy_url":  "http://127.0.0.1:1",
	})
	if ovRes := srv.executeTool(context.Background(), "copatel_validate", overrideArgs, nil); !ovRes.IsError {
		t.Fatalf("expected caller proxy_url override to be rejected when COPATEL_PROXY_URL is pinned")
	}
}

func TestLiveGeminiFrictionRegressions(t *testing.T) {
	hv, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	srv := New(Config{Hive: hv, Registry: validator.NewRegistry()})

	// 1. tools/list stays <= 15,500 B and strictly 16 tools.
	defs := toolDefinitions()
	if len(defs) != 16 {
		t.Fatalf("expected strictly 16 MCP tools, got %d", len(defs))
	}
	rawDefs, _ := json.Marshal(defs)
	if len(rawDefs) > 15500 {
		t.Fatalf("tools/list schema size %d exceeds 15500 B cap", len(rawDefs))
	}

	// 2. Start session -> record info note (must NOT increment low_count) + resolve_id with summary (must NOT spawn dummy findings/chains).
	startRes := srv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{"target_url":"http://127.0.0.1:18990","project":"reg-live"}`), nil)
	if startRes.IsError {
		t.Fatalf("session_start failed: %+v", startRes)
	}
	var launch bridge.LaunchResult
	bStart, _ := json.Marshal(startRes.StructuredContent)
	_ = json.Unmarshal(bStart, &launch)

	// session_status compact by default (< 4 KB instead of 30 KB!).
	stRes := srv.executeTool(context.Background(), "copatel_session_status", json.RawMessage(`{"session_id":"`+launch.SessionID+`"}`), nil)
	if stRes.IsError || len(stRes.Content[0].Text) > 4096 {
		t.Fatalf("expected compact session_status <= 4096 B, got err=%v len=%d", stRes.IsError, len(stRes.Content[0].Text))
	}

	infoRes := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{"project":"reg-live","endpoint":"/api/v1/docs","severity":"info","summary":"API index page"}`), nil)
	if infoRes.IsError {
		t.Fatalf("memory_record info failed: %+v", infoRes)
	}
	var infoOut hive.RecordResult
	bInfo, _ := json.Marshal(infoRes.StructuredContent)
	_ = json.Unmarshal(bInfo, &infoOut)
	if infoOut.Stats.LowCount != 0 || len(infoOut.NewLeads) != 0 {
		t.Fatalf("info route should not increment low_count or spawn leads, got stats=%+v leads=%+v", infoOut.Stats, infoOut.NewLeads)
	}

	clueRes := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{"project":"reg-live","endpoint":"/api/v1/export/audit","severity":"low","summary":"returns 403 admin only"}`), nil)
	var clueOut hive.RecordResult
	bClue, _ := json.Marshal(clueRes.StructuredContent)
	_ = json.Unmarshal(bClue, &clueOut)
	if len(clueOut.NewLeads) == 0 {
		t.Fatalf("expected version_sibling lead for /api/v1/export/audit")
	}
	leadID := clueOut.NewLeads[0].ID

	// Resolving a lead WITH summary must NOT create a new finding!
	resLead := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{"project":"reg-live","resolve_id":"`+leadID+`","resolution":"ruled_out","summary":"GET /api/v2/export/audit returned 404"}`), nil)
	var resLeadOut hive.RecordResult
	bResLead, _ := json.Marshal(resLead.StructuredContent)
	_ = json.Unmarshal(bResLead, &resLeadOut)
	if resLeadOut.RecordedFinding != nil || resLeadOut.FindingCreated {
		t.Fatalf("resolve_id with summary must not create a spurious finding, got %+v", resLeadOut)
	}

	// 3. Redactor must NOT corrupt plain English "basic health" / "basic counters", while STILL redacting real Basic/Bearer creds (including short mixed-case Base64 like dXNlcjpw / YTpiYw).
	if got := lessons.RedactSensitiveText("Returns basic health and basic counters only", 240); strings.Contains(got, "[redacted-secret]") {
		t.Fatalf("false-positive secret redaction on plain English: %q", got)
	}
	if got := lessons.RedactSensitiveText("Basic dXNlcjpw Basic YTpiYw Basic dXNlcjpwYXNzMTIz and Bearer secret-tok-99", 240); strings.Contains(got, "dXNlcjpw") || strings.Contains(got, "YTpiYw") || strings.Contains(got, "secret-tok-99") {
		t.Fatalf("failed to redact real Basic/Bearer credentials: %q", got)
	}
	if strings.Contains(stRes.Content[0].Text, `"arms":null`) {
		t.Fatalf("expected compact session_status arms to serialize as [], not null: %s", stRes.Content[0].Text)
	}

	// 4. Crash-recovery takeover: worker-1 holds unexpired lease -> worker-2 restores with valid restore_token + agent_id and immediately takes over with bumped fence_epoch!
	addRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"project":"reg-live","action":"add","title":"Finish settlement chain","role":"alchemist"}`), nil)
	var addOut hive.BoardResult
	bAdd, _ := json.Marshal(addRes.StructuredContent)
	_ = json.Unmarshal(bAdd, &addOut)

	claimRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"project":"reg-live","action":"claim","task_id":"`+addOut.Task.ID+`","agent_id":"worker-1","role":"alchemist"}`), nil)
	var claimOut hive.BoardResult
	bClaim, _ := json.Marshal(claimRes.StructuredContent)
	_ = json.Unmarshal(bClaim, &claimOut)

	cpRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"project":"reg-live","action":"checkpoint","task_id":"`+addOut.Task.ID+`","agent_id":"worker-1","fence_epoch":1,"resume_body":{"facts":["basic health ok"],"leads":["POST /api/v2/tokens/issue"],"dead_ends":[{"endpoint":"/api/v1/metrics","method":"GET","reason":"basic counters only","status_code":200}],"last_step":"mapped build"}}`), nil)
	var cpOut hive.BoardResult
	bCP, _ := json.Marshal(cpRes.StructuredContent)
	_ = json.Unmarshal(bCP, &cpOut)

	restRes := srv.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"exploration_id":"`+launch.ExplorationID+`",
		"restore_token":"`+cpOut.SessionResume.RestoreToken+`",
		"task_id":"`+addOut.Task.ID+`",
		"agent_id":"worker-2",
		"role":"alchemist"
	}`), nil)
	if restRes.IsError {
		t.Fatalf("session_restore crash takeover failed: %+v", restRes)
	}
	var restOut mcpRestoreResponse
	bRest, _ := json.Marshal(restRes.StructuredContent)
	_ = json.Unmarshal(bRest, &restOut)
	if restOut.TaskResume == nil || restOut.TaskResume.Task.OwnerAgentID != "worker-2" || restOut.TaskResume.Task.FenceEpoch <= claimOut.Task.FenceEpoch {
		t.Fatalf("expected atomic lease takeover by worker-2 with bumped fence_epoch, got %+v", restOut.TaskResume)
	}
	if restOut.WarmContext == nil || len(restOut.WarmContext.KanbanTasks) == 0 || restOut.WarmContext.KanbanTasks[0].OwnerAgentID != "worker-2" || restOut.WarmContext.KanbanTasks[0].FenceEpoch != restOut.TaskResume.Task.FenceEpoch {
		t.Fatalf("expected warm_context.kanban_tasks refreshed with worker-2 and bumped fence_epoch, got %+v", restOut.WarmContext)
	}
	// Compound endpoint with spaces/arrows must not spawn mangled sibling leads.
	compRes := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{"project":"reg-live","endpoint":"/api/v2/tokens/issue -> /api/v2/admin/settlements","severity":"high","summary":"chain"}`), nil)
	var compOut hive.RecordResult
	bComp, _ := json.Marshal(compRes.StructuredContent)
	_ = json.Unmarshal(bComp, &compOut)
	if len(compOut.NewLeads) != 0 {
		t.Fatalf("compound arrow endpoint should not emit mangled sibling leads, got %+v", compOut.NewLeads)
	}
	if restOut.ResumeBody == nil || len(restOut.ResumeBody.DeadEnds) != 1 || restOut.ResumeBody.DeadEnds[0].Reason != "basic counters only" {
		t.Fatalf("expected clean uncorrupted resume_body dead_ends, got %+v", restOut.ResumeBody)
	}
	// Verify worker-2 can immediately complete the task using its new fence_epoch without TASK_ALREADY_CLAIMED!
	doneArgs, _ := json.Marshal(map[string]any{
		"project":     "reg-live",
		"action":      "complete",
		"task_id":     addOut.Task.ID,
		"agent_id":    "worker-2",
		"fence_epoch": restOut.TaskResume.Task.FenceEpoch,
		"resolution":  "verified",
	})
	if doneRes := srv.executeTool(context.Background(), "copatel_swarm_board", doneArgs, nil); doneRes.IsError {
		t.Fatalf("worker-2 complete after takeover failed: %+v", doneRes)
	}
}
