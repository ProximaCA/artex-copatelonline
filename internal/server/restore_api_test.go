package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestHTTPSessionRestoreAndLaunchExtensionPoint(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "top-secret-token",
		Hive:       store,
	})
	h := eng.Handler()

	postJSON := func(path, body string, authed bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		if authed {
			req.Header.Set("Authorization", "Bearer top-secret-token")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Fail-closed auth on POST /api/v1/sessions/restore.
	recNoAuth := postJSON("/api/v1/sessions/restore", `{"exploration_id":"exp-1","restore_token":"crt1.1.00000000000000000000000000000000"}`, false)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /api/v1/sessions/restore = %d, want 401", recNoAuth.Code)
	}

	// 2. Authorized /api/v1/launch creates exploration checkpoint & issues restore_token.
	recLaunch := postJSON("/api/v1/launch", `{"target_url":"https://http-restore.example","exploration_id":"exp-http-26","budget_usd":50}`, true)
	if recLaunch.Code != http.StatusCreated {
		t.Fatalf("launch = %d: %s", recLaunch.Code, recLaunch.Body.String())
	}
	var l1 bridge.LaunchResult
	_ = json.Unmarshal(recLaunch.Body.Bytes(), &l1)
	if l1.ExplorationID != "exp-http-26" || l1.RestoreToken == "" {
		t.Fatalf("expected restore_token on authorized launch, got %+v", l1)
	}

	// Record a finding over REST -> receives deterministic session_resume.
	recFind := postJSON("/api/v1/projects/record", `{"session_id":"`+l1.SessionID+`","target_url":"https://http-restore.example","endpoint":"/api/v1/orders/42","severity":"medium","category":"idor_read","summary":"IDOR order leak"}`, true)
	if recFind.Code != http.StatusOK {
		t.Fatalf("record = %d: %s", recFind.Code, recFind.Body.String())
	}
	var findOut hive.RecordResult
	_ = json.Unmarshal(recFind.Body.Bytes(), &findOut)
	if findOut.SessionResume == nil || findOut.SessionResume.RestoreToken != l1.RestoreToken {
		t.Fatalf("expected deterministic session_resume on /api/v1/projects/record, got %+v", findOut.SessionResume)
	}

	// 3. Cold-restart a brand-new Engine on the same projects directory and restore via POST /api/v1/sessions/restore!
	store2, _ := hive.NewStore(dir)
	eng2 := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "top-secret-token",
		Hive:       store2,
	})
	h2 := eng2.Handler()
	reqRestore := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/sessions/restore", bytes.NewBufferString(`{"exploration_id":"exp-http-26","restore_token":"`+l1.RestoreToken+`"}`))
	reqRestore.Header.Set("Content-Type", "application/json")
	reqRestore.Header.Set("Authorization", "Bearer top-secret-token")
	recRestore := httptest.NewRecorder()
	h2.ServeHTTP(recRestore, reqRestore)
	if recRestore.Code != http.StatusOK {
		t.Fatalf("restore = %d: %s", recRestore.Code, recRestore.Body.String())
	}
	var l2 bridge.LaunchResult
	_ = json.Unmarshal(recRestore.Body.Bytes(), &l2)
	if !l2.Restored || l2.Iteration != 2 || l2.WarmContext == nil || len(l2.WarmContext.Findings) != 1 {
		t.Fatalf("unexpected HTTP restore payload: %+v", l2)
	}

	// 4. Launch extension-point fallback on invalid token with target_url -> succeeds with RestoreFallbackReason.
	reqFB := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/launch", bytes.NewBufferString(`{"target_url":"https://http-restore.example","exploration_id":"exp-http-26","restore_token":"crt1.1700000000.00112233445566778899aabbccddeeff","budget_usd":40}`))
	reqFB.Header.Set("Content-Type", "application/json")
	reqFB.Header.Set("Authorization", "Bearer top-secret-token")
	recFB := httptest.NewRecorder()
	h2.ServeHTTP(recFB, reqFB)
	if recFB.Code != http.StatusCreated {
		t.Fatalf("launch fallback = %d: %s", recFB.Code, recFB.Body.String())
	}
	var lFB bridge.LaunchResult
	_ = json.Unmarshal(recFB.Body.Bytes(), &lFB)
	if lFB.Restored || lFB.RestoreFallbackReason != "invalid_restore_token" {
		t.Fatalf("unexpected HTTP launch fallback: %+v", lFB)
	}

	// 5. Launch extension-point without target_url and invalid token -> 401 INVALID_RESTORE_TOKEN.
	reqBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/launch", bytes.NewBufferString(`{"exploration_id":"exp-http-26","restore_token":"crt1.1700000000.00112233445566778899aabbccddeeff"}`))
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set("Authorization", "Bearer top-secret-token")
	recBad := httptest.NewRecorder()
	h2.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("bad restore launch = %d, want 401", recBad.Code)
	}
	var errEnv apperr.HTTPEnvelope
	_ = json.Unmarshal(recBad.Body.Bytes(), &errEnv)
	if errEnv.Code != apperr.CodeInvalidRestoreToken {
		t.Fatalf("expected INVALID_RESTORE_TOKEN, got %+v", errEnv)
	}
}

func TestHTTPRestoreBridgedProfilesPersistedSpendRCIAndAuthOrdering(t *testing.T) {
	// Mock bridged ARTEX server supplying a custom flagship profile.
	artexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/llm/profiles" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"profiles":[
				{"id":"r1","name":"Fast Routine","model":"artex-fast-mini","price_input_per_m":0.10,"price_output_per_m":0.40},
				{"id":"f1","name":"Custom Pro","model":"artex-custom-pro","price_input_per_m":2.00,"price_output_per_m":8.00}
			]}`))
			return
		}
		if r.URL.Path == "/api/tasks" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"artex-task-1"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer artexSrv.Close()

	dir := t.TempDir()
	store1, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng1 := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "admin-secret",
		Hive:       store1,
	})
	h1 := eng1.Handler()

	postJSON := func(h http.Handler, path, body string, authed bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		if authed {
			req.Header.Set("Authorization", "Bearer admin-secret")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Launch session, perform REST authorize (W1 without made_progress + tripped M3), REST validate, and REST RCI cycle.
	recL1 := postJSON(h1, "/api/v1/launch", `{"target_url":"https://http-wr.example","exploration_id":"exp-http-wr","budget_usd":50}`, true)
	if recL1.Code != http.StatusCreated {
		t.Fatalf("launch = %d: %s", recL1.Code, recL1.Body.String())
	}
	var l1 bridge.LaunchResult
	_ = json.Unmarshal(recL1.Body.Bytes(), &l1)
	origWave1Cap := l1.Plan.Wave1CapUSD

	// WR-02: REST /authorize Wave-1 spend without made_progress.
	recAuthW1 := postJSON(h1, "/api/v1/sessions/"+l1.SessionID+"/authorize", `{"wave":1,"method":"M2_CONFIG_ENUM","cost_usd":2.00,"estimated_ev_usd":5000,"tokens":1500}`, true)
	if recAuthW1.Code != http.StatusOK {
		t.Fatalf("authorize W1 = %d: %s", recAuthW1.Code, recAuthW1.Body.String())
	}
	// WR-02 + WR-03: Trip M3 branch over REST.
	for range 3 {
		_ = postJSON(h1, "/api/v1/sessions/"+l1.SessionID+"/authorize", `{"wave":2,"method":"M3_LOGIC_CHAIN","branch_key":"CHAIN-HTTP","cost_usd":0.50,"estimated_ev_usd":8000,"tokens":1000,"made_progress":false}`, true)
	}
	// Record 2 medium findings and run REST RCI cycle (rebalances Wave-1 cap down and persists checkpoint).
	_ = postJSON(h1, "/api/v1/projects/record", `{"session_id":"`+l1.SessionID+`","target_url":"https://http-wr.example","endpoint":"/api/v1/webhooks","severity":"medium","category":"ssrf_primitive","summary":"SSRF"}`, true)
	_ = postJSON(h1, "/api/v1/projects/record", `{"session_id":"`+l1.SessionID+`","target_url":"https://http-wr.example","endpoint":"/api/v1/meta","severity":"medium","category":"config_leak","summary":"Meta"}`, true)
	recRCI := postJSON(h1, "/api/v1/projects/rci", `{"session_id":"`+l1.SessionID+`","target_url":"https://http-wr.example","action":"cycle"}`, true)
	if recRCI.Code != http.StatusOK {
		t.Fatalf("rci cycle = %d: %s", recRCI.Code, recRCI.Body.String())
	}
	// WR-02: REST /validate accepted proof refreshes checkpoint.
	recVal := postJSON(h1, "/api/v1/validate", `{
		"target_url":"https://http-wr.example/api/v1/secrets",
		"http_method":"GET",
		"status_code":200,
		"request_raw":"GET /api/v1/secrets HTTP/1.1\r\nHost: http-wr.example\r\n\r\n",
		"response_body":"{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"data\":{\"db_pass\":\"c2VjcmV0\"}}"
	}`, true)
	if recVal.Code != http.StatusOK {
		t.Fatalf("validate = %d: %s", recVal.Code, recVal.Body.String())
	}

	// 2. Cold-restart Engine WITH ARTEX bridge enabled!
	store2, _ := hive.NewStore(dir)
	eng2 := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "admin-secret",
		Hive:       store2,
		Bridge:     bridge.NewClient(artexSrv.URL, ""),
	})
	h2 := eng2.Handler()

	// 2a. Restore without override -> verify Wave-1 spend, tripped M3 escalation, and RCI reset cap recovery!
	recR2 := postJSON(h2, "/api/v1/sessions/restore", `{"exploration_id":"exp-http-wr","restore_token":"`+l1.RestoreToken+`"}`, true)
	if recR2.Code != http.StatusOK {
		t.Fatalf("restore = %d: %s", recR2.Code, recR2.Body.String())
	}
	var l2 bridge.LaunchResult
	_ = json.Unmarshal(recR2.Body.Bytes(), &l2)
	sess2, ok := eng2.registry.Get(l2.SessionID)
	if !ok {
		t.Fatalf("restored session missing from registry")
	}
	snap2 := sess2.Snapshot()
	if snap2.Wave1SpentUSD != 2.00 {
		t.Fatalf("WR-02: expected REST Wave1SpentUSD=2.00 across restart, got %v", snap2.Wave1SpentUSD)
	}
	if len(snap2.Escalations) != 1 || snap2.Escalations[0].BranchKey != "CHAIN-HTTP" {
		t.Fatalf("WR-03: expected tripped CHAIN-HTTP escalation restored, got %+v", snap2.Escalations)
	}
	// Reset RCI over REST -> recovers original Wave1CapUSD.
	recReset := postJSON(h2, "/api/v1/projects/rci", `{"session_id":"`+l2.SessionID+`","target_url":"https://http-wr.example","action":"reset"}`, true)
	if recReset.Code != http.StatusOK {
		t.Fatalf("rci reset = %d: %s", recReset.Code, recReset.Body.String())
	}
	if gotCap := sess2.Snapshot().Plan.Wave1CapUSD; gotCap != origWave1Cap {
		t.Fatalf("WR-03: expected REST RCI reset to restore initialWave1Cap=%v, got %v", origWave1Cap, gotCap)
	}

	// 2b. CR-02 + WR-05: Restore WITH budget_usd override over bridged HTTP Engine uses ARTEX profiles and keeps chains/EV enabled!
	recOver := postJSON(h2, "/api/v1/sessions/restore", `{"exploration_id":"exp-http-wr","restore_token":"`+l2.RestoreToken+`","budget_usd":80}`, true)
	if recOver.Code != http.StatusOK {
		t.Fatalf("override restore = %d: %s", recOver.Code, recOver.Body.String())
	}
	var lOver bridge.LaunchResult
	_ = json.Unmarshal(recOver.Body.Bytes(), &lOver)
	if !lOver.Plan.EnableChains || !lOver.Plan.EarlyStopEV {
		t.Fatalf("CR-02: HTTP override restore disabled chains/EV: %+v", lOver.Plan)
	}
	if lOver.Plan.FlagshipModel != "artex-custom-pro" {
		t.Fatalf("WR-05: expected bridged ARTEX flagship profile 'artex-custom-pro', got %q", lOver.Plan.FlagshipModel)
	}
	// Verify Wave-2 M3 probe is allowed on the overridden HTTP session.
	recW2 := postJSON(h2, "/api/v1/sessions/"+lOver.SessionID+"/authorize", `{"wave":2,"method":"M3_LOGIC_CHAIN","branch_key":"CHAIN-NEW","cost_usd":1.0,"estimated_ev_usd":9000,"tokens":1200,"made_progress":true}`, true)
	var decW2 validator.ProbeDecision
	_ = json.Unmarshal(recW2.Body.Bytes(), &decW2)
	if !decW2.Allowed {
		t.Fatalf("CR-02: expected Wave-2 M3 probe allowed on HTTP override-restored session, got %+v", decW2)
	}

	// 3. WR-06: Auth-before-validation & ValidateTargetURL ordering on /api/v1/launch (non-bridged Engine) & /api/v1/sessions/restore.
	recUnauthNeg := postJSON(h1, "/api/v1/launch", `{"exploration_id":"exp-http-wr","restore_token":"`+l1.RestoreToken+`","budget_usd":-5}`, false)
	if recUnauthNeg.Code != http.StatusUnauthorized {
		t.Fatalf("WR-06: unauthenticated /api/v1/launch restore with negative budget = %d, want 401", recUnauthNeg.Code)
	}
	recBadLaunchURL := postJSON(h1, "/api/v1/launch", `{"target_url":"ftp://bad.example","exploration_id":"exp-http-wr","restore_token":"`+l1.RestoreToken+`"}`, true)
	if recBadLaunchURL.Code != http.StatusBadRequest {
		t.Fatalf("WR-06: invalid target_url on /api/v1/launch restore = %d, want 400", recBadLaunchURL.Code)
	}
	recBadRestoreURL := postJSON(h1, "/api/v1/sessions/restore", `{"target_url":"javascript:alert(1)","exploration_id":"exp-http-wr","restore_token":"`+l1.RestoreToken+`"}`, true)
	if recBadRestoreURL.Code != http.StatusBadRequest {
		t.Fatalf("WR-06: invalid target_url on /api/v1/sessions/restore = %d, want 400", recBadRestoreURL.Code)
	}
}

func TestDeepReview09ServerSecurityFixes(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{Version: "4.0.0-test", AdminToken: "rev09-admin", Hive: store})
	defer eng.Close()
	coord := mesh.NewCoordinator(mesh.CoordinatorConfig{JoinSecret: "rev09-join", Broker: eng.Broker()})
	eng.AttachMeshCoordinator(coord)
	h := eng.Handler()

	// 1. WR-05: HTTP /api/v1/launch accepts repo:// in task_mode="improve"; task-only restore without project/target_url returns 400.
	reqImp := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/launch", strings.NewReader(`{"target_url":"repo://artex-copatelonline","task_mode":"improve","budget_usd":10}`))
	reqImp.Header.Set("Content-Type", "application/json")
	reqImp.Header.Set("Authorization", "Bearer rev09-admin")
	recImp := httptest.NewRecorder()
	h.ServeHTTP(recImp, reqImp)
	if recImp.Code != http.StatusCreated {
		t.Fatalf("WR-05: /api/v1/launch repo:// in improve mode expected 201, got %d: %s", recImp.Code, recImp.Body.String())
	}

	reqTaskOnly := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/sessions/restore", strings.NewReader(`{"task_id":"TSK-1"}`))
	reqTaskOnly.Header.Set("Content-Type", "application/json")
	reqTaskOnly.Header.Set("Authorization", "Bearer rev09-admin")
	recTaskOnly := httptest.NewRecorder()
	h.ServeHTTP(recTaskOnly, reqTaskOnly)
	if recTaskOnly.Code != http.StatusBadRequest || !strings.Contains(recTaskOnly.Body.String(), "project or target_url is required") {
		t.Fatalf("WR-05: task-only restore without project/target_url expected 400, got %d: %s", recTaskOnly.Code, recTaskOnly.Body.String())
	}

	// Join mesh worker for CR-06 & WR-08 tests.
	reqJoin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/join", strings.NewReader(`{"node_id":"worker-rev09"}`))
	reqJoin.Header.Set("Content-Type", "application/json")
	reqJoin.Header.Set("Authorization", "Bearer rev09-join")
	recJoin := httptest.NewRecorder()
	h.ServeHTTP(recJoin, reqJoin)
	var joinOut mesh.JoinResponse
	_ = json.Unmarshal(recJoin.Body.Bytes(), &joinOut)

	postWitness := func(body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/witness", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 2. CR-06: /api/v1/mesh/witness rejects forged/tampered receipts & bundles with 400 and signs valid bundles.
	if rec := postWitness([]byte(`{"receipt_hash":"deadbeef","chain_merkle_root":"cafebabe","seq":1}`)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "MESH_INVALID_WITNESS") {
		t.Fatalf("CR-06: forged witness receipt expected 400 MESH_INVALID_WITNESS, got %d: %s", rec.Code, rec.Body.String())
	}
	vault, err := store.OpenProofVault("wit-proj")
	if err != nil {
		t.Fatalf("OpenProofVault: %v", err)
	}
	goodHex := strings.Repeat("ab", 32)
	goodHex2 := strings.Repeat("cd", 32)
	rec1, err := vault.Append(proof.AppendInput{
		Evidence:    proof.EvidenceInput{TargetURL: "https://wit.example/api", Layer: "L2_BACKEND", Method: "M1_KNOWN_SIG", HTTPMethod: "GET", StatusCode: 200, RequestRaw: "GET /api HTTP/1.1\r\n", ResponseBody: `{"ok":true}`},
		Verdict:     proof.VerdictInput{Accepted: true, ResolvedAssetTier: "A2_MED", CalibratedLossUSD: 5000, ExpectedValueUSD: 5000, GoodhartRatio: 1.0},
		WireWitness: &proof.WireWitness{CaptureSource: proof.CaptureSourceProxyWire, CaptureID: "cap-ok", WireReqSHA256: goodHex, WireRespSHA256: goodHex2},
	})
	if err != nil {
		t.Fatalf("vault.Append #1: %v", err)
	}
	tampered := rec1
	tampered.Verdict.ExpectedValueUSD = 999999
	rawTampered, _ := json.Marshal(tampered)
	if rec := postWitness(rawTampered); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "MESH_INVALID_WITNESS") {
		t.Fatalf("CR-06: tampered receipt expected 400 MESH_INVALID_WITNESS, got %d: %s", rec.Code, rec.Body.String())
	}
	bundle, err := store.ExportProofBundle("wit-proj", false)
	if err != nil {
		t.Fatalf("ExportProofBundle: %v", err)
	}
	badBundle := bundle
	badBundle.ChainMerkleRoot = strings.Repeat("00", 32)
	rawBadBundle, _ := json.Marshal(map[string]any{"bundle": badBundle})
	if rec := postWitness(rawBadBundle); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "MESH_INVALID_WITNESS") {
		t.Fatalf("CR-06: tampered bundle expected 400 MESH_INVALID_WITNESS, got %d: %s", rec.Code, rec.Body.String())
	}
	rawGoodBundle, _ := json.Marshal(map[string]any{"bundle": bundle})
	recGoodBundle := postWitness(rawGoodBundle)
	if recGoodBundle.Code != http.StatusOK {
		t.Fatalf("CR-06: valid bundle witness expected 200, got %d: %s", recGoodBundle.Code, recGoodBundle.Body.String())
	}
	var witResp mesh.WitnessSignResponse
	_ = json.Unmarshal(recGoodBundle.Body.Bytes(), &witResp)
	var bAtt proof.WitnessAttestation
	if err := json.Unmarshal(witResp.Signature, &bAtt); err != nil || !proof.VerifyBundleWitness(bundle, bAtt) {
		t.Fatalf("CR-06: valid bundle witness failed offline verify: err=%v att=%+v", err, bAtt)
	}

	// 3. WR-09: /timeline reports WireAttested=true ONLY for valid proxy_wire receipts with 64-hex digests.
	if _, err := vault.Append(proof.AppendInput{
		Evidence:    proof.EvidenceInput{TargetURL: "https://wit.example/fake", Layer: "L2_BACKEND", Method: "M1_KNOWN_SIG", HTTPMethod: "GET", StatusCode: 200, RequestRaw: "GET /fake HTTP/1.1\r\n", ResponseBody: `{"ok":true}`},
		Verdict:     proof.VerdictInput{Accepted: true, ResolvedAssetTier: "A2_MED", CalibratedLossUSD: 2000, ExpectedValueUSD: 2000, GoodhartRatio: 1.0},
		WireWitness: &proof.WireWitness{CaptureSource: "self_reported", CaptureID: "cap-bogus"},
	}); err != nil {
		t.Fatalf("vault.Append #2: %v", err)
	}
	reqTL := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/wit-proj/timeline", nil)
	reqTL.Header.Set("Authorization", "Bearer rev09-admin")
	recTL := httptest.NewRecorder()
	h.ServeHTTP(recTL, reqTL)
	if recTL.Code != http.StatusOK {
		t.Fatalf("GET /timeline = %d: %s", recTL.Code, recTL.Body.String())
	}
	var tl ProjectTimeline
	_ = json.Unmarshal(recTL.Body.Bytes(), &tl)
	if tl.WireAttested != 1 {
		t.Fatalf("WR-09: expected wire_attested_count=1 (ignoring bogus self_reported witness), got %d", tl.WireAttested)
	}

	// 4. WR-08: Bounded CRDT project FIFO and per-project entry cap.
	callRPC := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/rpc", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i := range maxCRDTProjects + 5 {
		slug := fmt.Sprintf("crdt-p-%03d", i)
		if rec := callRPC(fmt.Sprintf(`{"op":"crdt.merge","project":%q,"payload":{"project":%q,"tasks":{"T1":{"id":"T1","status":"done","fence_epoch":1}}}}`, slug, slug)); rec.Code != http.StatusOK {
			t.Fatalf("crdt.merge %s = %d: %s", slug, rec.Code, rec.Body.String())
		}
	}
	if got := eng.crdtStates.Len(); got != maxCRDTProjects {
		t.Fatalf("WR-08: expected bounded CRDT FIFO len=%d, got %d", maxCRDTProjects, got)
	}
	oversized := make(map[string]mesh.CRDTTask, maxCRDTEntriesPerProject+1)
	for i := range maxCRDTEntriesPerProject + 1 {
		id := fmt.Sprintf("T-%04d", i)
		oversized[id] = mesh.CRDTTask{ID: id, Status: "todo", FenceEpoch: 1}
	}
	rawOver, _ := json.Marshal(mesh.CRDTState{Project: "crdt-big", Tasks: oversized})
	if recOver := callRPC(`{"op":"crdt.merge","project":"crdt-big","payload":` + string(rawOver) + `}`); recOver.Code != http.StatusBadRequest || !strings.Contains(recOver.Body.String(), "MESH_CRDT_LIMIT_EXCEEDED") {
		t.Fatalf("WR-08: oversized CRDT payload expected 400 MESH_CRDT_LIMIT_EXCEEDED, got %d: %s", recOver.Code, recOver.Body.String())
	}
}
