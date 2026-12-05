package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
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
