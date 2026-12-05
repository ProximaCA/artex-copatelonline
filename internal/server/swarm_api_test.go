package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
)

func TestSwarmHQEndpointAuthAndBoardLifecycle(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "super-secret-admin",
		Hive:       store,
	})
	h := eng.Handler()

	// 1. GET /swarm renders interactive pixel-art HTML with Referrer-Policy: no-referrer.
	reqUI := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm", nil)
	recUI := httptest.NewRecorder()
	h.ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusOK {
		t.Fatalf("GET /swarm status = %d, want 200", recUI.Code)
	}
	if recUI.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("GET /swarm missing Referrer-Policy: no-referrer")
	}
	if !strings.Contains(recUI.Body.String(), "COPATEL SWARM HQ") || !strings.Contains(recUI.Body.String(), "canvas id=\"arena\"") {
		t.Fatalf("GET /swarm missing expected pixel arena markup")
	}

	// 2. Fail-closed auth check on /api/v1/swarm/overview and /api/v1/projects/board.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/swarm/overview"},
		{http.MethodGet, "/api/v1/swarm/profile"},
		{http.MethodGet, "/api/v1/projects/demo/board"},
		{http.MethodPost, "/api/v1/projects/board"},
		{http.MethodPost, "/api/v1/swarm/profile"},
	} {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without Bearer = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Also verify fail-closed when AdminToken is empty.
	engNoToken := NewWithOptions(Options{Version: "2.8.0-test", Hive: store})
	reqNoTok := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/overview", nil)
	recNoTok := httptest.NewRecorder()
	engNoToken.Handler().ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/swarm/overview with empty adminToken = %d, want 401 fail-closed", recNoTok.Code)
	}

	// 3. Authenticated Kanban add -> claim -> conflict (409 TASK_ALREADY_CLAIMED) -> complete -> overview.
	postJSON := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer super-secret-admin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	recAdd := postJSON("/api/v1/projects/board", `{"target_url":"https://api.corp.example","action":"add","title":"Verify BOLA on /api/v2/users","priority":"P0","role":"guard"}`)
	if recAdd.Code != http.StatusOK {
		t.Fatalf("board add = %d: %s", recAdd.Code, recAdd.Body.String())
	}
	var addOut hive.BoardResult
	_ = json.Unmarshal(recAdd.Body.Bytes(), &addOut)

	recClaim1 := postJSON("/api/v1/projects/board", `{"target_url":"https://api.corp.example","action":"claim","task_id":"`+addOut.Task.ID+`","agent_id":"guard-1","role":"guard"}`)
	if recClaim1.Code != http.StatusOK {
		t.Fatalf("board claim1 = %d: %s", recClaim1.Code, recClaim1.Body.String())
	}

	recConflict := postJSON("/api/v1/projects/board", `{"target_url":"https://api.corp.example","action":"claim","task_id":"`+addOut.Task.ID+`","agent_id":"scout-9"}`)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("board conflict = %d, want 409", recConflict.Code)
	}
	var errEnv apperr.HTTPEnvelope
	_ = json.Unmarshal(recConflict.Body.Bytes(), &errEnv)
	if errEnv.Code != apperr.CodeTaskAlreadyClaimed || !errEnv.Retryable {
		t.Fatalf("unexpected conflict envelope: %+v", errEnv)
	}

	recRename := postJSON("/api/v1/swarm/profile", `{"operator_name":"Chief Alchemist"}`)
	if recRename.Code != http.StatusOK {
		t.Fatalf("profile rename = %d: %s", recRename.Code, recRename.Body.String())
	}

	reqOv := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/overview", nil)
	reqOv.Header.Set("Authorization", "Bearer super-secret-admin")
	recOv := httptest.NewRecorder()
	h.ServeHTTP(recOv, reqOv)
	if recOv.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/swarm/overview = %d: %s", recOv.Code, recOv.Body.String())
	}
	var ov swarmOverviewEnvelope
	if err := json.Unmarshal(recOv.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.Operator.OperatorName != "Chief Alchemist" || len(ov.Agents) != 1 || ov.ActiveBoard.Stats.InProgressCount != 1 {
		t.Fatalf("unexpected overview payload: op=%q agents=%d in_progress=%d", ov.Operator.OperatorName, len(ov.Agents), ov.ActiveBoard.Stats.InProgressCount)
	}
}

func TestSwarmAPIStorageErrorsAndSwarmHTMLHardening(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "secret-tok",
		Hive:       store,
	})
	h := eng.Handler()

	// WR-09 & IN-04: verify hardened JS invariants in embedded swarm.html.
	reqUI := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm", nil)
	recUI := httptest.NewRecorder()
	h.ServeHTTP(recUI, reqUI)
	body := recUI.Body.String()
	for _, needle := range []string{
		`/(?:^#|[&#])key=([^&]+)/`,
		`document.activeElement !== opNameEl`,
		`refreshLive(false)`,
		`task.owner_agent_id`,
		`- lastCamX`,
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("GET /swarm missing expected hardened JS snippet %q", needle)
		}
	}

	// CR-04 & WR-11: corrupt memory.json sync and corrupt board.json overview return HTTP 500 without leaking host paths.
	slug := hive.SlugifyTarget("", "corrupt-http")
	projDir := filepath.Join(dir, slug)
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "memory.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt memory.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "board.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt board.json: %v", err)
	}

	reqSync := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/projects/board", bytes.NewBufferString(`{"project":"corrupt-http","action":"sync"}`))
	reqSync.Header.Set("Content-Type", "application/json")
	reqSync.Header.Set("Authorization", "Bearer secret-tok")
	recSync := httptest.NewRecorder()
	h.ServeHTTP(recSync, reqSync)
	if recSync.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/v1/projects/board sync corrupt memory = %d, want 500 (%s)", recSync.Code, recSync.Body.String())
	}
	if strings.Contains(recSync.Body.String(), dir) {
		t.Fatalf("sync 500 leaked host path %q: %s", dir, recSync.Body.String())
	}

	reqOv := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/overview?project=corrupt-http", nil)
	reqOv.Header.Set("Authorization", "Bearer secret-tok")
	recOv := httptest.NewRecorder()
	h.ServeHTTP(recOv, reqOv)
	if recOv.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/v1/swarm/overview corrupt board = %d, want 500 (%s)", recOv.Code, recOv.Body.String())
	}
	if strings.Contains(recOv.Body.String(), dir) {
		t.Fatalf("overview 500 leaked host path %q: %s", dir, recOv.Body.String())
	}
}
