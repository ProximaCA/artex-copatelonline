package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
)

func TestServerUIPlanValidateAndSessionLifecycle(t *testing.T) {
	eng := New(bridge.NewClient("", ""))
	ts := httptest.NewServer(eng.Handler())
	defer ts.Close()

	// 1. UI root returns embedded HTML.
	uiResp, err := http.Get(ts.URL + "/")
	if err != nil || uiResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: status=%v err=%v", uiResp, err)
	}
	_ = uiResp.Body.Close()

	// 2. Plan endpoint computes $1,000 abundance plan.
	planBody := `{"target_url":"https://corp.example.com","enable_chains":true,"early_stop_ev":true,"budget_mode":"usd","budget_usd":1000,"max_workers":12}`
	pResp, err := http.Post(ts.URL+"/api/v1/plan", "application/json", strings.NewReader(planBody))
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/plan failed: %v", err)
	}
	var pData struct {
		Plan struct {
			Regime             string `json:"regime"`
			RecommendedWorkers int    `json:"recommended_workers"`
		} `json:"plan"`
	}
	_ = json.NewDecoder(pResp.Body).Decode(&pData)
	_ = pResp.Body.Close()
	if pData.Plan.Regime != "abundance" || pData.Plan.RecommendedWorkers != 12 {
		t.Fatalf("unexpected plan response: %+v", pData)
	}

	// 3. Launch session and authorize Wave-1 probe.
	lResp, err := http.Post(ts.URL+"/api/v1/launch", "application/json", strings.NewReader(planBody))
	if err != nil || lResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/launch failed: %v", err)
	}
	var launched struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(lResp.Body).Decode(&launched)
	_ = lResp.Body.Close()
	if !strings.HasPrefix(launched.SessionID, "copatel-") {
		t.Fatalf("unexpected session id %q", launched.SessionID)
	}

	authReq := []byte(`{"wave":1,"method":"M1_KNOWN_SIG","asset_tier":"A2_MED","cost_usd":0.5,"estimated_ev_usd":5000,"tokens":600,"made_progress":true}`)
	aResp, err := http.Post(ts.URL+"/api/v1/sessions/"+launched.SessionID+"/authorize", "application/json", bytes.NewReader(authReq))
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("POST authorize failed: %v", err)
	}
	var dec struct {
		Allowed bool `json:"allowed"`
	}
	_ = json.NewDecoder(aResp.Body).Decode(&dec)
	_ = aResp.Body.Close()
	if !dec.Allowed {
		t.Fatalf("expected Wave-1 probe to be allowed")
	}

	// 4. Validate endpoint verifies concrete HTTP proof.
	valBody := `{"target_url":"https://admin.example.com/api","layer":"L2_BACKEND","method":"M2_CONFIG_ENUM","http_method":"GET","status_code":200,"request_raw":"GET /api HTTP/1.1","response_body":"{\"role\":\"admin\",\"is_admin\":true}"}`
	vResp, err := http.Post(ts.URL+"/api/v1/validate", "application/json", strings.NewReader(valBody))
	if err != nil || vResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/validate failed: %v", err)
	}
	var verdict struct {
		Accepted bool `json:"accepted"`
	}
	_ = json.NewDecoder(vResp.Body).Decode(&verdict)
	_ = vResp.Body.Close()
	if !verdict.Accepted {
		t.Fatalf("expected admin proof to be accepted")
	}

	// 5. Negative budget on /api/v1/plan and /api/v1/launch must return 400 Bad Request.
	negResp, err := http.Post(ts.URL+"/api/v1/plan", "application/json", strings.NewReader(`{"budget_usd":-10}`))
	if err != nil || negResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative budget, got %v (err=%v)", negResp, err)
	}
	_ = negResp.Body.Close()
}
