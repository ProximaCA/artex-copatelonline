package validator

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

func TestEvaluateRejectsNoiseAndAcceptsConcreteProof(t *testing.T) {
	noise := Evaluate(EvidenceBundle{
		TargetURL:    "https://static.example.com/index.html",
		Layer:        planner.LayerWeb,
		Method:       MethodConfigEnum,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /index.html HTTP/1.1\r\nHost: static.example.com\r\n\r\n",
		ResponseBody: "Server: nginx/1.24.0 — missing X-Frame-Options",
	})
	if noise.Accepted {
		t.Fatalf("expected banner-only noise to be rejected, got %+v", noise)
	}

	valid := Evaluate(EvidenceBundle{
		TargetURL:      "https://vault.example.com/v1/secret/prod",
		Layer:          planner.LayerSupplyAccess,
		Method:         MethodLogicChain,
		HTTPMethod:     "GET",
		StatusCode:     200,
		RequestRaw:     "GET /v1/secret/prod HTTP/1.1\r\nHost: vault.example.com\r\n\r\n",
		ResponseBody:   `{"vault_token":"s.prod123","database_url":"postgres://prod"}`,
		ClaimedLossUSD: 3600000,
		ChainDepth:     2,
	})
	if !valid.Accepted {
		t.Fatalf("expected concrete vault proof to be accepted, got %+v", valid)
	}
	if valid.ResolvedAssetTier != TierCritical || valid.GoodhartRatio != 1.0 {
		t.Fatalf("unexpected calibration result: %+v", valid)
	}

	// Substrings inside ordinary words ("author", "diagram", "payload") on docs/blog must NOT inflate to A3_CRITICAL.
	formattedAdmin := Evaluate(EvidenceBundle{
		TargetURL:    "https://docs.example.com/blog/author-diagram?mode=payload",
		Layer:        planner.LayerWeb,
		Method:       MethodConfigEnum,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /blog/author-diagram HTTP/1.1\r\nHost: docs.example.com\r\n\r\n",
		ResponseBody: "{\n  \"id\": 7,\n  \"role\": \"admin\",\n  \"is_admin\": true\n}",
	})
	if !formattedAdmin.Accepted || formattedAdmin.ResolvedAssetTier != TierLow {
		t.Fatalf("expected pretty-printed JSON accepted as TierLow on docs/blog URL, got %+v", formattedAdmin)
	}

	// HTTP 500, bare key names in error envelopes, and reflected request parameters must be rejected.
	for _, bad := range []EvidenceBundle{
		{
			TargetURL:    "https://vault.example.com/v1/secret",
			HTTPMethod:   "GET",
			StatusCode:   500,
			RequestRaw:   "GET /v1/secret HTTP/1.1",
			ResponseBody: `{"vault_token": "s.prod123"}`,
		},
		{
			TargetURL:    "https://vault.example.com/v1/secret",
			HTTPMethod:   "GET",
			StatusCode:   200,
			RequestRaw:   "GET /v1/secret HTTP/1.1",
			ResponseBody: `{"error": "missing vault_token header"}`,
		},
		{
			TargetURL:    "https://api.example.com/search",
			HTTPMethod:   "GET",
			StatusCode:   200,
			RequestRaw:   "GET /search?q=uid=0(root) HTTP/1.1",
			ResponseBody: "No results matched query: uid=0(root) in catalog",
		},
	} {
		if got := Evaluate(bad); got.Accepted {
			t.Fatalf("expected false-positive bundle to be rejected, got %+v for %+v", got, bad)
		}
	}
}

func TestSessionConcurrentWaveQuotaAndCircuitBreaker(t *testing.T) {
	plan := planner.Compute(planner.PlanRequest{
		BudgetMode:   "usd",
		BudgetUSD:    12.0,
		MaxWorkers:   8,
		EnableChains: true,
		EarlyStopEV:  true,
	}, nil)
	sess := NewSession("sess-1", plan)

	// Expensive decoy ($1.50 > $0.75) blocked immediately in Scarcity Wave 1.
	decoy := sess.Authorize(1, MethodConfigEnum, TierMed, "", 1.50, 20000, 1000, true, "")
	if decoy.Allowed || decoy.Reason != "wave1_item_exceeds_scarcity_gate" {
		t.Fatalf("expected scarcity root gate to block $1.50 item, got %+v", decoy)
	}

	// Parallel goroutines race against the $2.40 Wave-1 cap ($0.60 each -> at most 4 succeed).
	var wg sync.WaitGroup
	allowedCount := 0
	var mu sync.Mutex
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dec := sess.Authorize(1, MethodKnownSig, TierMed, "", 0.60, 25000, 800, true, "")
			if dec.Allowed {
				mu.Lock()
				allowedCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowedCount != 4 {
		t.Fatalf("expected exactly 4 Wave-1 probes ($2.40 / $0.60), got %d", allowedCount)
	}

	// Wave 2 still has $9.60 reserved; after 2 executed stalled turns, Turn 3 trips the circuit breaker and emits HITLTicket with exact executed counts.
	first := sess.Authorize(2, MethodLogicChain, TierCritical, "chain-vault", 1.50, 500000, 4000, false, "try step 1")
	if !first.Allowed {
		t.Fatalf("expected first M3 attempt to pass, got %+v", first)
	}
	second := sess.Authorize(2, MethodLogicChain, TierCritical, "chain-vault", 1.50, 500000, 4000, false, "try step 2")
	if !second.Allowed {
		t.Fatalf("expected second M3 attempt (1 stalled prior turn) to pass, got %+v", second)
	}
	third := sess.Authorize(2, MethodLogicChain, TierCritical, "chain-vault", 1.50, 500000, 4000, false, "try step 3")
	if third.Allowed || third.Escalation == nil || third.Escalation.TurnsUsed != 2 || third.Escalation.TokensUsed != 8000 {
		t.Fatalf("expected third M3 attempt after 2 stalled turns to trip breaker with TurnsUsed=2 TokensUsed=8000, got %+v (esc=%+v)", third, third.Escalation)
	}

	// Single oversized probe (tokens=20000) rejected on Turn 1 must report 0 consumed turns/tokens.
	overTok := sess.Authorize(2, MethodLogicChain, TierCritical, "oversized-branch", 0.50, 500000, 20000, true, "huge")
	if overTok.Allowed || overTok.Escalation == nil || overTok.Escalation.TurnsUsed != 0 || overTok.Escalation.TokensUsed != 0 {
		t.Fatalf("expected unexecuted oversized probe to report 0 used turns/tokens, got %+v", overTok.Escalation)
	}

	// Breaker must stay sticky even if a worker retries with madeProgress=true, without duplicating escalations.
	retry := sess.Authorize(2, MethodLogicChain, TierCritical, "chain-vault", 0.50, 500000, 100, true, "retry")
	if retry.Allowed || retry.Reason != "m3_circuit_breaker_tripped" || len(sess.Escalations) != 2 {
		t.Fatalf("expected sticky M3 circuit breaker without duplicate escalation, got %+v (escalations=%d)", retry, len(sess.Escalations))
	}

	// EnableChains=false blocks Wave 2 and M3_LOGIC_CHAIN probes.
	noChainPlan := planner.Compute(planner.PlanRequest{BudgetUSD: 100, EnableChains: false, EarlyStopEV: true}, nil)
	noChainSess := NewSession("sess-no-chains", noChainPlan)
	if dec := noChainSess.Authorize(2, MethodKnownSig, TierMed, "", 1.0, 50000, 500, true, ""); dec.Allowed || dec.Reason != "chains_disabled_by_plan" {
		t.Fatalf("expected wave 2 blocked when EnableChains=false, got %+v", dec)
	}
	if dec := noChainSess.Authorize(1, MethodLogicChain, TierCritical, "b1", 1.0, 50000, 500, true, ""); dec.Allowed || dec.Reason != "chains_disabled_by_plan" {
		t.Fatalf("expected M3_LOGIC_CHAIN blocked when EnableChains=false, got %+v", dec)
	}

	// Negative costUSD, NaN, and negative tokens must be rejected without minting budget.
	before := sess.Wave2Spent
	badNeg := sess.Authorize(2, MethodKnownSig, TierMed, "", -500.0, 50000, 100, true, "")
	badNaN := sess.Authorize(2, MethodKnownSig, TierMed, "", 1.0, 50000, -100, true, "")
	if badNeg.Allowed || badNaN.Allowed || sess.Wave2Spent != before {
		t.Fatalf("expected negative/invalid inputs to be rejected without mutating spend")
	}

	// Exact $0.80 * 3 == $2.40 must not fail due to IEEE-754 float drift, and sub-cent ($0.00175) probes must accumulate accurately.
	s2 := NewSession("sess-exact", plan)
	for i := range 3 {
		d := s2.Authorize(1, MethodKnownSig, TierMed, "", 0.60, 10000, 500, true, "")
		if !d.Allowed {
			t.Fatalf("iteration %d: expected $0.60 to pass cleanly, got %+v", i, d)
		}
	}
	subCent := s2.Authorize(1, MethodKnownSig, TierMed, "", 0.00175, 10000, 100, true, "")
	if !subCent.Allowed || s2.Wave1Spent <= 1.80 {
		t.Fatalf("expected sub-cent probe ($0.00175) to accumulate on Wave1Spent, got %.6f", s2.Wave1Spent)
	}

	// Signed int64 token overflow (turn 1 = 1000, turn 2 = math.MaxInt64) must saturate and trip M3 breaker.
	_ = s2.Authorize(2, MethodLogicChain, TierCritical, "overflow-branch", 0.10, 100000, 1000, true, "t1")
	ov := s2.Authorize(2, MethodLogicChain, TierCritical, "overflow-branch", 0.10, 100000, math.MaxInt64, true, "t2")
	if ov.Allowed || ov.Reason != "m3_circuit_breaker_tripped" {
		t.Fatalf("expected saturating token sum to trip M3 breaker, got %+v", ov)
	}

	// Oversized branch_key and hypothesis strings must be truncated safely on UTF-8 boundaries.
	hugeBranch := strings.Repeat("Б", 300)
	hugeHyp := strings.Repeat("Я", 1000)
	boundDec := s2.Authorize(2, MethodLogicChain, TierCritical, hugeBranch, 0.10, 100000, 20000, true, hugeHyp)
	if boundDec.Escalation == nil || len(boundDec.Escalation.BranchKey) > maxBranchKeyBytes || !utf8.ValidString(boundDec.Escalation.BranchKey) {
		t.Fatalf("expected bounded valid UTF-8 branch_key, got %+v", boundDec.Escalation)
	}
	if len(boundDec.Escalation.Hypotheses) != 1 || len(boundDec.Escalation.Hypotheses[0]) > maxHypothesisBytes || !utf8.ValidString(boundDec.Escalation.Hypotheses[0]) {
		t.Fatalf("expected bounded valid UTF-8 hypothesis, got %+v", boundDec.Escalation.Hypotheses)
	}

	// Returned Escalation pointers and Snapshot slices must be deep-cloned (mutating caller copies never corrupts Session state).
	boundDec.Escalation.BranchKey = "mutated-by-caller"
	boundDec.Escalation.Hypotheses[0] = "mutated-hyp"
	snap1 := s2.Snapshot()
	snap1.Plan.ActiveLayers[0] = "MUTATED_LAYER"
	snap1.Escalations[len(snap1.Escalations)-1].Hypotheses[0] = "mutated-snap-hyp"
	snap2 := s2.Snapshot()
	if snap2.Plan.ActiveLayers[0] == "MUTATED_LAYER" || snap2.Escalations[len(snap2.Escalations)-1].Hypotheses[0] == "mutated-hyp" || snap2.Escalations[len(snap2.Escalations)-1].Hypotheses[0] == "mutated-snap-hyp" {
		t.Fatalf("expected deep-cloned Plan.ActiveLayers and Escalations.Hypotheses in Snapshot/Authorize, got %+v", snap2)
	}
	retryBound := s2.Authorize(2, MethodLogicChain, TierCritical, hugeBranch, 0.10, 100000, 100, true, "")
	if retryBound.Escalation == nil || retryBound.Escalation.BranchKey == "mutated-by-caller" {
		t.Fatalf("expected internal st.ticket isolated from caller mutation, got %+v", retryBound.Escalation)
	}
}

func TestStructuredProofVerifiersAndZeroFPDecoys(t *testing.T) {
	stsBody := `{"Code":"Success","AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`
	vSTS := Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/proxy?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/role",
		Layer:        planner.LayerInfra,
		Method:       MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /proxy HTTP/1.1\r\nHost: api.example.com",
		ResponseBody: stsBody,
	})
	if !vSTS.Accepted || vSTS.ResolvedAssetTier != TierCritical {
		t.Fatalf("expected AWS STS credentials accepted as A3_CRITICAL, got %+v", vSTS)
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/echo",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /echo HTTP/1.1\r\n\r\n" + stsBody,
		ResponseBody: stsBody,
	}).Accepted {
		t.Fatalf("expected reflected STS payload rejected (0%% FP)")
	}

	vCORS := Evaluate(EvidenceBundle{
		TargetURL:    "https://kms.example.com/v1/keys",
		Layer:        planner.LayerWeb,
		Method:       MethodConfigEnum,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /v1/keys HTTP/1.1\r\nHost: kms.example.com\r\nOrigin: https://evil.attacker.test",
		ResponseBody: `{"keys":["k1"]}`,
		ResponseHeader: map[string]string{
			"Access-Control-Allow-Origin":      "https://evil.attacker.test",
			"Access-Control-Allow-Credentials": "true",
		},
	})
	if !vCORS.Accepted || vCORS.ResolvedAssetTier != TierCritical {
		t.Fatalf("expected credentialed untrusted CORS on kms host accepted as A3_CRITICAL, got %+v", vCORS)
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://kms.example.com/v1/keys",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /v1/keys HTTP/1.1\r\nOrigin: https://kms.example.com",
		ResponseBody: `{"keys":["k1"]}`,
		ResponseHeader: map[string]string{
			"Access-Control-Allow-Origin":      "https://kms.example.com",
			"Access-Control-Allow-Credentials": "true",
		},
	}).Accepted {
		t.Fatalf("expected same-origin CORS rejected (0%% FP)")
	}

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	adminClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u-9","scope":"read:profile admin:write"}`))
	userClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u-9","scope":"read:profile"}`))
	adminJWT := hdr + "." + adminClaims + ".sig12345678"
	userJWT := hdr + "." + userClaims + ".sig12345678"

	if !Evaluate(EvidenceBundle{
		TargetURL:    "https://sso.example.com/token/refresh",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /token/refresh HTTP/1.1\r\nCookie: sess=" + userJWT,
		ResponseBody: `{"access_token":"` + adminJWT + `"}`,
	}).Accepted {
		t.Fatalf("expected server-minted admin JWT accepted")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://sso.example.com/whoami",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /whoami HTTP/1.1\r\nAuthorization: Bearer " + adminJWT,
		ResponseBody: `{"echo":"` + adminJWT + `"}`,
	}).Accepted {
		t.Fatalf("expected echoed client JWT rejected")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://sso.example.com/token",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /token HTTP/1.1",
		ResponseBody: `{"access_token":"` + userJWT + `"}`,
	}).Accepted {
		t.Fatalf("expected regular non-admin JWT rejected")
	}

	vGQLDecoy := Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/graphql",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /graphql HTTP/1.1\r\n\r\n{\"query\":\"{__schema{types{name}}}\"}",
		ResponseBody: `{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"}]}}}`,
	})
	if vGQLDecoy.Accepted || !strings.Contains(vGQLDecoy.Reason, "graphql introspection-only") {
		t.Fatalf("expected GraphQL introspection-only decoy rejected, got %+v", vGQLDecoy)
	}

	if !Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/api/v1/orders/1002",
		Layer:        planner.LayerBackend,
		Method:       MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /api/v1/orders/1002 HTTP/1.1\r\nX-User: tenant-a",
		ResponseBody: `{"order_id":1002,"owner_id":"tenant-b","email":"cfo@victim.corp","balance":98500.50}`,
		Baseline: &ControlSample{
			StatusCode:   200,
			PrincipalID:  "tenant-a",
			ResponseBody: `{"order_id":1001,"owner_id":"tenant-a","email":"me@own.corp","balance":12.00}`,
		},
	}).Accepted {
		t.Fatalf("expected cross-tenant BOLA differential leak accepted")
	}
	if !Evaluate(EvidenceBundle{
		TargetURL:  "https://api.example.com/api/v2/users/99",
		HTTPMethod: "DELETE",
		StatusCode: 204,
		RequestRaw: "DELETE /api/v2/users/99 HTTP/1.1",
		Baseline:   &ControlSample{StatusCode: 403, ResponseBody: `{"error":"forbidden"}`},
	}).Accepted {
		t.Fatalf("expected 403->204 DELETE authz bypass accepted")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/healthz",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /healthz HTTP/1.1",
		ResponseBody: `{"status":"ok","healthy":true,"version":"1.2.3"}`,
		Baseline:     &ControlSample{StatusCode: 403, ResponseBody: "forbidden"},
	}).Accepted {
		t.Fatalf("expected benign healthz JSON rejected even with 403 baseline")
	}

	vK8s := Evaluate(EvidenceBundle{
		TargetURL:    "https://k8s.example.com/api/v1/namespaces/prod/secrets",
		Layer:        planner.LayerInfra,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /api/v1/namespaces/prod/secrets HTTP/1.1",
		ResponseBody: `{"apiVersion":"v1","kind":"Secret","data":{"db_pass":"c2VjcmV0"}}`,
	})
	if !vK8s.Accepted || vK8s.ResolvedAssetTier != TierCritical {
		t.Fatalf("expected K8s Secret disclosure accepted as A3_CRITICAL, got %+v", vK8s)
	}
}

func TestAuthorizeWithContextClampsOverflowEVAndCost(t *testing.T) {
	plan := planner.Compute(planner.PlanRequest{
		BudgetMode:   "usd",
		BudgetUSD:    1_000_000.0,
		MaxWorkers:   8,
		EnableChains: true,
		EarlyStopEV:  true,
	}, nil)
	sess := NewSession("sess-overflow", plan)

	decAllowed := sess.AuthorizeWithContext(1, MethodConfigEnum, TierMed, "", 0.10, 1e308, 100, true, "", ProbeContext{
		EVMultiplier: 1.35,
	})
	if !decAllowed.Allowed || math.IsInf(decAllowed.EffectiveEVUSD, 0) || decAllowed.EffectiveEVUSD != maxProbeEVUSD {
		t.Fatalf("expected clamped finite EffectiveEVUSD on authorized 1e308 EV, got %+v", decAllowed)
	}
	if _, err := json.Marshal(decAllowed); err != nil {
		t.Fatalf("expected authorized ProbeDecision to serialize cleanly, got %v", err)
	}

	decRejected := sess.AuthorizeWithContext(1, MethodConfigEnum, TierMed, "", 0.10, 1e308, 100, true, "", ProbeContext{
		EVMultiplier:    0.75,
		CooldownBlocked: true,
	})
	if decRejected.Allowed || decRejected.Reason != "rci_route_cooldown" || math.IsInf(decRejected.EffectiveEVUSD, 0) {
		t.Fatalf("expected clamped finite EffectiveEVUSD on cooldown-rejected 1e308 EV, got %+v", decRejected)
	}
	if _, err := json.Marshal(decRejected); err != nil {
		t.Fatalf("expected rejected ProbeDecision to serialize cleanly, got %v", err)
	}

	decHugeCost := sess.AuthorizeWithContext(2, MethodLogicChain, TierCritical, "b1", 1e308, 50000, 100, true, "", ProbeContext{})
	if decHugeCost.Allowed || decHugeCost.Reason != "total_budget_exhausted" {
		t.Fatalf("expected astronomical costUSD > maxBudgetUSD to reject as total_budget_exhausted, got %+v", decHugeCost)
	}
}

func TestEvaluateRejectsReflectedK8sRoleAndNegatedJWTDecoys(t *testing.T) {
	// 1. Reflected K8s Secret payload (admission dry-run or echo) must be rejected.
	k8sSecret := `{"apiVersion":"v1","kind":"Secret","data":{"db_pass":"c2VjcmV0"}}`
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://k8s.example.com/api/v1/namespaces/prod/secrets?dryRun=All",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /api/v1/namespaces/prod/secrets?dryRun=All HTTP/1.1\r\n\r\n" + k8sSecret,
		ResponseBody: k8sSecret,
	}).Accepted {
		t.Fatalf("expected reflected K8s Secret JSON to be rejected")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/wrap",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /wrap HTTP/1.1\r\n\r\n{\"val\":\"c2VjcmV0\"}",
		ResponseBody: k8sSecret,
	}).Accepted {
		t.Fatalf("expected K8s Secret wrapping client-supplied data value to be rejected")
	}

	// 2. Echoed "role":"admin" without Baseline or inside search filter must be rejected, while differential mass-assignment with Baseline passes.
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/echo",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /echo HTTP/1.1\r\n\r\n{\"role\": \"admin\"}",
		ResponseBody: `{"role":"admin","echoed":true}`,
	}).Accepted {
		t.Fatalf("expected echoed role:admin without Baseline to be rejected")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/users/search",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /users/search HTTP/1.1\r\n\r\n{\"filter\":{\"role\":\"admin\"}}",
		ResponseBody: `{"filter":{"role":"admin"},"total":1}`,
		Baseline:     &ControlSample{StatusCode: 200, ResponseBody: `{"filter":{"role":"user"},"total":5}`},
	}).Accepted {
		t.Fatalf("expected search filter echoing role:admin to be rejected")
	}
	if !Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/api/v1/profile",
		HTTPMethod:   "PATCH",
		StatusCode:   200,
		RequestRaw:   "PATCH /api/v1/profile HTTP/1.1\r\n\r\n{\"role\": \"admin\"}",
		ResponseBody: `{"id":7,"email":"alice@corp.com","role":"admin"}`,
		Baseline:     &ControlSample{StatusCode: 200, ResponseBody: `{"id":7,"email":"alice@corp.com","role":"user"}`},
	}).Accepted {
		t.Fatalf("expected differential mass-assignment with non-admin Baseline to be accepted")
	}

	// 3. JWT reflection via URL-encoded %2E, missing alg header, and negated claims ("non_admin", "not-admin", "view_root_dir") must be rejected.
	validHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	noAlgHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT"}`))
	adminClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u-1","roles":["admin"]}`))
	negatedClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u-1","roles":["non_admin","not-admin"],"permissions":"view_root_dir"}`))

	reflectedJWT := validHdr + "." + adminClaims + ".sig99999999"
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://sso.example.com/callback",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /callback?token=" + validHdr + "%2E" + adminClaims + "%2Esig99999999 HTTP/1.1",
		ResponseBody: `{"token":"` + reflectedJWT + `"}`,
	}).Accepted {
		t.Fatalf("expected URL-encoded reflected JWT to be rejected")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://sso.example.com/token",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /token HTTP/1.1",
		ResponseBody: `{"token":"` + noAlgHdr + "." + adminClaims + `.sig99999999"}`,
	}).Accepted {
		t.Fatalf("expected token missing JWT alg header to be rejected")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://sso.example.com/token",
		HTTPMethod:   "POST",
		StatusCode:   200,
		RequestRaw:   "POST /token HTTP/1.1",
		ResponseBody: `{"token":"` + validHdr + "." + negatedClaims + `.sig99999999"}`,
	}).Accepted {
		t.Fatalf("expected non_admin / not-admin / view_root_dir JWT claims to be rejected")
	}
}

func TestEvaluateBOLAUnderscoreKeysGraphQLErrorsAndFirstPartyCORS(t *testing.T) {
	// 1. Underscore sensitiveKeys (owner_id, tenant_id, account_number) match BOLA without email/balance, while next_page_token / csrf_token do not.
	if !Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/api/v1/accounts/2002",
		Layer:        planner.LayerBackend,
		Method:       MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /api/v1/accounts/2002 HTTP/1.1",
		ResponseBody: `{"id":2002,"owner_id":"org-victim","tenant_id":"t-99","account_number":"ACCT-8888"}`,
		Baseline: &ControlSample{
			StatusCode:   200,
			PrincipalID:  "org-self",
			ResponseBody: `{"id":2001,"owner_id":"org-self","tenant_id":"t-01","account_number":"ACCT-1111"}`,
		},
	}).Accepted {
		t.Fatalf("expected cross-tenant BOLA on owner_id/tenant_id/account_number to be accepted")
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/api/v1/events",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /api/v1/events?page=2 HTTP/1.1",
		ResponseBody: `{"events":[{"id":1}],"next_page_token":"cursor-2","csrf_token":"csrf-b"}`,
		Baseline: &ControlSample{
			StatusCode:   200,
			PrincipalID:  "org-self",
			ResponseBody: `{"events":[{"id":1}],"next_page_token":"cursor-1","csrf_token":"csrf-a"}`,
		},
	}).Accepted {
		t.Fatalf("expected next_page_token and csrf_token cursor diffs to be rejected")
	}

	// 2. GraphQL null-data error envelopes and empty list responses must not trigger 403->200 differential_authz_bypass.
	for _, nonSubBody := range []string{
		`{"data":{"viewer":null},"errors":[{"message":"Unauthorized"}]}`,
		`{"items":[],"total":0}`,
	} {
		if Evaluate(EvidenceBundle{
			TargetURL:    "https://api.example.com/graphql",
			HTTPMethod:   "POST",
			StatusCode:   200,
			RequestRaw:   "POST /graphql HTTP/1.1\r\n\r\n{}",
			ResponseBody: nonSubBody,
			Baseline:     &ControlSample{StatusCode: 403, ResponseBody: `{"error":"forbidden"}`},
		}).Accepted {
			t.Fatalf("expected non-substantive/error body %s rejected with 403 baseline", nonSubBody)
		}
	}

	// 3. First-party subdomain CORS and OPTIONS preflights are rejected; cross-tenant PaaS origins (github.io) are accepted.
	for _, origin := range []string{"https://app.example.com", "https://example.com"} {
		if Evaluate(EvidenceBundle{
			TargetURL:    "https://api.example.com/v1/me",
			HTTPMethod:   "GET",
			StatusCode:   200,
			RequestRaw:   "GET /v1/me HTTP/1.1\r\nOrigin: " + origin,
			ResponseBody: `{"id":1}`,
			ResponseHeader: map[string]string{
				"Access-Control-Allow-Origin":      origin,
				"Access-Control-Allow-Credentials": "true",
			},
		}).Accepted {
			t.Fatalf("expected first-party subdomain CORS %s rejected", origin)
		}
	}
	if Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/v1/me",
		HTTPMethod:   "OPTIONS",
		StatusCode:   200,
		RequestRaw:   "OPTIONS /v1/me HTTP/1.1\r\nOrigin: https://evil.attacker.test",
		ResponseBody: `{"allow":"GET"}`,
		ResponseHeader: map[string]string{
			"Access-Control-Allow-Origin":      "https://evil.attacker.test",
			"Access-Control-Allow-Credentials": "true",
		},
	}).Accepted {
		t.Fatalf("expected OPTIONS CORS preflight rejected")
	}
	if !Evaluate(EvidenceBundle{
		TargetURL:    "https://victim.github.io/api/secret",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /api/secret HTTP/1.1\r\nOrigin: https://evil.github.io",
		ResponseBody: `{"key":"k1"}`,
		ResponseHeader: map[string]string{
			"Access-Control-Allow-Origin":      "https://evil.github.io",
			"Access-Control-Allow-Credentials": "true",
		},
	}).Accepted {
		t.Fatalf("expected cross-tenant github.io CORS reflection accepted")
	}
}

func TestRestoredSessionPreservesInitialWaveCapsAndTrippedEscalations(t *testing.T) {
	plan := planner.Compute(planner.PlanRequest{
		BudgetMode:   "usd",
		BudgetUSD:    50.0,
		MaxWorkers:   8,
		EnableChains: true,
		EarlyStopEV:  true,
	}, nil)
	orig := NewSession("sess-orig", plan)
	origCap := plan.Wave1CapUSD
	origShare := plan.Wave1Share

	// Rebalance Wave-1 down due to pending chains.
	rebalanced := orig.RebalanceWaveCaps(2)
	if rebalanced.Wave1CapUSD >= origCap {
		t.Fatalf("expected RebalanceWaveCaps(2) to reduce Wave1CapUSD below %v, got %v", origCap, rebalanced.Wave1CapUSD)
	}

	// Trip an M3 branch circuit breaker (2 consecutive stalled turns).
	_ = orig.Authorize(2, MethodLogicChain, TierCritical, "CHAIN-007", 0.50, 9000, 1200, false, "hop 1")
	_ = orig.Authorize(2, MethodLogicChain, TierCritical, "CHAIN-007", 0.50, 9000, 1200, false, "hop 2")
	trippedDec := orig.Authorize(2, MethodLogicChain, TierCritical, "CHAIN-007", 0.50, 9000, 1200, false, "hop 3")
	if trippedDec.Allowed || trippedDec.Escalation == nil {
		t.Fatalf("expected M3 circuit breaker to trip with escalation ticket, got %+v", trippedDec)
	}

	exported := orig.ExportRestoreState()
	if exported.InitialWave1CapUSD != origCap || exported.InitialWave1Share != origShare {
		t.Fatalf("exported initial caps mismatch: got cap=%v share=%v want cap=%v share=%v",
			exported.InitialWave1CapUSD, exported.InitialWave1Share, origCap, origShare)
	}

	// Restore into a new Session and verify BOTH initial caps recovery AND tripped HITL ticket/Escalations!
	restored := NewRestoredSession("sess-restored", exported.Plan, exported)
	snap := restored.Snapshot()
	if len(snap.Escalations) != 1 || snap.Escalations[0].BranchKey != "CHAIN-007" || snap.Escalations[0].SessionID != "sess-restored" {
		t.Fatalf("expected restored Snapshot().Escalations to include CHAIN-007 ticket, got %+v", snap.Escalations)
	}
	rehit := restored.Authorize(2, MethodLogicChain, TierCritical, "CHAIN-007", 0.50, 9000, 1200, true, "retry")
	if rehit.Allowed || rehit.Reason != "m3_circuit_breaker_tripped" || rehit.Escalation == nil || rehit.Escalation.BranchKey != "CHAIN-007" {
		t.Fatalf("expected tripped branch on restored session to return non-nil Escalation ticket, got %+v", rehit)
	}

	// Resetting pending chains to 0 must recover the ORIGINAL Wave-1 cap & share (not the reduced cap).
	recovered := restored.RebalanceWaveCaps(0)
	if recovered.Wave1CapUSD != origCap || recovered.Wave1Share != origShare {
		t.Fatalf("expected RebalanceWaveCaps(0) to restore original Wave1CapUSD=%v share=%v, got cap=%v share=%v",
			origCap, origShare, recovered.Wave1CapUSD, recovered.Wave1Share)
	}
}

func TestEvaluateWithProofVaultAndFailClosedSealing(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault-proj")
	vault, err := proof.OpenVault(vaultDir, "vault-proj", "exp-v3")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}

	ev := EvidenceBundle{
		TargetURL:    "https://api.example.com/api/v1/orders/1002",
		Layer:        planner.LayerBackend,
		Method:       MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /api/v1/orders/1002 HTTP/1.1\r\nX-Tenant: t-a",
		ResponseBody: `{"order_id":1002,"owner_id":"t-b","email":"cfo@victim.example","balance":95000}`,
		Baseline: &ControlSample{
			StatusCode:   200,
			PrincipalID:  "t-a",
			ResponseBody: `{"order_id":1001,"owner_id":"t-a","email":"me@own.example","balance":10}`,
		},
	}

	v := EvaluateWithOptions(ev, EvalOptions{
		ProofVault:    vault,
		ProjectSlug:   "vault-proj",
		ExplorationID: "exp-v3",
	})
	if !v.Accepted || v.Receipt == nil || v.Receipt.Version != proof.ReceiptVersion {
		t.Fatalf("expected accepted verdict with sealed cpr1 receipt, got %+v", v)
	}
	bundle, err := vault.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	rep := proof.VerifyBundle(bundle, vault.PublicKeyHex())
	if !rep.Verified || rep.AcceptedCount != 1 {
		t.Fatalf("expected sealed bundle to pass offline VerifyBundle, got %+v", rep)
	}

	// Fail-closed test: read-only parent dir prevents vault sealing -> verdict MUST flip to Accepted=false.
	roParent := filepath.Join(t.TempDir(), "ro-parent")
	if err := os.MkdirAll(roParent, 0o700); err != nil {
		t.Fatalf("mkdir roParent: %v", err)
	}
	if err := os.Chmod(roParent, 0o500); err != nil {
		t.Fatalf("chmod roParent: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roParent, 0o700) })

	roVault, err := proof.OpenVault(filepath.Join(roParent, "blocked-proj"), "blocked-proj", "exp-ro")
	if err != nil {
		t.Fatalf("OpenVault read-only subdir: %v", err)
	}
	failedV := EvaluateWithOptions(ev, EvalOptions{ProofVault: roVault})
	if failedV.Accepted || failedV.Receipt != nil || failedV.ReceiptError == "" {
		t.Fatalf("expected fail-closed verdict when proof vault append fails, got %+v", failedV)
	}
	if strings.Contains(failedV.ReceiptError, roParent) {
		t.Fatalf("fail-closed receipt error leaked host path: %s", failedV.ReceiptError)
	}
}

func TestSessionBanditPolicyRestoreAndEvaluateWiring(t *testing.T) {
	plan := planner.Compute(planner.PlanRequest{
		TargetURL:    "https://api.example.com",
		Layers:       []string{planner.LayerWeb, planner.LayerBackend},
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    50.0,
		PolicyMode:   bandit.PolicyUCBEV,
	}, nil)

	sess := NewSession("sess-bandit", plan)
	vault, err := proof.OpenVault("", "bandit-proj", "exp-bandit")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	sess.AttachProofVault(vault, "bandit-proj", "exp-bandit")

	dec := sess.AuthorizeWithContext(1, MethodConfigEnum, TierMed, "ep-1", 0.20, 25000, 1000, true, "probe 1", ProbeContext{
		Layer: planner.LayerBackend,
	})
	if !dec.Allowed || dec.BanditDecision == nil || dec.BanditDecision.ShadowPrice <= 0 {
		t.Fatalf("expected bandit-authorized probe with BanditDecision, got %+v", dec)
	}

	ev := EvidenceBundle{
		TargetURL:    "https://api.example.com/proxy?url=http://169.254.169.254/latest/meta-data/iam",
		Layer:        planner.LayerBackend,
		Method:       MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /proxy HTTP/1.1",
		ResponseBody: `{"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
	}
	verdict := sess.Evaluate(ev)
	if !verdict.Accepted || verdict.Receipt == nil {
		t.Fatalf("expected Session.Evaluate to seal receipt via attached vault, got %+v", verdict)
	}
	if vault.Count() != 1 {
		t.Fatalf("expected 1 receipt sealed in attached vault, got %d", vault.Count())
	}

	// Verify BanditSnapshot survives ExportRestoreState -> NewRestoredSession intact.
	beforeSnap := sess.BanditSnapshot()
	if beforeSnap.TotalPulls < 2 {
		t.Fatalf("expected bandit pulls from Authorize + Evaluate, got %d", beforeSnap.TotalPulls)
	}
	restoreState := sess.ExportRestoreState()
	if restoreState.BanditSnapshot == nil || restoreState.PolicyMode != bandit.PolicyUCBEV {
		t.Fatalf("expected BanditSnapshot and PolicyMode in ExportRestoreState, got %+v", restoreState)
	}

	restored := NewRestoredSession("sess-bandit-2", restoreState.Plan, restoreState)
	afterSnap := restored.BanditSnapshot()
	if afterSnap.TotalPulls != beforeSnap.TotalPulls || afterSnap.ShadowPrice != beforeSnap.ShadowPrice || afterSnap.Mode != bandit.PolicyUCBEV {
		t.Fatalf("restored bandit snapshot mismatch: got %+v want pulls=%d shadow=%v", afterSnap, beforeSnap.TotalPulls, beforeSnap.ShadowPrice)
	}
	statusSnap := restored.Snapshot()
	if statusSnap.PolicyMode != bandit.PolicyUCBEV || statusSnap.BanditSnapshot == nil || statusSnap.ShadowPrice != beforeSnap.ShadowPrice {
		t.Fatalf("expected SessionSnapshot to surface restored bandit state, got %+v", statusSnap)
	}

	// Exhaust an L1_WEB low-tier arm until UCB-EV drops below shadow price and confirm Bandit early-stop denies it.
	for range 120 {
		_ = restored.AuthorizeWithContext(1, MethodKnownSig, TierLow, "noise", 0.05, 50000, 100, false, "miss", ProbeContext{
			Layer:         planner.LayerWeb,
			BypassEVFloor: true,
		})
	}
	stopped := restored.AuthorizeWithContext(1, MethodKnownSig, TierLow, "noise-end", 0.50, 50000, 100, false, "miss", ProbeContext{
		Layer: planner.LayerWeb,
	})
	if stopped.Allowed || stopped.BanditDecision == nil || stopped.Reason != "arm_below_shadow_price_switch" || stopped.BanditDecision.RecommendedArm.Layer == planner.LayerWeb {
		t.Fatalf("expected exhausted L1_WEB low-tier arm to be denied with switch recommendation, got %+v", stopped)
	}
}

func TestSessionApplyBanditPolicy(t *testing.T) {
	plan := planner.Compute(planner.PlanRequest{
		TargetURL:  "https://api.example.com",
		Layers:     []string{planner.LayerWeb, planner.LayerBackend},
		BudgetMode: "usd",
		BudgetUSD:  60.0,
		PolicyMode: bandit.PolicyUCBEV,
	}, nil)
	sess := NewSession("sess-bandit-policy", plan)
	if got := sess.ApplyBanditPolicy(nil); got != 0 {
		t.Fatalf("expected nil policy callback to return 0, got %d", got)
	}

	targetArm := bandit.ArmKey{
		Layer:     planner.LayerBackend,
		Method:    MethodLogicChain,
		AssetTier: TierCritical,
	}.Normalize()
	before := sess.BanditSnapshot()
	applied := sess.ApplyBanditPolicy(func(eng *bandit.Engine) int {
		eng.Observe(targetArm, true, 1.0, 59.0, 0)
		return 1
	})
	if applied != 1 {
		t.Fatalf("expected ApplyBanditPolicy to return 1, got %d", applied)
	}
	after := sess.BanditSnapshot()
	if after.TotalPulls != before.TotalPulls+1 {
		t.Fatalf("expected TotalPulls to increment from %d to %d, got %d", before.TotalPulls, before.TotalPulls+1, after.TotalPulls)
	}
}

func TestSessionEvaluateWithOptionsPreservesBanditCostFloorWR03(t *testing.T) {
	plan := planner.Compute(planner.PlanRequest{
		TargetURL:    "https://api.example.com",
		Layers:       []string{planner.LayerBackend},
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    60.0,
		PolicyMode:   bandit.PolicyUCBEV,
	}, nil)
	sess := NewSession("sess-wr03", plan)

	findArm := func(snap bandit.Snapshot, key bandit.ArmKey) bandit.ArmState {
		t.Helper()
		for _, a := range snap.Arms {
			if a.Key == key {
				return a
			}
		}
		t.Fatalf("arm %+v not found in bandit snapshot", key)
		return bandit.ArmState{}
	}

	// 1. Authorize an actual $0.75 Wave-2 flagship probe so the arm records CostMin/CostMean = $0.75.
	authDec := sess.AuthorizeWithContext(2, MethodLogicChain, TierCritical, "imds-chain", 0.75, 50000, 1200, false, "wave2 ssrf", ProbeContext{
		Layer: planner.LayerBackend,
	})
	if !authDec.Allowed {
		t.Fatalf("expected Wave-2 flagship probe authorization, got %+v", authDec)
	}
	critArmKey := bandit.ArmKey{
		Layer:     planner.LayerBackend,
		Method:    MethodLogicChain,
		AssetTier: TierCritical,
	}.Normalize()
	before := findArm(sess.BanditSnapshot(), critArmKey)
	if before.CostMin != 0.75 || before.CostMean != 0.75 || before.CostMax != 0.75 {
		t.Fatalf("expected authorized arm cost bounds of $0.75, got %+v", before)
	}

	// 2. Evaluate an accepted critical finding: Alpha must rise while CostMin/CostMean stay $0.75 (not $0.001).
	vAccept := sess.EvaluateWithOptions(EvidenceBundle{
		TargetURL:    "https://api.example.com/proxy?url=http://169.254.169.254/latest/meta-data/iam",
		Layer:        planner.LayerBackend,
		Method:       MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /proxy HTTP/1.1",
		ResponseBody: `{"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
	}, EvalOptions{})
	if !vAccept.Accepted || vAccept.ResolvedAssetTier != TierCritical {
		t.Fatalf("expected accepted A3_CRITICAL verdict, got %+v", vAccept)
	}
	afterAccept := findArm(sess.BanditSnapshot(), critArmKey)
	if afterAccept.CostMin != 0.75 || afterAccept.CostMean != 0.75 || afterAccept.CostMax != 0.75 {
		t.Fatalf("WR-03 regression: EvaluateWithOptions corrupted cost floor: got min=%.4f mean=%.4f max=%.4f want 0.75",
			afterAccept.CostMin, afterAccept.CostMean, afterAccept.CostMax)
	}
	if afterAccept.Alpha <= before.Alpha {
		t.Fatalf("expected Alpha to increase on accepted verdict: before=%.4f after=%.4f", before.Alpha, afterAccept.Alpha)
	}

	// 3. Evaluate a rejected finding on an unpulled routine arm: Beta must rise while CostMin stays >= $0.05.
	vReject := sess.EvaluateWithOptions(EvidenceBundle{
		TargetURL:    "https://api.example.com/v1/health",
		Layer:        planner.LayerBackend,
		Method:       MethodConfigEnum,
		AssetTier:    TierMed,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /v1/health HTTP/1.1",
		ResponseBody: `{"status":"ok"}`,
	}, EvalOptions{})
	if vReject.Accepted {
		t.Fatalf("expected rejected verdict on benign health response, got %+v", vReject)
	}
	routineKey := bandit.ArmKey{
		Layer:     planner.LayerBackend,
		Method:    MethodConfigEnum,
		AssetTier: vReject.ResolvedAssetTier,
	}.Normalize()
	routineArm := findArm(sess.BanditSnapshot(), routineKey)
	if routineArm.CostMin < bandit.DefaultRoutineCostUSD || routineArm.CostMean < bandit.DefaultRoutineCostUSD {
		t.Fatalf("WR-03 regression: unpulled routine arm cost collapsed below $0.05: %+v", routineArm)
	}
	if routineArm.Pulls != 1 || routineArm.Hits != 0 || routineArm.Beta <= routineArm.PriorBeta {
		t.Fatalf("expected Beta update on rejected verdict: %+v", routineArm)
	}
}

func TestNormalizeLayerAndMethodSynonymsNonBlocking(t *testing.T) {
	layerCases := [][2]string{
		{"WEB", planner.LayerWeb},
		{"api", planner.LayerBackend},
		{"BACKEND", planner.LayerBackend},
		{"infra", planner.LayerInfra},
		{"supply", planner.LayerSupplyAccess},
	}
	for _, tc := range layerCases {
		got, warn := NormalizeLayer(tc[0])
		if got != tc[1] || warn == "" {
			t.Fatalf("NormalizeLayer(%q) = (%q, %q), want (%q, non-empty warning)", tc[0], got, warn, tc[1])
		}
	}
	if got, warn := NormalizeLayer(planner.LayerBackend); got != planner.LayerBackend || warn != "" {
		t.Fatalf("canonical LayerBackend produced unexpected warning: (%q, %q)", got, warn)
	}

	methodCases := [][2]string{
		{"IDOR", "authz"},
		{"BOLA", "authz"},
		{"SQLI", "injection"},
		{"SSRF", "ssrf"},
		{"toctou", "race"},
		{"CHAIN", MethodLogicChain},
	}
	for _, tc := range methodCases {
		got, warn := NormalizeMethod(tc[0])
		if got != tc[1] {
			t.Fatalf("NormalizeMethod(%q) = %q, want %q", tc[0], got, tc[1])
		}
		if tc[0] != "SSRF" && warn == "" {
			t.Fatalf("NormalizeMethod(%q) expected non-blocking warning", tc[0])
		}
	}

	// Evaluate must accept valid proof with LLM synonym layer/method without stalling, emitting Warnings.
	v := Evaluate(EvidenceBundle{
		TargetURL:    "https://api.example.com/proxy?url=http://169.254.169.254/latest/meta-data/iam",
		Layer:        "API",
		Method:       "IDOR",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /proxy HTTP/1.1",
		ResponseBody: `{"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
	})
	if !v.Accepted || len(v.Warnings) != 2 || v.CalibratedLossUSD != 800_000 {
		t.Fatalf("expected non-blocking synonym normalization with L2_BACKEND calibrated loss, got %+v", v)
	}
}

func TestTwoSampleAutoVolatileMaskingM6Lite(t *testing.T) {
	// Two identical-principal control samples prove request_id and generated_at are volatile.
	base1 := `{"request_id":"req-aaa-1111","generated_at":"2026-12-05T10:00:01Z","patient":{"record":{"diagnosis":"healthy_baseline","insurance_policy":"POL-100001-A"}}}`
	base2 := `{"request_id":"req-bbb-2222","generated_at":"2026-12-05T10:00:02Z","patient":{"record":{"diagnosis":"healthy_baseline","insurance_policy":"POL-100001-A"}}}`

	// 1. Same principal probe differing ONLY in volatile fields must be REJECTED (0.0% FP!).
	benignProbe := `{"request_id":"req-ccc-3333","generated_at":"2026-12-05T10:00:03Z","patient":{"record":{"diagnosis":"healthy_baseline","insurance_policy":"POL-100001-A"}}}`
	vBenign := Evaluate(EvidenceBundle{
		TargetURL:         "https://health.example.com/api/v1/patients/101",
		Layer:             planner.LayerBackend,
		Method:            MethodConfigEnum,
		HTTPMethod:        "GET",
		StatusCode:        200,
		RequestRaw:        "GET /api/v1/patients/101 HTTP/1.1\r\nAuthorization: Bearer tok_101",
		ResponseBody:      benignProbe,
		Baseline:          &ControlSample{StatusCode: 200, ResponseBody: base1, PrincipalID: "user-101"},
		SecondControlBody: base2,
	})
	if vBenign.Accepted {
		t.Fatalf("M6-Lite FP: volatile-only response was falsely accepted: %+v", vBenign)
	}

	// 2. Cross-tenant probe leaking non-allowlisted domain fields (diagnosis + insurance_policy) must be ACCEPTED.
	bolaProbe := `{"request_id":"req-ddd-4444","generated_at":"2026-12-05T10:00:04Z","patient":{"record":{"diagnosis":"Stage-II Cardiac Arrhythmia","insurance_policy":"POL-994821-Z"}}}`
	vBOLA := Evaluate(EvidenceBundle{
		TargetURL:         "https://health.example.com/api/v1/patients/202",
		Layer:             planner.LayerBackend,
		Method:            MethodConfigEnum,
		HTTPMethod:        "GET",
		StatusCode:        200,
		RequestRaw:        "GET /api/v1/patients/202 HTTP/1.1\r\nAuthorization: Bearer tok_101",
		ResponseBody:      bolaProbe,
		Baseline:          &ControlSample{StatusCode: 200, ResponseBody: base1, PrincipalID: "user-101"},
		SecondControlBody: base2,
	})
	if !vBOLA.Accepted {
		t.Fatalf("M6-Lite FN: cross-tenant novel-schema BOLA was rejected: %+v", vBOLA)
	}
}

func TestEvaluateWithOptionsWireWitness(t *testing.T) {
	baseEv := EvidenceBundle{
		TargetURL:    "https://vault.example.com/v1/secret/prod",
		Layer:        planner.LayerSupplyAccess,
		Method:       MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /v1/secret/prod HTTP/1.1\r\nHost: vault.example.com\r\n\r\n",
		ResponseBody: `{"vault_token":"s.prod123","database_url":"postgres://prod"}`,
	}

	// 1. Nil WireWitness remains cpr1-compatible and fails RequireWireAttested.
	v1, err := proof.OpenVault(filepath.Join(t.TempDir(), "v1"), "wire-nil", "exp-wire-nil")
	if err != nil {
		t.Fatalf("OpenVault v1: %v", err)
	}
	resNil := EvaluateWithOptions(baseEv, EvalOptions{
		ProofVault:  v1,
		ProjectSlug: "wire-nil",
	})
	if !resNil.Accepted || resNil.Receipt == nil || resNil.Receipt.ReceiptHash == "" {
		t.Fatalf("expected accepted sealed verdict with nil WireWitness, got %+v", resNil)
	}
	b1, err := v1.ExportBundle(true)
	if err != nil {
		t.Fatalf("ExportBundle v1: %v", err)
	}
	if rep := proof.VerifyBundle(b1, ""); !rep.Verified {
		t.Fatalf("VerifyBundle v1 failed: %+v", rep)
	}
	if len(b1.Receipts) != 1 || b1.Receipts[0].WireWitness != nil {
		t.Fatalf("expected nil WireWitness on cpr1 receipt, got %+v", b1.Receipts)
	}
	if rep := proof.VerifyBundleWithOptions(b1, proof.VerifyOptions{RequireWireAttested: true}); rep.Verified {
		t.Fatalf("expected RequireWireAttested to reject nil WireWitness receipt")
	}

	// 2. Non-nil WireWitness seals into cpr2 and passes RequireWireAttested.
	v2, err := proof.OpenVault(filepath.Join(t.TempDir(), "v2"), "wire-attested", "exp-wire-attested")
	if err != nil {
		t.Fatalf("OpenVault v2: %v", err)
	}
	ww := &proof.WireWitness{
		CaptureSource:     proof.CaptureSourceProxyWire,
		CaptureID:         "cap-0123456789abcdef",
		TLSSNI:            "vault.example.com",
		TLSPeerCertSHA256: strings.Repeat("a", 64),
		PeerIP:            "203.0.113.10",
		WireReqSHA256:     strings.Repeat("b", 64),
		WireRespSHA256:    strings.Repeat("c", 64),
	}
	resWire := EvaluateWithOptions(baseEv, EvalOptions{
		ProofVault:  v2,
		ProjectSlug: "wire-attested",
		WireWitness: ww,
	})
	if !resWire.Accepted || resWire.Receipt == nil || resWire.Receipt.ReceiptHash == "" {
		t.Fatalf("expected accepted sealed verdict with WireWitness, got %+v", resWire)
	}
	b2, err := v2.ExportBundle(true)
	if err != nil {
		t.Fatalf("ExportBundle v2: %v", err)
	}
	if rep := proof.VerifyBundleWithOptions(b2, proof.VerifyOptions{RequireWireAttested: true}); !rep.Verified || rep.WireAttestedCount != 1 {
		t.Fatalf("expected RequireWireAttested verification to pass with 1 attested receipt, got %+v", rep)
	}
	if b2.Receipts[0].WireWitness == nil || b2.Receipts[0].WireWitness.CaptureID != ww.CaptureID {
		t.Fatalf("expected persisted WireWitness capture_id %q, got %+v", ww.CaptureID, b2.Receipts[0].WireWitness)
	}
}

func TestSessionEvaluateMapsSemanticMethodsToCanonicalBanditArmsWR06(t *testing.T) {
	sess := NewSession("wr06-bandit-arms", planner.Compute(planner.PlanRequest{
		TargetURL: "https://api.example.com",
		BudgetUSD: 50,
	}, nil))
	v := sess.EvaluateWithOptions(EvidenceBundle{
		TargetURL:    "https://api.example.com/proxy?url=http://169.254.169.254/latest/meta-data/iam",
		Layer:        "API",
		Method:       "IDOR",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /proxy HTTP/1.1",
		ResponseBody: `{"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
	}, EvalOptions{})
	if !v.Accepted {
		t.Fatalf("expected accepted verdict, got %+v", v)
	}

	snap := sess.BanditSnapshot()
	foundCanonical := false
	for _, arm := range snap.Arms {
		if arm.Key.Method == "AUTHZ" || arm.Key.Method == "IDOR" {
			t.Fatalf("WR-06: semantic method leaked into orphan bandit arm: %+v", arm.Key)
		}
		if arm.Key.Layer == planner.LayerBackend && arm.Key.Method == MethodConfigEnum && arm.Hits > 0 {
			foundCanonical = true
		}
	}
	if !foundCanonical {
		t.Fatalf("WR-06: expected IDOR hit recorded on canonical (L2_BACKEND, M2_CONFIG_ENUM) arm, got arms=%+v", snap.Arms)
	}
}
