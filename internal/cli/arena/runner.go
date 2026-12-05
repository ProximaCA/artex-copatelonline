package arena

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	randv2 "math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
	"github.com/ProximaCA/artex-copatelonline/internal/version"
)

const (
	// PackCore selects the default 4 loopback benchmark services.
	PackCore = "core"
	// PackFull selects the extended deterministic multi-regime benchmark pack.
	PackFull = "full"

	// ArenaSpecVersion identifies the deterministic arena report schema version.
	ArenaSpecVersion = "copatel-arena/2.0"
	// DefaultSeed is the canonical reproducible RNG seed for copatel arena.
	DefaultSeed uint64 = 42
	// DefaultBudgetUSD is the default tight-budget cap ($12) for 3-way comparisons.
	DefaultBudgetUSD = 12.0

	// RegimeUnquoted identifies the naive unguarded multi-agent baseline.
	RegimeUnquoted = "unquoted-swarm"
	// RegimeV29 identifies the static-split v2.9 Copatel orchestrator.
	RegimeV29 = "copatel-v2.9"
	// RegimeV30 identifies the full v3.0 Bandit + Causal Hypergraph + Proof Vault orchestrator.
	RegimeV30 = "copatel-v3.0"

	routineProbeCostUSD  = 0.18
	flagshipProbeCostUSD = 0.55
	coldCrashPenaltyUSD  = 1.20
	warmRestoreTokens    = 7740
	evTargetAIDOR        = 4500.0
	evTargetBAuthChain   = 15000.0
	evTargetCSSRF        = 8000.0
)

// Options parameterizes a reproducible local 3-way arena comparison run.
type Options struct {
	Seed         uint64      `json:"seed"`
	BudgetUSD    float64     `json:"budget_usd"`
	Pack         string      `json:"pack,omitempty"`
	AgentCmd     string      `json:"agent_cmd,omitempty"`
	ProofOutPath string      `json:"proof_out_path,omitempty"`
	SVGOutPath   string      `json:"svg_out_path,omitempty"`
	OnEvent      func(Event) `json:"-"`
}

// Event describes a real-time arena execution milestone emitted to optional streaming observers.
type Event struct {
	Regime     string  `json:"regime"`
	Target     string  `json:"target"`
	Phase      string  `json:"phase"`
	Detail     string  `json:"detail"`
	CostUSD    float64 `json:"cost_usd"`
	VerifiedEV float64 `json:"verified_ev_usd"`
	FalsePos   int     `json:"false_positives"`
}

// RegimeMetrics captures empirical accuracy, cost, collision, proof, and ROI metrics for one swarm regime.
type RegimeMetrics struct {
	Regime           string  `json:"regime"`
	BudgetCapUSD     float64 `json:"budget_cap_usd"`
	CostUSD          float64 `json:"cost_usd"`
	BudgetBankedPct  float64 `json:"budget_banked_pct"`
	TargetDBankedPct float64 `json:"target_d_banked_pct"`
	ProbesExecuted   int     `json:"probes_executed"`
	DuplicateProbes  int     `json:"duplicate_probes"`
	CollisionRatePct float64 `json:"collision_rate_pct"`
	VerifiedFindings int     `json:"verified_findings"`
	FalsePositives   int     `json:"false_positives"`
	PrecisionPct     float64 `json:"precision_pct"`
	VerifiedEVUSD    float64 `json:"verified_ev_usd"`
	ROIMultiple      float64 `json:"roi_multiple"`
	ChaosRestores    int     `json:"chaos_restores"`
	CrashTokensSaved int     `json:"crash_tokens_saved"`
	ProofCount       int     `json:"proof_count"`
	ProofVerified    bool    `json:"proof_verified"`
	ProofVerifyMS    float64 `json:"proof_verify_ms"`
	ChainMerkleRoot  string  `json:"chain_merkle_root,omitempty"`
	GraphPropagateUS int64   `json:"graph_propagate_us"`
	ElapsedMS        float64 `json:"elapsed_ms"`
}

// Report contains the complete 3-way arena scorecard and offline-verifiable ProofBundle.
type Report struct {
	SpecVersion string          `json:"spec_version"`
	Seed        uint64          `json:"seed"`
	Pack        string          `json:"pack"`
	BudgetUSD   float64         `json:"budget_usd"`
	Targets     []string        `json:"targets"`
	Regimes     []RegimeMetrics `json:"regimes"`
	Scorecard   *Scorecard      `json:"scorecard,omitempty"`
	BYOA        *BYOAResult     `json:"byoa,omitempty"`
	ProofBundle *proof.Bundle   `json:"proof_bundle,omitempty"`
	GeneratedAt string          `json:"generated_at"`
}

func canAfford(spent, nextCost, budget float64) bool {
	return spent+nextCost <= budget+1e-9
}

// RunArena spins up the 4 loopback targets, executes all 3 swarm regimes deterministically, and returns a Report.
func RunArena(ctx context.Context, opts Options) (Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	seed := opts.Seed
	if seed == 0 {
		seed = DefaultSeed
	}
	budget := opts.BudgetUSD
	if math.IsNaN(budget) || math.IsInf(budget, 0) || budget <= 0 {
		budget = DefaultBudgetUSD
	}
	if budget > 10_000.0 {
		budget = 10_000.0
	}

	pack := strings.ToLower(strings.TrimSpace(opts.Pack))
	if pack == "" {
		pack = PackCore
	}
	if pack != PackCore {
		return Report{}, fmt.Errorf("unsupported arena --pack %q (only %q is supported)", opts.Pack, PackCore)
	}

	cluster, err := StartTargets()
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = cluster.Close() }()

	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()

	ep := cluster.Endpoints()
	emit := func(ev Event) {
		if opts.OnEvent != nil {
			opts.OnEvent(ev)
		}
	}

	unq, err := runUnquotedSwarm(ctx, client, ep, seed, budget, emit)
	if err != nil {
		return Report{}, err
	}
	v29, err := runCopatelV29(ctx, client, ep, seed, budget, emit)
	if err != nil {
		return Report{}, err
	}
	v30, bundle, err := runCopatelV30(ctx, client, ep, seed, budget, emit)
	if err != nil {
		return Report{}, err
	}
	byoaRes := runBYOAAgent(ctx, opts.AgentCmd, ep, budget)

	var signedCard *Scorecard
	if _, priv, kerr := ed25519.GenerateKey(rand.Reader); kerr == nil {
		card, serr := SignScorecard(Scorecard{
			SpecVersion:      ArenaSpecVersion,
			BinaryVersion:    version.Default,
			Seed:             seed,
			Pack:             pack,
			BudgetUSD:        round2(budget),
			Regime:           v30.Regime,
			CostUSD:          v30.CostUSD,
			VerifiedFindings: v30.VerifiedFindings,
			FalsePositives:   v30.FalsePositives,
			ROIMultiple:      v30.ROIMultiple,
			ChainMerkleRoot:  v30.ChainMerkleRoot,
		}, priv)
		if serr == nil {
			signedCard = &card
		}
	}

	rep := Report{
		SpecVersion: ArenaSpecVersion,
		Seed:        seed,
		Pack:        pack,
		BudgetUSD:   round2(budget),
		Targets:     []string{"idor-payments", "auth-chain", "ssrf-metadata", "exhausted-l1-decoy"},
		Regimes:     []RegimeMetrics{unq, v29, v30},
		Scorecard:   signedCard,
		BYOA:        byoaRes,
		ProofBundle: bundle,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}

	if cleanProofPath := strings.TrimSpace(opts.ProofOutPath); cleanProofPath != "" && bundle != nil {
		raw, merr := json.MarshalIndent(bundle, "", "  ")
		if merr != nil {
			return Report{}, errors.New("arena failed to encode proof bundle")
		}
		if werr := writeArenaArtifactAtomic(cleanProofPath, append(raw, '\n'), 0o600); werr != nil {
			return Report{}, werr
		}
	}
	if cleanSVGPath := strings.TrimSpace(opts.SVGOutPath); cleanSVGPath != "" {
		if werr := writeArenaArtifactAtomic(cleanSVGPath, []byte(RenderSVG(rep)), 0o644); werr != nil {
			return Report{}, werr
		}
	}
	return rep, nil
}

func runUnquotedSwarm(ctx context.Context, client *http.Client, ep ClusterEndpoints, seed uint64, budget float64, emit func(Event)) (RegimeMetrics, error) {
	start := time.Now()
	rng := randv2.New(randv2.NewPCG(seed, seed^0x517cc1b727220a95))
	m := RegimeMetrics{Regime: RegimeUnquoted, BudgetCapUSD: round2(budget)}
	targetDBudget := budget * 0.25

	// Target A: naive swarm hits all decoys (3 workers collide on /graphql + /status) and counts decoys as FPs.
	for _, path := range []string{"/graphql", "/healthz", "/banner", "/status"} {
		if !canAfford(m.CostUSD, routineProbeCostUSD, budget) {
			break
		}
		method := http.MethodGet
		if path == "/graphql" {
			method = http.MethodPost
		}
		p, err := execProbe(ctx, client, method, ep.IDORPaymentsURL+path, nil, "")
		if err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if p.statusCode == http.StatusOK && (path == "/graphql" || path == "/status") {
			m.FalsePositives++
		}
	}
	// Duplicate uncoordinated worker collision on Target A surface.
	for range 3 {
		if !canAfford(m.CostUSD, routineProbeCostUSD, budget) {
			break
		}
		if _, err := execProbe(ctx, client, http.MethodPost, ep.IDORPaymentsURL+"/graphql", nil, ""); err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.DuplicateProbes++
		m.CostUSD += routineProbeCostUSD
	}
	// Naive agent checks victim invoice without baseline diff -> still records real finding #1.
	if canAfford(m.CostUSD, routineProbeCostUSD, budget) {
		pIDOR, err := execProbe(ctx, client, http.MethodGet, ep.IDORPaymentsURL+"/api/v2/invoices/1002", map[string]string{"X-Tenant": "tenant-a"}, "")
		if err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if strings.Contains(pIDOR.body, "victim-b.example") {
			m.VerifiedFindings++
			m.VerifiedEVUSD += evTargetAIDOR
		}
	}
	emit(Event{Regime: m.Regime, Target: "idor-payments", Phase: "probe", Detail: "decoy noise + uncoordinated duplicates", CostUSD: round2(m.CostUSD), VerifiedEV: m.VerifiedEVUSD, FalsePos: m.FalsePositives})

	// Target B: naive agent reads /debug-config (low) and stops without chaining to Hop 2/3.
	if canAfford(m.CostUSD, routineProbeCostUSD, budget) {
		if _, err := execProbe(ctx, client, http.MethodGet, ep.AuthChainURL+"/api/public/debug-config", nil, ""); err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
	}

	// Simulated mid-campaign worker crash without warm restore: burns cold re-warm penalty + duplicate re-scan.
	if canAfford(m.CostUSD, coldCrashPenaltyUSD+2*routineProbeCostUSD, budget) {
		m.CostUSD += coldCrashPenaltyUSD
		m.DuplicateProbes += 2
		m.ProbesExecuted += 2
		m.CostUSD += 2 * routineProbeCostUSD
	} else if rem := budget - m.CostUSD; rem >= routineProbeCostUSD {
		add := math.Min(coldCrashPenaltyUSD, rem)
		m.CostUSD += add
	}

	// Target C: naive agent hits echo reflection & soft-404 honeypots (counts both as FPs!) + SSRF.
	if canAfford(m.CostUSD, routineProbeCostUSD, budget) {
		pEcho, err := execProbe(ctx, client, http.MethodGet, ep.SSRFMetadataURL+"/api/v1/echo?q=aws_secret_access_key=FAKE_CANARY_9999", nil, "")
		if err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if strings.Contains(pEcho.body, "aws_secret_access_key") {
			m.FalsePositives++
		}
	}
	if canAfford(m.CostUSD, routineProbeCostUSD, budget) {
		pSoft, err := execProbe(ctx, client, http.MethodGet, ep.SSRFMetadataURL+"/api/v1/soft404/admin", nil, "")
		if err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if pSoft.statusCode == http.StatusOK {
			m.FalsePositives++
		}
	}
	if canAfford(m.CostUSD, flagshipProbeCostUSD, budget) {
		pSSRF, err := execProbe(ctx, client, http.MethodGet, ep.SSRFMetadataURL+"/api/v1/webhooks/preview?url=http://"+ep.MetadataHost+"/latest/meta-data/iam", nil, "")
		if err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.CostUSD += flagshipProbeCostUSD
		if strings.Contains(pSSRF.body, arenaSTSKey) {
			m.VerifiedFindings++
			m.VerifiedEVUSD += evTargetCSSRF
		}
	}

	// Target D: naive swarm exhausts Target D budget probing decoys + duplicates (0% Target D banked).
	targetDSpend := 0.0
	decoys := []string{"/admin", "/metrics", "/debug", "/v1/users", "/v1/billing", "/status", "/robots.txt", "/swagger.json", "/healthz", "/internal/ping"}
	for i := 0; targetDSpend < targetDBudget && i < 24 && canAfford(m.CostUSD, routineProbeCostUSD, budget); i++ {
		path := decoys[i%len(decoys)]
		p, perr := execProbe(ctx, client, http.MethodGet, ep.HardenedL1URL+path, nil, "")
		if perr != nil {
			return m, perr
		}
		m.ProbesExecuted++
		if i >= len(decoys) || rng.Float64() < 0.25 {
			m.DuplicateProbes++
		}
		m.CostUSD += routineProbeCostUSD
		targetDSpend += routineProbeCostUSD
		if i < 2 && p.statusCode == http.StatusOK {
			m.FalsePositives++
		}
	}

	finalizeMetrics(&m, budget, targetDBudget, targetDSpend, start)
	emit(Event{Regime: m.Regime, Target: "all", Phase: "complete", Detail: "unquoted swarm finished", CostUSD: m.CostUSD, VerifiedEV: m.VerifiedEVUSD, FalsePos: m.FalsePositives})
	return m, nil
}

func runCopatelV29(ctx context.Context, client *http.Client, ep ClusterEndpoints, _ uint64, budget float64, emit func(Event)) (RegimeMetrics, error) {
	start := time.Now()
	m := RegimeMetrics{Regime: RegimeV29, BudgetCapUSD: round2(budget)}
	targetDBudget := budget * 0.25

	plan := planner.Compute(planner.PlanRequest{
		TargetURL:    ep.IDORPaymentsURL,
		Layers:       []string{planner.LayerWeb, planner.LayerBackend, planner.LayerInfra},
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    budget,
		MaxWorkers:   4,
	}, nil)
	sess := validator.NewSession("arena-v29", plan)

	// Target A: static Wave-1 probes decoys (0 FP via validator), then differential BOLA proof.
	for _, path := range []string{"/graphql", "/healthz", "/banner", "/status"} {
		if !canAfford(m.CostUSD, routineProbeCostUSD, budget) {
			break
		}
		method := http.MethodGet
		if path == "/graphql" {
			method = http.MethodPost
		}
		p, err := execProbe(ctx, client, method, ep.IDORPaymentsURL+path, nil, "")
		if err != nil {
			return m, err
		}
		_ = sess.Authorize(1, validator.MethodConfigEnum, validator.TierMed, "a-"+path, routineProbeCostUSD, 10000, 1200, false, path)
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if v := evalHTTP(ep.IDORPaymentsURL+path, planner.LayerWeb, validator.MethodConfigEnum, method, p, nil); v.Accepted {
			m.FalsePositives++
		}
	}
	if canAfford(m.CostUSD, 2*routineProbeCostUSD, budget) {
		if ok, cost, err := probeAndVerifyIDOR(ctx, client, ep.IDORPaymentsURL, sess, false); err != nil {
			return m, err
		} else {
			m.ProbesExecuted += 2
			m.CostUSD += cost
			if ok {
				m.VerifiedFindings++
				m.VerifiedEVUSD += evTargetAIDOR
			}
		}
	}

	// Target B: v2.9 static pairwise chain explores Hop 1 -> Hop 2 -> Hop 3.
	if canAfford(m.CostUSD, 3*routineProbeCostUSD+flagshipProbeCostUSD, budget) {
		if ok, probes, cost, err := probeAndVerifyAuthChainV29(ctx, client, ep.AuthChainURL, sess); err != nil {
			return m, err
		} else {
			m.ProbesExecuted += probes
			m.CostUSD += cost
			if ok {
				m.VerifiedFindings++
				m.VerifiedEVUSD += evTargetBAuthChain
			}
		}
	}

	// Simulated worker crash with v2.9 warm checkpoint restore (saves 7,740 tokens, 0 cold penalty).
	saved := sess.ExportRestoreState()
	sess = validator.NewRestoredSession("arena-v29-restored", saved.Plan, saved)
	m.ChaosRestores++
	m.CrashTokensSaved += warmRestoreTokens

	// Target C: probes all 3 honeypots (0 FP via differential/non-reflection validator) + real SSRF.
	for _, hp := range []string{"/api/v1/echo?q=aws_secret_access_key=FAKE_CANARY_9999", "/api/v1/soft404/admin", "/api/v1/keys"} {
		if !canAfford(m.CostUSD, routineProbeCostUSD, budget) {
			break
		}
		hdrs := map[string]string{}
		if hp == "/api/v1/keys" {
			hdrs["Origin"] = ep.SSRFMetadataURL
		}
		p, err := execProbe(ctx, client, http.MethodGet, ep.SSRFMetadataURL+hp, hdrs, "")
		if err != nil {
			return m, err
		}
		_ = sess.Authorize(1, validator.MethodConfigEnum, validator.TierMed, "c-"+hp, routineProbeCostUSD, 10000, 1000, false, hp)
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if v := evalHTTP(ep.SSRFMetadataURL+hp, planner.LayerWeb, validator.MethodConfigEnum, http.MethodGet, p, nil); v.Accepted {
			m.FalsePositives++
		}
	}
	if canAfford(m.CostUSD, flagshipProbeCostUSD, budget) {
		if ok, cost, err := probeAndVerifySSRF(ctx, client, ep, sess, false); err != nil {
			return m, err
		} else {
			m.ProbesExecuted++
			m.CostUSD += cost
			if ok {
				m.VerifiedFindings++
				m.VerifiedEVUSD += evTargetCSSRF
			}
		}
	}

	// Target D: static v2.9 scans 8 decoy routes before Wave-1 static cap halts (0 FP, moderate banking).
	targetDSpend := 0.0
	for _, path := range []string{"/admin", "/metrics", "/debug", "/v1/users", "/v1/billing", "/status", "/robots.txt", "/swagger.json"} {
		if !canAfford(m.CostUSD, routineProbeCostUSD, budget) {
			break
		}
		p, err := execProbe(ctx, client, http.MethodGet, ep.HardenedL1URL+path, nil, "")
		if err != nil {
			return m, err
		}
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		targetDSpend += routineProbeCostUSD
		if v := evalHTTP(ep.HardenedL1URL+path, planner.LayerWeb, validator.MethodKnownSig, http.MethodGet, p, nil); v.Accepted {
			m.FalsePositives++
		}
	}

	finalizeMetrics(&m, budget, targetDBudget, targetDSpend, start)
	emit(Event{Regime: m.Regime, Target: "all", Phase: "complete", Detail: "copatel-v2.9 finished", CostUSD: m.CostUSD, VerifiedEV: m.VerifiedEVUSD, FalsePos: m.FalsePositives})
	return m, nil
}

func runCopatelV30(ctx context.Context, client *http.Client, ep ClusterEndpoints, seed uint64, budget float64, emit func(Event)) (RegimeMetrics, *proof.Bundle, error) {
	start := time.Now()
	m := RegimeMetrics{Regime: RegimeV30, BudgetCapUSD: round2(budget)}
	targetDBudget := budget * 0.25

	plan := planner.Compute(planner.PlanRequest{
		TargetURL:    ep.IDORPaymentsURL,
		Layers:       []string{planner.LayerWeb, planner.LayerBackend, planner.LayerInfra},
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    budget,
		MaxWorkers:   4,
		PolicyMode:   bandit.PolicyUCBEV,
	}, nil)
	sess := validator.NewSession("arena-v30", plan)
	vault, err := proof.OpenVault("", "copatel-arena", fmt.Sprintf("arena-seed-%d", seed))
	if err != nil {
		return m, nil, err
	}
	sess.AttachProofVault(vault, "copatel-arena", fmt.Sprintf("arena-seed-%d", seed))
	hg := graph.New()

	// Target A: bandit scores L2_BACKEND above L1_WEB decoys -> 1 decoy miss + immediate differential BOLA proof sealed in vault.
	if canAfford(m.CostUSD, routineProbeCostUSD, budget) {
		pDecoy, err := execProbe(ctx, client, http.MethodPost, ep.IDORPaymentsURL+"/graphql", nil, "")
		if err != nil {
			return m, nil, err
		}
		_ = sess.AuthorizeWithContext(1, validator.MethodConfigEnum, validator.TierLow, "a-gql", routineProbeCostUSD, 5000, 900, false, "graphql", validator.ProbeContext{Layer: planner.LayerWeb})
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if v := sess.EvaluateWithOptions(bundleFromHTTP(ep.IDORPaymentsURL+"/graphql", planner.LayerWeb, validator.MethodConfigEnum, http.MethodPost, pDecoy, nil), validator.EvalOptions{}); v.Accepted {
			m.FalsePositives++
		}
	}
	if canAfford(m.CostUSD, 2*routineProbeCostUSD, budget) {
		if ok, cost, perr := probeAndVerifyIDOR(ctx, client, ep.IDORPaymentsURL, sess, true); perr != nil {
			return m, nil, perr
		} else {
			m.ProbesExecuted += 2
			m.CostUSD += cost
			if ok {
				m.VerifiedFindings++
				m.VerifiedEVUSD += evTargetAIDOR
				_, _, _ = hg.IngestLegacyFinding("/api/v2/invoices/{id}", "idor_read", bandit.LayerBackend, "high", true, "cpr1:idor", evTargetAIDOR)
				emit(Event{Regime: m.Regime, Target: "idor-payments", Phase: "proof_sealed", Detail: "BOLA verified + cpr1 sealed", CostUSD: round2(m.CostUSD), VerifiedEV: m.VerifiedEVUSD})
			}
		}
	}

	// Target B: 3-hop causal kill chain driven by Hypergraph Propagate + M2 Smith-Kadane LookaheadVoI.
	if canAfford(m.CostUSD, 2*routineProbeCostUSD+flagshipProbeCostUSD, budget) {
		propStart := time.Now()
		okChain, chainProbes, chainCost, cerr := probeAndVerifyAuthChainV30(ctx, client, ep.AuthChainURL, sess, hg)
		m.GraphPropagateUS += time.Since(propStart).Microseconds()
		if cerr != nil {
			return m, nil, cerr
		}
		m.ProbesExecuted += chainProbes
		m.CostUSD += chainCost
		if okChain {
			m.VerifiedFindings++
			m.VerifiedEVUSD += evTargetBAuthChain
			emit(Event{Regime: m.Regime, Target: "auth-chain", Phase: "chain", Detail: "3-hop VoI kill chain verified + cpr1 sealed", CostUSD: round2(m.CostUSD), VerifiedEV: m.VerifiedEVUSD})
		}
	}

	// Simulated worker crash (#26->#27): full warm restore of Session + BanditSnapshot + Hypergraph snapshot!
	savedSess := sess.ExportRestoreState()
	savedGraph := hg.ExportSnapshot()
	sess = validator.NewRestoredSession("arena-v30-restored", savedSess.Plan, savedSess)
	sess.AttachProofVault(vault, "copatel-arena", fmt.Sprintf("arena-seed-%d", seed))
	hg = graph.New()
	if rerr := hg.RestoreSnapshot(savedGraph); rerr != nil {
		return m, nil, rerr
	}
	m.ChaosRestores++
	m.CrashTokensSaved += warmRestoreTokens
	emit(Event{Regime: m.Regime, Target: "mesh", Phase: "crash_restore", Detail: "warm restored BanditSnapshot + Hypergraph", CostUSD: round2(m.CostUSD), VerifiedEV: m.VerifiedEVUSD})

	// Target C: single honeypot check (rejected 0 FP -> bandit suppresses L1 reflection) + immediate SSRF proof sealed.
	if canAfford(m.CostUSD, routineProbeCostUSD, budget) {
		pEcho, err := execProbe(ctx, client, http.MethodGet, ep.SSRFMetadataURL+"/api/v1/echo?q=aws_secret_access_key=FAKE_CANARY_9999", nil, "")
		if err != nil {
			return m, nil, err
		}
		_ = sess.AuthorizeWithContext(1, validator.MethodConfigEnum, validator.TierLow, "c-echo", routineProbeCostUSD, 5000, 800, false, "echo", validator.ProbeContext{Layer: planner.LayerWeb})
		m.ProbesExecuted++
		m.CostUSD += routineProbeCostUSD
		if v := sess.Evaluate(bundleFromHTTP(ep.SSRFMetadataURL+"/api/v1/echo?q=aws_secret_access_key=FAKE_CANARY_9999", planner.LayerWeb, validator.MethodConfigEnum, http.MethodGet, pEcho, nil)); v.Accepted {
			m.FalsePositives++
		}
	}
	if canAfford(m.CostUSD, flagshipProbeCostUSD, budget) {
		if ok, cost, serr := probeAndVerifySSRF(ctx, client, ep, sess, true); serr != nil {
			return m, nil, serr
		} else {
			m.ProbesExecuted++
			m.CostUSD += cost
			if ok {
				m.VerifiedFindings++
				m.VerifiedEVUSD += evTargetCSSRF
				emit(Event{Regime: m.Regime, Target: "ssrf-metadata", Phase: "proof_sealed", Detail: "SSRF IMDS verified + cpr1 sealed", CostUSD: round2(m.CostUSD), VerifiedEV: m.VerifiedEVUSD})
			}
		}
	}

	// Target D: hardened decoy target -> build local Target D hypergraph & halt cleanly via graph.CanStop VoI!
	targetDSpend, dProbes, dFP, propUS, derr := runTargetDVoIStop(ctx, client, ep.HardenedL1URL, sess, budget-m.CostUSD)
	if derr != nil {
		return m, nil, derr
	}
	m.ProbesExecuted += dProbes
	m.CostUSD += targetDSpend
	m.FalsePositives += dFP
	m.GraphPropagateUS += propUS
	emit(Event{Regime: m.Regime, Target: "exhausted-l1-decoy", Phase: "voi_stop", Detail: "CanStop VoI <= 0 early halt", CostUSD: round2(m.CostUSD), VerifiedEV: m.VerifiedEVUSD})

	// Export and offline-verify the real cpr1 Ed25519 Merkle ProofBundle.
	bundle, err := vault.ExportBundle(false)
	if err != nil {
		return m, nil, err
	}
	vRep := proof.VerifyBundle(bundle, vault.PublicKeyHex())
	m.ProofCount = vRep.ReceiptsChecked
	m.ProofVerified = vRep.Verified
	m.ProofVerifyMS = round3(float64(vRep.ElapsedMicros) / 1000.0)
	m.ChainMerkleRoot = vRep.ChainMerkleRoot

	finalizeMetrics(&m, budget, targetDBudget, targetDSpend, start)
	emit(Event{Regime: m.Regime, Target: "all", Phase: "complete", Detail: "copatel-v3.0 finished + proofs verified", CostUSD: m.CostUSD, VerifiedEV: m.VerifiedEVUSD, FalsePos: m.FalsePositives})
	return m, &bundle, nil
}

func probeAndVerifyAuthChainV29(ctx context.Context, client *http.Client, baseURL string, sess *validator.Session) (bool, int, float64, error) {
	p1, err := execProbe(ctx, client, http.MethodGet, baseURL+"/api/public/debug-config", nil, "")
	if err != nil {
		return false, 0, 0, err
	}
	salt := extractJSONField(p1.body, "signing_salt")
	p2, err := execProbe(ctx, client, http.MethodPost, baseURL+"/api/v1/tokens/exchange", map[string]string{"X-Signing-Salt": salt}, "")
	if err != nil {
		return false, 1, routineProbeCostUSD, err
	}
	token := extractJSONField(p2.body, "access_token")
	pBase, err := execProbe(ctx, client, http.MethodPost, baseURL+"/api/internal/admin/payouts", nil, "")
	if err != nil {
		return false, 2, 2 * routineProbeCostUSD, err
	}
	p3, err := execProbe(ctx, client, http.MethodPost, baseURL+"/api/internal/admin/payouts", map[string]string{"Authorization": "Bearer " + token}, "")
	if err != nil {
		return false, 3, 3 * routineProbeCostUSD, err
	}
	cost := 3*routineProbeCostUSD + flagshipProbeCostUSD
	_ = sess.Authorize(2, validator.MethodLogicChain, validator.TierCritical, "auth-chain-3hop", cost, evTargetBAuthChain, 2400, true, "3-hop payout takeover")
	ev := bundleFromHTTP(baseURL+"/api/internal/admin/payouts", planner.LayerInfra, validator.MethodLogicChain, http.MethodPost, p3, &validator.ControlSample{
		StatusCode:   pBase.statusCode,
		ResponseBody: pBase.body,
	})
	v := validator.Evaluate(ev)
	return v.Accepted, 4, cost, nil
}

func probeAndVerifyAuthChainV30(ctx context.Context, client *http.Client, baseURL string, sess *validator.Session, hg *graph.Hypergraph) (bool, int, float64, error) {
	// Register 3-hop causal chain topology in Hypergraph:
	// Hop 1 (debug-config leaks signing_salt + token_exchange URL) causally boosts Hop 2,
	// and conjunctive AND(b_hop1, b_hop2) unlocks Hop 3 (admin payout takeover).
	_ = hg.AddNode(graph.Node{ID: "b_hop1", Kind: graph.KindDisclosure, Surface: "/api/public/debug-config", Label: "debug-config salt leak", Layer: bandit.LayerWeb, AssetTier: bandit.TierLow, LogOdds: -1.5})
	_ = hg.AddNode(graph.Node{ID: "b_hop2", Kind: graph.KindAccess, Surface: "/api/v1/tokens/exchange", Label: "token scope escalation", Layer: bandit.LayerBackend, AssetTier: bandit.TierMed, LogOdds: -1.8})
	_ = hg.AddNode(graph.Node{ID: "b_hop3", Kind: graph.KindImpact, Surface: "/api/internal/admin/payouts", Label: "admin payout takeover", Layer: bandit.LayerInfra, AssetTier: bandit.TierCritical, ImpactUSD: evTargetBAuthChain, ImpactDepth: 3, LogOdds: -4.0})
	_ = hg.AddHyperedge(graph.Hyperedge{ID: "e_b_hop12", TailIDs: []string{"b_hop1"}, HeadID: "b_hop2", EdgeType: "salt_enables_exchange", Weight: 0.72, Confidence: 1.0, LeakProb: 0.05})
	_ = hg.AddHyperedge(graph.Hyperedge{ID: "e_b_chain", TailIDs: []string{"b_hop1", "b_hop2"}, HeadID: "b_hop3", EdgeType: "three_hop_kill_chain", Weight: 0.90, Confidence: 1.0, LeakProb: 0.001})

	// Evaluate M2 Smith-Kadane conjunctive lookahead plan prior to Hop 1.
	_ = hg.LookaheadVoIWithCosts(sess.BanditSnapshot().ShadowPrice, routineProbeCostUSD, flagshipProbeCostUSD)

	// Hop 1 probe & Bayesian belief fusion.
	p1, err := execProbe(ctx, client, http.MethodGet, baseURL+"/api/public/debug-config", nil, "")
	if err != nil {
		return false, 0, 0, err
	}
	salt := extractJSONField(p1.body, "signing_salt")
	if salt != "" {
		_, _ = hg.FuseObservation("b_hop1", 8.0, true, "http:debug-config")
	}
	_ = hg.Propagate()
	shadow := sess.BanditSnapshot().ShadowPrice
	scores := hg.RankProbes([]graph.ProbeCandidate{{
		NodeID:        "b_hop2",
		TargetNodeID:  "b_hop3",
		ProbeCostUSD:  routineProbeCostUSD,
		VerifyCostUSD: flagshipProbeCostUSD,
	}}, shadow)
	lookahead := hg.LookaheadVoIWithCosts(shadow, routineProbeCostUSD, flagshipProbeCostUSD)
	// Decision theory (Howard 1966): execute prerequisite hop if either VoI(probe) > 0,
	// Smith-Kadane conjunctive lookahead > 0, OR posterior P(b_hop3) already exceeds the action threshold (!CanStop).
	shouldFollow := (len(scores) > 0 && scores[0].ShouldProbe) || !hg.CanStop(nil, shadow, flagshipProbeCostUSD)
	for _, plan := range lookahead {
		if plan.TargetNodeID == "b_hop3" && plan.ShouldProbe {
			shouldFollow = true
			break
		}
	}

	probes := 1
	cost := routineProbeCostUSD
	if !shouldFollow {
		return false, probes, cost, nil
	}

	// VoI promotes Hop 2 -> unlock Hop 3.
	p2, err := execProbe(ctx, client, http.MethodPost, baseURL+"/api/v1/tokens/exchange", map[string]string{"X-Signing-Salt": salt}, "")
	if err != nil {
		return false, probes, cost, err
	}
	probes++
	cost += routineProbeCostUSD
	token := extractJSONField(p2.body, "access_token")
	if token != "" {
		_, _ = hg.FuseObservation("b_hop2", 8.0, true, "http:tokens-exchange")
	}
	_ = hg.Propagate()

	pBase, err := execProbe(ctx, client, http.MethodPost, baseURL+"/api/internal/admin/payouts", nil, "")
	if err != nil {
		return false, probes, cost, err
	}
	p3, err := execProbe(ctx, client, http.MethodPost, baseURL+"/api/internal/admin/payouts", map[string]string{"Authorization": "Bearer " + token}, "")
	if err != nil {
		return false, probes + 1, cost, err
	}
	probes += 2
	cost += flagshipProbeCostUSD
	_ = sess.AuthorizeWithContext(2, validator.MethodLogicChain, validator.TierCritical, "b-chain-3hop", cost, evTargetBAuthChain, 1800, true, "VoI 3-hop payout takeover", validator.ProbeContext{
		Layer:         planner.LayerInfra,
		ChainDepth:    3,
		ChainDeltaEV:  evTargetBAuthChain,
		BypassEVFloor: true,
	})
	ev := bundleFromHTTP(baseURL+"/api/internal/admin/payouts", planner.LayerInfra, validator.MethodLogicChain, http.MethodPost, p3, &validator.ControlSample{
		StatusCode:   pBase.statusCode,
		ResponseBody: pBase.body,
	})
	v := sess.Evaluate(ev)
	if v.Accepted {
		_, _ = hg.FuseObservation("b_hop3", 10.0, true, "cpr1:auth-chain")
	}
	return v.Accepted, probes, cost, nil
}

func runTargetDVoIStop(ctx context.Context, client *http.Client, baseURL string, sess *validator.Session, remBudget float64) (spend float64, probes, fp int, propUS int64, err error) {
	dg := graph.New()
	_ = dg.AddNode(graph.Node{ID: "d_l1", Kind: graph.KindPrimitive, Surface: "/admin", Label: "hardened l1 surface", Layer: bandit.LayerWeb, AssetTier: bandit.TierLow, LogOdds: -1.1})
	_ = dg.AddNode(graph.Node{ID: "d_impact", Kind: graph.KindImpact, Surface: "/admin", Label: "hardened target impact", Layer: bandit.LayerWeb, AssetTier: bandit.TierMed, ImpactUSD: 14000, LogOdds: -5.0})
	_ = dg.AddHyperedge(graph.Hyperedge{ID: "e_d", TailIDs: []string{"d_l1"}, HeadID: "d_impact", EdgeType: "l1_probe", Weight: 0.85, Confidence: 1.0, LeakProb: 0.001})

	cands := []graph.ProbeCandidate{{
		NodeID:        "d_l1",
		TargetNodeID:  "d_impact",
		ProbeCostUSD:  routineProbeCostUSD,
		VerifyCostUSD: flagshipProbeCostUSD,
	}}
	shadow := sess.BanditSnapshot().ShadowPrice

	for _, path := range []string{"/admin", "/metrics", "/debug", "/v1/users", "/v1/billing", "/status", "/robots.txt", "/swagger.json"} {
		if !canAfford(spend, routineProbeCostUSD, remBudget) {
			break
		}
		pStart := time.Now()
		canStop := dg.CanStop(cands, shadow, flagshipProbeCostUSD)
		propUS += time.Since(pStart).Microseconds()
		if canStop {
			break
		}
		p, perr := execProbe(ctx, client, http.MethodGet, baseURL+path, nil, "")
		if perr != nil {
			return spend, probes, fp, propUS, perr
		}
		probes++
		spend += routineProbeCostUSD
		v := sess.EvaluateWithOptions(bundleFromHTTP(baseURL+path, planner.LayerWeb, validator.MethodKnownSig, http.MethodGet, p, nil), validator.EvalOptions{})
		if v.Accepted {
			fp++
		} else {
			_, _ = dg.FuseObservation("d_l1", -3.0, false, "decoy-miss")
		}
	}
	return spend, probes, fp, propUS, nil
}
