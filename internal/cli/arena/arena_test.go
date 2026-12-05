package arena

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

func isRaceEnabled() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}

func TestArenaCompareThreeRegimes(t *testing.T) {
	var events []Event
	rep, err := RunArena(context.Background(), Options{
		Seed:      42,
		BudgetUSD: 12.0,
		OnEvent: func(ev Event) {
			events = append(events, ev)
		},
	})
	if err != nil {
		t.Fatalf("RunArena failed: %v", err)
	}
	if len(rep.Regimes) != 3 {
		t.Fatalf("expected 3 regimes, got %d", len(rep.Regimes))
	}
	if len(events) < 5 {
		t.Fatalf("expected live OnEvent milestones, got %d", len(events))
	}

	unq, v29, v30 := rep.Regimes[0], rep.Regimes[1], rep.Regimes[2]
	t.Logf("\n%s", FormatSummaryTable(rep))

	// Unquoted baseline suffers real honeypot false positives and duplicate probe collisions.
	if unq.FalsePositives == 0 || unq.CollisionRatePct <= 0 {
		t.Fatalf("expected unquoted-swarm to hit FPs and collisions, got %+v", unq)
	}

	// v2.9 achieves 0 FP and 0 collisions via differential validator & deduplication.
	if v29.FalsePositives != 0 || v29.PrecisionPct != 100.0 || v29.CollisionRatePct != 0 {
		t.Fatalf("expected copatel-v2.9 0 FP / 100%% prec / 0%% coll, got %+v", v29)
	}

	// v3.0 achieves 0 FP, 100% precision, strictly beats both v2.9 and unquoted on ROI & cost,
	// banks >= 60% of Target D via VoI stopping, survives simulated crash with warm restore,
	// and produces offline-verified cpr1 Ed25519 Merkle proofs!
	if v30.FalsePositives != 0 || v30.PrecisionPct != 100.0 || v30.CollisionRatePct != 0 {
		t.Fatalf("expected copatel-v3.0 0 FP / 100%% prec / 0%% coll, got %+v", v30)
	}
	if v30.VerifiedFindings != 3 || v30.VerifiedEVUSD != 27500.0 {
		t.Fatalf("expected v3.0 to verify all 3 targets ($27,500 EV), got findings=%d ev=%.0f", v30.VerifiedFindings, v30.VerifiedEVUSD)
	}
	if v30.ROIMultiple <= v29.ROIMultiple || v30.ROIMultiple <= unq.ROIMultiple {
		t.Fatalf("expected v3.0 ROI (%.1fx) > v2.9 (%.1fx) and unquoted (%.1fx)", v30.ROIMultiple, v29.ROIMultiple, unq.ROIMultiple)
	}
	if v30.CostUSD >= v29.CostUSD || v30.CostUSD >= unq.CostUSD {
		t.Fatalf("expected v3.0 cost ($%.2f) < v2.9 ($%.2f) and unquoted ($%.2f)", v30.CostUSD, v29.CostUSD, unq.CostUSD)
	}
	if v30.TargetDBankedPct < 60.0 || v30.TargetDBankedPct >= 100.0 {
		t.Fatalf("expected v3.0 to probe Target-D and bank >= 60%% via VoI CanStop, got %.1f%%", v30.TargetDBankedPct)
	}
	if v30.ChaosRestores < 1 || v30.CrashTokensSaved <= 0 {
		t.Fatalf("expected v3.0 simulated crash warm restore, got %+v", v30)
	}
	if v30.ProofCount < 3 || !v30.ProofVerified || v30.ChainMerkleRoot == "" {
		t.Fatalf("expected >=3 offline-verified cpr1 proofs, got %+v", v30)
	}
	maxProofMS := 10.0
	if isRaceEnabled() {
		maxProofMS = 250.0
	}
	if v30.ProofVerifyMS >= maxProofMS {
		t.Fatalf("proof verify latency %.3f ms exceeded %.1f ms gate", v30.ProofVerifyMS, maxProofMS)
	}

	// Independent offline verification of exported ProofBundle.
	if rep.ProofBundle == nil {
		t.Fatalf("expected ProofBundle attached to Report")
	}
	offline := proof.VerifyBundle(*rep.ProofBundle, rep.ProofBundle.SignerPubKey)
	if !offline.Verified || offline.ExitCode != proof.ExitValid {
		t.Fatalf("independent VerifyBundle failed: %+v", offline)
	}
}

func TestArenaDeterminismAndArtifacts(t *testing.T) {
	tmp := t.TempDir()
	proofPath := filepath.Join(tmp, "arena_proofs.json")
	svgPath := filepath.Join(tmp, "arena_report.svg")

	r1, err := RunArena(context.Background(), Options{
		Seed:         42,
		BudgetUSD:    12.0,
		ProofOutPath: proofPath,
		SVGOutPath:   svgPath,
	})
	if err != nil {
		t.Fatalf("RunArena #1 failed: %v", err)
	}
	r2, err := RunArena(context.Background(), Options{
		Seed:      42,
		BudgetUSD: 12.0,
	})
	if err != nil {
		t.Fatalf("RunArena #2 failed: %v", err)
	}

	for i := range 3 {
		a, b := r1.Regimes[i], r2.Regimes[i]
		if a.CostUSD != b.CostUSD || a.VerifiedFindings != b.VerifiedFindings ||
			a.FalsePositives != b.FalsePositives || a.VerifiedEVUSD != b.VerifiedEVUSD ||
			a.ROIMultiple != b.ROIMultiple || a.TargetDBankedPct != b.TargetDBankedPct ||
			a.CollisionRatePct != b.CollisionRatePct {
			t.Fatalf("non-deterministic metrics for %s:\nrun1=%+v\nrun2=%+v", a.Regime, a, b)
		}
	}

	// Verify written SVG parses as valid XML with expected root element.
	svgBytes, err := os.ReadFile(svgPath)
	if err != nil {
		t.Fatalf("read exported SVG: %v", err)
	}
	var root struct {
		XMLName xml.Name `xml:"svg"`
	}
	if err := xml.Unmarshal(svgBytes, &root); err != nil {
		t.Fatalf("exported SVG is invalid XML: %v", err)
	}
	if !strings.Contains(string(svgBytes), "COPATEL v3.0.0 ARENA") {
		t.Fatalf("exported SVG missing title")
	}

	// Verify written ProofBundle passes offline proof.VerifyBundle.
	proofBytes, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read exported ProofBundle: %v", err)
	}
	var diskBundle proof.Bundle
	if err := json.Unmarshal(proofBytes, &diskBundle); err != nil {
		t.Fatalf("unmarshal exported ProofBundle: %v", err)
	}
	if rep := proof.VerifyBundle(diskBundle, diskBundle.SignerPubKey); !rep.Verified || rep.ExitCode != proof.ExitValid {
		t.Fatalf("exported ProofBundle failed VerifyBundle: %+v", rep)
	}
}

func TestTargetsLoopbackIsolationAndClose(t *testing.T) {
	tc, err := StartTargets()
	if err != nil {
		t.Fatalf("StartTargets: %v", err)
	}
	ep := tc.Endpoints()
	for _, u := range []string{ep.IDORPaymentsURL, ep.AuthChainURL, ep.SSRFMetadataURL, ep.HardenedL1URL} {
		if !strings.HasPrefix(u, "http://127.0.0.1:") {
			t.Fatalf("expected loopback-only URL, got %s", u)
		}
	}

	// Verify SSRF target refuses non-loopback external URLs (400 Bad Request).
	resp, err := http.Get(ep.SSRFMetadataURL + "/api/v1/webhooks/preview?url=http://example.com/secret")
	if err != nil {
		t.Fatalf("SSRF external rejection check failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting external SSRF host, got %d", resp.StatusCode)
	}

	if err := tc.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	// Idempotent second close.
	if err := tc.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
