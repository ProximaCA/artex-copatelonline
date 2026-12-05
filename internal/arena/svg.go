package arena

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RenderSVG renders a zero-dependency dark-theme 1200x675 publication SVG scoreboard comparing the 3 arena regimes.
func RenderSVG(r Report) string {
	var b strings.Builder
	b.Grow(6144)

	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 675" width="1200" height="675" role="img" aria-label="Copatel v3.0 Arena Benchmark">`)
	b.WriteString("\n<defs>")
	b.WriteString(`<linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">`)
	b.WriteString(`<stop offset="0%" stop-color="#070b14"/><stop offset="100%" stop-color="#0f172a"/>`)
	b.WriteString(`</linearGradient>`)
	b.WriteString(`<linearGradient id="v3Bar" x1="0%" y1="0%" x2="100%" y2="0%">`)
	b.WriteString(`<stop offset="0%" stop-color="#10b981"/><stop offset="100%" stop-color="#38bdf8"/>`)
	b.WriteString(`</linearGradient>`)
	b.WriteString("</defs>\n")

	b.WriteString(`<rect width="1200" height="675" fill="url(#bgGrad)"/>`)
	b.WriteString(`<rect x="24" y="20" width="1152" height="635" rx="14" fill="#0d1424" stroke="#1e293b" stroke-width="1.5"/>`)

	// Header banner.
	b.WriteString(`<text x="52" y="64" fill="#f8fafc" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="24" font-weight="700">COPATEL v3.0.0 ARENA — 3-WAY DETERMINISTIC BENCHMARK</text>`)
	sub := fmt.Sprintf("Seed %d  |  Cap $%.2f  |  4 Loopback Microservices  |  0 External Deps  |  Pure Go 1.26 Stdlib", r.Seed, r.BudgetUSD)
	fmt.Fprintf(&b, `<text x="52" y="92" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13">%s</text>`, html.EscapeString(sub))

	// Find max ROI & max EV for normalized bar charts.
	maxROI := 1.0
	maxCost := math.Max(1.0, r.BudgetUSD)
	for _, m := range r.Regimes {
		if m.ROIMultiple > maxROI {
			maxROI = m.ROIMultiple
		}
		if m.CostUSD > maxCost {
			maxCost = m.CostUSD
		}
	}

	// Left panel: ROI Multiple comparison bars.
	b.WriteString(`<rect x="52" y="118" width="530" height="230" rx="10" fill="#111a2e" stroke="#223252"/>`)
	b.WriteString(`<text x="72" y="148" fill="#38bdf8" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="14" font-weight="700">NET VERIFIED ROI (EV / $ SPENT)</text>`)

	barColors := map[string]string{
		RegimeUnquoted: "#fb7185",
		RegimeV29:      "#fbbf24",
		RegimeV30:      "url(#v3Bar)",
	}
	for i, m := range r.Regimes {
		y := 178 + i*54
		fill := barColors[m.Regime]
		if fill == "" {
			fill = "#38bdf8"
		}
		barW := math.Max(8.0, (m.ROIMultiple/maxROI)*310.0)
		fmt.Fprintf(&b, `<text x="72" y="%d" fill="#e2e8f0" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">%s</text>`, y, html.EscapeString(m.Regime))
		fmt.Fprintf(&b, `<rect x="215" y="%d" width="310" height="20" rx="5" fill="#1e293b"/>`, y-14)
		fmt.Fprintf(&b, `<rect x="215" y="%d" width="%.1f" height="20" rx="5" fill="%s"/>`, y-14, barW, fill)
		fmt.Fprintf(&b, `<text x="536" y="%d" fill="#f8fafc" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700" text-anchor="end">%.0fx</text>`, y, m.ROIMultiple)
		detail := fmt.Sprintf("$%.2f spent · $%.0f EV · %d verified", m.CostUSD, m.VerifiedEVUSD, m.VerifiedFindings)
		fmt.Fprintf(&b, `<text x="215" y="%d" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">%s</text>`, y+19, html.EscapeString(detail))
	}

	// Right panel: Precision, FP & Budget Banked.
	b.WriteString(`<rect x="606" y="118" width="542" height="230" rx="10" fill="#111a2e" stroke="#223252"/>`)
	b.WriteString(`<text x="626" y="148" fill="#34d399" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="14" font-weight="700">FALSE POSITIVES, COLLISIONS &amp; BUDGET BANKED</text>`)
	for i, m := range r.Regimes {
		y := 180 + i*54
		fpColor := "#34d399"
		if m.FalsePositives > 0 {
			fpColor = "#fb7185"
		}
		fmt.Fprintf(&b, `<text x="626" y="%d" fill="#e2e8f0" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">%s</text>`, y, html.EscapeString(m.Regime))
		line1 := fmt.Sprintf("FP: %d (%.1f%% prec)  |  Coll: %.1f%%", m.FalsePositives, m.PrecisionPct, m.CollisionRatePct)
		fmt.Fprintf(&b, `<text x="770" y="%d" fill="%s" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" font-weight="700">%s</text>`, y, fpColor, html.EscapeString(line1))
		line2 := fmt.Sprintf("Banked: %.1f%% overall · %.1f%% Target-D VoI · Restores: %d", m.BudgetBankedPct, m.TargetDBankedPct, m.ChaosRestores)
		fmt.Fprintf(&b, `<text x="770" y="%d" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">%s</text>`, y+18, html.EscapeString(line2))
	}

	// Summary table panel.
	b.WriteString(`<rect x="52" y="370" width="1096" height="170" rx="10" fill="#111a2e" stroke="#223252"/>`)
	b.WriteString(`<text x="72" y="400" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">REGIME</text>`)
	b.WriteString(`<text x="240" y="400" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">SPEND</text>`)
	b.WriteString(`<text x="355" y="400" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">VERIFIED EV</text>`)
	b.WriteString(`<text x="505" y="400" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">FINDINGS / FP</text>`)
	b.WriteString(`<text x="670" y="400" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">COLLISIONS</text>`)
	b.WriteString(`<text x="815" y="400" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">BANKED</text>`)
	b.WriteString(`<text x="935" y="400" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">PROOFS (cpr1)</text>`)
	b.WriteString(`<line x1="72" y1="412" x2="1128" y2="412" stroke="#223252"/>`)

	for i, m := range r.Regimes {
		y := 442 + i*34
		proofText := "none"
		if m.ProofCount > 0 {
			ver := "FAIL"
			if m.ProofVerified {
				ver = "OK"
			}
			proofText = fmt.Sprintf("%d %s (%.2fms)", m.ProofCount, ver, m.ProofVerifyMS)
		}
		fmt.Fprintf(&b, `<text x="72" y="%d" fill="#f8fafc" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">%s</text>`, y, html.EscapeString(m.Regime))
		fmt.Fprintf(&b, `<text x="240" y="%d" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13">$%.2f</text>`, y, m.CostUSD)
		fmt.Fprintf(&b, `<text x="355" y="%d" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13">$%.0f</text>`, y, m.VerifiedEVUSD)
		fmt.Fprintf(&b, `<text x="505" y="%d" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13">%d / %d</text>`, y, m.VerifiedFindings, m.FalsePositives)
		fmt.Fprintf(&b, `<text x="670" y="%d" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13">%.1f%%</text>`, y, m.CollisionRatePct)
		fmt.Fprintf(&b, `<text x="815" y="%d" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13">%.1f%%</text>`, y, m.BudgetBankedPct)
		fmt.Fprintf(&b, `<text x="935" y="%d" fill="#34d399" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13">%s</text>`, y, html.EscapeString(proofText))
	}

	// Footer Proof Vault strip.
	b.WriteString(`<rect x="52" y="560" width="1096" height="72" rx="10" fill="#091120" stroke="#10b981" stroke-opacity="0.5"/>`)
	var v3 RegimeMetrics
	for _, m := range r.Regimes {
		if m.Regime == RegimeV30 {
			v3 = m
		}
	}
	rootShort := v3.ChainMerkleRoot
	if len(rootShort) > 24 {
		rootShort = rootShort[:24] + "..."
	}
	footer1 := fmt.Sprintf("PROOF VAULT cpr1: Ed25519 + RFC 6962 MERKLE %s  |  %d RECEIPTS VERIFIED IN %.2f ms  |  GRAPH PROPAGATE %d us",
		boolWord(v3.ProofVerified, "VERIFIED", "UNVERIFIED"), v3.ProofCount, v3.ProofVerifyMS, v3.GraphPropagateUS)
	footer2 := fmt.Sprintf("ChainMerkleRoot: %s  |  Reproduce locally: copatel arena --compare --seed %d", rootShort, r.Seed)
	fmt.Fprintf(&b, `<text x="72" y="590" fill="#34d399" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">%s</text>`, html.EscapeString(footer1))
	fmt.Fprintf(&b, `<text x="72" y="614" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12">%s</text>`, html.EscapeString(footer2))

	b.WriteString("\n</svg>\n")
	return b.String()
}

func boolWord(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

// FormatSummaryTable formats a compact terminal scorecard comparing all 3 arena regimes.
func FormatSummaryTable(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Copatel Arena (%s) | seed=%d | budget=$%.2f\n", r.SpecVersion, r.Seed, r.BudgetUSD)
	b.WriteString("REGIME            SPEND   BANKED  TGT-D   COLL%   FOUND  FP   PREC%    VERIFIED_EV   ROI      PROOFS\n")
	b.WriteString("---------------------------------------------------------------------------------------------------------\n")
	for _, m := range r.Regimes {
		proofStr := "none"
		if m.ProofCount > 0 {
			st := "FAIL"
			if m.ProofVerified {
				st = "VERIFIED"
			}
			proofStr = fmt.Sprintf("%d %s (%.2fms)", m.ProofCount, st, m.ProofVerifyMS)
		}
		fmt.Fprintf(&b, "%-16s $%5.2f  %5.1f%%  %5.1f%%  %5.1f%%  %5d  %2d  %5.1f%%  $%10.0f  %6.0fx   %s\n",
			m.Regime, m.CostUSD, m.BudgetBankedPct, m.TargetDBankedPct, m.CollisionRatePct,
			m.VerifiedFindings, m.FalsePositives, m.PrecisionPct, m.VerifiedEVUSD, m.ROIMultiple, proofStr)
	}
	return b.String()
}

func writeArenaArtifactAtomic(targetPath string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(targetPath)
	if fi, err := os.Lstat(clean); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("arena refusing to write symlink artifact")
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return errors.New("arena failed to create artifact directory")
	}
	tmp, err := os.CreateTemp(dir, ".copatel-arena-*")
	if err != nil {
		return errors.New("arena failed to create temporary artifact")
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return errors.New("arena failed to set artifact permissions")
	}
	if _, err := bytes.NewReader(data).WriteTo(tmp); err != nil {
		_ = tmp.Close()
		return errors.New("arena failed to write artifact")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errors.New("arena failed to sync artifact")
	}
	if err := tmp.Close(); err != nil {
		return errors.New("arena failed to close artifact")
	}
	if err := os.Rename(tmpName, clean); err != nil {
		return errors.New("arena failed to finalize artifact")
	}
	cleanup = false
	return nil
}

func round1(v float64) float64 { return math.Round(v*10.0) / 10.0 }
func round2(v float64) float64 { return math.Round(v*100.0) / 100.0 }
func round3(v float64) float64 { return math.Round(v*1000.0) / 1000.0 }

func finalizeMetrics(m *RegimeMetrics, budget, targetDBudget, targetDSpend float64, start time.Time) {
	m.CostUSD = round2(m.CostUSD)
	if budget > 0 {
		banked := math.Max(0, budget-m.CostUSD)
		m.BudgetBankedPct = round1((banked / budget) * 100.0)
	}
	if targetDBudget > 0 {
		dBanked := math.Max(0, targetDBudget-targetDSpend)
		m.TargetDBankedPct = round1((dBanked / targetDBudget) * 100.0)
	}
	if m.ProbesExecuted > 0 {
		m.CollisionRatePct = round1((float64(m.DuplicateProbes) / float64(m.ProbesExecuted)) * 100.0)
	}
	totalReports := m.VerifiedFindings + m.FalsePositives
	if totalReports > 0 {
		m.PrecisionPct = round1((float64(m.VerifiedFindings) / float64(totalReports)) * 100.0)
	} else {
		m.PrecisionPct = 100.0
	}
	if m.CostUSD > 0 {
		m.ROIMultiple = round1(m.VerifiedEVUSD / m.CostUSD)
	}
	m.ElapsedMS = round3(float64(time.Since(start).Microseconds()) / 1000.0)
}
