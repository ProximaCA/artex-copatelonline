package proof

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	toolInfoURI    = "https://github.com/ProximaCA/artex-copatelonline"
	toolVersion    = "4.0.0"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
	Properties       map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type receiptSummaryMeta struct {
	TargetURL  string
	HTTPMethod string
	Layer      string
	Method     string
	StatusCode int
}

func extractReceiptSummaryMeta(rec Receipt) receiptSummaryMeta {
	var out receiptSummaryMeta
	for _, ch := range rec.EvidenceChunks {
		switch ch.Label {
		case ChunkRequestLine:
			var req struct {
				HTTPMethod string `json:"http_method"`
				TargetURL  string `json:"target_url"`
			}
			if json.Unmarshal([]byte(ch.Content), &req) == nil {
				out.HTTPMethod = req.HTTPMethod
				out.TargetURL = req.TargetURL
			}
		case ChunkStatusMeta:
			var sm struct {
				Layer      string `json:"layer"`
				Method     string `json:"method"`
				StatusCode int    `json:"status_code"`
			}
			if json.Unmarshal([]byte(ch.Content), &sm) == nil {
				out.Layer = sm.Layer
				out.Method = sm.Method
				out.StatusCode = sm.StatusCode
			}
		}
	}
	if out.TargetURL == "" {
		out.TargetURL = "copatel://" + rec.ProjectSlug
	}
	return out
}

func sarifLevelForTier(tier string) string {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "A3_CRITICAL", "A2_HIGH":
		return "error"
	case "A2_MED":
		return "warning"
	default:
		return "note"
	}
}

func humanSeverityForTier(tier string) string {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "A3_CRITICAL":
		return "Critical"
	case "A2_HIGH":
		return "High"
	case "A2_MED":
		return "Medium"
	case "A1_LOW":
		return "Low"
	default:
		return "Info"
	}
}

func markdownCodeFence(content string) string {
	longest, cur := 0, 0
	for i := range len(content) {
		if content[i] == '`' {
			cur++
			if cur > longest {
				longest = cur
			}
		} else {
			cur = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}

func sarifRuleID(layer, reason string) string {
	cleanReason := strings.ToLower(strings.TrimSpace(reason))
	if cleanReason == "" {
		cleanReason = "verified_exploit"
	}
	cleanReason = strings.ReplaceAll(cleanReason, " ", "_")
	cleanLayer := strings.ToLower(strings.TrimSpace(layer))
	if cleanLayer != "" {
		return "copatel/" + cleanLayer + "/" + cleanReason
	}
	return "copatel/" + cleanReason
}

// ExportSARIF renders verified accepted findings from bundle as a spec-compliant SARIF 2.1.0 JSON document
// embedding cryptographic cpr1 receipt hashes and Merkle chain roots for CI and GitHub Code Scanning ingestion.
func ExportSARIF(bundle Bundle) ([]byte, error) {
	rules := make([]sarifRule, 0)
	seenRules := make(map[string]struct{})
	results := make([]sarifResult, 0)
	accepted := 0

	for _, rec := range bundle.Receipts {
		if !rec.Verdict.Accepted {
			continue
		}
		accepted++
		meta := extractReceiptSummaryMeta(rec)
		ruleID := sarifRuleID(meta.Layer, rec.Verdict.Reason)
		level := sarifLevelForTier(rec.Verdict.ResolvedAssetTier)

		if _, exists := seenRules[ruleID]; !exists {
			seenRules[ruleID] = struct{}{}
			rules = append(rules, sarifRule{
				ID:               ruleID,
				ShortDescription: sarifMessage{Text: fmt.Sprintf("Copatel verified finding (%s)", rec.Verdict.Reason)},
				DefaultConfig:    sarifRuleConfig{Level: level},
				Properties: map[string]any{
					"tags": []string{"security", "copatel", "cpr1"},
				},
			})
		}

		wireAttested := rec.WireWitness != nil && IsValidProxyWireWitness(*rec.WireWitness)
		wireSource := ""
		if rec.WireWitness != nil {
			wireSource = rec.WireWitness.CaptureSource
		}
		msg := fmt.Sprintf("Verified %s finding (%s) at %s — EV $%.2f, signals [%s], receipt %s",
			humanSeverityForTier(rec.Verdict.ResolvedAssetTier),
			rec.Verdict.Reason,
			meta.TargetURL,
			rec.Verdict.ExpectedValueUSD,
			strings.Join(rec.Verdict.SignalsMatched, ", "),
			rec.ReceiptHash,
		)

		props := map[string]any{
			"seq":                  rec.Seq,
			"receipt_hash":         rec.ReceiptHash,
			"verdict_hash":         rec.VerdictHash,
			"evidence_merkle_root": rec.EvidenceMerkleRoot,
			"chain_merkle_root":    rec.ChainMerkleRoot,
			"signer_pubkey":        rec.SignerPubKey,
			"asset_tier":           rec.Verdict.ResolvedAssetTier,
			"calibrated_loss_usd":  rec.Verdict.CalibratedLossUSD,
			"expected_value_usd":   rec.Verdict.ExpectedValueUSD,
			"goodhart_ratio":       rec.Verdict.GoodhartRatio,
			"signals_matched":      rec.Verdict.SignalsMatched,
			"wire_attested":        wireAttested,
			"witness_count":        len(rec.WitnessSigs),
		}
		if wireSource != "" {
			props["wire_capture_source"] = wireSource
		}

		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: meta.TargetURL},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"cpr1ReceiptHash/v1":     rec.ReceiptHash,
				"cpr1ChainMerkleRoot/v1": rec.ChainMerkleRoot,
			},
			Properties: props,
		})
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "Copatel",
						Version:        toolVersion,
						InformationURI: toolInfoURI,
						Rules:          rules,
					},
				},
				Results: results,
				Properties: map[string]any{
					"bundle_spec_version": bundle.SpecVersion,
					"project_slug":        bundle.ProjectSlug,
					"exploration_id":      bundle.ExplorationID,
					"chain_merkle_root":   bundle.ChainMerkleRoot,
					"signer_pubkey":       bundle.SignerPubKey,
					"exported_utc":        bundle.ExportedUTC,
					"redacted":            bundle.Redacted,
					"receipt_count":       len(bundle.Receipts),
					"accepted_count":      accepted,
					"witness_count":       len(bundle.WitnessSigs),
				},
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// ExportHackerOneMarkdown formats accepted findings in bundle as a HackerOne/Bugcrowd triage-ready Markdown report
// with embedded cpr1 cryptographic verification metadata.
func ExportHackerOneMarkdown(bundle Bundle) string {
	var b strings.Builder
	accepted, wireCount, totalEV := summarizeAcceptedBundle(bundle)

	fmt.Fprintf(&b, "# Vulnerability Report — `%s`\n\n", bundle.ProjectSlug)
	b.WriteString("## Cryptographic Proof-of-Exploit Summary (`cpr1`)\n\n")
	fmt.Fprintf(&b, "- **Accepted Verified Findings:** %d (of %d receipts)\n", accepted, len(bundle.Receipts))
	fmt.Fprintf(&b, "- **Total Calibrated EV:** $%.2f\n", totalEV)
	fmt.Fprintf(&b, "- **Wire-Attested Receipts:** %d\n", wireCount)
	fmt.Fprintf(&b, "- **Chain Merkle Root:** `%s`\n", bundle.ChainMerkleRoot)
	fmt.Fprintf(&b, "- **Signer Ed25519 PubKey:** `%s`\n", bundle.SignerPubKey)
	fmt.Fprintf(&b, "- **Offline Verification:** `copatel verify-bundle --bundle proof-bundle.json --pubkey %s`\n\n", bundle.SignerPubKey)

	if accepted == 0 {
		b.WriteString("_No accepted verified findings in this bundle._\n")
		return b.String()
	}

	idx := 0
	for _, rec := range bundle.Receipts {
		if !rec.Verdict.Accepted {
			continue
		}
		idx++
		meta := extractReceiptSummaryMeta(rec)
		fmt.Fprintf(&b, "## Finding %d: `%s` (%s)\n\n", idx, rec.Verdict.Reason, humanSeverityForTier(rec.Verdict.ResolvedAssetTier))
		fmt.Fprintf(&b, "- **Target:** `%s %s` (HTTP %d)\n", meta.HTTPMethod, meta.TargetURL, meta.StatusCode)
		fmt.Fprintf(&b, "- **Classification:** `%s` / `%s` / `%s`\n", meta.Layer, meta.Method, rec.Verdict.ResolvedAssetTier)
		fmt.Fprintf(&b, "- **Calibrated Loss / EV:** $%.2f / $%.2f (Goodhart `%.2fx`)\n", rec.Verdict.CalibratedLossUSD, rec.Verdict.ExpectedValueUSD, rec.Verdict.GoodhartRatio)
		if len(rec.Verdict.SignalsMatched) > 0 {
			fmt.Fprintf(&b, "- **Matched Proof Signals:** `%s`\n", strings.Join(rec.Verdict.SignalsMatched, "`, `"))
		}
		fmt.Fprintf(&b, "- **Receipt Hash (Seq #%d):** `%s`\n", rec.Seq, rec.ReceiptHash)
		fmt.Fprintf(&b, "- **Evidence Merkle Root:** `%s`\n", rec.EvidenceMerkleRoot)
		if rec.WireWitness != nil {
			fmt.Fprintf(&b, "- **Wire Witness:** source=`%s` sni=`%s` peer_ip=`%s` cert=`%s`\n",
				rec.WireWitness.CaptureSource, rec.WireWitness.TLSSNI, rec.WireWitness.PeerIP, rec.WireWitness.TLSPeerCertSHA256)
		}
		if len(rec.WitnessSigs) > 0 {
			fmt.Fprintf(&b, "- **Independent Witnesses:** %d co-signature(s)\n", len(rec.WitnessSigs))
		}
		b.WriteString("\n### Evidence Chunks\n\n")
		for _, ch := range rec.EvidenceChunks {
			if ch.Redacted {
				fmt.Fprintf(&b, "- `%s`: **[REDACTED — selective opening via leaf `%s`]**\n", ch.Label, ch.LeafHash)
			} else {
				fence := markdownCodeFence(ch.Content)
				fmt.Fprintf(&b, "- `%s` (leaf `%s`):\n%sjson\n%s\n%s\n", ch.Label, ch.LeafHash, fence, ch.Content, fence)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// ExportGHSAMarkdown formats accepted findings in bundle as a GitHub Security Advisory Markdown summary.
func ExportGHSAMarkdown(bundle Bundle) string {
	var b strings.Builder
	accepted, wireCount, totalEV := summarizeAcceptedBundle(bundle)

	fmt.Fprintf(&b, "## Summary\n\nCryptographically verified vulnerability assessment for `%s` (`%d` accepted finding(s), total calibrated EV `$%.2f`, `%d` wire-attested).\n\n",
		bundle.ProjectSlug, accepted, totalEV, wireCount)

	b.WriteString("## Impact & Affected Surfaces\n\n")
	if accepted == 0 {
		b.WriteString("No accepted exploitable vulnerabilities were recorded in this bundle.\n\n")
	} else {
		for _, rec := range bundle.Receipts {
			if !rec.Verdict.Accepted {
				continue
			}
			meta := extractReceiptSummaryMeta(rec)
			fmt.Fprintf(&b, "- **%s** (`%s`, `%s`): `%s %s` — signals `%s` (receipt `%s`)\n",
				humanSeverityForTier(rec.Verdict.ResolvedAssetTier),
				rec.Verdict.Reason,
				meta.Layer,
				meta.HTTPMethod,
				meta.TargetURL,
				strings.Join(rec.Verdict.SignalsMatched, ", "),
				rec.ReceiptHash,
			)
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Cryptographic Verification (`cpr1`)\n\n")
	fmt.Fprintf(&b, "- **Chain Merkle Root:** `%s`\n", bundle.ChainMerkleRoot)
	fmt.Fprintf(&b, "- **Signer Public Key (Ed25519):** `%s`\n", bundle.SignerPubKey)
	fmt.Fprintf(&b, "- **Verify Offline:**\n```bash\ncopatel verify-bundle --bundle proof-bundle.json --pubkey %s\n```\n", bundle.SignerPubKey)
	return b.String()
}

func summarizeAcceptedBundle(bundle Bundle) (accepted, wireAttested int, totalEV float64) {
	for _, rec := range bundle.Receipts {
		if !rec.Verdict.Accepted {
			continue
		}
		accepted++
		totalEV += rec.Verdict.ExpectedValueUSD
		if rec.WireWitness != nil && IsValidProxyWireWitness(*rec.WireWitness) {
			wireAttested++
		}
	}
	return accepted, wireAttested, totalEV
}
