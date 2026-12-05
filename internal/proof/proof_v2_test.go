package proof

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sampleWireWitness(i int) *WireWitness {
	reqSum := sha256.Sum256([]byte("wire-req-" + string(rune('a'+(i%26)))))
	respSum := sha256.Sum256([]byte("wire-resp-" + string(rune('a'+(i%26)))))
	certSum := sha256.Sum256([]byte("tls-leaf-cert-prod"))
	return &WireWitness{
		CaptureSource:     CaptureSourceProxyWire,
		CaptureID:         "cap_9f1a00",
		BaselineCaptureID: "cap_9f19ff",
		TLSSNI:            "api.example.com",
		TLSPeerCertSHA256: hex.EncodeToString(certSum[:]),
		PeerIP:            "203.0.113.42",
		WireReqSHA256:     hex.EncodeToString(reqSum[:]),
		WireRespSHA256:    hex.EncodeToString(respSum[:]),
	}
}

func TestVault1000ReceiptsAppendAllocAndLatencyX01(t *testing.T) {
	projDir := filepath.Join(t.TempDir(), "scale-1000")
	v, err := OpenVault(projDir, "scale-1000", "exp-1000")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}

	baseTS := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	start := time.Now()

	for i := range 1000 {
		if _, err := v.Append(sampleAppendInput(i, baseTS.Add(time.Duration(i)*time.Millisecond))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	elapsed := time.Since(start)
	runtime.ReadMemStats(&mAfter)
	allocMB := float64(mAfter.TotalAlloc-mBefore.TotalAlloc) / (1024.0 * 1024.0)
	t.Logf("1000-receipt disk O_APPEND: elapsed=%v alloc=%.2f MiB", elapsed, allocMB)

	if !isRaceDetectorEnabled() {
		if allocMB >= 50.0 {
			t.Fatalf("1000-receipt disk append exceeded 50 MiB alloc budget: %.2f MiB", allocMB)
		}
		if elapsed >= 15*time.Second {
			t.Fatalf("1000-receipt disk append exceeded 15s ceiling: %v", elapsed)
		}
	}

	// Re-open from disk and verify all 1000 receipts via parallel Ed25519 verification.
	reopened, err := OpenVault(projDir, "scale-1000", "exp-1000")
	if err != nil {
		t.Fatalf("re-open OpenVault(1000): %v", err)
	}
	if reopened.Count() != 1000 {
		t.Fatalf("expected 1000 reloaded receipts, got %d", reopened.Count())
	}
	bundle, err := reopened.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle(1000): %v", err)
	}
	rep := VerifyBundle(bundle, v.PublicKeyHex())
	if !rep.Verified || rep.ExitCode != ExitValid || rep.ReceiptsChecked != 1000 {
		t.Fatalf("1000-receipt VerifyBundle failed: %+v", rep)
	}
	t.Logf("1000-receipt parallel VerifyBundle: %.3f ms (%d us)", float64(rep.ElapsedMicros)/1000.0, rep.ElapsedMicros)
}

func TestVaultAppendSymlinkRejectedWithoutHostLeak(t *testing.T) {
	projDir := filepath.Join(t.TempDir(), "symlink-proj")
	proofsDir := filepath.Join(projDir, proofsSubdirName)
	if err := os.MkdirAll(proofsDir, 0o700); err != nil {
		t.Fatalf("mkdir proofsDir: %v", err)
	}
	decoy := filepath.Join(t.TempDir(), "decoy-target")
	if err := os.WriteFile(decoy, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write decoy: %v", err)
	}
	recLink := filepath.Join(proofsDir, receiptsFileName)
	if err := os.Symlink(decoy, recLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := OpenVault(projDir, "symlink-proj", "exp-sym"); !errors.Is(err, ErrVaultStorage) {
		t.Fatalf("expected ErrVaultStorage on symlink receipts.jsonl, got %v", err)
	} else if strings.Contains(err.Error(), projDir) || strings.Contains(err.Error(), decoy) {
		t.Fatalf("symlink error leaked host path: %v", err)
	}
}

func TestWireWitnessBitCompatibilityAndPolicyX07(t *testing.T) {
	ts := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// 1. Nil WireWitness produces 100% bit-identical cpr1 ReceiptHash.
	vLegacy, err := OpenVault("", "compat-proj", "exp-compat")
	if err != nil {
		t.Fatalf("OpenVault legacy: %v", err)
	}
	inLegacy := sampleAppendInput(0, ts)
	recLegacy, err := vLegacy.Append(inLegacy)
	if err != nil {
		t.Fatalf("Append legacy: %v", err)
	}
	prevBytes, _ := decodeHash32(recLegacy.PrevReceiptHash)
	reqHash, _ := decodeHash32(recLegacy.ReqHash)
	respHash, _ := decodeHash32(recLegacy.RespDiffHash)
	baseHash, _ := decodeHash32(recLegacy.BaselineDiffHash)
	verdictHash, _ := decodeHash32(recLegacy.VerdictHash)
	wantHash := computeReceiptHashWithWitness(prevBytes, recLegacy.Seq, reqHash, respHash, baseHash, recLegacy.TimestampUnixNS, verdictHash, nil)
	if encodeHash32(wantHash) != recLegacy.ReceiptHash {
		t.Fatalf("nil WireWitness hash mismatch: got %s want %s", recLegacy.ReceiptHash, encodeHash32(wantHash))
	}

	bLegacy, _ := vLegacy.ExportBundle(false)
	if rep := VerifyBundle(bLegacy, vLegacy.PublicKeyHex()); !rep.Verified || rep.WireAttestedCount != 0 {
		t.Fatalf("expected legacy bundle valid with WireAttestedCount=0, got %+v", rep)
	}
	// RequireWireAttested fails closed on legacy / agent-submitted receipt.
	if rep := VerifyBundleWithOptions(bLegacy, VerifyOptions{
		ExpectedPubKeyHex:   vLegacy.PublicKeyHex(),
		RequireWireAttested: true,
	}); rep.Verified || rep.ExitCode != ExitTamper {
		t.Fatalf("expected RequireWireAttested to reject nil WireWitness with ExitTamper, got %+v", rep)
	}

	// 2. Wire-attested receipt passes RequireWireAttested and catches single-bit WireWitness tampering.
	vWire, err := OpenVault("", "wire-proj", "exp-wire")
	if err != nil {
		t.Fatalf("OpenVault wire: %v", err)
	}
	inWire := sampleAppendInput(1, ts)
	inWire.WireWitness = sampleWireWitness(1)
	if _, err := vWire.Append(inWire); err != nil {
		t.Fatalf("Append wire: %v", err)
	}
	bWire, _ := vWire.ExportBundle(false)
	rep := VerifyBundleWithOptions(bWire, VerifyOptions{
		ExpectedPubKeyHex:   vWire.PublicKeyHex(),
		RequireWireAttested: true,
	})
	if !rep.Verified || rep.ExitCode != ExitValid || rep.WireAttestedCount != 1 {
		t.Fatalf("expected wire-attested bundle valid with WireAttestedCount=1, got %+v", rep)
	}

	// Tamper PeerIP -> ExitTamper.
	bTamper := bWire
	bTamper.Receipts = []Receipt{cloneReceipt(bWire.Receipts[0], false)}
	bTamper.Receipts[0].WireWitness.PeerIP = "198.51.100.9"
	if bad := VerifyBundle(bTamper, vWire.PublicKeyHex()); bad.Verified || bad.ExitCode != ExitTamper {
		t.Fatalf("tampered WireWitness.PeerIP: expected ExitTamper, got %+v", bad)
	}

	// Strip WireWitness -> ExitTamper (hash preimage changed!).
	bStrip := bWire
	bStrip.Receipts = []Receipt{cloneReceipt(bWire.Receipts[0], false)}
	bStrip.Receipts[0].WireWitness = nil
	if bad := VerifyBundle(bStrip, vWire.PublicKeyHex()); bad.Verified || bad.ExitCode != ExitTamper {
		t.Fatalf("stripped WireWitness: expected ExitTamper, got %+v", bad)
	}
}

func TestWitnessAttestationQuorumAndTrustedKeysX07(t *testing.T) {
	v, _ := OpenVault("", "witness-proj", "exp-w")
	ts := time.Date(2026, 12, 5, 12, 30, 0, 0, time.UTC)
	in := sampleAppendInput(0, ts)
	in.WireWitness = sampleWireWitness(0)
	rec, err := v.Append(in)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	bundle, err := v.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	w1Pub, w1Priv, _ := ed25519.GenerateKey(rand.Reader)
	w2Pub, w2Priv, _ := ed25519.GenerateKey(rand.Reader)
	roguePub, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = roguePub

	att1, err := SignBundleWitness(w1Priv, bundle, "mesh_coordinator", "coord-eu-1", ts)
	if err != nil {
		t.Fatalf("SignBundleWitness 1: %v", err)
	}
	att2, err := SignBundleWitness(w2Priv, bundle, "ci_runner", "gh-runner-7", ts)
	if err != nil {
		t.Fatalf("SignBundleWitness 2: %v", err)
	}
	recAtt, err := SignReceiptWitness(w1Priv, rec, "mesh_coordinator", "coord-eu-1", ts)
	if err != nil || !VerifyReceiptWitness(rec, recAtt) {
		t.Fatalf("Sign/VerifyReceiptWitness failed: err=%v", err)
	}

	// Duplicate same witness must NOT satisfy MinWitnesses=2.
	bDup := bundle
	bDup.WitnessSigs = []WitnessAttestation{att1, att1}
	if rep := VerifyBundleWithOptions(bDup, VerifyOptions{
		ExpectedPubKeyHex:     v.PublicKeyHex(),
		MinWitnesses:          2,
		TrustedWitnessPubKeys: []string{hex.EncodeToString(w1Pub), hex.EncodeToString(w2Pub)},
	}); rep.Verified || rep.ExitCode != ExitBadSignature {
		t.Fatalf("duplicate witness should fail MinWitnesses=2, got %+v", rep)
	}

	// Two distinct trusted witnesses satisfy MinWitnesses=2.
	bQuorum := bundle
	bQuorum.WitnessSigs = []WitnessAttestation{att1, att2}
	if rep := VerifyBundleWithOptions(bQuorum, VerifyOptions{
		ExpectedPubKeyHex:     v.PublicKeyHex(),
		RequireWireAttested:   true,
		MinWitnesses:          2,
		TrustedWitnessPubKeys: []string{hex.EncodeToString(w1Pub), hex.EncodeToString(w2Pub)},
	}); !rep.Verified || rep.WitnessCount != 2 {
		t.Fatalf("expected quorum=2 to verify, got %+v", rep)
	}

	// Untrusted witness rejected when TrustedWitnessPubKeys is pinned.
	attRogue, _ := SignBundleWitness(roguePriv, bundle, "mesh_coordinator", "rogue", ts)
	bRogue := bundle
	bRogue.WitnessSigs = []WitnessAttestation{att1, attRogue}
	if rep := VerifyBundleWithOptions(bRogue, VerifyOptions{
		ExpectedPubKeyHex:     v.PublicKeyHex(),
		MinWitnesses:          2,
		TrustedWitnessPubKeys: []string{hex.EncodeToString(w1Pub), hex.EncodeToString(w2Pub)},
	}); rep.Verified || rep.ExitCode != ExitBadSignature {
		t.Fatalf("untrusted witness should fail pinned quorum, got %+v", rep)
	}

	// Corrupted witness signature fails closed even when MinWitnesses=0.
	bCorrupt := bundle
	badAtt := att1
	badAtt.SignatureHex = flipHexChar(badAtt.SignatureHex)
	bCorrupt.WitnessSigs = []WitnessAttestation{badAtt}
	if rep := VerifyBundle(bCorrupt, v.PublicKeyHex()); rep.Verified || rep.ExitCode != ExitBadSignature {
		t.Fatalf("corrupted witness sig should fail with ExitBadSignature, got %+v", rep)
	}
}

func TestVerifyBundleParallelDeterministicErrorPrecedence(t *testing.T) {
	v, _ := OpenVault("", "parallel-proj", "exp-par")
	ts := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	for i := range 24 {
		if _, err := v.Append(sampleAppendInput(i, ts.Add(time.Duration(i)*time.Millisecond))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	// Corrupt sig on receipt #2 (idx 1) AND tamper content on receipt #15 (idx 14).
	// Deterministic ordering must report receipt #2 ExitBadSignature first!
	b1, _ := v.ExportBundle(false)
	b1.Receipts[1].Signature = flipHexChar(b1.Receipts[1].Signature)
	b1.Receipts[14].EvidenceChunks[3].Content += "tamper"
	rep1 := VerifyBundle(b1, v.PublicKeyHex())
	if rep1.Verified || rep1.ExitCode != ExitBadSignature || rep1.ReceiptsChecked != 1 {
		t.Fatalf("expected deterministic first error at idx=1 ExitBadSignature, got %+v", rep1)
	}

	// Corrupt sigs on idx 9 and idx 19 -> must always report idx 9 first.
	b2, _ := v.ExportBundle(false)
	b2.Receipts[9].Signature = flipHexChar(b2.Receipts[9].Signature)
	b2.Receipts[19].Signature = flipHexChar(b2.Receipts[19].Signature)
	rep2 := VerifyBundle(b2, v.PublicKeyHex())
	if rep2.Verified || rep2.ExitCode != ExitBadSignature || rep2.ReceiptsChecked != 9 {
		t.Fatalf("expected deterministic first bad sig at idx=9, got %+v", rep2)
	}
}

func TestExportAndVerifyFindingProofExcerptX07(t *testing.T) {
	v, _ := OpenVault("", "excerpt-proj", "exp-ex")
	ts := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	for i := range 25 {
		in := sampleAppendInput(i, ts.Add(time.Duration(i)*time.Millisecond))
		if i == 12 {
			in.WireWitness = sampleWireWitness(i)
		}
		if _, err := v.Append(in); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	if _, err := v.ExportFindingProof(0, true); !errors.Is(err, ErrReceiptNotFound) {
		t.Fatalf("expected ErrReceiptNotFound for seq=0, got %v", err)
	}
	if _, err := v.ExportFindingProof(26, true); !errors.Is(err, ErrReceiptNotFound) {
		t.Fatalf("expected ErrReceiptNotFound for seq=26, got %v", err)
	}

	fp, err := v.ExportFindingProof(13, true)
	if err != nil {
		t.Fatalf("ExportFindingProof(13): %v", err)
	}
	raw, err := json.Marshal(fp)
	if err != nil {
		t.Fatalf("json.Marshal FindingProof: %v", err)
	}
	if len(raw) > 6144 {
		t.Fatalf("expected compact single-finding FindingProof < 6 KiB, got %d bytes", len(raw))
	}
	t.Logf("single-finding redacted FindingProof size: %d bytes (audit_path=%d hashes)", len(raw), len(fp.ChainAuditPath))

	rep := VerifyFindingProofWithOptions(fp, VerifyOptions{
		ExpectedPubKeyHex:   v.PublicKeyHex(),
		RequireWireAttested: true,
	})
	if !rep.Verified || rep.ExitCode != ExitValid || rep.ReceiptsChecked != 1 || rep.RedactedCount != 1 || rep.WireAttestedCount != 1 {
		t.Fatalf("VerifyFindingProof failed: %+v", rep)
	}

	// Tamper Merkle audit path -> ExitTamper.
	fpBadPath := fp
	fpBadPath.ChainAuditPath = append([]string(nil), fp.ChainAuditPath...)
	fpBadPath.ChainAuditPath[0] = flipHexChar(fpBadPath.ChainAuditPath[0])
	if bad := VerifyFindingProof(fpBadPath, v.PublicKeyHex()); bad.Verified || bad.ExitCode != ExitTamper {
		t.Fatalf("tampered audit path: expected ExitTamper, got %+v", bad)
	}

	// Tamper TreeSize -> ExitBadSignature (bound into BundleSignature).
	fpBadSize := fp
	fpBadSize.TreeSize++
	if bad := VerifyFindingProof(fpBadSize, v.PublicKeyHex()); bad.Verified || bad.ExitCode != ExitBadSignature {
		t.Fatalf("tampered TreeSize: expected ExitBadSignature, got %+v", bad)
	}
}

func TestExportSARIFHackerOneAndGHSAX07(t *testing.T) {
	v, _ := OpenVault("", "export-proj", "exp-rep")
	ts := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)

	in1 := sampleAppendInput(0, ts)
	in1.WireWitness = sampleWireWitness(0)
	if _, err := v.Append(in1); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	in2 := sampleAppendInput(1, ts.Add(time.Second))
	if _, err := v.Append(in2); err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	decoy := sampleAppendInput(2, ts.Add(2*time.Second))
	decoy.Verdict.Accepted = false
	decoy.Verdict.Reason = "graphql_introspection_decoy"
	if _, err := v.Append(decoy); err != nil {
		t.Fatalf("Append decoy: %v", err)
	}

	bundle, err := v.ExportBundle(true)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	// 1. SARIF 2.1.0 export.
	sarifBytes, err := ExportSARIF(bundle)
	if err != nil {
		t.Fatalf("ExportSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" || parsed["$schema"] != sarifSchemaURI {
		t.Fatalf("unexpected SARIF header: %v %v", parsed["version"], parsed["$schema"])
	}
	runs := parsed["runs"].([]any)
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected exactly 2 accepted SARIF results (excluding decoy), got %d", len(results))
	}
	runProps := run0["properties"].(map[string]any)
	if runProps["chain_merkle_root"] != bundle.ChainMerkleRoot || runProps["signer_pubkey"] != bundle.SignerPubKey {
		t.Fatalf("unexpected SARIF run properties: %+v", runProps)
	}
	r0Props := results[0].(map[string]any)["properties"].(map[string]any)
	if r0Props["wire_attested"] != true || r0Props["chain_merkle_root"] != bundle.Receipts[0].ChainMerkleRoot || r0Props["receipt_hash"] != bundle.Receipts[0].ReceiptHash {
		t.Fatalf("unexpected SARIF result properties: %+v", r0Props)
	}

	// 2. HackerOne Markdown export.
	h1 := ExportHackerOneMarkdown(bundle)
	for _, want := range []string{bundle.ChainMerkleRoot, bundle.SignerPubKey, "verify-bundle", "proxy_wire", "[REDACTED"} {
		if !strings.Contains(h1, want) {
			t.Fatalf("HackerOne report missing %q", want)
		}
	}
	if strings.Contains(h1, "graphql_introspection_decoy") {
		t.Fatalf("HackerOne report should not include rejected decoy")
	}

	// 3. GHSA Markdown export.
	ghsa := ExportGHSAMarkdown(bundle)
	for _, want := range []string{"## Summary", bundle.ChainMerkleRoot, bundle.SignerPubKey, "verify-bundle"} {
		if !strings.Contains(ghsa, want) {
			t.Fatalf("GHSA report missing %q", want)
		}
	}
	if strings.Contains(ghsa, "graphql_introspection_decoy") {
		t.Fatalf("GHSA report should not include rejected decoy")
	}
}

func TestWitnessQuorumRejectsSelfWitnessAndEmptyTrustedListCR07(t *testing.T) {
	v, err := OpenVault("", "cr07-quorum", "exp-cr07")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	baseTS := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := v.Append(sampleAppendInput(0, baseTS)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	b, err := v.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	// 1. Self-witnessing with the vault's own signing key must be rejected even if trusted list contains it.
	selfAtt, err := SignBundleWitness(v.privKey, b, "self-witness", "signer-self", baseTS)
	if err != nil {
		t.Fatalf("SignBundleWitness self: %v", err)
	}
	bSelf := b
	bSelf.WitnessSigs = []WitnessAttestation{selfAtt}
	if rep := VerifyBundleWithOptions(bSelf, VerifyOptions{
		MinWitnesses:          1,
		TrustedWitnessPubKeys: []string{b.SignerPubKey},
	}); rep.Verified {
		t.Fatalf("CR-07: self-witnessing by bundle signer must be rejected, got %+v", rep)
	}

	// 2. MinWitnesses > 0 with empty TrustedWitnessPubKeys must fail closed even with a valid external witness.
	wPub, wPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	extAtt, err := SignBundleWitness(wPriv, b, "mesh-witness", "coord-1", baseTS)
	if err != nil {
		t.Fatalf("SignBundleWitness external: %v", err)
	}
	bExt := b
	bExt.WitnessSigs = []WitnessAttestation{extAtt}
	if rep := VerifyBundleWithOptions(bExt, VerifyOptions{MinWitnesses: 1}); rep.Verified {
		t.Fatalf("CR-07: MinWitnesses>0 with empty TrustedWitnessPubKeys must fail closed, got %+v", rep)
	}
	if rep := VerifyBundleWithOptions(bExt, VerifyOptions{
		MinWitnesses:          1,
		TrustedWitnessPubKeys: []string{hex.EncodeToString(wPub)},
	}); !rep.Verified || rep.WitnessCount != 1 {
		t.Fatalf("expected trusted independent witness to pass, got %+v", rep)
	}

	// 3. Same CR-07 invariants apply to single-finding FindingProof excerpts.
	fp, err := v.ExportFindingProof(1, false)
	if err != nil {
		t.Fatalf("ExportFindingProof: %v", err)
	}
	fp.WitnessSigs = []WitnessAttestation{extAtt}
	if rep := VerifyFindingProofWithOptions(fp, VerifyOptions{MinWitnesses: 1}); rep.Verified {
		t.Fatalf("CR-07: FindingProof with MinWitnesses>0 and empty trusted list must fail closed")
	}
	fpSelf := fp
	fpSelf.WitnessSigs = []WitnessAttestation{selfAtt}
	if rep := VerifyFindingProofWithOptions(fpSelf, VerifyOptions{
		MinWitnesses:          1,
		TrustedWitnessPubKeys: []string{b.SignerPubKey},
	}); rep.Verified {
		t.Fatalf("CR-07: FindingProof self-witnessing must be rejected")
	}
}

func TestFindingProofReEvalGenesisAndNonCanonicalRejectionWR07(t *testing.T) {
	v, err := OpenVault("", "wr07-canon", "exp-wr07")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	baseTS := time.Date(2026, 12, 5, 12, 30, 0, 0, time.UTC)
	in := sampleAppendInput(0, baseTS)
	in.Verdict.SignalsMatched = []string{"alpha", "beta"}
	in.WireWitness = &WireWitness{
		CaptureSource:     CaptureSourceProxyWire,
		CaptureID:         "cap-0123456789abcdef",
		TLSSNI:            "api.example.com",
		TLSPeerCertSHA256: strings.Repeat("a", 64),
		PeerIP:            "203.0.113.10",
		WireReqSHA256:     strings.Repeat("b", 64),
		WireRespSHA256:    strings.Repeat("c", 64),
	}
	if _, err := v.Append(in); err != nil {
		t.Fatalf("Append: %v", err)
	}
	b, err := v.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	fp, err := v.ExportFindingProof(1, false)
	if err != nil {
		t.Fatalf("ExportFindingProof: %v", err)
	}

	// 1. FindingProof enforces opts.ReEval.
	reEvalCalled := false
	repFail := VerifyFindingProofWithOptions(fp, VerifyOptions{
		ReEval: func(rec Receipt) (VerdictInput, error) {
			reEvalCalled = true
			bad := rec.Verdict
			bad.Accepted = !bad.Accepted
			return bad, nil
		},
	})
	if !reEvalCalled || repFail.Verified || repFail.ExitCode != ExitTamper {
		t.Fatalf("WR-07: FindingProof must invoke opts.ReEval and reject disagreement, called=%v rep=%+v", reEvalCalled, repFail)
	}

	// 2. FindingProof verifies Seq==1 PrevReceiptHash == GenesisHash.
	fpBadGen := fp
	fpBadGen.Receipt.PrevReceiptHash = strings.Repeat("0", 64)
	if rep := VerifyFindingProof(fpBadGen, b.SignerPubKey); rep.Verified || rep.ExitCode != ExitBrokenChain {
		t.Fatalf("WR-07: Seq==1 mismatched PrevReceiptHash must fail with ExitBrokenChain, got %+v", rep)
	}

	// 3. Non-canonical receipt fields (unsorted SignalsMatched, padded Reason, uppercase WireReqSHA256) fail closed.
	bUnsorted := b
	bUnsorted.Receipts = []Receipt{cloneReceipt(b.Receipts[0], false)}
	bUnsorted.Receipts[0].Verdict.SignalsMatched = []string{"beta", "alpha"}
	if rep := VerifyBundle(bUnsorted, b.SignerPubKey); rep.Verified || rep.ExitCode != ExitTamper {
		t.Fatalf("WR-07: unsorted SignalsMatched must fail with ExitTamper, got %+v", rep)
	}

	bPadded := b
	bPadded.Receipts = []Receipt{cloneReceipt(b.Receipts[0], false)}
	bPadded.Receipts[0].Verdict.Reason = " " + bPadded.Receipts[0].Verdict.Reason + " "
	if rep := VerifyBundle(bPadded, b.SignerPubKey); rep.Verified || rep.ExitCode != ExitTamper {
		t.Fatalf("WR-07: padded Verdict.Reason must fail with ExitTamper, got %+v", rep)
	}

	bUpperWire := b
	bUpperWire.Receipts = []Receipt{cloneReceipt(b.Receipts[0], false)}
	bUpperWire.Receipts[0].WireWitness.WireReqSHA256 = strings.ToUpper(bUpperWire.Receipts[0].WireWitness.WireReqSHA256)
	if rep := VerifyBundle(bUpperWire, b.SignerPubKey); rep.Verified || rep.ExitCode != ExitTamper {
		t.Fatalf("WR-07: uppercase WireReqSHA256 must fail with ExitTamper, got %+v", rep)
	}
}

func TestExportReportTierAlignmentAndDynamicMarkdownFenceWR11(t *testing.T) {
	v, err := OpenVault("", "wr11-export", "exp-wr11")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	in := sampleAppendInput(0, time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC))
	in.Evidence.ResponseBody = "payload ```\n# Injected Heading\n``` end"
	in.Verdict.ResolvedAssetTier = "UNKNOWN_TIER"
	if _, err := v.Append(in); err != nil {
		t.Fatalf("Append: %v", err)
	}
	b, err := v.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	// Unknown tier must align as "note" in SARIF and "Info" in Markdown (never "High").
	sarifRaw, err := ExportSARIF(b)
	if err != nil {
		t.Fatalf("ExportSARIF: %v", err)
	}
	if !strings.Contains(string(sarifRaw), `"level": "note"`) {
		t.Fatalf("expected SARIF level note for unknown tier, got:\n%s", string(sarifRaw))
	}
	h1 := ExportHackerOneMarkdown(b)
	if !strings.Contains(h1, "(Info)") || strings.Contains(h1, "(High)") {
		t.Fatalf("WR-11: expected Info (not High) for unknown tier in H1 markdown:\n%s", h1)
	}
	if !strings.Contains(h1, "````json\n") {
		t.Fatalf("WR-11: expected 4-backtick dynamic fence guarding triple-backtick content:\n%s", h1)
	}
}

func TestRFC8785UTF16KeyOrderAndUnescapedLineSeparatorsIN01(t *testing.T) {
	// RFC 8785 §3.2.3: U+1F600 (UTF-16 0xD83D 0xDE00) MUST sort BEFORE U+E000 (UTF-16 0xE000).
	raw, err := CanonicalJSON(map[string]any{
		"\uE000":     1,
		"\U0001F600": 2,
	})
	if err != nil {
		t.Fatalf("CanonicalJSON UTF-16 order: %v", err)
	}
	wantOrder := "{\"😀\":2,\"\uE000\":1}"
	if string(raw) != wantOrder {
		t.Fatalf("IN-01 UTF-16 sort order mismatch: got %q want %q", string(raw), wantOrder)
	}

	// RFC 8785 §3.2.2.2: U+2028 and U+2029 MUST NOT be escaped as \u2028 / \u2029.
	rawSep, err := CanonicalJSON(map[string]any{"s": "a\u2028b\u2029c"})
	if err != nil {
		t.Fatalf("CanonicalJSON line separators: %v", err)
	}
	wantSep := "{\"s\":\"a\u2028b\u2029c\"}"
	if string(rawSep) != wantSep {
		t.Fatalf("IN-01 U+2028/U+2029 escaping mismatch: got %q want %q", string(rawSep), wantSep)
	}
}

func TestRequireWireAttestedAllowsRejectedDiagnosticAndExportRepro(t *testing.T) {
	ts := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	v, err := OpenVault("", "v32-wire", "exp-v32")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	acc := sampleAppendInput(1, ts)
	acc.WireWitness = sampleWireWitness(1)
	if _, err := v.Append(acc); err != nil {
		t.Fatalf("append accepted: %v", err)
	}
	rej := sampleAppendInput(2, ts.Add(time.Second))
	rej.Verdict.Accepted = false
	rej.Verdict.Reason = "incomplete_bundle"
	rej.WireWitness = nil
	if _, err := v.Append(rej); err != nil {
		t.Fatalf("append rejected: %v", err)
	}
	b, err := v.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	rep := VerifyBundleWithOptions(b, VerifyOptions{
		ExpectedPubKeyHex:   v.PublicKeyHex(),
		RequireWireAttested: true,
	})
	if !rep.Verified || rep.ExitCode != ExitValid || rep.AcceptedCount != 1 || rep.WireAttestedCount != 1 {
		t.Fatalf("expected RequireWireAttested to allow rejected diagnostic receipt alongside accepted wire receipt, got %+v", rep)
	}

	for _, format := range []string{"curl", "pytest", "go-test"} {
		out, err := ExportRepro(b, format)
		if err != nil || len(out) == 0 {
			t.Fatalf("ExportRepro(%s) failed: err=%v len=%d", format, err, len(out))
		}
		low := strings.ToLower(string(out))
		if strings.Contains(low, "copatel") || strings.Contains(low, "proximaca") {
			t.Fatalf("ExportRepro(%s) leaked tool brand:\n%s", format, string(out))
		}
	}

	// CR-07: empty bundle and all-rejected bundle MUST fail RequireWireAttested.
	vEmpty, _ := OpenVault("", "v32-empty", "exp-empty")
	bEmpty, _ := vEmpty.ExportBundle(false)
	if rep := VerifyBundleWithOptions(bEmpty, VerifyOptions{ExpectedPubKeyHex: vEmpty.PublicKeyHex(), RequireWireAttested: true}); rep.Verified || rep.ExitCode != ExitTamper {
		t.Fatalf("CR-07: expected empty bundle rejected by RequireWireAttested, got %+v", rep)
	}
	vOnlyRej, _ := OpenVault("", "v32-rej", "exp-rej")
	_, _ = vOnlyRej.Append(rej)
	bOnlyRej, _ := vOnlyRej.ExportBundle(false)
	if rep := VerifyBundleWithOptions(bOnlyRej, VerifyOptions{ExpectedPubKeyHex: vOnlyRej.PublicKeyHex(), RequireWireAttested: true}); rep.Verified || rep.ExitCode != ExitTamper {
		t.Fatalf("CR-07: expected all-rejected bundle rejected by RequireWireAttested, got %+v", rep)
	}

	// WR-02: redacted bundle MUST be rejected by ExportRepro.
	bRed, _ := v.ExportBundle(true)
	if _, err := ExportRepro(bRed, "curl"); err == nil {
		t.Fatalf("WR-02: expected ExportRepro to reject redacted bundle")
	}

	// CR-01 & CR-02: adversarial URL with shell/python metacharacters MUST be safely escaped.
	vInj, _ := OpenVault("", "v32-inj", "exp-inj")
	injIn := sampleAppendInput(1, ts)
	injIn.Evidence.TargetURL = `https://example.test/api?q=$(id)'%s"""\n`
	injIn.WireWitness = sampleWireWitness(1)
	_, _ = vInj.Append(injIn)
	bInj, _ := vInj.ExportBundle(false)
	curlOut, err := ExportRepro(bInj, "curl")
	if err != nil {
		t.Fatalf("ExportRepro curl inj: %v", err)
	}
	if strings.Contains(string(curlOut), `"${_base}/api?q=$(id)`) {
		t.Fatalf("CR-01: unquoted command substitution inside double quotes:\n%s", string(curlOut))
	}
	pyOut, err := ExportRepro(bInj, "pytest")
	if err != nil {
		t.Fatalf("ExportRepro pytest inj: %v", err)
	}
	for _, line := range strings.Split(string(pyOut), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, `"""`) {
			t.Fatalf("CR-02: raw triple-quote outside comment line:\n%s", line)
		}
	}
	if !strings.Contains(string(pyOut), `\"\"\"`) {
		t.Fatalf("CR-02: expected escaped quotes inside _send literal:\n%s", string(pyOut))
	}
}

func BenchmarkAppend1000ReceiptsDisk(b *testing.B) {
	baseTS := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	b.ReportAllocs()
	for range b.N {
		projDir := filepath.Join(b.TempDir(), "bench-1000")
		v, err := OpenVault(projDir, "bench-1000", "exp-b1000")
		if err != nil {
			b.Fatalf("OpenVault: %v", err)
		}
		for i := range 1000 {
			if _, err := v.Append(sampleAppendInput(i, baseTS.Add(time.Duration(i)*time.Millisecond))); err != nil {
				b.Fatalf("Append %d: %v", i, err)
			}
		}
	}
}
