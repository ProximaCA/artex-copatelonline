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
	for _, want := range []string{bundle.ChainMerkleRoot, bundle.SignerPubKey, "copatel verify-bundle", "proxy_wire", "[REDACTED"} {
		if !strings.Contains(h1, want) {
			t.Fatalf("HackerOne report missing %q", want)
		}
	}
	if strings.Contains(h1, "graphql_introspection_decoy") {
		t.Fatalf("HackerOne report should not include rejected decoy")
	}

	// 3. GHSA Markdown export.
	ghsa := ExportGHSAMarkdown(bundle)
	for _, want := range []string{"## Summary", bundle.ChainMerkleRoot, bundle.SignerPubKey, "copatel verify-bundle"} {
		if !strings.Contains(ghsa, want) {
			t.Fatalf("GHSA report missing %q", want)
		}
	}
	if strings.Contains(ghsa, "graphql_introspection_decoy") {
		t.Fatalf("GHSA report should not include rejected decoy")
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
