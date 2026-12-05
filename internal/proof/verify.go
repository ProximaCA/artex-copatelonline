package proof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	// ExitValid indicates the proof bundle passed all cryptographic and structural checks.
	ExitValid = 0
	// ExitTamper indicates a hash, Merkle root, chunk commitment, wire-attestation, or verdict integrity mismatch.
	ExitTamper = 2
	// ExitBrokenChain indicates a missing, reordered, spliced, or non-monotonic receipt chain.
	ExitBrokenChain = 3
	// ExitBadSignature indicates an invalid Ed25519 signature, witness quorum failure, or mismatched trusted public key.
	ExitBadSignature = 4

	// CodeValid is the machine-readable status for a verified proof bundle.
	CodeValid = "VERIFIED"
	// CodeTamper is the machine-readable status for a tampered receipt or Merkle proof.
	CodeTamper = "PROOF_TAMPERED"
	// CodeBrokenChain is the machine-readable status for a broken or reordered receipt chain.
	CodeBrokenChain = "PROOF_CHAIN_BROKEN"
	// CodeBadSignature is the machine-readable status for an invalid or untrusted Ed25519 signature.
	CodeBadSignature = "PROOF_BAD_SIGNATURE"

	parallelVerifyThreshold = 8
)

// VerifyReport summarizes offline cryptographic verification of a Bundle or FindingProof.
type VerifyReport struct {
	Verified          bool     `json:"verified"`
	ExitCode          int      `json:"exit_code"`
	Code              string   `json:"code"`
	ReceiptsChecked   int      `json:"receipts_checked"`
	AcceptedCount     int      `json:"accepted_count"`
	RedactedCount     int      `json:"redacted_count"`
	WireAttestedCount int      `json:"wire_attested_count,omitempty"`
	WitnessCount      int      `json:"witness_count,omitempty"`
	GoodhartRatioMax  float64  `json:"goodhart_ratio_max"`
	ChainMerkleRoot   string   `json:"chain_merkle_root,omitempty"`
	SignerPubKey      string   `json:"signer_pubkey,omitempty"`
	ElapsedMicros     int64    `json:"elapsed_us"`
	Errors            []string `json:"errors,omitempty"`
}

// ReEvaluator recomputes a deterministic VerdictInput from an unredacted Receipt during offline auditing.
type ReEvaluator func(receipt Receipt) (VerdictInput, error)

// VerifyOptions configures offline cryptographic verification policy constraints.
type VerifyOptions struct {
	ExpectedPubKeyHex     string
	RequireWireAttested   bool
	MinWitnesses          int
	TrustedWitnessPubKeys []string
	ReEval                ReEvaluator
}

// VerifyBundle performs offline cryptographic verification of a Bundle without network or LLM calls.
// If expectedPubKeyHex is non-empty, the bundle signer public key must match it in constant time.
func VerifyBundle(bundle Bundle, expectedPubKeyHex string) VerifyReport {
	return VerifyBundleWithOptions(bundle, VerifyOptions{ExpectedPubKeyHex: expectedPubKeyHex})
}

// VerifyBundleWithReEval performs full offline verification and optionally re-evaluates unredacted receipts.
func VerifyBundleWithReEval(bundle Bundle, expectedPubKeyHex string, reEval ReEvaluator) VerifyReport {
	return VerifyBundleWithOptions(bundle, VerifyOptions{
		ExpectedPubKeyHex: expectedPubKeyHex,
		ReEval:            reEval,
	})
}

type receiptSigJob struct {
	index   int
	payload [len(dstSign) + 64]byte
	sig     [ed25519.SignatureSize]byte
	sigErr  bool
}

type deferredFailure struct {
	set      bool
	exitCode int
	code     string
	msg      string
	checked  int
}

// VerifyBundleWithOptions performs full offline cryptographic verification enforcing wire-attestation and witness policies.
func VerifyBundleWithOptions(bundle Bundle, opts VerifyOptions) VerifyReport {
	start := time.Now()
	finish := func(rep VerifyReport) VerifyReport {
		rep.ElapsedMicros = time.Since(start).Microseconds()
		return rep
	}
	fail := func(exitCode int, code, msg string, checked int) VerifyReport {
		return finish(VerifyReport{
			Verified:        false,
			ExitCode:        exitCode,
			Code:            code,
			ReceiptsChecked: checked,
			SignerPubKey:    bundle.SignerPubKey,
			Errors:          []string{msg},
		})
	}

	if bundle.SpecVersion != BundleSpecVersion {
		return fail(ExitTamper, CodeTamper, "unsupported proof bundle spec_version", 0)
	}

	expectedGenesis := GenesisHash(bundle.ProjectSlug, bundle.ExplorationID)
	if bundle.GenesisHash != expectedGenesis {
		return fail(ExitBrokenChain, CodeBrokenChain, "genesis_hash does not match project_slug and exploration_id", 0)
	}

	pubKey, err := decodePubKey(bundle.SignerPubKey)
	if err != nil {
		return fail(ExitBadSignature, CodeBadSignature, "invalid bundle ed25519 signer_pubkey", 0)
	}
	if strings.TrimSpace(opts.ExpectedPubKeyHex) != "" {
		if _, ok := matchPubKey(bundle.SignerPubKey, opts.ExpectedPubKeyHex); !ok {
			return fail(ExitBadSignature, CodeBadSignature, "bundle signer_pubkey does not match expected public key", 0)
		}
	}

	if len(bundle.Receipts) == 0 {
		if opts.RequireWireAttested {
			return fail(ExitTamper, CodeTamper, "wire proxy attestation required (bundle has 0 wire-attested receipts)", 0)
		}
		emptyRoot := sha256.Sum256(nil)
		if !hexEqual32(emptyRoot, bundle.ChainMerkleRoot) {
			return fail(ExitTamper, CodeTamper, "empty bundle chain_merkle_root mismatch", 0)
		}
		if err := verifyBundleEnvelopeSignature(pubKey, bundle); err != nil {
			return fail(ExitBadSignature, CodeBadSignature, err.Error(), 0)
		}
		wCount, wErr := verifyBundleWitnessPolicy(bundle, opts)
		if wErr != nil {
			return fail(ExitBadSignature, CodeBadSignature, wErr.Error(), 0)
		}
		return finish(VerifyReport{
			Verified:        true,
			ExitCode:        ExitValid,
			Code:            CodeValid,
			WitnessCount:    wCount,
			ChainMerkleRoot: bundle.ChainMerkleRoot,
			SignerPubKey:    bundle.SignerPubKey,
		})
	}

	emptyBaseHash, err := computeBaselineHash(nil)
	if err != nil {
		return fail(ExitTamper, CodeTamper, "internal baseline digest error", 0)
	}

	useParallel := len(bundle.Receipts) >= parallelVerifyThreshold && runtime.GOMAXPROCS(0) > 1
	var sigJobs []receiptSigJob
	if useParallel {
		sigJobs = make([]receiptSigJob, 0, len(bundle.Receipts))
	}

	var chainMerkle merkleAccumulator
	expectedPrev := bundle.GenesisHash
	var prevTS uint64
	acceptedCount := 0
	redactedCount := 0
	wireAttestedCount := 0
	maxGoodhart := 0.0
	var lateFail deferredFailure

	for i, rec := range bundle.Receipts {
		expectedSeq := uint64(i + 1)
		setFail := func(exitCode int, code, msg string) {
			lateFail = deferredFailure{set: true, exitCode: exitCode, code: code, msg: msg, checked: i}
		}

		if rec.Version != ReceiptVersion {
			setFail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt %d has unsupported version", expectedSeq))
			break
		}
		if rec.Seq != expectedSeq {
			setFail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt sequence mismatch: expected %d, got %d", expectedSeq, rec.Seq))
			break
		}
		if rec.PrevReceiptHash != expectedPrev {
			setFail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt %d prev_receipt_hash mismatch", expectedSeq))
			break
		}
		if i > 0 && rec.TimestampUnixNS < prevTS {
			setFail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt %d timestamp regressed", expectedSeq))
			break
		}

		res, verr := verifySingleReceiptCore(rec, bundle.ProjectSlug, bundle.ExplorationID, bundle.SignerPubKey, emptyBaseHash, opts.RequireWireAttested)
		if verr != nil {
			setFail(verr.exitCode, verr.code, fmt.Sprintf("receipt %d: %s", expectedSeq, verr.msg))
			break
		}
		if res.hasRedacted {
			redactedCount++
		}
		if res.wireAttested {
			wireAttestedCount++
		}

		expectedChainRoot := chainMerkle.push(MerkleLeafHash(res.receiptHash[:]))
		if !hexEqual32(expectedChainRoot, rec.ChainMerkleRoot) {
			setFail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d chain_merkle_root mismatch", expectedSeq))
			break
		}

		payload := buildSignPayloadArray(res.receiptHash, expectedChainRoot)
		if useParallel {
			var job receiptSigJob
			job.index = i
			job.payload = payload
			if serr := decodeSignatureInto(&job.sig, rec.Signature); serr != nil {
				job.sigErr = true
			}
			sigJobs = append(sigJobs, job)
		} else {
			var sigArr [ed25519.SignatureSize]byte
			if serr := decodeSignatureInto(&sigArr, rec.Signature); serr != nil || !ed25519.Verify(pubKey, payload[:], sigArr[:]) {
				return fail(ExitBadSignature, CodeBadSignature, fmt.Sprintf("receipt %d ed25519 signature verification failed", expectedSeq), i)
			}
		}

		if len(rec.WitnessSigs) > 0 {
			for _, att := range rec.WitnessSigs {
				if _, self := matchPubKey(att.PubKeyHex, rec.SignerPubKey); self {
					setFail(ExitBadSignature, CodeBadSignature, fmt.Sprintf("receipt %d self-witnessing by signer is forbidden", expectedSeq))
					break
				}
				if !VerifyReceiptWitness(rec, att) {
					setFail(ExitBadSignature, CodeBadSignature, fmt.Sprintf("receipt %d invalid witness co-signature", expectedSeq))
					break
				}
			}
			if lateFail.set {
				break
			}
		}

		if opts.ReEval != nil && !res.hasRedacted {
			recomputed, rerr := opts.ReEval(rec)
			if rerr != nil {
				setFail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d deterministic re-evaluation failed", expectedSeq))
				break
			}
			reHash, herr := computeVerdictHash(recomputed, rec.RulesetVersion)
			if herr != nil || reHash != res.verdictHash {
				setFail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d verdict disagrees with deterministic validator", expectedSeq))
				break
			}
		}

		if rec.Verdict.Accepted {
			acceptedCount++
		}
		if rec.Verdict.GoodhartRatio > maxGoodhart {
			maxGoodhart = rec.Verdict.GoodhartRatio
		}
		expectedPrev = rec.ReceiptHash
		prevTS = rec.TimestampUnixNS
	}

	if useParallel && len(sigJobs) > 0 {
		if badIdx := verifyReceiptSigsParallel(pubKey, sigJobs); badIdx >= 0 {
			return fail(ExitBadSignature, CodeBadSignature, fmt.Sprintf("receipt %d ed25519 signature verification failed", badIdx+1), badIdx)
		}
	}
	if lateFail.set {
		return fail(lateFail.exitCode, lateFail.code, lateFail.msg, lateFail.checked)
	}

	if opts.RequireWireAttested && wireAttestedCount == 0 {
		return fail(ExitTamper, CodeTamper, "wire proxy attestation required (bundle has 0 wire-attested receipts)", len(bundle.Receipts))
	}

	finalRoot := chainMerkle.root()
	if !hexEqual32(finalRoot, bundle.ChainMerkleRoot) {
		return fail(ExitTamper, CodeTamper, "bundle chain_merkle_root does not match final receipt", len(bundle.Receipts))
	}
	if err := verifyBundleEnvelopeSignature(pubKey, bundle); err != nil {
		return fail(ExitBadSignature, CodeBadSignature, err.Error(), len(bundle.Receipts))
	}
	wCount, wErr := verifyBundleWitnessPolicy(bundle, opts)
	if wErr != nil {
		return fail(ExitBadSignature, CodeBadSignature, wErr.Error(), len(bundle.Receipts))
	}

	return finish(VerifyReport{
		Verified:          true,
		ExitCode:          ExitValid,
		Code:              CodeValid,
		ReceiptsChecked:   len(bundle.Receipts),
		AcceptedCount:     acceptedCount,
		RedactedCount:     redactedCount,
		WireAttestedCount: wireAttestedCount,
		WitnessCount:      wCount,
		GoodhartRatioMax:  maxGoodhart,
		ChainMerkleRoot:   encodeHash32(finalRoot),
		SignerPubKey:      bundle.SignerPubKey,
	})
}

type receiptCoreResult struct {
	receiptHash  [32]byte
	verdictHash  [32]byte
	hasRedacted  bool
	wireAttested bool
}

type coreVerifyErr struct {
	exitCode int
	code     string
	msg      string
}

func verifySingleReceiptCore(rec Receipt, projectSlug, explorationID, bundlePubKey string, emptyBaseHash [32]byte, requireWire bool) (receiptCoreResult, *coreVerifyErr) {
	if rec.ProjectSlug != projectSlug {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "project_slug mismatch"}
	}
	if rec.ExplorationID != explorationID {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "exploration_id mismatch"}
	}
	if rec.TimestampUnixNS > math.MaxInt64 {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "timestamp_unix_ns out of range"}
	}
	expectedTSUTC := time.Unix(0, int64(rec.TimestampUnixNS)).UTC().Format(time.RFC3339Nano)
	if rec.TimestampUTC != expectedTSUTC {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "timestamp_utc does not match timestamp_unix_ns"}
	}

	evRoot, hasRedacted, cerr := verifyEvidenceChunks(rec)
	if cerr != nil {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, cerr.Error()}
	}

	reqHash, rerr := computeReqHashFromChunks(rec.EvidenceChunks)
	if rerr != nil || !hexEqual32(reqHash, rec.ReqHash) {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "req_hash mismatch"}
	}

	respDiffHash := sha256Tagged(dstResp, evRoot[:])
	if !hexEqual32(respDiffHash, rec.RespDiffHash) {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "resp_diff_hash mismatch"}
	}

	baseHash, berr := decodeHash32(rec.BaselineDiffHash)
	if berr != nil {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "invalid baseline_diff_hash"}
	}
	if err := checkBaselineConsistency(rec.EvidenceChunks[2], baseHash, emptyBaseHash); err != nil {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, err.Error()}
	}

	if !isCanonicalVerdict(rec.Verdict, rec.RulesetVersion) {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "non-canonical verdict field"}
	}
	verdictHash, verr := computeVerdictHash(rec.Verdict, rec.RulesetVersion)
	if verr != nil || !hexEqual32(verdictHash, rec.VerdictHash) {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "verdict_hash mismatch"}
	}

	var (
		wireHash     *[32]byte
		wireAttested bool
	)
	if rec.WireWitness != nil {
		if !isCanonicalWireWitness(*rec.WireWitness) {
			return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "non-canonical wire_witness field"}
		}
		wh, werr := computeWireWitnessHash(*rec.WireWitness)
		if werr != nil {
			return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "invalid wire_witness"}
		}
		wireHash = &wh
		if IsValidProxyWireWitness(*rec.WireWitness) {
			wireAttested = true
		}
	}
	if requireWire && rec.Verdict.Accepted && !wireAttested {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "wire proxy attestation required"}
	}

	prevBytes, perr := decodeHash32(rec.PrevReceiptHash)
	if perr != nil {
		return receiptCoreResult{}, &coreVerifyErr{ExitBrokenChain, CodeBrokenChain, "invalid prev_receipt_hash"}
	}
	expectedReceiptHash := computeReceiptHashWithWitness(prevBytes, rec.Seq, reqHash, respDiffHash, baseHash, rec.TimestampUnixNS, verdictHash, wireHash)
	if !hexEqual32(expectedReceiptHash, rec.ReceiptHash) {
		return receiptCoreResult{}, &coreVerifyErr{ExitTamper, CodeTamper, "receipt_hash mismatch"}
	}

	if rec.SignerPubKey != bundlePubKey {
		return receiptCoreResult{}, &coreVerifyErr{ExitBadSignature, CodeBadSignature, "signer_pubkey differs from bundle signer"}
	}

	return receiptCoreResult{
		receiptHash:  expectedReceiptHash,
		verdictHash:  verdictHash,
		hasRedacted:  hasRedacted,
		wireAttested: wireAttested,
	}, nil
}

// IsValidProxyWireWitness validates that w attests a proxy_wire capture with canonical 32-byte SHA-256 request/response digests.
func IsValidProxyWireWitness(w WireWitness) bool {
	if !isCanonicalWireWitness(w) || w.CaptureSource != CaptureSourceProxyWire {
		return false
	}
	if _, err := decodeHash32(w.WireReqSHA256); err != nil {
		return false
	}
	if _, err := decodeHash32(w.WireRespSHA256); err != nil {
		return false
	}
	return true
}

func verifyReceiptSigsParallel(pubKey ed25519.PublicKey, jobs []receiptSigJob) int {
	n := len(jobs)
	failed := make([]bool, n)
	workers := min(runtime.GOMAXPROCS(0), n)
	chunk := (n + workers - 1) / workers

	var wg sync.WaitGroup
	for w := range workers {
		lo := w * chunk
		if lo >= n {
			break
		}
		hi := min(lo+chunk, n)
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for j := start; j < end; j++ {
				if jobs[j].sigErr || !ed25519.Verify(pubKey, jobs[j].payload[:], jobs[j].sig[:]) {
					failed[j] = true
				}
			}
		}(lo, hi)
	}
	wg.Wait()

	for j := range n {
		if failed[j] {
			return jobs[j].index
		}
	}
	return -1
}

// VerifyChunkOpening verifies that a revealed (content, saltHex) pair matches a redacted EvidenceChunk's LeafHash.
func VerifyChunkOpening(chunk EvidenceChunk, content, saltHex string) bool {
	salt, err := decodeSalt(saltHex)
	if err != nil {
		return false
	}
	expectedLeaf, err := decodeHash32(chunk.LeafHash)
	if err != nil {
		return false
	}
	computed := computeChunkLeafHash(chunk.Label, salt, content)
	return subtle.ConstantTimeCompare(computed[:], expectedLeaf[:]) == 1
}

func verifyEvidenceChunks(rec Receipt) ([32]byte, bool, error) {
	if len(rec.EvidenceChunks) != 4 {
		return [32]byte{}, false, errors.New("expected exactly 4 semantic evidence chunks")
	}
	evRoot, err := decodeHash32(rec.EvidenceMerkleRoot)
	if err != nil {
		return [32]byte{}, false, errors.New("invalid evidence_merkle_root")
	}

	var leafHashes [4][32]byte
	hasRedacted := false
	for i, expectedLabel := range canonicalChunkOrder {
		c := rec.EvidenceChunks[i]
		if c.Label != expectedLabel {
			return [32]byte{}, false, fmt.Errorf("chunk %d label mismatch", i)
		}
		leaf, lerr := decodeHash32(c.LeafHash)
		if lerr != nil {
			return [32]byte{}, false, fmt.Errorf("chunk %s invalid leaf_hash", c.Label)
		}
		if c.Redacted {
			if c.Label == ChunkRequestLine || c.Label == ChunkStatusMeta {
				return [32]byte{}, false, fmt.Errorf("structural chunk %s cannot be redacted", c.Label)
			}
			hasRedacted = true
		} else {
			salt, serr := decodeSalt(c.SaltHex)
			if serr != nil {
				return [32]byte{}, false, fmt.Errorf("chunk %s missing or invalid salt", c.Label)
			}
			recomputed := computeChunkLeafHash(c.Label, salt, c.Content)
			if subtle.ConstantTimeCompare(recomputed[:], leaf[:]) != 1 {
				return [32]byte{}, false, fmt.Errorf("chunk %s content does not match leaf_hash", c.Label)
			}
		}

		path, perr := decodeAuditPath(c.MerklePath)
		if perr != nil || !VerifyMerkleAuditPath(leaf, i, 4, path, evRoot) {
			return [32]byte{}, false, fmt.Errorf("chunk %s merkle inclusion proof failed", c.Label)
		}
		leafHashes[i] = leaf
	}

	recomputedRoot := ComputeMerkleRoot(leafHashes[:])
	if subtle.ConstantTimeCompare(recomputedRoot[:], evRoot[:]) != 1 {
		return [32]byte{}, false, errors.New("evidence_merkle_root mismatch")
	}
	return evRoot, hasRedacted, nil
}

func checkBaselineConsistency(statusChunk EvidenceChunk, baseHash, emptyBaseHash [32]byte) error {
	var meta struct {
		BaselinePresent bool `json:"baseline_present"`
	}
	if err := json.Unmarshal([]byte(statusChunk.Content), &meta); err != nil {
		return errors.New("invalid status_meta chunk json")
	}
	isEmpty := subtle.ConstantTimeCompare(baseHash[:], emptyBaseHash[:]) == 1
	if !meta.BaselinePresent && !isEmpty {
		return errors.New("baseline_diff_hash present despite baseline_present=false")
	}
	if meta.BaselinePresent && isEmpty {
		return errors.New("baseline_diff_hash empty despite baseline_present=true")
	}
	return nil
}

func decodePubKey(hexKey string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(hexKey)
	if len(trimmed) != ed25519.PublicKeySize*2 {
		return nil, errors.New("invalid ed25519 public key")
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

func matchPubKey(actualHex, expectedHex string) (ed25519.PublicKey, bool) {
	actual, err := decodePubKey(actualHex)
	if err != nil {
		return nil, false
	}
	expected, err := decodePubKey(expectedHex)
	if err != nil {
		return nil, false
	}
	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return nil, false
	}
	return actual, true
}

func verifyBundleEnvelopeSignature(pubKey ed25519.PublicKey, bundle Bundle) error {
	return verifyEnvelopeFields(
		pubKey,
		bundle.SpecVersion,
		bundle.ProjectSlug,
		bundle.ExplorationID,
		bundle.GenesisHash,
		bundle.ChainMerkleRoot,
		uint64(len(bundle.Receipts)),
		bundle.ExportedUnixNS,
		bundle.ExportedUTC,
		bundle.Redacted,
		bundle.BundleSignature,
	)
}

func verifyEnvelopeFields(pubKey ed25519.PublicKey, specVersion, projectSlug, explorationID, genesisHash, chainRoot string, count, exportedUnixNS uint64, exportedUTC string, redacted bool, bundleSig string) error {
	if strings.TrimSpace(bundleSig) == "" {
		return errors.New("bundle envelope signature missing")
	}
	if exportedUnixNS > math.MaxInt64 {
		return errors.New("bundle exported_unix_ns out of range")
	}
	if exportedUnixNS > 0 {
		expectedUTC := time.Unix(0, int64(exportedUnixNS)).UTC().Format(time.RFC3339Nano)
		if exportedUTC != expectedUTC {
			return errors.New("bundle exported_utc does not match exported_unix_ns")
		}
	} else if exportedUTC != "" {
		return errors.New("bundle exported_utc present without exported_unix_ns")
	}
	var sigArr [ed25519.SignatureSize]byte
	if err := decodeSignatureInto(&sigArr, bundleSig); err != nil {
		return errors.New("invalid bundle ed25519 signature")
	}
	payload, err := buildEnvelopeSignPayload(specVersion, projectSlug, explorationID, genesisHash, chainRoot, count, exportedUnixNS, redacted)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubKey, payload, sigArr[:]) {
		return errors.New("bundle envelope ed25519 signature verification failed")
	}
	return nil
}

func decodeSignatureInto(dst *[ed25519.SignatureSize]byte, hexSig string) error {
	trimmed := strings.TrimSpace(hexSig)
	if len(trimmed) != ed25519.SignatureSize*2 {
		return errors.New("invalid ed25519 signature")
	}
	var src [ed25519.SignatureSize * 2]byte
	copy(src[:], trimmed)
	n, err := hex.Decode(dst[:], src[:])
	if err != nil || n != ed25519.SignatureSize {
		return errors.New("invalid ed25519 signature")
	}
	return nil
}

func decodeSalt(hexSalt string) ([]byte, error) {
	trimmed := strings.TrimSpace(hexSalt)
	if len(trimmed) != witnessSaltBytes*2 {
		return nil, errors.New("invalid chunk witness salt")
	}
	var src [witnessSaltBytes * 2]byte
	copy(src[:], trimmed)
	var out [witnessSaltBytes]byte
	n, err := hex.Decode(out[:], src[:])
	if err != nil || n != witnessSaltBytes {
		return nil, errors.New("invalid chunk witness salt")
	}
	return out[:], nil
}

func decodeAuditPath(hexPath []string) ([][32]byte, error) {
	out := make([][32]byte, len(hexPath))
	for i, h := range hexPath {
		d, err := decodeHash32(h)
		if err != nil {
			return nil, err
		}
		out[i] = d
	}
	return out, nil
}
