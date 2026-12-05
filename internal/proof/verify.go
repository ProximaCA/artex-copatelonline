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
	"strings"
	"time"
)

const (
	// ExitValid indicates the proof bundle passed all cryptographic and structural checks.
	ExitValid = 0
	// ExitTamper indicates a hash, Merkle root, chunk commitment, or verdict integrity mismatch.
	ExitTamper = 2
	// ExitBrokenChain indicates a missing, reordered, spliced, or non-monotonic receipt chain.
	ExitBrokenChain = 3
	// ExitBadSignature indicates an invalid Ed25519 signature or mismatched trusted public key.
	ExitBadSignature = 4

	// CodeValid is the machine-readable status for a verified proof bundle.
	CodeValid = "VERIFIED"
	// CodeTamper is the machine-readable status for a tampered receipt or Merkle proof.
	CodeTamper = "PROOF_TAMPERED"
	// CodeBrokenChain is the machine-readable status for a broken or reordered receipt chain.
	CodeBrokenChain = "PROOF_CHAIN_BROKEN"
	// CodeBadSignature is the machine-readable status for an invalid or untrusted Ed25519 signature.
	CodeBadSignature = "PROOF_BAD_SIGNATURE"
)

// VerifyReport summarizes offline cryptographic verification of a Bundle.
type VerifyReport struct {
	Verified         bool     `json:"verified"`
	ExitCode         int      `json:"exit_code"`
	Code             string   `json:"code"`
	ReceiptsChecked  int      `json:"receipts_checked"`
	AcceptedCount    int      `json:"accepted_count"`
	RedactedCount    int      `json:"redacted_count"`
	GoodhartRatioMax float64  `json:"goodhart_ratio_max"`
	ChainMerkleRoot  string   `json:"chain_merkle_root,omitempty"`
	SignerPubKey     string   `json:"signer_pubkey,omitempty"`
	ElapsedMicros    int64    `json:"elapsed_us"`
	Errors           []string `json:"errors,omitempty"`
}

// ReEvaluator recomputes a deterministic VerdictInput from an unredacted Receipt during offline auditing.
type ReEvaluator func(receipt Receipt) (VerdictInput, error)

// VerifyBundle performs offline cryptographic verification of a Bundle without network or LLM calls.
// If expectedPubKeyHex is non-empty, the bundle signer public key must match it in constant time.
func VerifyBundle(bundle Bundle, expectedPubKeyHex string) VerifyReport {
	return VerifyBundleWithReEval(bundle, expectedPubKeyHex, nil)
}

// VerifyBundleWithReEval performs full offline verification and optionally re-evaluates unredacted receipts.
func VerifyBundleWithReEval(bundle Bundle, expectedPubKeyHex string, reEval ReEvaluator) VerifyReport {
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
	if strings.TrimSpace(expectedPubKeyHex) != "" {
		if _, ok := matchPubKey(bundle.SignerPubKey, expectedPubKeyHex); !ok {
			return fail(ExitBadSignature, CodeBadSignature, "bundle signer_pubkey does not match expected public key", 0)
		}
	}

	if len(bundle.Receipts) == 0 {
		emptyRoot := sha256.Sum256(nil)
		if bundle.ChainMerkleRoot != hex.EncodeToString(emptyRoot[:]) {
			return fail(ExitTamper, CodeTamper, "empty bundle chain_merkle_root mismatch", 0)
		}
		if err := verifyBundleEnvelopeSignature(pubKey, bundle); err != nil {
			return fail(ExitBadSignature, CodeBadSignature, err.Error(), 0)
		}
		return finish(VerifyReport{
			Verified:        true,
			ExitCode:        ExitValid,
			Code:            CodeValid,
			ChainMerkleRoot: bundle.ChainMerkleRoot,
			SignerPubKey:    bundle.SignerPubKey,
		})
	}

	emptyBaseHash, err := computeBaselineHash(nil)
	if err != nil {
		return fail(ExitTamper, CodeTamper, "internal baseline digest error", 0)
	}

	var chainMerkle merkleAccumulator
	expectedPrev := bundle.GenesisHash
	var prevTS uint64
	acceptedCount := 0
	redactedCount := 0
	maxGoodhart := 0.0

	for i, rec := range bundle.Receipts {
		expectedSeq := uint64(i + 1)
		if rec.Version != ReceiptVersion {
			return fail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt %d has unsupported version", expectedSeq), i)
		}
		if rec.Seq != expectedSeq {
			return fail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt sequence mismatch: expected %d, got %d", expectedSeq, rec.Seq), i)
		}
		if rec.PrevReceiptHash != expectedPrev {
			return fail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt %d prev_receipt_hash mismatch", expectedSeq), i)
		}
		if i > 0 && rec.TimestampUnixNS < prevTS {
			return fail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt %d timestamp regressed", expectedSeq), i)
		}
		if rec.ProjectSlug != bundle.ProjectSlug {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d project_slug mismatch", expectedSeq), i)
		}
		if rec.ExplorationID != bundle.ExplorationID {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d exploration_id mismatch", expectedSeq), i)
		}
		if rec.TimestampUnixNS > math.MaxInt64 {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d timestamp_unix_ns out of range", expectedSeq), i)
		}
		expectedTSUTC := time.Unix(0, int64(rec.TimestampUnixNS)).UTC().Format(time.RFC3339Nano)
		if rec.TimestampUTC != expectedTSUTC {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d timestamp_utc does not match timestamp_unix_ns", expectedSeq), i)
		}

		evRoot, hasRedacted, cerr := verifyEvidenceChunks(rec)
		if cerr != nil {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d: %s", expectedSeq, cerr.Error()), i)
		}
		if hasRedacted {
			redactedCount++
		}

		reqHash, rerr := computeReqHashFromChunks(rec.EvidenceChunks)
		if rerr != nil || hex.EncodeToString(reqHash[:]) != rec.ReqHash {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d req_hash mismatch", expectedSeq), i)
		}

		respDiffHash := sha256Tagged(dstResp, evRoot[:])
		if hex.EncodeToString(respDiffHash[:]) != rec.RespDiffHash {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d resp_diff_hash mismatch", expectedSeq), i)
		}

		baseHash, berr := decodeHash32(rec.BaselineDiffHash)
		if berr != nil {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d invalid baseline_diff_hash", expectedSeq), i)
		}
		if err := checkBaselineConsistency(rec.EvidenceChunks[2], baseHash, emptyBaseHash); err != nil {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d: %s", expectedSeq, err.Error()), i)
		}

		verdictHash, verr := computeVerdictHash(rec.Verdict, rec.RulesetVersion)
		if verr != nil || hex.EncodeToString(verdictHash[:]) != rec.VerdictHash {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d verdict_hash mismatch", expectedSeq), i)
		}

		prevBytes, perr := decodeHash32(rec.PrevReceiptHash)
		if perr != nil {
			return fail(ExitBrokenChain, CodeBrokenChain, fmt.Sprintf("receipt %d invalid prev_receipt_hash", expectedSeq), i)
		}
		expectedReceiptHash := computeReceiptHash(prevBytes, rec.Seq, reqHash, respDiffHash, baseHash, rec.TimestampUnixNS, verdictHash)
		if hex.EncodeToString(expectedReceiptHash[:]) != rec.ReceiptHash {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d receipt_hash mismatch", expectedSeq), i)
		}

		expectedChainRoot := chainMerkle.push(MerkleLeafHash(expectedReceiptHash[:]))
		if hex.EncodeToString(expectedChainRoot[:]) != rec.ChainMerkleRoot {
			return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d chain_merkle_root mismatch", expectedSeq), i)
		}

		if rec.SignerPubKey != bundle.SignerPubKey {
			return fail(ExitBadSignature, CodeBadSignature, fmt.Sprintf("receipt %d signer_pubkey differs from bundle signer", expectedSeq), i)
		}
		sigBytes, serr := decodeSignature(rec.Signature)
		if serr != nil || !ed25519.Verify(pubKey, buildSignPayload(expectedReceiptHash, expectedChainRoot), sigBytes) {
			return fail(ExitBadSignature, CodeBadSignature, fmt.Sprintf("receipt %d ed25519 signature verification failed", expectedSeq), i)
		}

		if reEval != nil && !hasRedacted {
			recomputed, rerr := reEval(rec)
			if rerr != nil {
				return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d deterministic re-evaluation failed", expectedSeq), i)
			}
			reHash, herr := computeVerdictHash(recomputed, rec.RulesetVersion)
			if herr != nil || reHash != verdictHash {
				return fail(ExitTamper, CodeTamper, fmt.Sprintf("receipt %d verdict disagrees with deterministic validator", expectedSeq), i)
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

	finalRoot := chainMerkle.root()
	finalRootHex := hex.EncodeToString(finalRoot[:])
	if bundle.ChainMerkleRoot != finalRootHex {
		return fail(ExitTamper, CodeTamper, "bundle chain_merkle_root does not match final receipt", len(bundle.Receipts))
	}
	if err := verifyBundleEnvelopeSignature(pubKey, bundle); err != nil {
		return fail(ExitBadSignature, CodeBadSignature, err.Error(), len(bundle.Receipts))
	}

	return finish(VerifyReport{
		Verified:         true,
		ExitCode:         ExitValid,
		Code:             CodeValid,
		ReceiptsChecked:  len(bundle.Receipts),
		AcceptedCount:    acceptedCount,
		RedactedCount:    redactedCount,
		GoodhartRatioMax: maxGoodhart,
		ChainMerkleRoot:  finalRootHex,
		SignerPubKey:     bundle.SignerPubKey,
	})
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

	leafHashes := make([][32]byte, 4)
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

	recomputedRoot := ComputeMerkleRoot(leafHashes)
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
	raw, err := hex.DecodeString(strings.TrimSpace(hexKey))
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
	if strings.TrimSpace(bundle.BundleSignature) == "" {
		return errors.New("bundle envelope signature missing")
	}
	if bundle.ExportedUnixNS > math.MaxInt64 {
		return errors.New("bundle exported_unix_ns out of range")
	}
	if bundle.ExportedUnixNS > 0 {
		expectedUTC := time.Unix(0, int64(bundle.ExportedUnixNS)).UTC().Format(time.RFC3339Nano)
		if bundle.ExportedUTC != expectedUTC {
			return errors.New("bundle exported_utc does not match exported_unix_ns")
		}
	} else if bundle.ExportedUTC != "" {
		return errors.New("bundle exported_utc present without exported_unix_ns")
	}
	sigBytes, err := decodeSignature(bundle.BundleSignature)
	if err != nil {
		return errors.New("invalid bundle ed25519 signature")
	}
	payload, err := buildBundleSignPayload(bundle)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubKey, payload, sigBytes) {
		return errors.New("bundle envelope ed25519 signature verification failed")
	}
	return nil
}

func decodeSignature(hexSig string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexSig))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, errors.New("invalid ed25519 signature")
	}
	return raw, nil
}

func decodeSalt(hexSalt string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexSalt))
	if err != nil || len(raw) != witnessSaltBytes {
		return nil, errors.New("invalid chunk witness salt")
	}
	return raw, nil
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
