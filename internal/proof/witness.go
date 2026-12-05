package proof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// FindingProof packages a single Receipt with its RFC 6962 Merkle inclusion proof into the signed chain root.
type FindingProof struct {
	SpecVersion     string               `json:"spec_version"`
	ProjectSlug     string               `json:"project_slug"`
	ExplorationID   string               `json:"exploration_id,omitempty"`
	GenesisHash     string               `json:"genesis_hash"`
	SignerPubKey    string               `json:"signer_pubkey"`
	ChainMerkleRoot string               `json:"chain_merkle_root"`
	TreeSize        uint64               `json:"tree_size"`
	Redacted        bool                 `json:"redacted,omitempty"`
	ExportedUnixNS  uint64               `json:"exported_unix_ns,omitempty"`
	ExportedUTC     string               `json:"exported_utc"`
	BundleSignature string               `json:"bundle_signature"`
	WitnessSigs     []WitnessAttestation `json:"witness_sigs,omitempty"`
	Receipt         Receipt              `json:"receipt"`
	ChainAuditPath  []string             `json:"chain_audit_path,omitempty"`
}

// ExportFindingProof exports a compact single-finding FindingProof with its RFC 6962 inclusion proof into ChainMerkleRoot.
func (v *Vault) ExportFindingProof(seq uint64, redact bool) (FindingProof, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if seq == 0 || seq > uint64(len(v.receipts)) {
		return FindingProof{}, ErrReceiptNotFound
	}
	privKey, pubKey, generatedKey, err := v.prepareSigningKey()
	if err != nil {
		return FindingProof{}, err
	}
	if generatedKey {
		v.privKey = privKey
		v.pubKey = pubKey
	}

	leaves := make([][32]byte, len(v.receipts))
	for i, r := range v.receipts {
		rh, derr := decodeHash32(r.ReceiptHash)
		if derr != nil {
			return FindingProof{}, fmt.Errorf("%w: invalid receipt digest", ErrVaultStorage)
		}
		leaves[i] = MerkleLeafHash(rh[:])
	}
	auditPath, err := ComputeMerkleAuditPath(leaves, int(seq-1))
	if err != nil {
		return FindingProof{}, err
	}
	hexPath := make([]string, len(auditPath))
	for i, h := range auditPath {
		hexPath[i] = encodeHash32(h)
	}

	root := v.chainMerkle.root()
	rootHex := encodeHash32(root)
	now := time.Now().UTC()
	expNS := uint64(0)
	if nano := now.UnixNano(); nano > 0 {
		expNS = uint64(nano)
	}
	payload, err := buildEnvelopeSignPayload(BundleSpecVersion, v.projectSlug, v.explorationID, v.genesisHash, rootHex, uint64(len(v.receipts)), expNS, redact)
	if err != nil {
		return FindingProof{}, err
	}
	sig := ed25519.Sign(privKey, payload)

	return FindingProof{
		SpecVersion:     BundleSpecVersion,
		ProjectSlug:     v.projectSlug,
		ExplorationID:   v.explorationID,
		GenesisHash:     v.genesisHash,
		SignerPubKey:    hex.EncodeToString(pubKey),
		ChainMerkleRoot: rootHex,
		TreeSize:        uint64(len(v.receipts)),
		Redacted:        redact,
		ExportedUnixNS:  expNS,
		ExportedUTC:     now.Format(time.RFC3339Nano),
		BundleSignature: hex.EncodeToString(sig),
		Receipt:         cloneReceipt(v.receipts[seq-1], redact),
		ChainAuditPath:  hexPath,
	}, nil
}

// VerifyFindingProof performs offline cryptographic verification of a single-finding FindingProof excerpt.
func VerifyFindingProof(excerpt FindingProof, expectedPubKeyHex string) VerifyReport {
	return VerifyFindingProofWithOptions(excerpt, VerifyOptions{ExpectedPubKeyHex: expectedPubKeyHex})
}

// VerifyFindingProofWithOptions verifies a single-finding FindingProof excerpt against explicit policy constraints.
func VerifyFindingProofWithOptions(excerpt FindingProof, opts VerifyOptions) VerifyReport {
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
			SignerPubKey:    excerpt.SignerPubKey,
			Errors:          []string{msg},
		})
	}

	if excerpt.SpecVersion != BundleSpecVersion {
		return fail(ExitTamper, CodeTamper, "unsupported finding proof spec_version", 0)
	}
	if excerpt.GenesisHash != GenesisHash(excerpt.ProjectSlug, excerpt.ExplorationID) {
		return fail(ExitBrokenChain, CodeBrokenChain, "genesis_hash does not match project_slug and exploration_id", 0)
	}
	pubKey, err := decodePubKey(excerpt.SignerPubKey)
	if err != nil {
		return fail(ExitBadSignature, CodeBadSignature, "invalid finding proof ed25519 signer_pubkey", 0)
	}
	if strings.TrimSpace(opts.ExpectedPubKeyHex) != "" {
		if _, ok := matchPubKey(excerpt.SignerPubKey, opts.ExpectedPubKeyHex); !ok {
			return fail(ExitBadSignature, CodeBadSignature, "finding proof signer_pubkey does not match expected public key", 0)
		}
	}
	if excerpt.TreeSize == 0 || excerpt.Receipt.Seq == 0 || excerpt.Receipt.Seq > excerpt.TreeSize {
		return fail(ExitBrokenChain, CodeBrokenChain, "finding proof receipt sequence out of tree bounds", 0)
	}
	if err := verifyEnvelopeFields(pubKey, excerpt.SpecVersion, excerpt.ProjectSlug, excerpt.ExplorationID, excerpt.GenesisHash, excerpt.ChainMerkleRoot, excerpt.TreeSize, excerpt.ExportedUnixNS, excerpt.ExportedUTC, excerpt.Redacted, excerpt.BundleSignature); err != nil {
		return fail(ExitBadSignature, CodeBadSignature, err.Error(), 0)
	}

	emptyBaseHash, err := computeBaselineHash(nil)
	if err != nil {
		return fail(ExitTamper, CodeTamper, "internal baseline digest error", 0)
	}
	rec := excerpt.Receipt
	if rec.Version != ReceiptVersion {
		return fail(ExitBrokenChain, CodeBrokenChain, "receipt has unsupported version", 0)
	}
	if rec.Seq == 1 && rec.PrevReceiptHash != excerpt.GenesisHash {
		return fail(ExitBrokenChain, CodeBrokenChain, "first receipt prev_receipt_hash does not match genesis_hash", 0)
	}
	res, verr := verifySingleReceiptCore(rec, excerpt.ProjectSlug, excerpt.ExplorationID, excerpt.SignerPubKey, emptyBaseHash, opts.RequireWireAttested)
	if verr != nil {
		return fail(verr.exitCode, verr.code, verr.msg, 0)
	}
	if opts.RequireWireAttested && !res.wireAttested {
		return fail(ExitTamper, CodeTamper, "wire proxy attestation required", 0)
	}
	if opts.ReEval != nil && !res.hasRedacted {
		recomputed, rerr := opts.ReEval(rec)
		if rerr != nil {
			return fail(ExitTamper, CodeTamper, "finding proof deterministic re-evaluation failed", 0)
		}
		reHash, herr := computeVerdictHash(recomputed, rec.RulesetVersion)
		if herr != nil || reHash != res.verdictHash {
			return fail(ExitTamper, CodeTamper, "finding proof verdict disagrees with deterministic validator", 0)
		}
	}
	recChainRoot, derr := decodeHash32(rec.ChainMerkleRoot)
	if derr != nil {
		return fail(ExitTamper, CodeTamper, "invalid receipt chain_merkle_root", 0)
	}
	payload := buildSignPayloadArray(res.receiptHash, recChainRoot)
	var sigArr [ed25519.SignatureSize]byte
	if serr := decodeSignatureInto(&sigArr, rec.Signature); serr != nil || !ed25519.Verify(pubKey, payload[:], sigArr[:]) {
		return fail(ExitBadSignature, CodeBadSignature, "receipt ed25519 signature verification failed", 0)
	}

	chainRoot, cerr := decodeHash32(excerpt.ChainMerkleRoot)
	if cerr != nil {
		return fail(ExitTamper, CodeTamper, "invalid finding proof chain_merkle_root", 0)
	}
	auditPath, perr := decodeAuditPath(excerpt.ChainAuditPath)
	if perr != nil || !VerifyMerkleAuditPath(MerkleLeafHash(res.receiptHash[:]), int(rec.Seq-1), int(excerpt.TreeSize), auditPath, chainRoot) {
		return fail(ExitTamper, CodeTamper, "finding proof merkle inclusion verification failed", 0)
	}

	wCount, wErr := verifyExcerptWitnessPolicy(excerpt, opts)
	if wErr != nil {
		return fail(ExitBadSignature, CodeBadSignature, wErr.Error(), 1)
	}

	accepted := 0
	if rec.Verdict.Accepted {
		accepted = 1
	}
	redacted := 0
	if res.hasRedacted {
		redacted = 1
	}
	wireCount := 0
	if res.wireAttested {
		wireCount = 1
	}
	return finish(VerifyReport{
		Verified:          true,
		ExitCode:          ExitValid,
		Code:              CodeValid,
		ReceiptsChecked:   1,
		AcceptedCount:     accepted,
		RedactedCount:     redacted,
		WireAttestedCount: wireCount,
		WitnessCount:      wCount,
		GoodhartRatioMax:  rec.Verdict.GoodhartRatio,
		ChainMerkleRoot:   excerpt.ChainMerkleRoot,
		SignerPubKey:      excerpt.SignerPubKey,
	})
}

// SignReceiptWitness produces an independent Ed25519 witness co-signature over a sealed Receipt.
func SignReceiptWitness(priv ed25519.PrivateKey, rec Receipt, kind, witnessID string, signedAt time.Time) (WitnessAttestation, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return WitnessAttestation{}, errors.New("invalid witness ed25519 private key")
	}
	if signedAt.IsZero() {
		signedAt = time.Now().UTC()
	}
	utc := signedAt.UTC().Format(time.RFC3339Nano)
	payload, err := buildWitnessSignPayload(kind, witnessID, utc, rec.ReceiptHash, rec.ChainMerkleRoot, rec.Seq)
	if err != nil {
		return WitnessAttestation{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, payload)
	return WitnessAttestation{
		Kind:         strings.TrimSpace(kind),
		WitnessID:    strings.TrimSpace(witnessID),
		PubKeyHex:    hex.EncodeToString(pub),
		SignatureHex: hex.EncodeToString(sig),
		SignedAtUTC:  utc,
	}, nil
}

// VerifyReceiptWitness verifies a WitnessAttestation against a sealed Receipt.
func VerifyReceiptWitness(rec Receipt, att WitnessAttestation) bool {
	return verifyWitnessAttestation(att, rec.ReceiptHash, rec.ChainMerkleRoot, rec.Seq)
}

// SignBundleWitness produces an independent Ed25519 witness co-signature over a Bundle's Merkle root.
func SignBundleWitness(priv ed25519.PrivateKey, b Bundle, kind, witnessID string, signedAt time.Time) (WitnessAttestation, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return WitnessAttestation{}, errors.New("invalid witness ed25519 private key")
	}
	if signedAt.IsZero() {
		signedAt = time.Now().UTC()
	}
	utc := signedAt.UTC().Format(time.RFC3339Nano)
	payload, err := buildWitnessSignPayload(kind, witnessID, utc, b.GenesisHash, b.ChainMerkleRoot, uint64(len(b.Receipts)))
	if err != nil {
		return WitnessAttestation{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, payload)
	return WitnessAttestation{
		Kind:         strings.TrimSpace(kind),
		WitnessID:    strings.TrimSpace(witnessID),
		PubKeyHex:    hex.EncodeToString(pub),
		SignatureHex: hex.EncodeToString(sig),
		SignedAtUTC:  utc,
	}, nil
}

// VerifyBundleWitness verifies a WitnessAttestation against a Bundle's Merkle root.
func VerifyBundleWitness(b Bundle, att WitnessAttestation) bool {
	return verifyWitnessAttestation(att, b.GenesisHash, b.ChainMerkleRoot, uint64(len(b.Receipts)))
}

func buildEnvelopeSignPayload(specVersion, projectSlug, explorationID, genesisHash, chainRoot string, count, exportedUnixNS uint64, redacted bool) ([]byte, error) {
	genBytes, err := decodeHash32(genesisHash)
	if err != nil {
		return nil, errors.New("invalid bundle genesis_hash")
	}
	rootBytes, err := decodeHash32(chainRoot)
	if err != nil {
		return nil, errors.New("invalid bundle chain_merkle_root")
	}
	var countBuf, expBuf [8]byte
	binary.BigEndian.PutUint64(countBuf[:], count)
	binary.BigEndian.PutUint64(expBuf[:], exportedUnixNS)
	var redByte [1]byte
	if redacted {
		redByte[0] = 1
	}
	digest := sha256Tagged(
		dstBundleSign,
		[]byte(specVersion),
		[]byte(projectSlug),
		[]byte(explorationID),
		genBytes[:],
		rootBytes[:],
		countBuf[:],
		expBuf[:],
		redByte[:],
	)
	return digest[:], nil
}

func buildBundleSignPayload(b Bundle) ([]byte, error) {
	return buildEnvelopeSignPayload(b.SpecVersion, b.ProjectSlug, b.ExplorationID, b.GenesisHash, b.ChainMerkleRoot, uint64(len(b.Receipts)), b.ExportedUnixNS, b.Redacted)
}

func signBundleEnvelope(priv ed25519.PrivateKey, b Bundle) (string, error) {
	payload, err := buildBundleSignPayload(b)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, payload)
	return hex.EncodeToString(sig), nil
}

func computeReceiptHashWithWitness(prev [32]byte, seq uint64, reqHash, respHash, baseHash [32]byte, tsNS uint64, verdictHash [32]byte, wireHash *[32]byte) [32]byte {
	var buf [len(dstReceipt) + 32*6 + 16]byte
	n := copy(buf[:], dstReceipt)
	n += copy(buf[n:], prev[:])
	binary.BigEndian.PutUint64(buf[n:], seq)
	n += 8
	n += copy(buf[n:], reqHash[:])
	n += copy(buf[n:], respHash[:])
	n += copy(buf[n:], baseHash[:])
	binary.BigEndian.PutUint64(buf[n:], tsNS)
	n += 8
	n += copy(buf[n:], verdictHash[:])
	if wireHash != nil {
		n += copy(buf[n:], wireHash[:])
	}
	return sha256.Sum256(buf[:n])
}

func buildSignPayloadArray(receiptHash, chainMerkleRoot [32]byte) [len(dstSign) + 64]byte {
	var buf [len(dstSign) + 64]byte
	n := copy(buf[:], dstSign)
	n += copy(buf[n:], receiptHash[:])
	copy(buf[n:], chainMerkleRoot[:])
	return buf
}

func decodeHash32(h string) ([32]byte, error) {
	var out [32]byte
	if len(h) != 64 {
		return out, errors.New("invalid 32-byte hex digest length")
	}
	var src [64]byte
	copy(src[:], h)
	n, err := hex.Decode(out[:], src[:])
	if err != nil || n != 32 {
		return out, errors.New("invalid hex digest")
	}
	return out, nil
}

func buildWitnessSignPayload(kind, witnessID, signedAtUTC, targetHex, rootHex string, seqOrCount uint64) ([]byte, error) {
	targetBytes, err := decodeHash32(targetHex)
	if err != nil {
		return nil, errors.New("invalid witness target hash")
	}
	rootBytes, err := decodeHash32(rootHex)
	if err != nil {
		return nil, errors.New("invalid witness root hash")
	}
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seqOrCount)
	digest := sha256Tagged(
		dstWitnessAttest,
		[]byte(strings.TrimSpace(kind)),
		[]byte(strings.TrimSpace(witnessID)),
		[]byte(strings.TrimSpace(signedAtUTC)),
		targetBytes[:],
		rootBytes[:],
		seqBuf[:],
	)
	return digest[:], nil
}

func verifyWitnessAttestation(att WitnessAttestation, targetHex, rootHex string, seqOrCount uint64) bool {
	if att.Kind != strings.TrimSpace(att.Kind) ||
		att.WitnessID != strings.TrimSpace(att.WitnessID) ||
		att.SignedAtUTC != strings.TrimSpace(att.SignedAtUTC) ||
		att.PubKeyHex != strings.ToLower(strings.TrimSpace(att.PubKeyHex)) ||
		att.SignatureHex != strings.ToLower(strings.TrimSpace(att.SignatureHex)) {
		return false
	}
	pubKey, err := decodePubKey(att.PubKeyHex)
	if err != nil {
		return false
	}
	var sig [ed25519.SignatureSize]byte
	if err := decodeSignatureInto(&sig, att.SignatureHex); err != nil {
		return false
	}
	payload, err := buildWitnessSignPayload(att.Kind, att.WitnessID, att.SignedAtUTC, targetHex, rootHex, seqOrCount)
	if err != nil {
		return false
	}
	return ed25519.Verify(pubKey, payload, sig[:])
}

func verifyBundleWitnessPolicy(b Bundle, opts VerifyOptions) (int, error) {
	if opts.MinWitnesses > 0 && len(opts.TrustedWitnessPubKeys) == 0 {
		return 0, errors.New("trusted_witness_pubkeys must be configured when min_witnesses > 0")
	}
	seen := make(map[string]struct{}, len(b.WitnessSigs))
	for _, att := range b.WitnessSigs {
		if _, self := matchPubKey(att.PubKeyHex, b.SignerPubKey); self {
			return 0, errors.New("signer self-witnessing is forbidden")
		}
		if !VerifyBundleWitness(b, att) {
			return 0, errors.New("bundle witness co-signature verification failed")
		}
		if isTrustedWitness(att.PubKeyHex, opts.TrustedWitnessPubKeys) {
			seen[att.PubKeyHex] = struct{}{}
		}
	}
	bundleCount := len(seen)
	if opts.MinWitnesses <= 0 || bundleCount >= opts.MinWitnesses {
		return bundleCount, nil
	}
	if len(b.Receipts) == 0 {
		return bundleCount, fmt.Errorf("insufficient witness attestations: got %d, want >= %d", bundleCount, opts.MinWitnesses)
	}
	minPerReceipt := math.MaxInt
	for _, rec := range b.Receipts {
		recSeen := make(map[string]struct{}, len(rec.WitnessSigs))
		for _, att := range rec.WitnessSigs {
			if _, self := matchPubKey(att.PubKeyHex, b.SignerPubKey); self {
				return 0, errors.New("signer self-witnessing is forbidden")
			}
			if isTrustedWitness(att.PubKeyHex, opts.TrustedWitnessPubKeys) {
				recSeen[att.PubKeyHex] = struct{}{}
			}
		}
		if len(recSeen) < minPerReceipt {
			minPerReceipt = len(recSeen)
		}
	}
	if minPerReceipt >= opts.MinWitnesses {
		return minPerReceipt, nil
	}
	return max(bundleCount, minPerReceipt), fmt.Errorf("insufficient witness attestations: got %d, want >= %d", max(bundleCount, minPerReceipt), opts.MinWitnesses)
}

func verifyExcerptWitnessPolicy(fp FindingProof, opts VerifyOptions) (int, error) {
	if opts.MinWitnesses > 0 && len(opts.TrustedWitnessPubKeys) == 0 {
		return 0, errors.New("trusted_witness_pubkeys must be configured when min_witnesses > 0")
	}
	seen := make(map[string]struct{}, len(fp.WitnessSigs)+len(fp.Receipt.WitnessSigs))
	for _, att := range fp.WitnessSigs {
		if _, self := matchPubKey(att.PubKeyHex, fp.SignerPubKey); self {
			return 0, errors.New("signer self-witnessing is forbidden")
		}
		if !verifyWitnessAttestation(att, fp.GenesisHash, fp.ChainMerkleRoot, fp.TreeSize) {
			return 0, errors.New("finding proof bundle witness co-signature verification failed")
		}
		if isTrustedWitness(att.PubKeyHex, opts.TrustedWitnessPubKeys) {
			seen[att.PubKeyHex] = struct{}{}
		}
	}
	for _, att := range fp.Receipt.WitnessSigs {
		if _, self := matchPubKey(att.PubKeyHex, fp.SignerPubKey); self {
			return 0, errors.New("signer self-witnessing is forbidden")
		}
		if !VerifyReceiptWitness(fp.Receipt, att) {
			return 0, errors.New("finding proof receipt witness co-signature verification failed")
		}
		if isTrustedWitness(att.PubKeyHex, opts.TrustedWitnessPubKeys) {
			seen[att.PubKeyHex] = struct{}{}
		}
	}
	if opts.MinWitnesses > 0 && len(seen) < opts.MinWitnesses {
		return len(seen), fmt.Errorf("insufficient witness attestations: got %d, want >= %d", len(seen), opts.MinWitnesses)
	}
	return len(seen), nil
}

func isTrustedWitness(pubKeyHex string, trusted []string) bool {
	if len(trusted) == 0 {
		return true
	}
	for _, cand := range trusted {
		if _, ok := matchPubKey(pubKeyHex, cand); ok {
			return true
		}
	}
	return false
}
