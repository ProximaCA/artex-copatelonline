package proof

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	proofsSubdirName     = "proofs"
	ed25519KeyFileName   = "ed25519.key"
	receiptsFileName     = "receipts.jsonl"
	maxReceiptsPerVault  = 4096
	maxKeyFileBytes      = 256
	maxReceiptLineBytes  = 4 << 20 // 4 MiB per JSONL receipt line
	maxReceiptsFileBytes = 64 << 20
)

// ErrVaultStorage indicates a proof vault storage read, parse, or atomic persistence failure.
var ErrVaultStorage = errors.New("proof vault storage error")

// ErrVaultFull indicates the vault reached its bounded per-project receipt capacity.
var ErrVaultFull = errors.New("proof vault receipt capacity reached")

// ErrReceiptNotFound indicates the requested receipt sequence number does not exist in the vault.
var ErrReceiptNotFound = errors.New("proof receipt sequence not found")

// Receipt represents one cryptographically signed, hash-chained verification receipt.
type Receipt struct {
	Version            string               `json:"version"`
	Seq                uint64               `json:"seq"`
	ProjectSlug        string               `json:"project_slug,omitempty"`
	ExplorationID      string               `json:"exploration_id,omitempty"`
	PrevReceiptHash    string               `json:"prev_receipt_hash"`
	ReqHash            string               `json:"req_hash"`
	RespDiffHash       string               `json:"resp_diff_hash"`
	EvidenceMerkleRoot string               `json:"evidence_merkle_root"`
	BaselineDiffHash   string               `json:"baseline_diff_hash"`
	VerdictHash        string               `json:"verdict_hash"`
	TimestampUnixNS    uint64               `json:"timestamp_unix_ns"`
	TimestampUTC       string               `json:"timestamp_utc"`
	RulesetVersion     string               `json:"ruleset_version"`
	Verdict            VerdictInput         `json:"verdict"`
	EvidenceChunks     []EvidenceChunk      `json:"evidence_chunks"`
	WireWitness        *WireWitness         `json:"wire_witness,omitempty"`
	WitnessSigs        []WitnessAttestation `json:"witness_sigs,omitempty"`
	ReceiptHash        string               `json:"receipt_hash"`
	ChainMerkleRoot    string               `json:"chain_merkle_root"`
	SignerPubKey       string               `json:"signer_pubkey"`
	Signature          string               `json:"signature"`
}

// Bundle packages a project's signed Receipt chain for offline verification.
type Bundle struct {
	SpecVersion     string               `json:"spec_version"`
	ProjectSlug     string               `json:"project_slug"`
	ExplorationID   string               `json:"exploration_id,omitempty"`
	GenesisHash     string               `json:"genesis_hash"`
	SignerPubKey    string               `json:"signer_pubkey"`
	ChainMerkleRoot string               `json:"chain_merkle_root"`
	Redacted        bool                 `json:"redacted,omitempty"`
	ExportedUnixNS  uint64               `json:"exported_unix_ns,omitempty"`
	ExportedUTC     string               `json:"exported_utc"`
	BundleSignature string               `json:"bundle_signature,omitempty"`
	WitnessSigs     []WitnessAttestation `json:"witness_sigs,omitempty"`
	Receipts        []Receipt            `json:"receipts"`
}

// AppendInput carries the evidence and deterministic validator verdict to bind into a new Receipt.
type AppendInput struct {
	Evidence       EvidenceInput        `json:"evidence"`
	Verdict        VerdictInput         `json:"verdict"`
	WireWitness    *WireWitness         `json:"wire_witness,omitempty"`
	WitnessSigs    []WitnessAttestation `json:"witness_sigs,omitempty"`
	RulesetVersion string               `json:"ruleset_version,omitempty"`
	Timestamp      time.Time            `json:"-"`
}

// Vault manages a bounded, thread-safe Ed25519-signed Merkle receipt chain for one project.
type Vault struct {
	mu            sync.Mutex
	projectDir    string
	projectSlug   string
	explorationID string
	genesisHash   string
	privKey       ed25519.PrivateKey
	pubKey        ed25519.PublicKey
	keyPersisted  bool
	receipts      []Receipt
	chainMerkle   merkleAccumulator
	lastTS        uint64
}

// OpenVault loads an existing proof vault from projectDir without creating directories or writing files.
// Passing an empty projectDir creates a pure in-memory vault.
func OpenVault(projectDir, projectSlug, explorationID string) (*Vault, error) {
	cleanDir := strings.TrimSpace(projectDir)
	if cleanDir != "" {
		cleanDir = filepath.Clean(cleanDir)
	}
	slug := strings.TrimSpace(projectSlug)
	expID := strings.TrimSpace(explorationID)
	v := &Vault{
		projectDir:    cleanDir,
		projectSlug:   slug,
		explorationID: expID,
		genesisHash:   GenesisHash(slug, expID),
	}
	if cleanDir == "" {
		return v, nil
	}
	if err := v.loadFromDiskReadOnly(); err != nil {
		return nil, err
	}
	return v, nil
}

// PublicKeyHex returns the vault's hex-encoded Ed25519 public key, or empty if no key has been initialized yet.
func (v *Vault) PublicKeyHex() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.pubKey) == 0 {
		return ""
	}
	return hex.EncodeToString(v.pubKey)
}

// Count returns the number of receipts currently stored in the vault.
func (v *Vault) Count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.receipts)
}

// LatestMerkleRoot returns the current RFC 6962 ChainMerkleRoot over all stored receipts.
func (v *Vault) LatestMerkleRoot() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	root := v.chainMerkle.root()
	return hex.EncodeToString(root[:])
}

// Append mints, chains, signs, and atomically persists a new Receipt.
func (v *Vault) Append(in AppendInput) (Receipt, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if len(v.receipts) >= maxReceiptsPerVault {
		return Receipt{}, ErrVaultFull
	}

	ruleset := strings.TrimSpace(in.RulesetVersion)
	if ruleset == "" {
		ruleset = DefaultRulesetVersion
	}

	normVerdict := normalizeVerdict(in.Verdict)
	chunks, evRoot, err := SplitEvidenceChunks(in.Evidence, normVerdict)
	if err != nil {
		return Receipt{}, err
	}

	reqHash, err := computeReqHashFromChunks(chunks)
	if err != nil {
		return Receipt{}, err
	}
	respDiffHash := sha256Tagged(dstResp, evRoot[:])
	baseHash, err := computeBaselineHash(in.Evidence.Baseline)
	if err != nil {
		return Receipt{}, err
	}
	verdictHash, err := computeVerdictHash(normVerdict, ruleset)
	if err != nil {
		return Receipt{}, err
	}

	prevHex := v.genesisHash
	if len(v.receipts) > 0 {
		prevHex = v.receipts[len(v.receipts)-1].ReceiptHash
	}
	prevBytes, err := decodeHash32(prevHex)
	if err != nil {
		return Receipt{}, fmt.Errorf("%w: invalid previous receipt digest", ErrVaultStorage)
	}

	ts := in.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsNS := uint64(0)
	if nano := ts.UnixNano(); nano > 0 {
		tsNS = uint64(nano)
	}
	if len(v.receipts) > 0 && tsNS < v.lastTS {
		tsNS = v.lastTS
		ts = time.Unix(0, int64(tsNS)).UTC()
	}

	seq := uint64(len(v.receipts) + 1)
	var (
		normWire *WireWitness
		wireHash *[32]byte
	)
	if in.WireWitness != nil {
		nw := normalizeWireWitness(*in.WireWitness)
		wh, werr := computeWireWitnessHash(nw)
		if werr != nil {
			return Receipt{}, werr
		}
		normWire = &nw
		wireHash = &wh
	}
	receiptHash := computeReceiptHashWithWitness(prevBytes, seq, reqHash, respDiffHash, baseHash, tsNS, verdictHash, wireHash)

	nextMerkle := v.chainMerkle.clone()
	chainRoot := nextMerkle.push(MerkleLeafHash(receiptHash[:]))

	privKey, pubKey, generatedKey, err := v.prepareSigningKey()
	if err != nil {
		return Receipt{}, err
	}

	signPayload := buildSignPayloadArray(receiptHash, chainRoot)
	sig := ed25519.Sign(privKey, signPayload[:])
	var witnessSigs []WitnessAttestation
	if len(in.WitnessSigs) > 0 {
		witnessSigs = append([]WitnessAttestation(nil), in.WitnessSigs...)
	}
	rec := Receipt{
		Version:            ReceiptVersion,
		Seq:                seq,
		ProjectSlug:        v.projectSlug,
		ExplorationID:      v.explorationID,
		PrevReceiptHash:    prevHex,
		ReqHash:            encodeHash32(reqHash),
		RespDiffHash:       encodeHash32(respDiffHash),
		EvidenceMerkleRoot: encodeHash32(evRoot),
		BaselineDiffHash:   encodeHash32(baseHash),
		VerdictHash:        encodeHash32(verdictHash),
		TimestampUnixNS:    tsNS,
		TimestampUTC:       ts.Format(time.RFC3339Nano),
		RulesetVersion:     ruleset,
		Verdict:            normVerdict,
		EvidenceChunks:     chunks,
		WireWitness:        normWire,
		WitnessSigs:        witnessSigs,
		ReceiptHash:        encodeHash32(receiptHash),
		ChainMerkleRoot:    encodeHash32(chainRoot),
		SignerPubKey:       hex.EncodeToString(pubKey),
		Signature:          hex.EncodeToString(sig),
	}

	if v.projectDir != "" {
		if err := v.persistAppendReceipt(privKey, rec); err != nil {
			return Receipt{}, err
		}
		v.keyPersisted = true
	}

	if generatedKey {
		v.privKey = privKey
		v.pubKey = pubKey
	}
	v.receipts = append(v.receipts, rec)
	v.chainMerkle = nextMerkle
	v.lastTS = tsNS

	return cloneReceipt(rec, false), nil
}

// ExportBundle returns a read-only deep copy of the vault's signed Bundle without modifying disk.
// When redact is true, sensitive headers and body_diff raw contents and salts are stripped while preserving Merkle proofs.
func (v *Vault) ExportBundle(redact bool) (Bundle, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	privKey, pubKey, generatedKey, err := v.prepareSigningKey()
	if err != nil {
		return Bundle{}, err
	}
	if generatedKey {
		v.privKey = privKey
		v.pubKey = pubKey
	}

	root := v.chainMerkle.root()
	outReceipts := make([]Receipt, len(v.receipts))
	for i, r := range v.receipts {
		outReceipts[i] = cloneReceipt(r, redact)
	}
	now := time.Now().UTC()
	expNS := uint64(0)
	if nano := now.UnixNano(); nano > 0 {
		expNS = uint64(nano)
	}
	b := Bundle{
		SpecVersion:     BundleSpecVersion,
		ProjectSlug:     v.projectSlug,
		ExplorationID:   v.explorationID,
		GenesisHash:     v.genesisHash,
		SignerPubKey:    hex.EncodeToString(pubKey),
		ChainMerkleRoot: hex.EncodeToString(root[:]),
		Redacted:        redact,
		ExportedUnixNS:  expNS,
		ExportedUTC:     now.Format(time.RFC3339Nano),
		Receipts:        outReceipts,
	}
	sig, serr := signBundleEnvelope(privKey, b)
	if serr != nil {
		return Bundle{}, serr
	}
	b.BundleSignature = sig
	return b, nil
}

func (v *Vault) prepareSigningKey() (ed25519.PrivateKey, ed25519.PublicKey, bool, error) {
	if len(v.privKey) == ed25519.PrivateKeySize {
		return v.privKey, v.pubKey, false, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: generate signing key failed", ErrVaultStorage)
	}
	return priv, pub, true, nil
}

func (v *Vault) loadFromDiskReadOnly() error {
	proofsDir := filepath.Join(v.projectDir, proofsSubdirName)
	dirInfo, err := os.Lstat(proofsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w: stat proofs directory failed", ErrVaultStorage)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("%w: invalid proofs directory", ErrVaultStorage)
	}

	keyPath := filepath.Join(proofsDir, ed25519KeyFileName)
	if rawKey, ok, kerr := readBoundedRegularFile(keyPath, maxKeyFileBytes); kerr != nil {
		return kerr
	} else if ok {
		seedHex := strings.TrimSpace(string(rawKey))
		seed, derr := hex.DecodeString(seedHex)
		if derr != nil || len(seed) != ed25519.SeedSize {
			return fmt.Errorf("%w: invalid ed25519 signing key", ErrVaultStorage)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		v.privKey = priv
		v.pubKey = priv.Public().(ed25519.PublicKey)
		v.keyPersisted = true
	}

	recPath := filepath.Join(proofsDir, receiptsFileName)
	rawRecs, ok, rerr := readBoundedRegularFile(recPath, maxReceiptsFileBytes)
	if rerr != nil {
		return rerr
	}
	if !ok || len(bytes.TrimSpace(rawRecs)) == 0 {
		return nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(rawRecs))
	scanner.Buffer(make([]byte, 64*1024), maxReceiptLineBytes)
	var receipts []Receipt
	var merkle merkleAccumulator
	var lastTS uint64
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(receipts) >= maxReceiptsPerVault {
			return fmt.Errorf("%w: receipts file exceeds capacity", ErrVaultStorage)
		}
		var rec Receipt
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("%w: parse receipt record failed", ErrVaultStorage)
		}
		rh, derr := decodeHash32(rec.ReceiptHash)
		if derr != nil {
			return fmt.Errorf("%w: invalid stored receipt hash", ErrVaultStorage)
		}
		receipts = append(receipts, rec)
		merkle.push(MerkleLeafHash(rh[:]))
		if rec.TimestampUnixNS > lastTS {
			lastTS = rec.TimestampUnixNS
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%w: scan receipts failed", ErrVaultStorage)
	}
	if len(receipts) > 0 && len(v.privKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: receipts exist without signing key", ErrVaultStorage)
	}
	if len(receipts) > 0 {
		pubHex := hex.EncodeToString(v.pubKey)
		loadedRoot := merkle.root()
		loadedBundle := Bundle{
			SpecVersion:     BundleSpecVersion,
			ProjectSlug:     v.projectSlug,
			ExplorationID:   v.explorationID,
			GenesisHash:     v.genesisHash,
			SignerPubKey:    pubHex,
			ChainMerkleRoot: hex.EncodeToString(loadedRoot[:]),
			Receipts:        receipts,
		}
		sig, serr := signBundleEnvelope(v.privKey, loadedBundle)
		if serr != nil {
			return fmt.Errorf("%w: sign loaded bundle failed", ErrVaultStorage)
		}
		loadedBundle.BundleSignature = sig
		rep := VerifyBundle(loadedBundle, pubHex)
		if !rep.Verified {
			return fmt.Errorf("%w: stored receipt chain integrity check failed", ErrVaultStorage)
		}
	}
	v.receipts = receipts
	v.chainMerkle = merkle
	v.lastTS = lastTS
	return nil
}

func (v *Vault) persistAppendReceipt(priv ed25519.PrivateKey, rec Receipt) error {
	proofsDir := filepath.Join(v.projectDir, proofsSubdirName)
	createdDir := false
	if fi, err := os.Lstat(proofsDir); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: stat proofs directory failed", ErrVaultStorage)
		}
		if mkerr := os.MkdirAll(proofsDir, 0o700); mkerr != nil {
			return fmt.Errorf("%w: create proofs directory failed", ErrVaultStorage)
		}
		createdDir = true
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: invalid proofs directory", ErrVaultStorage)
	}

	keyPath := filepath.Join(proofsDir, ed25519KeyFileName)
	wroteKey := false
	if !v.keyPersisted {
		seedLine := []byte(hex.EncodeToString(priv.Seed()) + "\n")
		if err := writeFileAtomic(proofsDir, keyPath, seedLine, 0o600); err != nil {
			if createdDir {
				_ = os.Remove(proofsDir)
			}
			return fmt.Errorf("%w: write signing key failed", ErrVaultStorage)
		}
		wroteKey = true
		_ = syncDirBestEffort(proofsDir)
	}

	line, err := json.Marshal(rec)
	if err != nil {
		rollbackPersist(proofsDir, keyPath, wroteKey, createdDir)
		return fmt.Errorf("%w: encode receipt failed", ErrVaultStorage)
	}
	line = append(line, '\n')

	recPath := filepath.Join(proofsDir, receiptsFileName)
	existedBefore := true
	if fi, lerr := os.Lstat(recPath); lerr != nil {
		if !errors.Is(lerr, os.ErrNotExist) {
			rollbackPersist(proofsDir, keyPath, wroteKey, createdDir)
			return fmt.Errorf("%w: stat receipts failed", ErrVaultStorage)
		}
		existedBefore = false
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		rollbackPersist(proofsDir, keyPath, wroteKey, createdDir)
		return fmt.Errorf("%w: invalid receipts file mode", ErrVaultStorage)
	}

	f, err := os.OpenFile(recPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		rollbackPersist(proofsDir, keyPath, wroteKey, createdDir)
		return fmt.Errorf("%w: open receipts failed", ErrVaultStorage)
	}
	fi, serr := f.Stat()
	if serr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if !existedBefore {
			_ = os.Remove(recPath)
		}
		rollbackPersist(proofsDir, keyPath, wroteKey, createdDir)
		return fmt.Errorf("%w: stat opened receipts failed", ErrVaultStorage)
	}
	origSize := fi.Size()

	cleanupAppend := func() {
		_ = f.Truncate(origSize)
		_ = f.Sync()
		_ = f.Close()
		if !existedBefore && origSize == 0 {
			_ = os.Remove(recPath)
		}
		rollbackPersist(proofsDir, keyPath, wroteKey, createdDir)
	}
	if n, werr := f.Write(line); werr != nil || n != len(line) {
		cleanupAppend()
		return fmt.Errorf("%w: append receipt failed", ErrVaultStorage)
	}
	if syncErr := f.Sync(); syncErr != nil {
		cleanupAppend()
		return fmt.Errorf("%w: sync receipts failed", ErrVaultStorage)
	}
	if closeErr := f.Close(); closeErr != nil {
		_ = os.Truncate(recPath, origSize)
		if !existedBefore && origSize == 0 {
			_ = os.Remove(recPath)
		}
		rollbackPersist(proofsDir, keyPath, wroteKey, createdDir)
		return fmt.Errorf("%w: close receipts failed", ErrVaultStorage)
	}
	if !existedBefore {
		_ = syncDirBestEffort(proofsDir)
	}
	return nil
}

func syncDirBestEffort(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil && !errors.Is(syncErr, syscall.EINVAL) && !errors.Is(syncErr, syscall.ENOTSUP) && !errors.Is(syncErr, syscall.EBADF) {
		return syncErr
	}
	return closeErr
}

func rollbackPersist(proofsDir, keyPath string, wroteKey, createdDir bool) {
	if wroteKey {
		_ = os.Remove(keyPath)
	}
	if createdDir {
		_ = os.Remove(proofsDir)
	}
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("%w: stat vault file failed", ErrVaultStorage)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: invalid vault file mode", ErrVaultStorage)
	}
	if fi.Size() > maxBytes {
		return nil, false, fmt.Errorf("%w: vault file exceeds size limit", ErrVaultStorage)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("%w: open vault file failed", ErrVaultStorage)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false, fmt.Errorf("%w: read vault file failed", ErrVaultStorage)
	}
	return data, true, nil
}

func writeFileAtomic(dir, targetPath string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(targetPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing symlink target")
	}
	tmp, err := os.CreateTemp(dir, ".copatel-proof-*")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func normalizeVerdict(v VerdictInput) VerdictInput {
	out := v
	out.Reason = strings.TrimSpace(v.Reason)
	out.ResolvedAssetTier = strings.TrimSpace(v.ResolvedAssetTier)
	out.CriticalityConfidence = strings.TrimSpace(v.CriticalityConfidence)
	if len(v.SignalsMatched) > 0 {
		sigs := make([]string, len(v.SignalsMatched))
		for i, s := range v.SignalsMatched {
			sigs[i] = strings.TrimSpace(s)
		}
		sort.Strings(sigs)
		out.SignalsMatched = sigs
	} else {
		out.SignalsMatched = nil
	}
	return out
}

func isCanonicalVerdict(v VerdictInput, ruleset string) bool {
	if ruleset != strings.TrimSpace(ruleset) {
		return false
	}
	norm := normalizeVerdict(v)
	return v.Reason == norm.Reason &&
		v.ResolvedAssetTier == norm.ResolvedAssetTier &&
		v.CriticalityConfidence == norm.CriticalityConfidence &&
		slices.Equal(v.SignalsMatched, norm.SignalsMatched)
}

func computeReqHashFromChunks(chunks []EvidenceChunk) ([32]byte, error) {
	if len(chunks) != 4 {
		return [32]byte{}, errors.New("expected 4 semantic evidence chunks")
	}
	l0, err := decodeHash32(chunks[0].LeafHash)
	if err != nil {
		return [32]byte{}, err
	}
	l1, err := decodeHash32(chunks[1].LeafHash)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256Tagged(dstReq, l0[:], l1[:]), nil
}

func computeBaselineHash(b *BaselineInput) ([32]byte, error) {
	if b == nil {
		canon, err := CanonicalJSON(map[string]any{"present": false})
		if err != nil {
			return [32]byte{}, err
		}
		return sha256Tagged(dstBase, canon), nil
	}
	bodySum := sha256.Sum256([]byte(normalizeLineEndings(b.ResponseBody)))
	principalHash := ""
	if p := strings.TrimSpace(b.PrincipalID); p != "" {
		pSum := sha256.Sum256([]byte(p))
		principalHash = hex.EncodeToString(pSum[:])
	}
	canon, err := CanonicalJSON(map[string]any{
		"control_body_sha256": hex.EncodeToString(bodySum[:]),
		"control_status":      b.StatusCode,
		"present":             true,
		"principal_hash":      principalHash,
	})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256Tagged(dstBase, canon), nil
}

func computeVerdictHash(v VerdictInput, ruleset string) ([32]byte, error) {
	norm := normalizeVerdict(v)
	canon, err := canonicalVerdictBytes(norm)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256Tagged(dstVerdict, canon, []byte(strings.TrimSpace(ruleset))), nil
}

// canonicalVerdictBytes emits RFC 8785-identical canonical JSON for VerdictInput without map reflection overhead.
func canonicalVerdictBytes(v VerdictInput) ([]byte, error) {
	for _, f := range []float64{v.CalibratedLossUSD, v.ExpectedValueUSD, v.GoodhartRatio} {
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: non-finite verdict number", ErrCanonicalJSON)
		}
	}
	var buf bytes.Buffer
	buf.Grow(256)
	buf.WriteString(`{"accepted":`)
	if v.Accepted {
		buf.WriteString("true")
	} else {
		buf.WriteString("false")
	}
	buf.WriteString(`,"calibrated_loss_usd":`)
	buf.WriteString(formatCanonicalFloat(v.CalibratedLossUSD))
	if v.CriticalityConfidence != "" {
		buf.WriteString(`,"criticality_confidence":`)
		if err := writeCanonicalString(&buf, v.CriticalityConfidence); err != nil {
			return nil, err
		}
	}
	buf.WriteString(`,"expected_value_usd":`)
	buf.WriteString(formatCanonicalFloat(v.ExpectedValueUSD))
	buf.WriteString(`,"goodhart_ratio":`)
	buf.WriteString(formatCanonicalFloat(v.GoodhartRatio))
	if v.Reason != "" {
		buf.WriteString(`,"reason":`)
		if err := writeCanonicalString(&buf, v.Reason); err != nil {
			return nil, err
		}
	}
	buf.WriteString(`,"resolved_asset_tier":`)
	if err := writeCanonicalString(&buf, v.ResolvedAssetTier); err != nil {
		return nil, err
	}
	if len(v.SignalsMatched) > 0 {
		buf.WriteString(`,"signals_matched":[`)
		for i, s := range v.SignalsMatched {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(&buf, s); err != nil {
				return nil, err
			}
		}
		buf.WriteByte(']')
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func formatCanonicalFloat(f float64) string {
	return formatRFC8785Float(f)
}

func cloneReceipt(r Receipt, redact bool) Receipt {
	out := r
	if len(r.Verdict.SignalsMatched) > 0 {
		out.Verdict.SignalsMatched = append([]string(nil), r.Verdict.SignalsMatched...)
	}
	if r.WireWitness != nil {
		ww := *r.WireWitness
		out.WireWitness = &ww
	}
	if len(r.WitnessSigs) > 0 {
		out.WitnessSigs = append([]WitnessAttestation(nil), r.WitnessSigs...)
	}
	out.EvidenceChunks = make([]EvidenceChunk, len(r.EvidenceChunks))
	for i, c := range r.EvidenceChunks {
		cc := c
		if len(c.MerklePath) > 0 {
			cc.MerklePath = append([]string(nil), c.MerklePath...)
		}
		if redact && (c.Label == ChunkHeaders || c.Label == ChunkBodyDiff) {
			cc.Content = ""
			cc.SaltHex = ""
			cc.Redacted = true
		}
		out.EvidenceChunks[i] = cc
	}
	return out
}
