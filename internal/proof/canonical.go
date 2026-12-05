// Package proof implements tamper-evident cryptographic ProofReceipts, RFC 6962 Merkle trees, and offline bundle verification.
package proof

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// ReceiptVersion identifies the canonical Copatel Proof Receipt v1 format.
	ReceiptVersion = "cpr1"
	// BundleSpecVersion identifies the offline-verifiable Copatel Proof Bundle envelope format.
	BundleSpecVersion = "copatel-proof-bundle/1.0"
	// DefaultRulesetVersion identifies the default deterministic validator ruleset bound into verdicts.
	DefaultRulesetVersion = "copatel-validator/3.0"

	// ChunkRequestLine labels the canonical HTTP request line evidence chunk.
	ChunkRequestLine = "request_line"
	// ChunkHeaders labels the normalized request and response headers evidence chunk.
	ChunkHeaders = "headers"
	// ChunkStatusMeta labels the non-sensitive HTTP status and classification metadata chunk.
	ChunkStatusMeta = "status_meta"
	// ChunkBodyDiff labels the response body and differential baseline digest evidence chunk.
	ChunkBodyDiff = "body_diff"

	dstGenesis       = "cpr1:genesis:\x00"
	dstReq           = "cpr1:req:\x00"
	dstResp          = "cpr1:resp:\x00"
	dstBase          = "cpr1:base:\x00"
	dstVerdict       = "cpr1:verdict:\x00"
	dstReceipt       = "cpr1:receipt:\x00"
	dstWitness       = "cpr1:witness:\x00"
	dstSign          = "cpr1:sig:\x00"
	dstBundleSign    = "cpr1:bundle-sig:\x00"
	dstWireWitness   = "cpr1:wire:\x00"
	dstWitnessAttest = "cpr1:witness-attest:\x00"

	// CaptureSourceProxyWire identifies an HTTP exchange captured directly off the TCP/TLS socket by a wire proxy.
	CaptureSourceProxyWire = "proxy_wire"

	merkleLeafPrefix = byte(0x00)
	merkleNodePrefix = byte(0x01)
	witnessSaltBytes = 32
)

// ErrCanonicalJSON indicates a value could not be serialized into deterministic canonical JSON.
var ErrCanonicalJSON = errors.New("canonical JSON serialization failed")

// BaselineInput carries the optional control HTTP response used for differential proof verification.
type BaselineInput struct {
	StatusCode   int    `json:"status_code"`
	ResponseBody string `json:"response_body"`
	PrincipalID  string `json:"principal_id,omitempty"`
}

// EvidenceInput captures the raw HTTP request, response, and optional baseline bound into a ProofReceipt.
type EvidenceInput struct {
	TargetURL       string            `json:"target_url"`
	Layer           string            `json:"layer"`
	Method          string            `json:"method"`
	HTTPMethod      string            `json:"http_method"`
	StatusCode      int               `json:"status_code"`
	RequestRaw      string            `json:"request_raw"`
	ResponseBody    string            `json:"response_body"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	Baseline        *BaselineInput    `json:"baseline,omitempty"`
}

// VerdictInput captures the deterministic validator decision cryptographically bound to a ProofReceipt.
type VerdictInput struct {
	Accepted              bool     `json:"accepted"`
	Reason                string   `json:"reason,omitempty"`
	ResolvedAssetTier     string   `json:"resolved_asset_tier"`
	CriticalityConfidence string   `json:"criticality_confidence,omitempty"`
	CalibratedLossUSD     float64  `json:"calibrated_loss_usd"`
	ExpectedValueUSD      float64  `json:"expected_value_usd"`
	GoodhartRatio         float64  `json:"goodhart_ratio"`
	SignalsMatched        []string `json:"signals_matched,omitempty"`
}

// EvidenceChunk represents one semantic leaf of a receipt's 4-chunk RFC 6962 evidence Merkle tree.
type EvidenceChunk struct {
	Label      string   `json:"label"`
	Content    string   `json:"content,omitempty"`
	SaltHex    string   `json:"salt_hex,omitempty"`
	LeafHash   string   `json:"leaf_hash"`
	Redacted   bool     `json:"redacted,omitempty"`
	MerklePath []string `json:"merkle_path,omitempty"`
}

// WireWitness binds TCP/TLS transport metadata captured by a wire proxy into a Receipt.
type WireWitness struct {
	CaptureSource     string `json:"capture_source"`
	CaptureID         string `json:"capture_id,omitempty"`
	BaselineCaptureID string `json:"baseline_capture_id,omitempty"`
	TLSSNI            string `json:"tls_sni,omitempty"`
	TLSPeerCertSHA256 string `json:"tls_peer_cert_sha256,omitempty"`
	PeerIP            string `json:"peer_ip,omitempty"`
	WireReqSHA256     string `json:"wire_req_sha256,omitempty"`
	WireRespSHA256    string `json:"wire_resp_sha256,omitempty"`
}

// WitnessAttestation records an independent Ed25519 co-signature over a Receipt or Bundle Merkle root.
type WitnessAttestation struct {
	Kind         string `json:"kind"`
	WitnessID    string `json:"witness_id"`
	PubKeyHex    string `json:"pubkey_hex"`
	SignatureHex string `json:"signature_hex"`
	SignedAtUTC  string `json:"signed_at_utc"`
}

// canonicalChunkOrder defines the fixed 4-leaf semantic split order for every receipt.
var canonicalChunkOrder = [4]string{
	ChunkRequestLine,
	ChunkHeaders,
	ChunkStatusMeta,
	ChunkBodyDiff,
}

// sha256Tagged hashes a null-terminated domain separation tag followed by injective length-prefixed parts.
func sha256Tagged(dst string, parts ...[]byte) [32]byte {
	total := len(dst)
	for _, p := range parts {
		total += 8 + len(p)
	}
	if total <= 512 {
		var buf [512]byte
		n := copy(buf[:], dst)
		for _, p := range parts {
			binary.BigEndian.PutUint64(buf[n:], uint64(len(p)))
			n += 8
			n += copy(buf[n:], p)
		}
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	_, _ = io.WriteString(h, dst)
	var lenBuf [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(p)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func hexEqual32(digest [32]byte, hexStr string) bool {
	if len(hexStr) != 64 {
		return false
	}
	var buf [64]byte
	hex.Encode(buf[:], digest[:])
	return string(buf[:]) == hexStr
}

func encodeHash32(digest [32]byte) string {
	var buf [64]byte
	hex.Encode(buf[:], digest[:])
	return string(buf[:])
}

func normalizeWireWitness(w WireWitness) WireWitness {
	return WireWitness{
		CaptureSource:     strings.TrimSpace(w.CaptureSource),
		CaptureID:         strings.TrimSpace(w.CaptureID),
		BaselineCaptureID: strings.TrimSpace(w.BaselineCaptureID),
		TLSSNI:            strings.TrimSpace(w.TLSSNI),
		TLSPeerCertSHA256: strings.ToLower(strings.TrimSpace(w.TLSPeerCertSHA256)),
		PeerIP:            strings.TrimSpace(w.PeerIP),
		WireReqSHA256:     strings.ToLower(strings.TrimSpace(w.WireReqSHA256)),
		WireRespSHA256:    strings.ToLower(strings.TrimSpace(w.WireRespSHA256)),
	}
}

func isCanonicalWireWitness(w WireWitness) bool {
	return w == normalizeWireWitness(w)
}

func computeWireWitnessHash(w WireWitness) ([32]byte, error) {
	norm := normalizeWireWitness(w)
	var buf bytes.Buffer
	buf.Grow(256)
	buf.WriteByte('{')
	first := true
	writeField := func(key, val string) error {
		if val == "" {
			return nil
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		buf.WriteByte('"')
		buf.WriteString(key)
		buf.WriteString(`":`)
		return writeCanonicalString(&buf, val)
	}
	// Exact RFC 8785 lexicographical key order.
	for _, kv := range [][2]string{
		{"baseline_capture_id", norm.BaselineCaptureID},
		{"capture_id", norm.CaptureID},
		{"capture_source", norm.CaptureSource},
		{"peer_ip", norm.PeerIP},
		{"tls_peer_cert_sha256", norm.TLSPeerCertSHA256},
		{"tls_sni", norm.TLSSNI},
		{"wire_req_sha256", norm.WireReqSHA256},
		{"wire_resp_sha256", norm.WireRespSHA256},
	} {
		if kv[0] == "capture_source" {
			if !first {
				buf.WriteByte(',')
			}
			first = false
			buf.WriteString(`"capture_source":`)
			if err := writeCanonicalString(&buf, kv[1]); err != nil {
				return [32]byte{}, err
			}
			continue
		}
		if err := writeField(kv[0], kv[1]); err != nil {
			return [32]byte{}, err
		}
	}
	buf.WriteByte('}')
	return sha256Tagged(dstWireWitness, buf.Bytes()), nil
}

// GenesisHash computes the deterministic domain-separated chain genesis root for a project exploration.
func GenesisHash(projectSlug, explorationID string) string {
	digest := sha256Tagged(dstGenesis, []byte(strings.TrimSpace(projectSlug)), []byte(strings.TrimSpace(explorationID)))
	return hex.EncodeToString(digest[:])
}

// CanonicalJSON serializes any JSON-compatible value into RFC 8785-style deterministic compact UTF-8 JSON.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal value", ErrCanonicalJSON)
	}
	return CanonicalizeJSONBytes(raw)
}

// CanonicalizeJSONBytes normalizes raw JSON bytes into lexicographically key-sorted compact UTF-8 JSON.
func CanonicalizeJSONBytes(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("%w: decode json", ErrCanonicalJSON)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing json token", ErrCanonicalJSON)
	}
	var out bytes.Buffer
	if err := writeCanonicalValue(&out, val); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case json.Number:
		return writeCanonicalNumber(buf, x.String())
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Errorf("%w: non-finite float", ErrCanonicalJSON)
		}
		buf.WriteString(formatRFC8785Float(x))
		return nil
	case string:
		return writeCanonicalString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("%w: unsupported json node", ErrCanonicalJSON)
	}
}

const maxExactIEEE754Int = int64(1) << 53

func writeCanonicalNumber(buf *bytes.Buffer, raw string) error {
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("%w: invalid number", ErrCanonicalJSON)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	// Preserve exact integer representation only when outside IEEE 754 float64 53-bit integer precision
	// (e.g., 64-bit nanosecond timestamps). All numbers within float64 exact precision use RFC 8785 formatting
	// so "1000000" and "1000000.0" emit identical canonical bytes.
	if !strings.ContainsAny(raw, ".eE") {
		if i, ierr := strconv.ParseInt(raw, 10, 64); ierr == nil && (i > maxExactIEEE754Int || i < -maxExactIEEE754Int) {
			buf.WriteString(strconv.FormatInt(i, 10))
			return nil
		}
		if u, uerr := strconv.ParseUint(raw, 10, 64); uerr == nil && u > uint64(maxExactIEEE754Int) {
			buf.WriteString(strconv.FormatUint(u, 10))
			return nil
		}
	}
	buf.WriteString(formatRFC8785Float(f))
	return nil
}

// formatRFC8785Float formats finite float64 values per RFC 8785 section 3.2.2.3 (ES2015 Number::toString).
func formatRFC8785Float(f float64) string {
	if f == 0 {
		return "0"
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return stripExpLeadingZero(strconv.FormatFloat(f, 'e', -1, 64))
}

func stripExpLeadingZero(s string) string {
	idx := strings.IndexByte(s, 'e')
	if idx < 0 || idx+2 >= len(s) {
		return s
	}
	mant := s[:idx]
	sign := s[idx+1 : idx+2]
	exp := strings.TrimLeft(s[idx+2:], "0")
	if exp == "" {
		exp = "0"
	}
	return mant + "e" + sign + exp
}

func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := min(len(ua), len(ub))
	for i := range n {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"':
				buf.WriteString(`\"`)
			case '\\':
				buf.WriteString(`\\`)
			case '\b':
				buf.WriteString(`\b`)
			case '\f':
				buf.WriteString(`\f`)
			case '\n':
				buf.WriteString(`\n`)
			case '\r':
				buf.WriteString(`\r`)
			case '\t':
				buf.WriteString(`\t`)
			default:
				if b < 0x20 {
					buf.WriteString(`\u00`)
					buf.WriteByte(hexDigits[b>>4])
					buf.WriteByte(hexDigits[b&0x0f])
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			buf.WriteRune(utf8.RuneError)
			i++
			continue
		}
		// RFC 8785 §3.2.2.2 emits U+2028, U+2029, and all non-control Unicode code points directly as UTF-8.
		buf.WriteString(s[i : i+size])
		i += size
	}
	buf.WriteByte('"')
	return nil
}

// MerkleLeafHash computes the RFC 6962 domain-separated leaf hash SHA256(0x00 || data).
func MerkleLeafHash(data []byte) [32]byte {
	if len(data) <= 255 {
		var buf [256]byte
		buf[0] = merkleLeafPrefix
		n := 1 + copy(buf[1:], data)
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	var p [1]byte
	p[0] = merkleLeafPrefix
	_, _ = h.Write(p[:])
	_, _ = h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// MerkleNodeHash computes the RFC 6962 domain-separated interior node hash SHA256(0x01 || left || right).
func MerkleNodeHash(left, right [32]byte) [32]byte {
	var buf [65]byte
	buf[0] = merkleNodePrefix
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

// ComputeMerkleRoot computes the exact RFC 6962 binary Merkle tree hash over pre-hashed leaf digests.
func ComputeMerkleRoot(leafHashes [][32]byte) [32]byte {
	n := len(leafHashes)
	if n == 0 {
		return sha256.Sum256(nil)
	}
	if n == 1 {
		return leafHashes[0]
	}
	k := largestPowerOfTwoLessThan(n)
	left := ComputeMerkleRoot(leafHashes[:k])
	right := ComputeMerkleRoot(leafHashes[k:])
	return MerkleNodeHash(left, right)
}

type merklePeak struct {
	height uint8
	hash   [32]byte
}

// merkleAccumulator maintains RFC 6962 subtree peaks for O(log n) incremental root computation.
type merkleAccumulator struct {
	peaks []merklePeak
}

func (m *merkleAccumulator) push(leafHash [32]byte) [32]byte {
	cur := merklePeak{height: 0, hash: leafHash}
	for len(m.peaks) > 0 && m.peaks[len(m.peaks)-1].height == cur.height {
		left := m.peaks[len(m.peaks)-1].hash
		m.peaks = m.peaks[:len(m.peaks)-1]
		cur = merklePeak{height: cur.height + 1, hash: MerkleNodeHash(left, cur.hash)}
	}
	m.peaks = append(m.peaks, cur)
	return m.root()
}

func (m *merkleAccumulator) root() [32]byte {
	if len(m.peaks) == 0 {
		return sha256.Sum256(nil)
	}
	acc := m.peaks[len(m.peaks)-1].hash
	for i := len(m.peaks) - 2; i >= 0; i-- {
		acc = MerkleNodeHash(m.peaks[i].hash, acc)
	}
	return acc
}

func (m *merkleAccumulator) clone() merkleAccumulator {
	if len(m.peaks) == 0 {
		return merkleAccumulator{}
	}
	cp := make([]merklePeak, len(m.peaks))
	copy(cp, m.peaks)
	return merkleAccumulator{peaks: cp}
}

// ComputeMerkleAuditPath computes the RFC 6962 inclusion proof path for leaf index in leafHashes.
func ComputeMerkleAuditPath(leafHashes [][32]byte, index int) ([][32]byte, error) {
	n := len(leafHashes)
	if index < 0 || index >= n {
		return nil, errors.New("merkle leaf index out of bounds")
	}
	if n == 1 {
		return nil, nil
	}
	k := largestPowerOfTwoLessThan(n)
	if index < k {
		path, err := ComputeMerkleAuditPath(leafHashes[:k], index)
		if err != nil {
			return nil, err
		}
		return append(path, ComputeMerkleRoot(leafHashes[k:])), nil
	}
	path, err := ComputeMerkleAuditPath(leafHashes[k:], index-k)
	if err != nil {
		return nil, err
	}
	return append(path, ComputeMerkleRoot(leafHashes[:k])), nil
}

// VerifyMerkleAuditPath verifies an RFC 6962 inclusion proof for a single leaf against expectedRoot.
func VerifyMerkleAuditPath(leafHash [32]byte, index, total int, path [][32]byte, expectedRoot [32]byte) bool {
	if total <= 0 || index < 0 || index >= total {
		return false
	}
	computed, consumed, ok := foldAuditPath(leafHash, index, total, path)
	if !ok || consumed != len(path) {
		return false
	}
	return computed == expectedRoot
}

func foldAuditPath(leafHash [32]byte, index, total int, path [][32]byte) ([32]byte, int, bool) {
	if total == 1 {
		return leafHash, 0, true
	}
	k := largestPowerOfTwoLessThan(total)
	if index < k {
		sub, used, ok := foldAuditPath(leafHash, index, k, path)
		if !ok || used >= len(path) {
			return [32]byte{}, 0, false
		}
		return MerkleNodeHash(sub, path[used]), used + 1, true
	}
	sub, used, ok := foldAuditPath(leafHash, index-k, total-k, path)
	if !ok || used >= len(path) {
		return [32]byte{}, 0, false
	}
	return MerkleNodeHash(path[used], sub), used + 1, true
}

func largestPowerOfTwoLessThan(n int) int {
	if n <= 1 {
		return 0
	}
	return 1 << (bits.Len(uint(n-1)) - 1)
}

func normalizeLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func parseRequestParts(raw string) (string, map[string]string) {
	norm := normalizeLineEndings(raw)
	head := norm
	if idx := strings.Index(norm, "\n\n"); idx >= 0 {
		head = norm[:idx]
	}
	lines := strings.Split(head, "\n")
	reqLine := ""
	headers := make(map[string]string)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if i == 0 {
			reqLine = trimmed
			continue
		}
		if trimmed == "" {
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			headers[lk] = strings.TrimSpace(v)
		}
	}
	return reqLine, headers
}

func normalizeHeaders(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			out[lk] = strings.TrimSpace(v)
		}
	}
	return out
}

func computeChunkLeafHash(label string, salt []byte, content string) [32]byte {
	total := len(dstWitness) + 8 + len(label) + 8 + len(salt) + 8 + len(content)
	var witness [32]byte
	if total <= 512 {
		var buf [512]byte
		n := copy(buf[:], dstWitness)
		binary.BigEndian.PutUint64(buf[n:], uint64(len(label)))
		n += 8
		n += copy(buf[n:], label)
		binary.BigEndian.PutUint64(buf[n:], uint64(len(salt)))
		n += 8
		n += copy(buf[n:], salt)
		binary.BigEndian.PutUint64(buf[n:], uint64(len(content)))
		n += 8
		n += copy(buf[n:], content)
		witness = sha256.Sum256(buf[:n])
	} else {
		h := sha256.New()
		_, _ = io.WriteString(h, dstWitness)
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(label)))
		_, _ = h.Write(lenBuf[:])
		_, _ = io.WriteString(h, label)
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(salt)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(salt)
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(content)))
		_, _ = h.Write(lenBuf[:])
		_, _ = io.WriteString(h, content)
		h.Sum(witness[:0])
	}
	return MerkleLeafHash(witness[:])
}

// SplitEvidenceChunks splits an HTTP evidence bundle into 4 salted RFC 6962 semantic chunks and returns their Merkle root.
func SplitEvidenceChunks(ev EvidenceInput, verdict VerdictInput) ([]EvidenceChunk, [32]byte, error) {
	reqLine, reqHeaders := parseRequestParts(ev.RequestRaw)
	respHeaders := normalizeHeaders(ev.ResponseHeaders)

	reqLineBytes, err := CanonicalJSON(map[string]any{
		"http_method":  strings.ToUpper(strings.TrimSpace(ev.HTTPMethod)),
		"request_line": reqLine,
		"target_url":   strings.TrimSpace(ev.TargetURL),
	})
	if err != nil {
		return nil, [32]byte{}, err
	}

	headersBytes, err := CanonicalJSON(map[string]any{
		"request_headers":  reqHeaders,
		"response_headers": respHeaders,
	})
	if err != nil {
		return nil, [32]byte{}, err
	}

	signals := append([]string(nil), verdict.SignalsMatched...)
	sort.Strings(signals)
	basePresent := ev.Baseline != nil
	baseStatus := 0
	if ev.Baseline != nil {
		baseStatus = ev.Baseline.StatusCode
	}
	statusMetaBytes, err := CanonicalJSON(map[string]any{
		"baseline_present":     basePresent,
		"baseline_status_code": baseStatus,
		"layer":                strings.TrimSpace(ev.Layer),
		"method":               strings.TrimSpace(ev.Method),
		"signals_matched":      signals,
		"status_code":          ev.StatusCode,
	})
	if err != nil {
		return nil, [32]byte{}, err
	}

	baseBodyHash := ""
	basePrincipalHash := ""
	if ev.Baseline != nil {
		bSum := sha256.Sum256([]byte(normalizeLineEndings(ev.Baseline.ResponseBody)))
		baseBodyHash = hex.EncodeToString(bSum[:])
		if p := strings.TrimSpace(ev.Baseline.PrincipalID); p != "" {
			pSum := sha256.Sum256([]byte(p))
			basePrincipalHash = hex.EncodeToString(pSum[:])
		}
	}
	bodyDiffBytes, err := CanonicalJSON(map[string]any{
		"baseline_body_sha256":    baseBodyHash,
		"baseline_principal_hash": basePrincipalHash,
		"response_body":           normalizeLineEndings(ev.ResponseBody),
	})
	if err != nil {
		return nil, [32]byte{}, err
	}

	contents := [4]string{
		string(reqLineBytes),
		string(headersBytes),
		string(statusMetaBytes),
		string(bodyDiffBytes),
	}

	chunks := make([]EvidenceChunk, 4)
	leafHashes := make([][32]byte, 4)
	for i, label := range canonicalChunkOrder {
		var salt [witnessSaltBytes]byte
		if _, rerr := rand.Read(salt[:]); rerr != nil {
			return nil, [32]byte{}, errors.New("entropy read failed")
		}
		leaf := computeChunkLeafHash(label, salt[:], contents[i])
		leafHashes[i] = leaf
		chunks[i] = EvidenceChunk{
			Label:    label,
			Content:  contents[i],
			SaltHex:  hex.EncodeToString(salt[:]),
			LeafHash: hex.EncodeToString(leaf[:]),
		}
	}

	root := ComputeMerkleRoot(leafHashes)
	for i := range chunks {
		path, perr := ComputeMerkleAuditPath(leafHashes, i)
		if perr != nil {
			return nil, [32]byte{}, perr
		}
		hexPath := make([]string, len(path))
		for j, node := range path {
			hexPath[j] = hex.EncodeToString(node[:])
		}
		chunks[i].MerklePath = hexPath
	}

	return chunks, root, nil
}
