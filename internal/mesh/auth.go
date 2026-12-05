package mesh

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// TokenPrefix identifies Copatel Mesh v1 HMAC-SHA256 node tokens.
	TokenPrefix = "cmn1"
	// KeySize is the required CSPRNG key length in bytes (256-bit).
	KeySize = 32
	// DefaultTokenTTL is the default validity window for minted node tokens.
	DefaultTokenTTL = 2 * time.Hour
	// MaxTokenTTL caps minted node token lifetimes to bound compromise blast radius.
	MaxTokenTTL = 24 * time.Hour
	// MaxNodeIDLen caps valid node identifiers.
	MaxNodeIDLen = 64

	maxTokenWireBytes = 256
	maxKeyFileBytes   = 256
	meshTokenHeader   = "X-Copatel-Mesh-Token"
)

var (
	// ErrAuthDisabled is returned when mesh authentication has not been configured.
	ErrAuthDisabled = errors.New("mesh authentication is not configured")
	// ErrInvalidKey is returned when a signing key does not meet length or entropy requirements.
	ErrInvalidKey = errors.New("mesh signing key must be at least 32 bytes")
	// ErrKeyStorage is returned when loading or persisting a coordinator signing key fails.
	ErrKeyStorage = errors.New("mesh signing key storage failure")
	// ErrInvalidNodeID is returned when a node_id violates charset or length rules.
	ErrInvalidNodeID = errors.New("invalid mesh node_id")
	// ErrInvalidTTL is returned when a non-positive token TTL is requested.
	ErrInvalidTTL = errors.New("mesh token ttl must be positive")
	// ErrMissingToken is returned when no mesh credential is present in request headers.
	ErrMissingToken = errors.New("missing mesh authentication header")
	// ErrQueryTokenForbidden is returned when a caller attempts to pass credentials in URL query parameters.
	ErrQueryTokenForbidden = errors.New("mesh tokens are forbidden in URL query parameters")
	// ErrInvalidToken is returned when a cmn1 token is malformed or fails HMAC verification.
	ErrInvalidToken = errors.New("invalid mesh node token")
	// ErrTokenExpired is returned when a cmn1 token has reached or passed its expiry timestamp.
	ErrTokenExpired = errors.New("mesh node token expired")
	// ErrInvalidJoinSecret is returned when a join request presents a mismatched shared secret.
	ErrInvalidJoinSecret = errors.New("invalid mesh join secret")
	// ErrNodeRevoked is returned when a revoked mesh node attempts to join, authenticate, or stream events.
	ErrNodeRevoked = errors.New("mesh node has been revoked")
	// ErrRevocationStorage is returned when loading or persisting the mesh revocation list fails.
	ErrRevocationStorage = errors.New("mesh revocation storage failure")
)

var forbiddenAuthQueryKeys = map[string]struct{}{
	"token":        {},
	"mesh_token":   {},
	"access_token": {},
	"auth":         {},
	"secret":       {},
	"mesh_secret":  {},
	"api_key":      {},
	"key":          {},
}

// NodeAuth mints and verifies fail-closed cmn1.<nodeID>.<expUnix>.<hmacHex> HMAC-SHA256 tokens.
type NodeAuth struct {
	key            []byte
	joinSecretHash []byte
	nowFn          func() time.Time

	revMu       sync.RWMutex
	revocations *RevocationList
}

// LoadOrCreateKey reads a persisted 32-byte coordinator key from path or generates one atomically with 0600 permissions.
func LoadOrCreateKey(path string) ([]byte, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, fmt.Errorf("%w: key path is empty", ErrKeyStorage)
	}

	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: signing key path must be a regular file", ErrKeyStorage)
		}
		raw, readErr := readBoundedKeyFile(cleanPath)
		if readErr != nil {
			return nil, readErr
		}
		return decodeStoredKey(raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: unable to inspect signing key", ErrKeyStorage)
	}

	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("%w: unable to generate signing key", ErrKeyStorage)
	}

	encoded := []byte(hex.EncodeToString(key) + "\n")
	if err := writeFileAtomic0600(cleanPath, ".mesh-key-*", encoded, ErrKeyStorage); err != nil {
		return nil, err
	}
	return key, nil
}

func decodeStoredKey(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == KeySize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}
	if len(raw) == KeySize {
		out := make([]byte, KeySize)
		copy(out, raw)
		return out, nil
	}
	return nil, fmt.Errorf("%w: stored signing key is corrupted", ErrKeyStorage)
}

func readBoundedKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to open signing key", ErrKeyStorage)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: signing key path must be a regular file", ErrKeyStorage)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: unable to read signing key", ErrKeyStorage)
	}
	if len(raw) > maxKeyFileBytes {
		return nil, fmt.Errorf("%w: stored signing key exceeds maximum size", ErrKeyStorage)
	}
	return raw, nil
}

func writeFileAtomic0600(targetPath, tmpPattern string, content []byte, storageErr error) error {
	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: target path must not be a symlink", storageErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: unable to inspect target path", storageErr)
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%w: unable to prepare parent directory", storageErr)
	}
	tmp, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return fmt.Errorf("%w: unable to create temporary file", storageErr)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: unable to restrict file permissions", storageErr)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: unable to write temporary file", storageErr)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: unable to sync temporary file", storageErr)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: unable to close temporary file", storageErr)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("%w: unable to commit file", storageErr)
	}
	syncDirBestEffort(dir)
	cleanup = false
	return nil
}

func syncDirBestEffort(dir string) {
	df, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = df.Sync()
	_ = df.Close()
}

// NewNodeAuth constructs a NodeAuth backed by a copy of key (at least 32 bytes).
func NewNodeAuth(key []byte) (*NodeAuth, error) {
	if len(key) < KeySize {
		return nil, ErrInvalidKey
	}
	copied := make([]byte, len(key))
	copy(copied, key)
	return &NodeAuth{
		key:   copied,
		nowFn: time.Now,
	}, nil
}

// NewNodeAuthFromFile loads or creates a 0600 CSPRNG signing key at path and returns a NodeAuth.
func NewNodeAuthFromFile(path string) (*NodeAuth, error) {
	key, err := LoadOrCreateKey(path)
	if err != nil {
		return nil, err
	}
	return NewNodeAuth(key)
}

// NewNodeAuthWithSecret constructs a NodeAuth with both a signing key and a constant-time hashed join secret.
func NewNodeAuthWithSecret(key []byte, joinSecret string) (*NodeAuth, error) {
	na, err := NewNodeAuth(key)
	if err != nil {
		return nil, err
	}
	na.SetJoinSecret(joinSecret)
	return na, nil
}

// SetJoinSecret configures the shared join secret verified during POST /api/v1/mesh/join.
func (a *NodeAuth) SetJoinSecret(secret string) {
	if a == nil {
		return
	}
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		a.joinSecretHash = nil
		return
	}
	sum := sha256.Sum256([]byte(trimmed))
	a.joinSecretHash = sum[:]
}

// HasJoinSecret reports whether a non-empty shared join secret is configured.
func (a *NodeAuth) HasJoinSecret() bool {
	return a != nil && len(a.joinSecretHash) == sha256.Size
}

// VerifyJoinSecret performs a constant-time SHA-256 comparison against the configured join secret.
func (a *NodeAuth) VerifyJoinSecret(candidate string) bool {
	if !a.HasJoinSecret() {
		return false
	}
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return false
	}
	sum := sha256.Sum256([]byte(trimmed))
	return subtle.ConstantTimeCompare(sum[:], a.joinSecretHash) == 1
}

// SetRevocationList attaches or clears a RevocationList enforced on every token verification.
func (a *NodeAuth) SetRevocationList(rl *RevocationList) {
	if a == nil {
		return
	}
	a.revMu.Lock()
	a.revocations = rl
	a.revMu.Unlock()
}

// IsRevoked reports whether nodeID is revoked in the attached RevocationList.
func (a *NodeAuth) IsRevoked(nodeID string) bool {
	if a == nil {
		return false
	}
	a.revMu.RLock()
	rl := a.revocations
	a.revMu.RUnlock()
	return rl != nil && rl.IsRevoked(nodeID)
}

// ValidateNodeID enforces strict charset and length rules for mesh node identifiers.
func ValidateNodeID(nodeID string) error {
	if len(nodeID) == 0 || len(nodeID) > MaxNodeIDLen {
		return ErrInvalidNodeID
	}
	for i := 0; i < len(nodeID); i++ {
		c := nodeID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return ErrInvalidNodeID
		}
		if !isAlphaNum && c != '-' && c != '_' {
			return ErrInvalidNodeID
		}
	}
	return nil
}

// SanitizeNodeID normalizes hostnames and arbitrary labels (such as macbook.local or cloud FQDNs)
// into a valid mesh node ID satisfying ValidateNodeID, or returns "" if no alphanumeric characters exist.
func SanitizeNodeID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(trimmed), MaxNodeIDLen))
	prevDash := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		switch {
		case isAlphaNum:
			b.WriteByte(c)
			prevDash = false
		case c == '_':
			if b.Len() > 0 {
				b.WriteByte('_')
				prevDash = false
			}
		default:
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	out := strings.TrimRight(b.String(), "-_")
	if len(out) > MaxNodeIDLen {
		out = strings.TrimRight(out[:MaxNodeIDLen], "-_")
	}
	if ValidateNodeID(out) != nil {
		return ""
	}
	return out
}

// MintToken creates a signed cmn1.<nodeID>.<expUnix>.<hmacHex> token valid for ttl from the current UTC time.
func (a *NodeAuth) MintToken(nodeID string, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	if a != nil && a.nowFn != nil {
		now = a.nowFn().UTC()
	}
	tok, _, err := a.MintTokenAt(nodeID, ttl, now)
	return tok, err
}

// MintTokenAt creates a signed cmn1 token relative to now and returns both the token and its exact expiry time.
func (a *NodeAuth) MintTokenAt(nodeID string, ttl time.Duration, now time.Time) (string, time.Time, error) {
	if a == nil || len(a.key) < KeySize {
		return "", time.Time{}, ErrAuthDisabled
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return "", time.Time{}, err
	}
	if ttl <= 0 {
		return "", time.Time{}, ErrInvalidTTL
	}
	if ttl > MaxTokenTTL {
		ttl = MaxTokenTTL
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	exp := now.UTC().Add(ttl).Truncate(time.Second)
	if !exp.After(now.UTC()) {
		exp = now.UTC().Truncate(time.Second).Add(time.Second)
	}
	expUnix := exp.Unix()
	macHex := hex.EncodeToString(a.computeMAC(nodeID, expUnix))
	return fmt.Sprintf("%s.%s.%d.%s", TokenPrefix, nodeID, expUnix, macHex), exp, nil
}

// VerifyToken verifies the format, HMAC-SHA256 signature, and expiry of a cmn1 node token.
func (a *NodeAuth) VerifyToken(token string, now time.Time) (string, error) {
	nodeID, _, err := a.VerifyTokenDetailed(token, now)
	return nodeID, err
}

// VerifyTokenDetailed verifies a cmn1 node token and returns the authenticated nodeID and expiry timestamp.
func (a *NodeAuth) VerifyTokenDetailed(token string, now time.Time) (string, time.Time, error) {
	if a == nil || len(a.key) < KeySize {
		return "", time.Time{}, ErrAuthDisabled
	}
	if len(token) == 0 || len(token) > maxTokenWireBytes {
		return "", time.Time{}, ErrInvalidToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != TokenPrefix {
		return "", time.Time{}, ErrInvalidToken
	}
	nodeID := parts[1]
	if err := ValidateNodeID(nodeID); err != nil {
		return "", time.Time{}, ErrInvalidToken
	}
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || expUnix <= 0 || strconv.FormatInt(expUnix, 10) != parts[2] {
		return "", time.Time{}, ErrInvalidToken
	}
	if len(parts[3]) != sha256.Size*2 || parts[3] != strings.ToLower(parts[3]) {
		return "", time.Time{}, ErrInvalidToken
	}
	gotMAC, err := hex.DecodeString(parts[3])
	if err != nil || len(gotMAC) != sha256.Size {
		return "", time.Time{}, ErrInvalidToken
	}

	wantMAC := a.computeMAC(nodeID, expUnix)
	if subtle.ConstantTimeCompare(gotMAC, wantMAC) != 1 {
		return "", time.Time{}, ErrInvalidToken
	}
	if a.IsRevoked(nodeID) {
		return "", time.Time{}, ErrNodeRevoked
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	exp := time.Unix(expUnix, 0).UTC()
	if !now.UTC().Before(exp) {
		return "", time.Time{}, ErrTokenExpired
	}
	return nodeID, exp, nil
}

func (a *NodeAuth) computeMAC(nodeID string, expUnix int64) []byte {
	mac := hmac.New(sha256.New, a.key)
	_, _ = mac.Write([]byte(TokenPrefix))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(nodeID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(strconv.FormatInt(expUnix, 10)))
	return mac.Sum(nil)
}

// ExtractRequestToken reads a mesh credential strictly from request headers and rejects auth query parameters.
func ExtractRequestToken(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrMissingToken
	}
	if r.URL != nil && r.URL.RawQuery != "" {
		if hasForbiddenAuthQuery(r.URL.RawQuery) {
			return "", ErrQueryTokenForbidden
		}
	}

	if authHeader := strings.TrimSpace(r.Header.Get("Authorization")); authHeader != "" {
		if len(authHeader) >= 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
			if tok := strings.TrimSpace(authHeader[7:]); tok != "" {
				return tok, nil
			}
		}
		return "", ErrInvalidToken
	}
	if headerTok := strings.TrimSpace(r.Header.Get(meshTokenHeader)); headerTok != "" {
		return headerTok, nil
	}
	return "", ErrMissingToken
}

func hasForbiddenAuthQuery(rawQuery string) bool {
	for _, pair := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		key, _, _ := strings.Cut(pair, "=")
		candidates := []string{key}
		if unescaped, err := url.QueryUnescape(key); err == nil && unescaped != key {
			candidates = append(candidates, unescaped)
		}
		for _, c := range candidates {
			if _, forbidden := forbiddenAuthQueryKeys[strings.ToLower(strings.TrimSpace(c))]; forbidden {
				return true
			}
		}
	}
	return false
}

type apiError struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

func classifyAuthError(err error) apiError {
	switch {
	case errors.Is(err, ErrQueryTokenForbidden):
		return apiError{Code: "MESH_QUERY_TOKEN_FORBIDDEN", Error: err.Error()}
	case errors.Is(err, ErrNodeRevoked):
		return apiError{Code: "MESH_NODE_REVOKED", Error: err.Error()}
	case errors.Is(err, ErrTokenExpired):
		return apiError{Code: "MESH_TOKEN_EXPIRED", Error: err.Error()}
	default:
		return apiError{Code: "MESH_AUTH_FAILED", Error: err.Error()}
	}
}

func sanitizeCapabilities(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		clean := clampString(raw, maxCapabilityStrLen)
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
		if len(out) >= maxCapabilitiesLen {
			break
		}
	}
	sort.Strings(out)
	return out
}

func clampString(raw string, maxLen int) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxLen {
		return trimmed[:maxLen]
	}
	return trimmed
}
