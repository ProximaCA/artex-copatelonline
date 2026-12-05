package validator

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"strings"
)

func hasMeaningfulBaseline(ev EvidenceBundle, bodyRaw string) bool {
	if ev.Baseline == nil {
		return false
	}
	sc := ev.Baseline.StatusCode
	if sc == 401 || sc == 403 {
		return true
	}
	baseBody := strings.TrimSpace(ev.Baseline.ResponseBody)
	if sc < 200 || sc >= 300 || baseBody == "" || baseBody == bodyRaw {
		return false
	}
	// M6-Lite: when SecondControlBody is provided, auto-mask volatile fields so rotating timestamps/nonces
	// cannot create a false baseline diff.
	if secondBody := strings.TrimSpace(ev.SecondControlBody); secondBody != "" {
		if volatile, flat1, ok := detectVolatileJSONKeys(baseBody, secondBody); ok {
			var probeObj map[string]any
			if json.Unmarshal([]byte(bodyRaw), &probeObj) == nil {
				flatProbe := flattenJSONScalars(probeObj)
				for k, pv := range flatProbe {
					if volatile[k] {
						continue
					}
					if bv, exists := flat1[k]; !exists || bv != pv {
						return true
					}
				}
				return false
			}
		}
	}
	return true
}

func isErrorOnlyJSON(body string) bool {
	if !strings.HasPrefix(body, "{") {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		return false
	}
	if dataVal, hasData := obj["data"]; hasData && hasNonEmptyJSONValue(dataVal) {
		return false
	}
	return hasJSONErrorField(obj)
}

func hasJSONErrorField(obj map[string]any) bool {
	if errVal, ok := obj["error"]; ok && errVal != nil && errVal != "" && errVal != false {
		return true
	}
	if errsVal, ok := obj["errors"]; ok && errsVal != nil {
		if list, isSlice := errsVal.([]any); !isSlice || len(list) > 0 {
			return true
		}
	}
	return false
}

func hasNonEmptyJSONValue(v any) bool {
	if v == nil {
		return false
	}
	switch typed := v.(type) {
	case string:
		return strings.TrimSpace(typed) != ""
	case float64:
		return typed != 0
	case bool:
		return typed
	case []any:
		for _, elem := range typed {
			if hasNonEmptyJSONValue(elem) {
				return true
			}
		}
		return false
	case map[string]any:
		for mk, mv := range typed {
			if mk == "__typename" {
				continue
			}
			if hasNonEmptyJSONValue(mv) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isValidNonErrorJSONObject(body string) bool {
	if !strings.HasPrefix(body, "{") || isErrorOnlyJSON(body) {
		return false
	}
	var obj map[string]any
	return json.Unmarshal([]byte(body), &obj) == nil && len(obj) > 0
}

func verifyStructuredProofs(ev EvidenceBundle, targetClean, methodClean, reqClean, reqLower, bodyRaw string) []string {
	var out []string
	bodyLower := strings.ToLower(bodyRaw)

	// 1. AWS IMDSv2 / STS temporary credential disclosure.
	if m := awsSTSKeyRe.FindStringSubmatch(bodyRaw); len(m) == 2 && awsSTSSecRe.MatchString(bodyRaw) {
		if !strings.Contains(reqLower, strings.ToLower(m[1])) {
			out = append(out, "aws_sts_credentials")
		}
	}

	// 2. GCP / Azure cloud metadata service proofs.
	if strings.EqualFold(headerValueCI(ev.ResponseHeader, "metadata-flavor"), "google") {
		for _, marker := range []string{`"access_token"`, "service-accounts", "project-id", "kube-env"} {
			if strings.Contains(bodyLower, strings.ToLower(marker)) && !strings.Contains(reqLower, strings.ToLower(marker)) {
				out = append(out, "gcp_metadata_token")
				break
			}
		}
	}
	if strings.Contains(bodyLower, `"azenvironment"`) && strings.Contains(bodyLower, `"subscriptionid"`) &&
		!strings.Contains(reqLower, "azenvironment") {
		out = append(out, "azure_imds_metadata")
	}

	// 3. Kubernetes Secret / SecretList disclosure.
	if isK8sSecretPayload(bodyRaw, reqLower) {
		out = append(out, "k8s_secret_disclosure")
	}

	// 4. Credentialed untrusted CORS origin reflection.
	if isCredentialedCORSReflection(methodClean, ev.ResponseHeader, reqClean, targetClean, bodyRaw) {
		out = append(out, "cors_credentialed_reflection")
	}

	// 5. Server-minted privileged JWT claims in body or response headers.
	if hasServerMintedAdminJWT(ev.ResponseHeader, reqClean, bodyRaw) {
		out = append(out, "jwt_admin_claim")
	}

	// 6. Differential BOLA/IDOR & unauthorized state-mutation baseline verification.
	if ev.Baseline != nil {
		baseStatus := ev.Baseline.StatusCode
		upperVerb := strings.ToUpper(methodClean)
		if baseStatus == 401 || baseStatus == 403 {
			if ev.StatusCode == 204 && (upperVerb == "DELETE" || upperVerb == "PUT" || upperVerb == "PATCH" || upperVerb == "POST") {
				out = append(out, "differential_authz_bypass")
			} else if (ev.StatusCode == 200 || ev.StatusCode == 201) && isSubstantiveResourceJSON(bodyRaw) {
				out = append(out, "differential_authz_bypass")
			}
		} else if baseStatus == 200 && ev.StatusCode == 200 && strings.TrimSpace(ev.Baseline.PrincipalID) != "" {
			if hasCrossTenantDifferentialLeak(bodyRaw, strings.TrimSpace(ev.Baseline.ResponseBody), strings.TrimSpace(ev.SecondControlBody), reqLower) {
				out = append(out, "differential_bola_disclosure")
			}
		}
	}

	return out
}

func headerValueCI(headers map[string]string, targetKey string) string {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), targetKey) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func hasDifferentialMassAssignmentProof(ev EvidenceBundle, bodyRaw string, re *regexp.Regexp) bool {
	if ev.Baseline == nil || !isSubstantiveResourceJSON(bodyRaw) || !hasAdminClaimInResourceJSON(bodyRaw) {
		return false
	}
	baseStatus := ev.Baseline.StatusCode
	baseBody := strings.TrimSpace(ev.Baseline.ResponseBody)
	if baseStatus == 401 || baseStatus == 403 {
		return !re.MatchString(baseBody)
	}
	if baseStatus >= 200 && baseStatus < 300 && isValidNonErrorJSONObject(baseBody) {
		return !re.MatchString(baseBody)
	}
	return false
}

func hasAdminClaimInResourceJSON(bodyRaw string) bool {
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil {
		return false
	}
	checkMap := func(m map[string]any) bool {
		if role, ok := m["role"].(string); ok && strings.EqualFold(strings.TrimSpace(role), "admin") {
			return true
		}
		if isAdmin, ok := m["is_admin"].(bool); ok && isAdmin {
			return true
		}
		return false
	}
	if checkMap(obj) {
		return true
	}
	for _, container := range []string{"data", "user", "account", "profile", "member", "result"} {
		if sub, ok := obj[container].(map[string]any); ok && checkMap(sub) {
			return true
		}
	}
	return false
}

func isK8sSecretPayload(bodyRaw, reqLower string) bool {
	if !strings.HasPrefix(bodyRaw, "{") || strings.Contains(reqLower, `"secretlist"`) || k8sSecretKindRe.MatchString(reqLower) {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil {
		return false
	}
	kind, _ := obj["kind"].(string)
	apiVer, _ := obj["apiVersion"].(string)
	if apiVer == "" {
		return false
	}
	hasUnreflectedSecret := func(dm map[string]any) bool {
		for _, rawV := range dm {
			if s, ok := rawV.(string); ok {
				trimmed := strings.TrimSpace(s)
				if len(trimmed) >= 4 && !strings.Contains(reqLower, strings.ToLower(trimmed)) {
					return true
				}
			}
		}
		return false
	}
	switch kind {
	case "Secret":
		dataMap, ok := obj["data"].(map[string]any)
		return ok && hasUnreflectedSecret(dataMap)
	case "SecretList":
		items, ok := obj["items"].([]any)
		if !ok || len(items) == 0 {
			return false
		}
		for _, it := range items {
			if m, isMap := it.(map[string]any); isMap {
				if d, hasD := m["data"].(map[string]any); hasD && hasUnreflectedSecret(d) {
					return true
				}
			}
		}
	}
	return false
}

func isCredentialedCORSReflection(methodClean string, headers map[string]string, reqClean, targetClean, bodyRaw string) bool {
	upperMethod := strings.ToUpper(strings.TrimSpace(methodClean))
	if upperMethod == "OPTIONS" || upperMethod == "HEAD" || strings.TrimSpace(bodyRaw) == "" {
		return false
	}
	upperReq := strings.ToUpper(strings.TrimSpace(reqClean))
	if strings.HasPrefix(upperReq, "OPTIONS ") || strings.HasPrefix(upperReq, "HEAD ") {
		return false
	}
	if !strings.EqualFold(headerValueCI(headers, "access-control-allow-credentials"), "true") {
		return false
	}
	acao := headerValueCI(headers, "access-control-allow-origin")
	if acao == "" || acao == "*" {
		return false
	}
	reqOrigin := extractRequestHeader(reqClean, "origin")
	if reqOrigin == "" || !strings.EqualFold(reqOrigin, acao) {
		return false
	}
	if strings.EqualFold(acao, "null") {
		return true
	}
	origURL, err := url.Parse(acao)
	if err != nil || origURL.Hostname() == "" || (origURL.Scheme != "http" && origURL.Scheme != "https") {
		return false
	}
	targetRaw := targetClean
	if !strings.Contains(targetRaw, "://") {
		targetRaw = "https://" + targetRaw
	}
	targetParsed, err := url.Parse(targetRaw)
	if err != nil || targetParsed.Hostname() == "" {
		return false
	}
	return !sameRegistrableDomain(origURL.Hostname(), targetParsed.Hostname())
}

func sameRegistrableDomain(hostA, hostB string) bool {
	a := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostA)), ".")
	b := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostB)), ".")
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
		return false
	}
	regA := registrableDomain(a)
	regB := registrableDomain(b)
	return regA != "" && regA == regB
}

func registrableDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	multiPartSuffixes := map[string]bool{
		"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true,
		"com.au": true, "net.au": true, "org.au": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.br": true, "com.cn": true, "co.in": true, "co.nz": true, "co.za": true,
		"com.mx": true, "com.sg": true, "com.hk": true, "com.tw": true, "co.kr": true,
		"github.io": true, "vercel.app": true, "netlify.app": true, "pages.dev": true,
		"workers.dev": true, "herokuapp.com": true, "onrender.com": true, "fly.dev": true,
		"appspot.com": true, "cloudfront.net": true, "azurewebsites.net": true, "run.app": true,
	}
	tail2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if multiPartSuffixes[tail2] {
		if len(parts) < 3 {
			return ""
		}
		return parts[len(parts)-3] + "." + tail2
	}
	return tail2
}

func extractRequestHeader(reqRaw, headerName string) string {
	prefix := strings.ToLower(headerName) + ":"
	for _, line := range strings.Split(reqRaw, "\n") {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
			return strings.TrimSpace(trimmed[len(prefix):])
		}
	}
	return ""
}

func hasServerMintedAdminJWT(headers map[string]string, reqClean, bodyRaw string) bool {
	reqUnescaped := reqClean
	if unesc, err := url.QueryUnescape(reqClean); err == nil {
		reqUnescaped = unesc
	}
	candidates := jwtTokenRe.FindAllString(bodyRaw, 8)
	for _, k := range []string{"set-cookie", "x-auth-token", "authorization"} {
		if hv := headerValueCI(headers, k); hv != "" {
			candidates = append(candidates, jwtTokenRe.FindAllString(hv, 4)...)
		}
	}
	for _, tok := range candidates {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			continue
		}
		if strings.Contains(reqClean, tok) || strings.Contains(reqClean, parts[1]) ||
			strings.Contains(reqUnescaped, tok) || strings.Contains(reqUnescaped, parts[1]) {
			continue
		}
		hdrBytes, hErr := base64.RawURLEncoding.DecodeString(parts[0])
		var hdrMap map[string]any
		if hErr != nil || json.Unmarshal(hdrBytes, &hdrMap) != nil {
			continue
		}
		algStr, _ := hdrMap["alg"].(string)
		if strings.TrimSpace(algStr) == "" {
			continue
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}
		var claims map[string]any
		if json.Unmarshal(payloadBytes, &claims) != nil {
			continue
		}
		if hasElevatedJWTClaims(claims) {
			return true
		}
	}
	return false
}

func hasElevatedJWTClaims(claims map[string]any) bool {
	if b, ok := claims["is_admin"].(bool); ok && b {
		return true
	}
	if b, ok := claims["admin"].(bool); ok && b {
		return true
	}
	if role, ok := claims["role"].(string); ok && isElevatedClaimItem(role) {
		return true
	}
	for _, key := range []string{"scope", "scopes", "permissions", "groups", "roles"} {
		val, exists := claims[key]
		if !exists {
			continue
		}
		switch typed := val.(type) {
		case string:
			for _, item := range splitClaimItems(typed) {
				if isElevatedClaimItem(item) {
					return true
				}
			}
		case []any:
			for _, elem := range typed {
				if s, ok := elem.(string); ok {
					for _, item := range splitClaimItems(s) {
						if isElevatedClaimItem(item) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func splitClaimItems(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ';'
	})
}

func isElevatedClaimItem(raw string) bool {
	item := strings.ToLower(strings.TrimSpace(raw))
	if item == "" {
		return false
	}
	switch item {
	case "admin", "superuser", "super_admin", "super-admin", "cluster_admin", "cluster-admin", "sysadmin", "system:masters", "owner", "root":
		return true
	}
	segments := strings.FieldsFunc(item, func(r rune) bool {
		return r == ':' || r == '/'
	})
	if len(segments) <= 1 {
		return false
	}
	for _, seg := range segments {
		switch seg {
		case "no", "not", "non", "false", "none", "0", "deny":
			return false
		}
		if strings.HasPrefix(seg, "non_") || strings.HasPrefix(seg, "non-") ||
			strings.HasPrefix(seg, "not_") || strings.HasPrefix(seg, "not-") ||
			strings.HasPrefix(seg, "no_") || strings.HasPrefix(seg, "no-") {
			return false
		}
	}
	for _, seg := range segments {
		switch seg {
		case "admin", "superuser", "super_admin", "super-admin", "cluster_admin", "cluster-admin", "sysadmin", "root":
			return true
		}
	}
	return false
}

func isGraphQLIntrospectionOnly(bodyRaw string) bool {
	if !strings.HasPrefix(bodyRaw, "{") {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil {
		return false
	}
	dataMap, ok := obj["data"].(map[string]any)
	if !ok || len(dataMap) == 0 {
		return false
	}
	sawIntrospection := false
	for k := range dataMap {
		if k == "__schema" || k == "__type" {
			sawIntrospection = true
			continue
		}
		return false
	}
	return sawIntrospection
}

func isSubstantiveResourceJSON(bodyRaw string) bool {
	if !isValidNonErrorJSONObject(bodyRaw) || isGraphQLIntrospectionOnly(bodyRaw) {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil || len(obj) == 0 || hasJSONErrorField(obj) {
		return false
	}
	benignOnly := map[string]bool{
		"status": true, "ok": true, "healthy": true, "health": true,
		"version": true, "ping": true, "pong": true, "message": true, "timestamp": true,
		"total": true, "count": true, "page": true, "per_page": true,
		"limit": true, "offset": true, "has_more": true, "next_cursor": true, "next_page_token": true,
	}
	for k, v := range obj {
		if benignOnly[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		if hasNonEmptyJSONValue(v) {
			return true
		}
	}
	return false
}

func hasCrossTenantDifferentialLeak(bodyRaw, baseRaw, secondBaseRaw, reqLower string) bool {
	if !isSubstantiveResourceJSON(bodyRaw) || !isValidNonErrorJSONObject(baseRaw) || bodyRaw == baseRaw {
		return false
	}
	var probeObj, baseObj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &probeObj) != nil || json.Unmarshal([]byte(baseRaw), &baseObj) != nil {
		return false
	}
	probeFlat := flattenJSONScalars(probeObj)
	baseFlat := flattenJSONScalars(baseObj)

	var volatile map[string]bool
	hasTwoControlSamples := false
	if secondBaseRaw != "" {
		if vKeys, _, ok := detectVolatileJSONKeys(baseRaw, secondBaseRaw); ok {
			volatile = vKeys
			hasTwoControlSamples = true
		}
	}

	diffSensitive := 0
	stableChanged := 0
	stableEntropyBits := 0.0
	for k, pv := range probeFlat {
		if volatile[k] || pv == "" || strings.Contains(reqLower, strings.ToLower(pv)) {
			continue
		}
		bv, existsInBase := baseFlat[k]
		if existsInBase && bv == pv {
			continue
		}
		if isSensitiveJSONKey(k) {
			diffSensitive++
		}
		if hasTwoControlSamples && existsInBase && !isBenignMetadataPath(k) {
			stableChanged++
			stableEntropyBits += scalarShannonBits(pv)
		}
	}
	if diffSensitive > 0 {
		return true
	}
	return hasTwoControlSamples && stableChanged >= 2 && stableEntropyBits >= 48.0
}

func detectVolatileJSONKeys(body1, body2 string) (volatile map[string]bool, flat1 map[string]string, ok bool) {
	if !isValidNonErrorJSONObject(body1) || !isValidNonErrorJSONObject(body2) {
		return nil, nil, false
	}
	var obj1, obj2 map[string]any
	if json.Unmarshal([]byte(body1), &obj1) != nil || json.Unmarshal([]byte(body2), &obj2) != nil {
		return nil, nil, false
	}
	flat1 = flattenJSONScalars(obj1)
	flat2 := flattenJSONScalars(obj2)
	volatile = make(map[string]bool)
	for k, v1 := range flat1 {
		if v2, exists := flat2[k]; !exists || v1 != v2 {
			volatile[k] = true
		}
	}
	for k := range flat2 {
		if _, exists := flat1[k]; !exists {
			volatile[k] = true
		}
	}
	return volatile, flat1, true
}

func isBenignMetadataPath(flatPath string) bool {
	leaf := flatPath
	if idx := strings.LastIndexByte(leaf, '.'); idx >= 0 {
		leaf = leaf[idx+1:]
	}
	if idx := strings.IndexByte(leaf, '['); idx >= 0 {
		leaf = leaf[:idx]
	}
	switch normalizeSnakeKey(leaf) {
	case "", "status", "ok", "healthy", "health", "version", "timestamp", "created_at", "updated_at",
		"request_id", "trace_id", "correlation_id", "etag", "nonce", "page", "per_page", "limit",
		"offset", "total", "count", "has_more", "next_cursor", "next_page_token", "csrf_token":
		return true
	default:
		return false
	}
}

func scalarShannonBits(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := range len(s) {
		freq[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h * n
}

func isSensitiveJSONKey(flatPath string) bool {
	leaf := flatPath
	if idx := strings.LastIndexByte(leaf, '.'); idx >= 0 {
		leaf = leaf[idx+1:]
	}
	if idx := strings.IndexByte(leaf, '['); idx >= 0 {
		leaf = leaf[:idx]
	}
	norm := normalizeSnakeKey(leaf)
	if norm == "" {
		return false
	}
	benignTokenKeys := map[string]bool{
		"page_token": true, "next_page_token": true, "prev_page_token": true,
		"cursor_token": true, "continuation_token": true, "sync_token": true,
		"csrf_token": true, "xsrf_token": true,
	}
	if benignTokenKeys[norm] || strings.HasSuffix(norm, "_page_token") {
		return false
	}
	exactSensitive := map[string]bool{
		"email": true, "ssn": true, "iban": true, "balance": true,
		"secret": true, "api_key": true, "apikey": true, "private_key": true,
		"account_id": true, "account_number": true, "tenant_id": true, "owner_id": true,
		"card": true, "salary": true, "tax_id": true, "phone": true, "token": true,
	}
	if exactSensitive[norm] {
		return true
	}
	for _, suffix := range []string{
		"_email", "_ssn", "_iban", "_balance", "_secret", "_api_key",
		"_private_key", "_account_id", "_account_number", "_tenant_id", "_owner_id",
		"_tax_id", "_phone", "_salary", "_token",
	} {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func normalizeSnakeKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	prevUnderscore := false
	for i, r := range trimmed {
		switch {
		case r >= 'A' && r <= 'Z':
			if i > 0 && !prevUnderscore {
				prev := trimmed[i-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
					b.WriteByte('_')
				}
			}
			b.WriteRune(r + ('a' - 'A'))
			prevUnderscore = false
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevUnderscore = false
		case r == '_' || r == '-':
			if !prevUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				prevUnderscore = true
			}
		}
	}
	return strings.Trim(b.String(), "_")
}

func flattenJSONScalars(obj map[string]any) map[string]string {
	out := make(map[string]string)
	const maxDepth = 12
	const maxLeaves = 256
	var walk func(prefix string, v any, depth int)
	walk = func(prefix string, v any, depth int) {
		if depth > maxDepth || v == nil || len(out) >= maxLeaves {
			return
		}
		switch typed := v.(type) {
		case string:
			out[prefix] = strings.TrimSpace(typed)
		case float64:
			out[prefix] = fmt.Sprintf("%v", typed)
		case bool:
			out[prefix] = fmt.Sprintf("%v", typed)
		case map[string]any:
			for mk, mv := range typed {
				if len(out) >= maxLeaves {
					return
				}
				next := mk
				if prefix != "" {
					next = prefix + "." + mk
				}
				walk(next, mv, depth+1)
			}
		case []any:
			for idx, elem := range typed {
				if idx >= 16 || len(out) >= maxLeaves {
					break
				}
				walk(fmt.Sprintf("%s[%d]", prefix, idx), elem, depth+1)
			}
		}
	}
	walk("", obj, 0)
	return out
}
