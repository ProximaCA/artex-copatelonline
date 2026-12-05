package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

func buildTestBundle(t *testing.T, count int, redact bool) (proof.Bundle, string) {
	t.Helper()
	v, err := proof.OpenVault("", "cli-verify-proj", "exp-cli")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	base := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)
	for i := range count {
		_, err := v.Append(proof.AppendInput{
			Evidence: proof.EvidenceInput{
				TargetURL:    "https://api.example.com/api/v1/orders/1002",
				Layer:        "L2_BACKEND",
				Method:       "M3_LOGIC_CHAIN",
				HTTPMethod:   "GET",
				StatusCode:   200,
				RequestRaw:   "GET /api/v1/orders/1002 HTTP/1.1\r\nAuthorization: Bearer cli-secret",
				ResponseBody: `{"order_id":1002,"owner_id":"t-b","balance":95000}`,
			},
			Verdict: proof.VerdictInput{
				Accepted:          true,
				Reason:            "verified",
				ResolvedAssetTier: "A3_CRITICAL",
				CalibratedLossUSD: 500000,
				ExpectedValueUSD:  500000,
				GoodhartRatio:     1.0,
				SignalsMatched:    []string{"bola_owner_diff"},
			},
			Timestamp: base.Add(time.Duration(i) * time.Second),
		})
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	b, err := v.ExportBundle(redact)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	return b, v.PublicKeyHex()
}

func writeBundleFile(t *testing.T, b proof.Bundle) string {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	p := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	return p
}

func TestCLIVerifyBundleExitCodes(t *testing.T) {
	// 1. Valid full bundle via --bundle --pubkey --json -> exit 0.
	validBundle, pubHex := buildTestBundle(t, 3, false)
	validPath := writeBundleFile(t, validBundle)
	var out, errOut bytes.Buffer
	err := RunWithStdin([]string{"verify-bundle", "--bundle", validPath, "--pubkey", pubHex, "--json"}, "v3.0.0-test", nil, &out, &errOut)
	if err != nil || ExitCodeOf(err) != proof.ExitValid {
		t.Fatalf("valid bundle: expected exit 0, got err=%v code=%d out=%s", err, ExitCodeOf(err), out.String())
	}
	var rep proof.VerifyReport
	if jerr := json.Unmarshal(out.Bytes(), &rep); jerr != nil {
		t.Fatalf("parse json verify report: %v", jerr)
	}
	if !rep.Verified || rep.ReceiptsChecked != 3 || rep.ExitCode != proof.ExitValid {
		t.Fatalf("unexpected verify report: %+v", rep)
	}

	// 2. Valid redacted bundle via stdin ("--bundle -") -> exit 0.
	redactedBundle, redPub := buildTestBundle(t, 2, true)
	redRaw, _ := json.Marshal(redactedBundle)
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", "-", "--pubkey", redPub}, "v3.0.0-test", bytes.NewReader(redRaw), &out, &errOut)
	if err != nil || ExitCodeOf(err) != proof.ExitValid || !strings.Contains(out.String(), "status=VERIFIED") {
		t.Fatalf("redacted stdin bundle failed: err=%v code=%d out=%s", err, ExitCodeOf(err), out.String())
	}

	// 3. Tampered bundle -> deterministic exit 2 (ExitTamper).
	tampered, tPub := buildTestBundle(t, 3, false)
	tampered.Receipts[1].Verdict.Accepted = false
	tamperedPath := writeBundleFile(t, tampered)
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", tamperedPath, "--pubkey", tPub, "--json"}, "v3.0.0-test", nil, &out, &errOut)
	if err == nil || ExitCodeOf(err) != proof.ExitTamper {
		t.Fatalf("tampered bundle: expected exit %d, got err=%v code=%d", proof.ExitTamper, err, ExitCodeOf(err))
	}

	// 4. Broken chain (dropped middle receipt) -> deterministic exit 3 (ExitBrokenChain).
	broken, bPub := buildTestBundle(t, 3, false)
	broken.Receipts = append(broken.Receipts[:1], broken.Receipts[2:]...)
	brokenPath := writeBundleFile(t, broken)
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", brokenPath, "--pubkey", bPub}, "v3.0.0-test", nil, &out, &errOut)
	if err == nil || ExitCodeOf(err) != proof.ExitBrokenChain {
		t.Fatalf("broken chain: expected exit %d, got err=%v code=%d", proof.ExitBrokenChain, err, ExitCodeOf(err))
	}

	// 5. Bad signature / wrong pubkey pin -> deterministic exit 4 (ExitBadSignature).
	otherBundle, otherPub := buildTestBundle(t, 1, false)
	_ = otherBundle
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", validPath, "--pubkey", otherPub}, "v3.0.0-test", nil, &out, &errOut)
	if err == nil || ExitCodeOf(err) != proof.ExitBadSignature {
		t.Fatalf("wrong pubkey pin: expected exit %d, got err=%v code=%d", proof.ExitBadSignature, err, ExitCodeOf(err))
	}

	// 6. Trailing data after JSON -> deterministic exit 2 (ExitTamper).
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", "-"}, "v3.0.0-test", strings.NewReader(string(redRaw)+`{"extra":true}`), &out, &errOut)
	if err == nil || ExitCodeOf(err) != proof.ExitTamper {
		t.Fatalf("trailing json: expected exit %d, got err=%v code=%d", proof.ExitTamper, err, ExitCodeOf(err))
	}

	// 7. Symlink rejected without leaking host path.
	linkPath := filepath.Join(t.TempDir(), "bundle-link.json")
	if serr := os.Symlink(validPath, linkPath); serr != nil {
		t.Fatalf("symlink: %v", serr)
	}
	err = RunWithStdin([]string{"verify-bundle", "--bundle", linkPath}, "v3.0.0-test", nil, &out, &errOut)
	if err == nil || strings.Contains(err.Error(), linkPath) {
		t.Fatalf("expected symlink rejection without host path leak, got %v", err)
	}
}
