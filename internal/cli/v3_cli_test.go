package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/cli/arena"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/server"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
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

func TestCLIArenaCompareAndVerifyExportedProofs(t *testing.T) {
	tmp := t.TempDir()
	svgPath := filepath.Join(tmp, "arena.svg")
	proofPath := filepath.Join(tmp, "arena_proofs.json")

	var out, errOut bytes.Buffer
	err := RunWithStdin([]string{
		"arena", "--compare", "--seed", "42", "--budget", "12",
		"--out-svg", svgPath, "--out-proofs", proofPath, "--json",
	}, "v3.0.0", nil, &out, &errOut)
	if err != nil {
		t.Fatalf("copatel arena --json failed: %v stderr=%s", err, errOut.String())
	}

	var rep arena.Report
	if jerr := json.Unmarshal(out.Bytes(), &rep); jerr != nil {
		t.Fatalf("decode arena json report: %v", jerr)
	}
	if len(rep.Regimes) != 3 || rep.Regimes[2].FalsePositives != 0 || !rep.Regimes[2].ProofVerified {
		t.Fatalf("unexpected arena report: %+v", rep)
	}

	// Verify exported arena proof bundle via CLI verify-bundle -> exit 0.
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", proofPath, "--json"}, "v3.0.0", nil, &out, &errOut)
	if err != nil || ExitCodeOf(err) != proof.ExitValid {
		t.Fatalf("verify-bundle on arena proofs failed: err=%v code=%d out=%s", err, ExitCodeOf(err), out.String())
	}

	// Tamper 1 byte in exported arena proofs -> exit 2 (ExitTamper).
	rawProof, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read arena proofs: %v", err)
	}
	var b proof.Bundle
	if err := json.Unmarshal(rawProof, &b); err != nil {
		t.Fatalf("unmarshal arena proofs: %v", err)
	}
	bTamper := b
	bTamper.Receipts = append([]proof.Receipt(nil), b.Receipts...)
	bTamper.Receipts[0].Verdict.Accepted = !bTamper.Receipts[0].Verdict.Accepted
	tamperPath := writeBundleFile(t, bTamper)
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", tamperPath}, "v3.0.0", nil, &out, &errOut)
	if ExitCodeOf(err) != proof.ExitTamper {
		t.Fatalf("tampered arena proof: expected exit %d, got %d (%v)", proof.ExitTamper, ExitCodeOf(err), err)
	}

	// Drop middle receipt -> exit 3 (ExitBrokenChain).
	bBroken := b
	bBroken.Receipts = append([]proof.Receipt{b.Receipts[0]}, b.Receipts[2:]...)
	brokenPath := writeBundleFile(t, bBroken)
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", brokenPath}, "v3.0.0", nil, &out, &errOut)
	if ExitCodeOf(err) != proof.ExitBrokenChain {
		t.Fatalf("broken arena chain: expected exit %d, got %d (%v)", proof.ExitBrokenChain, ExitCodeOf(err), err)
	}

	// Corrupt signature -> exit 4 (ExitBadSignature).
	bSig := b
	bSig.Receipts = append([]proof.Receipt(nil), b.Receipts...)
	sigBytes := []byte(bSig.Receipts[0].Signature)
	if sigBytes[0] == 'a' {
		sigBytes[0] = 'b'
	} else {
		sigBytes[0] = 'a'
	}
	bSig.Receipts[0].Signature = string(sigBytes)
	sigPath := writeBundleFile(t, bSig)
	out.Reset()
	err = RunWithStdin([]string{"verify-bundle", "--bundle", sigPath}, "v3.0.0", nil, &out, &errOut)
	if ExitCodeOf(err) != proof.ExitBadSignature {
		t.Fatalf("bad arena signature: expected exit %d, got %d (%v)", proof.ExitBadSignature, ExitCodeOf(err), err)
	}

	// Text summary table mode succeeds cleanly.
	out.Reset()
	if err := RunWithStdin([]string{"arena", "--compare", "--seed", "42"}, "v3.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("copatel arena text mode failed: %v", err)
	}
	if !strings.Contains(out.String(), "copatel-v3.0") || !strings.Contains(out.String(), "VERIFIED") {
		t.Fatalf("unexpected arena text table:\n%s", out.String())
	}
}

func TestCLIMeshJoinStatusAndMCPValidation(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "mesh.key")
	broker := mesh.NewBroker(mesh.BrokerConfig{})
	coord, err := buildServeMeshCoordinator(broker, keyFile, "mesh-secret-test")
	if err != nil {
		t.Fatalf("buildServeMeshCoordinator: %v", err)
	}
	eng := server.NewWithOptions(server.Options{
		Version:         "v3.0.0",
		AdminToken:      "mesh-secret-test",
		BindHost:        "127.0.0.1",
		Registry:        validator.NewRegistry(),
		Broker:          broker,
		MeshCoordinator: coord,
	})
	defer eng.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	srv := &http.Server{
		Handler:           eng.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	mesh.ConfigureServerProtocols(srv, true)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	coordURL := "http://" + ln.Addr().String()
	var out, errOut bytes.Buffer

	// Join worker via CLI over h2c.
	err = RunWithStdin([]string{
		"mesh", "join", "--coordinator", coordURL, "--token", "mesh-secret-test",
		"--node-id", "worker-cli-1", "--addr", "127.0.0.1:9901", "--allow-h2c", "--json",
	}, "v3.0.0", nil, &out, &errOut)
	if err != nil {
		t.Fatalf("copatel mesh join failed: %v stderr=%s", err, errOut.String())
	}
	var joinResp mesh.JoinResponse
	if jerr := json.Unmarshal(out.Bytes(), &joinResp); jerr != nil {
		t.Fatalf("decode mesh join json: %v", jerr)
	}
	if !strings.HasPrefix(joinResp.NodeToken, "cmn1.") || joinResp.Node.NodeID != "worker-cli-1" {
		t.Fatalf("unexpected join response: %+v", joinResp)
	}

	// Query mesh status using minted cmn1.* node token.
	out.Reset()
	err = RunWithStdin([]string{
		"mesh", "status", "--coordinator", coordURL, "--token", joinResp.NodeToken, "--allow-h2c", "--json",
	}, "v3.0.0", nil, &out, &errOut)
	if err != nil {
		t.Fatalf("copatel mesh status failed: %v stderr=%s", err, errOut.String())
	}
	var stResp mesh.StatusResponse
	if jerr := json.Unmarshal(out.Bytes(), &stResp); jerr != nil {
		t.Fatalf("decode mesh status json: %v", jerr)
	}
	if stResp.OnlineNodes != 1 || len(stResp.Nodes) != 1 || stResp.Nodes[0].NodeID != "worker-cli-1" {
		t.Fatalf("unexpected mesh status: %+v", stResp)
	}

	// MCP --coordinator without --mesh-token fails closed.
	if err := validateMCPMeshFlags(coordURL, "", true); err == nil {
		t.Fatalf("expected fail-closed error when --coordinator omits --mesh-token")
	}
	if err := validateMCPMeshFlags(coordURL, joinResp.NodeToken, true); err != nil {
		t.Fatalf("expected valid MCP mesh flags to pass, got %v", err)
	}

	// ExitCodeOf handles nil, generic errors, and wrapped ExitError.
	if ExitCodeOf(nil) != 0 || ExitCodeOf(errors.New("generic")) != 1 {
		t.Fatalf("unexpected ExitCodeOf baseline mapping")
	}
	wrapped := fmt.Errorf("wrap: %w", &ExitError{Code: proof.ExitBrokenChain, Err: errors.New("broken")})
	if ExitCodeOf(wrapped) != proof.ExitBrokenChain {
		t.Fatalf("expected wrapped ExitError code %d, got %d", proof.ExitBrokenChain, ExitCodeOf(wrapped))
	}
}

func TestCLIMeshJoinSecretFromEnvWithEmptyAdminToken(t *testing.T) {
	t.Setenv("COPATEL_MESH_JOIN_SECRET", "env-mesh-join-secret-v3")
	t.Setenv("COPATEL_MESH_SECRET", "")

	keyFile := filepath.Join(t.TempDir(), "mesh-env.key")
	broker := mesh.NewBroker(mesh.BrokerConfig{})
	coord, err := buildServeMeshCoordinator(broker, keyFile, "")
	if err != nil {
		t.Fatalf("buildServeMeshCoordinator with env secret: %v", err)
	}
	eng := server.NewWithOptions(server.Options{
		Version:         "v3.0.0",
		AdminToken:      "",
		BindHost:        "127.0.0.1",
		Registry:        validator.NewRegistry(),
		Broker:          broker,
		MeshCoordinator: coord,
	})
	defer eng.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	srv := &http.Server{Handler: eng.Handler(), ReadHeaderTimeout: 5 * time.Second}
	mesh.ConfigureServerProtocols(srv, true)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	var out, errOut bytes.Buffer
	err = RunWithStdin([]string{
		"mesh", "join", "--coordinator", "http://" + ln.Addr().String(),
		"--token", "env-mesh-join-secret-v3", "--node-id", "docker-worker-1", "--allow-h2c", "--json",
	}, "v3.0.0", nil, &out, &errOut)
	if err != nil {
		t.Fatalf("mesh join with COPATEL_MESH_JOIN_SECRET failed: %v stderr=%s", err, errOut.String())
	}
	var joinResp mesh.JoinResponse
	if jerr := json.Unmarshal(out.Bytes(), &joinResp); jerr != nil {
		t.Fatalf("decode join response: %v", jerr)
	}
	if !strings.HasPrefix(joinResp.NodeToken, "cmn1.") || joinResp.Node.NodeID != "docker-worker-1" {
		t.Fatalf("unexpected join response: %+v", joinResp)
	}
}
