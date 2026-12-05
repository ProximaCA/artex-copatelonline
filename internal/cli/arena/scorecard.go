package arena

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

const dstArenaScorecard = "copatel-arena:scorecard:v1:\x00"

// Scorecard is an Ed25519-signed deterministic benchmark attestation verified offline in <1 ms.
type Scorecard struct {
	SpecVersion      string  `json:"spec_version"`
	BinaryVersion    string  `json:"binary_version"`
	Seed             uint64  `json:"seed"`
	Pack             string  `json:"pack"`
	BudgetUSD        float64 `json:"budget_usd"`
	Regime           string  `json:"regime"`
	CostUSD          float64 `json:"cost_usd"`
	VerifiedFindings int     `json:"verified_findings"`
	FalsePositives   int     `json:"false_positives"`
	ROIMultiple      float64 `json:"roi_multiple"`
	ChainMerkleRoot  string  `json:"chain_merkle_root"`
	SignerPubKey     string  `json:"signer_pubkey"`
	Signature        string  `json:"signature"`
}

// BYOAResult captures the bounded execution summary of an external --byoa / --agent-cmd command.
type BYOAResult struct {
	Command   string  `json:"command"`
	ExitCode  int     `json:"exit_code"`
	ElapsedMS float64 `json:"elapsed_ms"`
	Output    string  `json:"output,omitempty"`
	Error     string  `json:"error,omitempty"`
}

type scorecardPayload struct {
	SpecVersion      string  `json:"spec_version"`
	BinaryVersion    string  `json:"binary_version"`
	Seed             uint64  `json:"seed"`
	Pack             string  `json:"pack"`
	BudgetUSD        float64 `json:"budget_usd"`
	Regime           string  `json:"regime"`
	CostUSD          float64 `json:"cost_usd"`
	VerifiedFindings int     `json:"verified_findings"`
	FalsePositives   int     `json:"false_positives"`
	ROIMultiple      float64 `json:"roi_multiple"`
	ChainMerkleRoot  string  `json:"chain_merkle_root"`
	SignerPubKey     string  `json:"signer_pubkey"`
}

func scorecardSignMessage(card Scorecard) ([]byte, error) {
	canon, err := proof.CanonicalJSON(scorecardPayload{
		SpecVersion:      card.SpecVersion,
		BinaryVersion:    card.BinaryVersion,
		Seed:             card.Seed,
		Pack:             card.Pack,
		BudgetUSD:        card.BudgetUSD,
		Regime:           card.Regime,
		CostUSD:          card.CostUSD,
		VerifiedFindings: card.VerifiedFindings,
		FalsePositives:   card.FalsePositives,
		ROIMultiple:      card.ROIMultiple,
		ChainMerkleRoot:  card.ChainMerkleRoot,
		SignerPubKey:     card.SignerPubKey,
	})
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(dstArenaScorecard)+len(canon))
	msg = append(msg, dstArenaScorecard...)
	msg = append(msg, canon...)
	return msg, nil
}

// SignScorecard signs a Scorecard with an Ed25519 private key.
func SignScorecard(card Scorecard, priv ed25519.PrivateKey) (Scorecard, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Scorecard{}, errors.New("arena scorecard requires valid ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Scorecard{}, errors.New("arena scorecard invalid public key")
	}
	card.SignerPubKey = hex.EncodeToString(pub)
	msg, err := scorecardSignMessage(card)
	if err != nil {
		return Scorecard{}, err
	}
	sig := ed25519.Sign(priv, msg)
	card.Signature = hex.EncodeToString(sig)
	return card, nil
}

// VerifyScorecard verifies a Scorecard offline in constant-memory pure Go stdlib.
// It returns (verified, elapsedMicros, error).
func VerifyScorecard(card Scorecard, expectedPubKeyHex string) (bool, int64, error) {
	start := time.Now()
	pubHex := strings.ToLower(strings.TrimSpace(card.SignerPubKey))
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false, time.Since(start).Microseconds(), errors.New("invalid scorecard signer_pubkey")
	}
	if exp := strings.ToLower(strings.TrimSpace(expectedPubKeyHex)); exp != "" && exp != pubHex {
		return false, time.Since(start).Microseconds(), errors.New("scorecard signer_pubkey mismatch")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(card.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false, time.Since(start).Microseconds(), errors.New("invalid scorecard signature encoding")
	}
	msg, err := scorecardSignMessage(card)
	if err != nil {
		return false, time.Since(start).Microseconds(), err
	}
	ok := ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes)
	elapsed := time.Since(start).Microseconds()
	if !ok {
		return false, elapsed, errors.New("scorecard signature verification failed")
	}
	return true, elapsed, nil
}

func runBYOAAgent(ctx context.Context, agentCmd string, ep ClusterEndpoints, budget float64) *BYOAResult {
	cleanCmd := strings.TrimSpace(agentCmd)
	if cleanCmd == "" {
		return nil
	}
	args := strings.Fields(cleanCmd)
	if len(args) == 0 {
		return nil
	}
	targetsJSON, err := json.Marshal(ep)
	if err != nil {
		return &BYOAResult{Command: cleanCmd, ExitCode: 1, Error: "failed to encode arena targets"}
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// #nosec G204 -- explicit operator-supplied --agent-cmd / --byoa harness command executed with bounded timeout.
	cmd := exec.CommandContext(runCtx, args[0], args[1:]...)
	cmd.Env = append(os.Environ(),
		"COPATEL_ARENA_TARGETS_JSON="+string(targetsJSON),
		"COPATEL_ARENA_BUDGET_USD="+formatFloat2(budget),
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	start := time.Now()
	runErr := cmd.Run()
	elapsedMS := round3(float64(time.Since(start).Microseconds()) / 1000.0)
	res := &BYOAResult{
		Command:   cleanCmd,
		ElapsedMS: elapsedMS,
		Output:    strings.TrimSpace(limitString(outBuf.String(), 2048)),
	}
	if runErr != nil {
		res.ExitCode = 1
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
		res.Error = runErr.Error()
	}
	return res
}

func formatFloat2(v float64) string {
	return jsonNumberString(round2(v))
}

func jsonNumberString(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "0"
	}
	return string(raw)
}

func limitString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
