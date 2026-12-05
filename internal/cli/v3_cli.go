package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

const maxVerifyBundleBytes = 64 << 20 // 64 MiB

// ExitError pairs an operational CLI error with a deterministic process exit code.
type ExitError struct {
	Code int
	Err  error
}

// Error returns the error message for ExitError.
func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

// Unwrap returns the wrapped error for errors.Is and errors.As matching.
func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode returns the deterministic numeric exit status associated with this error.
func (e *ExitError) ExitCode() int {
	if e == nil {
		return 0
	}
	return e.Code
}

// ExitCodeOf extracts the deterministic exit code from err (0 for nil, 1 for untyped errors).
func ExitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *ExitError
	if errors.As(err, &ee) && ee.Code > 0 {
		return ee.Code
	}
	return 1
}

func runVerifyBundle(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to proof bundle JSON file (use '-' for stdin)")
	pubKeyHex := fs.String("pubkey", "", "optional hex-encoded Ed25519 public key pin")
	asJSON := fs.Bool("json", false, "output verification report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	target := strings.TrimSpace(*bundlePath)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return errors.New("verify-bundle requires --bundle <path> (or '-' for stdin)")
	}

	raw, err := readBundleInput(target, stdin)
	if err != nil {
		return err
	}

	var bundle proof.Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&bundle); err != nil {
		return &ExitError{Code: proof.ExitTamper, Err: errors.New("PROOF_TAMPERED: invalid proof bundle JSON")}
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return &ExitError{Code: proof.ExitTamper, Err: errors.New("PROOF_TAMPERED: trailing data after proof bundle JSON")}
	}

	report := proof.VerifyBundle(bundle, strings.TrimSpace(*pubKeyHex))
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		writeVerifyBundleSummary(stdout, report)
	}

	if !report.Verified {
		detail := report.Code
		if len(report.Errors) > 0 {
			detail = fmt.Sprintf("%s: %s", report.Code, report.Errors[0])
		}
		return &ExitError{Code: report.ExitCode, Err: errors.New(detail)}
	}
	return nil
}

func readBundleInput(target string, stdin io.Reader) ([]byte, error) {
	if target == "-" {
		if stdin == nil {
			return nil, errors.New("stdin reader is unavailable")
		}
		data, err := io.ReadAll(io.LimitReader(stdin, maxVerifyBundleBytes+1))
		if err != nil {
			return nil, errors.New("failed to read proof bundle from stdin")
		}
		if len(data) > maxVerifyBundleBytes {
			return nil, errors.New("proof bundle exceeds maximum allowed size")
		}
		return data, nil
	}

	fi, err := os.Lstat(target)
	if err != nil {
		return nil, errors.New("failed to stat proof bundle file")
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("proof bundle path must be a regular non-symlink file")
	}
	if fi.Size() > maxVerifyBundleBytes {
		return nil, errors.New("proof bundle file exceeds maximum allowed size")
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, errors.New("failed to open proof bundle file")
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxVerifyBundleBytes+1))
	if err != nil || len(data) > maxVerifyBundleBytes {
		return nil, errors.New("failed to read proof bundle file")
	}
	return data, nil
}

func writeVerifyBundleSummary(w io.Writer, rep proof.VerifyReport) {
	status := "VERIFIED"
	if !rep.Verified {
		status = "FAILED (" + rep.Code + ")"
	}
	_, _ = fmt.Fprintf(w, "status=%s exit_code=%d receipts=%d accepted=%d redacted=%d goodhart_max=%.2fx elapsed_us=%d\n",
		status, rep.ExitCode, rep.ReceiptsChecked, rep.AcceptedCount, rep.RedactedCount, rep.GoodhartRatioMax, rep.ElapsedMicros)
	if rep.ChainMerkleRoot != "" {
		_, _ = fmt.Fprintf(w, "merkle_root=%s\n", rep.ChainMerkleRoot)
	}
	if rep.SignerPubKey != "" {
		_, _ = fmt.Fprintf(w, "signer_pubkey=%s\n", rep.SignerPubKey)
	}
	for _, msg := range rep.Errors {
		_, _ = fmt.Fprintf(w, "error=%s\n", msg)
	}
}
