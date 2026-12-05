// Package apperr defines standardized, machine-readable error codes and envelopes across MCP and HTTP transports.
package apperr

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
)

// CodeInvalidJSON indicates a malformed JSON body or tool arguments payload.
const CodeInvalidJSON = "INVALID_JSON"

// CodeInvalidArgument indicates an out-of-range or semantically invalid argument value.
const CodeInvalidArgument = "INVALID_ARGUMENT"

// CodeMissingTargetURL indicates that target_url (or alias target/url) was omitted.
const CodeMissingTargetURL = "MISSING_TARGET_URL"

// CodeMissingSessionID indicates that session_id (or alias id/session) was omitted.
const CodeMissingSessionID = "MISSING_SESSION_ID"

// CodeSessionNotFound indicates that the requested guard session ID does not exist or was evicted.
const CodeSessionNotFound = "SESSION_NOT_FOUND"

// CodeUnknownTool indicates an unrecognized MCP tool name.
const CodeUnknownTool = "UNKNOWN_TOOL"

// CodeUnauthorized indicates missing or invalid bearer authentication.
const CodeUnauthorized = "UNAUTHORIZED"

// CodeForbiddenOrigin indicates a rejected cross-origin HTTP request.
const CodeForbiddenOrigin = "FORBIDDEN_ORIGIN"

// CodeUntrustedHost indicates a rejected Host header outside the configured allowlist.
const CodeUntrustedHost = "UNTRUSTED_HOST"

// CodeUnsupportedMediaType indicates a missing or non-JSON Content-Type header.
const CodeUnsupportedMediaType = "UNSUPPORTED_MEDIA_TYPE"

// CodeARTEXUnreachable indicates that the bridged ARTEX server could not be reached or returned an upstream error.
const CodeARTEXUnreachable = "ARTEX_UNREACHABLE"

// CodeARTEXTimeout indicates that the bridged ARTEX server timed out before responding.
const CodeARTEXTimeout = "ARTEX_TIMEOUT"

// CodeARTEXDispatchFailed indicates that task creation on the bridged ARTEX server failed.
const CodeARTEXDispatchFailed = "ARTEX_DISPATCH_FAILED"

// CodeBrainstormNotFound indicates that the requested hive brainstorm session ID does not exist.
const CodeBrainstormNotFound = "BRAINSTORM_NOT_FOUND"

// CodeProjectNotFound indicates that no persistent project memory exists yet for the requested project slug.
const CodeProjectNotFound = "PROJECT_NOT_FOUND"

// CodeAlreadySpokeInRound indicates that an agent attempted to speak twice in the same brainstorm round.
const CodeAlreadySpokeInRound = "ALREADY_SPOKE_IN_ROUND"

// CodeTaskAlreadyClaimed indicates that a swarm Kanban task is already claimed by another agent.
const CodeTaskAlreadyClaimed = "TASK_ALREADY_CLAIMED"

// CodeTaskNotFound indicates that the requested swarm Kanban task ID does not exist on the project board.
const CodeTaskNotFound = "TASK_NOT_FOUND"

// CodeInvalidRestoreToken indicates that a session resumption token failed format or HMAC verification.
const CodeInvalidRestoreToken = "INVALID_RESTORE_TOKEN"

// CodeRestoreTokenExpired indicates that a valid session resumption token exceeded its short-lived TTL.
const CodeRestoreTokenExpired = "RESTORE_TOKEN_EXPIRED"

// CodeExplorationNotFound indicates that no saved exploration checkpoint exists for the given exploration_id.
const CodeExplorationNotFound = "EXPLORATION_NOT_FOUND"

// CodeInternalError indicates an internal server-side storage or runtime failure.
const CodeInternalError = "INTERNAL_ERROR"

// Detail represents a standardized, machine-readable operational error for agents and clients.
type Detail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
	Hint      string `json:"hint,omitempty"`
}

// HTTPEnvelope formats a standardized error for HTTP JSON responses while preserving the top-level error string.
type HTTPEnvelope struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
	Hint      string `json:"hint,omitempty"`
}

// New constructs a Detail with an optional remediation hint.
func New(code, message, hint string, retryable bool) Detail {
	return Detail{
		Code:      code,
		Message:   message,
		Retryable: retryable,
		Hint:      hint,
	}
}

// ToHTTP converts a Detail into a backward-compatible HTTPEnvelope.
func (d Detail) ToHTTP() HTTPEnvelope {
	return HTTPEnvelope{
		Error:     d.Message,
		Code:      d.Code,
		Retryable: d.Retryable,
		Hint:      d.Hint,
	}
}

// IsTimeoutError reports whether err represents a context deadline or network timeout.
func IsTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "context deadline exceeded") || strings.Contains(lower, "client.timeout exceeded") || strings.Contains(lower, "i/o timeout")
}

// ClassifyBridgeError maps an ARTEX bridge failure to a standardized Detail with retry guidance.
func ClassifyBridgeError(err error, duringDispatch bool) Detail {
	if err == nil {
		return Detail{}
	}
	msg := err.Error()
	if IsTimeoutError(err) {
		return Detail{
			Code:      CodeARTEXTimeout,
			Message:   "ARTEX bridge timed out: " + msg,
			Retryable: true,
			Hint:      "Verify ARTEX server responsiveness at COPATEL_ARTEX_URL, or pass fallback_local=true to run a local guard session.",
		}
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "target_url must be a valid") || strings.Contains(lower, "target_url is required") {
		return Detail{
			Code:      CodeInvalidArgument,
			Message:   msg,
			Retryable: false,
			Hint:      "Provide an http:// or https:// target URL with a non-empty host.",
		}
	}
	if strings.Contains(lower, "status 401") || strings.Contains(lower, "status 403") {
		code := CodeARTEXUnreachable
		prefix := "ARTEX bridge authentication failed: "
		if duringDispatch {
			code = CodeARTEXDispatchFailed
		}
		return Detail{
			Code:      code,
			Message:   prefix + msg,
			Retryable: false,
			Hint:      "Check COPATEL_ARTEX_TOKEN permissions against the target ARTEX instance.",
		}
	}
	if duringDispatch {
		retryable := !strings.Contains(lower, "status 400") && !strings.Contains(lower, "status 422") && !strings.Contains(lower, "must be a valid")
		return Detail{
			Code:      CodeARTEXDispatchFailed,
			Message:   "ARTEX bridge dispatch failed: " + msg,
			Retryable: retryable,
			Hint:      "Verify ARTEX /api/tasks health or pass fallback_local=true to continue with local Wave-1/Wave-2 budget guarding.",
		}
	}
	return Detail{
		Code:      CodeARTEXUnreachable,
		Message:   "ARTEX bridge unreachable: " + msg,
		Retryable: true,
		Hint:      "Verify COPATEL_ARTEX_URL connectivity or pass fallback_local=true to start a standalone guard session.",
	}
}

// FromHTTPGuard maps HTTP security/content-type guard status codes to a standardized Detail.
func FromHTTPGuard(statusCode int, message string) Detail {
	switch statusCode {
	case http.StatusMisdirectedRequest:
		return New(CodeUntrustedHost, message, "Set COPATEL_ALLOWED_HOSTS to include the public Host header.", false)
	case http.StatusForbidden:
		return New(CodeForbiddenOrigin, message, "Send requests from the same origin or omit browser Origin headers on server-to-server calls.", false)
	case http.StatusUnsupportedMediaType:
		return New(CodeUnsupportedMediaType, message, "Set header Content-Type: application/json.", false)
	case http.StatusUnauthorized:
		return New(CodeUnauthorized, message, "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false)
	default:
		return New(CodeInvalidArgument, message, "", false)
	}
}
