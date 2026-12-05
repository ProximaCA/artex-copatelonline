package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultClientTimeout = 15 * time.Second
	defaultRetryBackoff  = 250 * time.Millisecond
	maxRetryBackoff      = 5 * time.Second
	maxSSELineBytes      = 64 * 1024
	maxClientRespBytes   = 4 << 20 // 4 MiB
)

// ClientConfig configures a federated mesh worker Client speaking HTTP/2 (TLS or explicit opt-in h2c) or HTTP/1.1.
type ClientConfig struct {
	CoordinatorURL string
	JoinSecret     string
	NodeToken      string
	NodeID         string
	Addr           string
	Role           string
	Capabilities   []string
	AllowH2C       bool
	TLSConfig      *tls.Config
	Timeout        time.Duration
	HTTPClient     *http.Client
	RetryBackoff   time.Duration
	MaxReconnects  int
	After          func(time.Duration) <-chan time.Time
}

// StreamOptions configures optional topic filtering and starting event ID for SSE subscriptions.
type StreamOptions struct {
	TopicFilter string
	LastEventID uint64
}

// Client communicates with a Mesh Coordinator for join, heartbeat, status, sync RPCs, and SSE event streaming.
type Client struct {
	baseURL       string
	joinSecret    string
	nodeID        string
	addr          string
	role          string
	capabilities  []string
	rpcClient     *http.Client
	streamClient  *http.Client
	retryBackoff  time.Duration
	maxReconnects int
	afterFn       func(time.Duration) <-chan time.Time

	mu             sync.RWMutex
	nodeToken      string
	tokenExpiresAt time.Time
	lastEventID    uint64
}

// NewTransport constructs an http.Transport configured via Go 1.26 http.Protocols.
// By default it supports HTTP/1.1 and HTTP/2 over TLS; when allowH2C is true it enables unencrypted HTTP/2 (h2c).
func NewTransport(allowH2C bool, tlsCfg *tls.Config) *http.Transport {
	p := &http.Protocols{}
	if allowH2C {
		// Omitting HTTP1 instructs Go's http.Transport to speak native unencrypted HTTP/2 (h2c) over http:// URLs.
		p.SetHTTP2(true)
		p.SetUnencryptedHTTP2(true)
	} else {
		p.SetHTTP1(true)
		p.SetHTTP2(true)
	}
	return &http.Transport{
		Protocols:             p,
		TLSClientConfig:       tlsCfg,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0,
	}
}

// NewClient constructs a validated mesh worker Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	baseURL, err := validateCoordinatorURL(cfg.CoordinatorURL)
	if err != nil {
		return nil, err
	}
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID != "" {
		if err := ValidateNodeID(nodeID); err != nil {
			return nil, err
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	backoff := cfg.RetryBackoff
	if backoff <= 0 {
		backoff = defaultRetryBackoff
	}
	afterFn := cfg.After
	if afterFn == nil {
		afterFn = time.After
	}

	var rpcClient, streamClient *http.Client
	if cfg.HTTPClient != nil {
		rpcClient = cfg.HTTPClient
		cloned := *cfg.HTTPClient
		cloned.Timeout = 0
		streamClient = &cloned
	} else {
		tr := NewTransport(cfg.AllowH2C, cfg.TLSConfig)
		rpcClient = &http.Client{
			Transport: tr,
			Timeout:   timeout,
		}
		streamClient = &http.Client{
			Transport: tr,
			Timeout:   0,
		}
	}

	return &Client{
		baseURL:       baseURL,
		joinSecret:    strings.TrimSpace(cfg.JoinSecret),
		nodeID:        nodeID,
		addr:          strings.TrimSpace(cfg.Addr),
		role:          strings.TrimSpace(cfg.Role),
		capabilities:  sanitizeCapabilities(cfg.Capabilities),
		rpcClient:     rpcClient,
		streamClient:  streamClient,
		retryBackoff:  backoff,
		maxReconnects: cfg.MaxReconnects,
		afterFn:       afterFn,
		nodeToken:     strings.TrimSpace(cfg.NodeToken),
	}, nil
}

// NodeToken returns the current cmn1 node token held by the client.
func (c *Client) NodeToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.nodeToken
}

// SetNodeToken updates the active cmn1 node token used for authenticated Coordinator requests.
func (c *Client) SetNodeToken(token string) {
	c.mu.Lock()
	c.nodeToken = strings.TrimSpace(token)
	c.mu.Unlock()
}

// LastEventID returns the highest monotonic SSE event ID processed by StreamEvents.
func (c *Client) LastEventID() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastEventID
}

// SetLastEventID seeds the starting Last-Event-ID sent on the next StreamEvents connection.
func (c *Client) SetLastEventID(id uint64) {
	c.mu.Lock()
	c.lastEventID = id
	c.mu.Unlock()
}

// Join enrolls the worker node with the Coordinator using the configured JoinSecret and stores the minted cmn1 token.
func (c *Client) Join(ctx context.Context) (JoinResponse, error) {
	if c.joinSecret == "" {
		return JoinResponse{}, ErrMissingToken
	}
	if err := ValidateNodeID(c.nodeID); err != nil {
		return JoinResponse{}, err
	}
	payload := JoinRequest{
		NodeID:       c.nodeID,
		Addr:         c.addr,
		Role:         c.role,
		Capabilities: c.capabilities,
	}
	var resp JoinResponse
	if _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/mesh/join", c.joinSecret, payload, &resp); err != nil {
		return JoinResponse{}, err
	}
	if resp.NodeToken != "" {
		c.mu.Lock()
		c.nodeToken = resp.NodeToken
		c.tokenExpiresAt = resp.ExpiresAt
		c.mu.Unlock()
	}
	return resp, nil
}

// Heartbeat renews the worker's lease and adopts any rotated cmn1 token returned by the Coordinator.
func (c *Client) Heartbeat(ctx context.Context, activeTasks int) (HeartbeatResponse, error) {
	tok := c.NodeToken()
	if tok == "" {
		return HeartbeatResponse{}, ErrMissingToken
	}
	payload := HeartbeatRequest{
		ActiveTasks:  activeTasks,
		Addr:         c.addr,
		Capabilities: c.capabilities,
	}
	var resp HeartbeatResponse
	if _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/mesh/heartbeat", tok, payload, &resp); err != nil {
		return HeartbeatResponse{}, err
	}
	if resp.RotatedToken != "" {
		c.mu.Lock()
		c.nodeToken = resp.RotatedToken
		if resp.RotatedExpiresAt != nil {
			c.tokenExpiresAt = *resp.RotatedExpiresAt
		}
		c.mu.Unlock()
	}
	return resp, nil
}

// Status retrieves the Coordinator's live node roster and broker telemetry.
func (c *Client) Status(ctx context.Context) (StatusResponse, error) {
	tok := c.credentialForRead()
	if tok == "" {
		return StatusResponse{}, ErrMissingToken
	}
	var resp StatusResponse
	if _, err := c.doJSON(ctx, http.MethodGet, "/api/v1/mesh/status", tok, nil, &resp); err != nil {
		return StatusResponse{}, err
	}
	return resp, nil
}

// SyncRPC invokes POST /api/v1/mesh/rpc with the active cmn1 node token and returns the structured SyncResponse.
func (c *Client) SyncRPC(ctx context.Context, req SyncRequest) (SyncResponse, error) {
	tok := c.NodeToken()
	if tok == "" {
		return SyncResponse{}, ErrMissingToken
	}
	var resp SyncResponse
	statusCode, err := c.doJSONAllowStatus(
		ctx, http.MethodPost, "/api/v1/mesh/rpc", tok, req, &resp,
		http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict,
	)
	if err != nil {
		return SyncResponse{}, err
	}
	if statusCode >= http.StatusBadRequest && statusCode < http.StatusInternalServerError {
		// Keep mesh node-auth failures (MESH_AUTH_FAILED, MESH_TOKEN_EXPIRED, MESH_QUERY_TOKEN_FORBIDDEN)
		// and unstructured 4xx responses as transport errors; return structured domain SyncResponses cleanly.
		isMeshAuthErr := statusCode == http.StatusUnauthorized && (resp.Code == "" || strings.HasPrefix(resp.Code, "MESH_"))
		if isMeshAuthErr || resp.Code == "" {
			if resp.Error != "" {
				return SyncResponse{}, fmt.Errorf("mesh POST /api/v1/mesh/rpc failed (%d %s): %s", statusCode, resp.Code, resp.Error)
			}
			return SyncResponse{}, fmt.Errorf("mesh POST /api/v1/mesh/rpc failed (%d)", statusCode)
		}
	}
	resp.HTTPStatus = statusCode
	return resp, nil
}

// MergeCRDT synchronizes a local CRDTState via POST /api/v1/mesh/rpc (op="crdt.merge") and returns the merged state.
func (c *Client) MergeCRDT(ctx context.Context, state CRDTState) (CRDTMergeResponse, error) {
	rawState, err := json.Marshal(state)
	if err != nil {
		return CRDTMergeResponse{}, err
	}
	syncResp, err := c.SyncRPC(ctx, SyncRequest{
		Op:      "crdt.merge",
		Project: state.Project,
		Payload: rawState,
	})
	if err != nil {
		return CRDTMergeResponse{}, err
	}
	if !syncResp.OK {
		if syncResp.Error != "" {
			return CRDTMergeResponse{}, fmt.Errorf("mesh crdt.merge rejected (%s): %s", syncResp.Code, syncResp.Error)
		}
		return CRDTMergeResponse{}, fmt.Errorf("mesh crdt.merge rejected (%s)", syncResp.Code)
	}
	var out CRDTMergeResponse
	if len(bytes.TrimSpace(syncResp.Data)) == 0 {
		return out, nil
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(syncResp.Data, &probe); err == nil {
		if _, hasState := probe["state"]; hasState {
			if err := json.Unmarshal(syncResp.Data, &out); err != nil {
				return CRDTMergeResponse{}, err
			}
			return out, nil
		}
	}
	if err := json.Unmarshal(syncResp.Data, &out.State); err != nil {
		return CRDTMergeResponse{}, err
	}
	return out, nil
}

// RevokeNode revokes nodeID on the Coordinator via POST /api/v1/mesh/revoke using the configured JoinSecret.
func (c *Client) RevokeNode(ctx context.Context, nodeID, reason string) (RevokeResponse, error) {
	if c.joinSecret == "" {
		return RevokeResponse{}, ErrMissingToken
	}
	cleanID := strings.TrimSpace(nodeID)
	if err := ValidateNodeID(cleanID); err != nil {
		return RevokeResponse{}, err
	}
	var resp RevokeResponse
	if _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/mesh/revoke", c.joinSecret, RevokeRequest{
		NodeID: cleanID,
		Reason: reason,
	}, &resp); err != nil {
		return RevokeResponse{}, err
	}
	return resp, nil
}

// RequestWitnessSign submits payload to POST /api/v1/mesh/witness and returns the coordinator witness signature payload.
func (c *Client) RequestWitnessSign(ctx context.Context, payload json.RawMessage) (json.RawMessage, error) {
	tok := c.NodeToken()
	if tok == "" {
		return nil, ErrMissingToken
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return nil, errors.New("witness payload must be valid JSON")
	}
	var resp WitnessSignResponse
	if _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/mesh/witness", tok, json.RawMessage(trimmed), &resp); err != nil {
		return nil, err
	}
	if !resp.OK || len(bytes.TrimSpace(resp.Signature)) == 0 {
		return nil, errors.New("coordinator returned empty witness signature")
	}
	return resp.Signature, nil
}

// StreamEvents subscribes to GET /api/v1/mesh/events using header-only authentication and Last-Event-ID resume.
func (c *Client) StreamEvents(ctx context.Context, handler func(Event) error) error {
	return c.StreamEventsWithOptions(ctx, StreamOptions{LastEventID: c.LastEventID()}, handler)
}

// StreamEventsWithOptions subscribes to GET /api/v1/mesh/events with explicit topic filtering and reconnect resume.
func (c *Client) StreamEventsWithOptions(ctx context.Context, opts StreamOptions, handler func(Event) error) error {
	if handler == nil {
		return errors.New("mesh event handler is required")
	}
	if opts.LastEventID > 0 {
		c.SetLastEventID(opts.LastEventID)
	}

	reconnects := 0
	backoff := c.retryBackoff
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		tok := c.credentialForRead()
		if tok == "" {
			return ErrMissingToken
		}

		curLastID := c.LastEventID()
		receivedNormal, fatal, streamErr := c.consumeSSEOnce(ctx, tok, opts.TopicFilter, &curLastID, handler)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if fatal {
			return streamErr
		}
		if receivedNormal {
			backoff = c.retryBackoff
		}

		reconnects++
		if c.maxReconnects > 0 && reconnects > c.maxReconnects {
			if streamErr != nil {
				return streamErr
			}
			return io.EOF
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.afterFn(backoff):
		}
		if backoff < maxRetryBackoff {
			backoff *= 2
			if backoff > maxRetryBackoff {
				backoff = maxRetryBackoff
			}
		}
	}
}

func (c *Client) consumeSSEOnce(ctx context.Context, token, topicFilter string, curLastID *uint64, handler func(Event) error) (bool, bool, error) {
	endpoint := c.baseURL + "/api/v1/mesh/events"
	if topicFilter != "" {
		endpoint += "?topic=" + url.QueryEscape(topicFilter)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, true, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if *curLastID > 0 {
		req.Header.Set("Last-Event-ID", strconv.FormatUint(*curLastID, 10))
	}

	resp, err := c.streamClient.Do(req)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false, true, fmt.Errorf("mesh SSE unauthorized (%d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return false, false, fmt.Errorf("mesh SSE unexpected status (%d)", resp.StatusCode)
	}

	receivedNormal := false
	streamErr, fatal := readSSEStream(resp.Body, curLastID, func(ev Event) error {
		if ev.Type == EventResyncRequired {
			var meta struct {
				LatestID *uint64 `json:"latest_id"`
			}
			if json.Unmarshal(ev.Payload, &meta) == nil && meta.LatestID != nil {
				c.SetLastEventID(*meta.LatestID)
				*curLastID = *meta.LatestID
			}
		} else {
			receivedNormal = true
			if ev.ID > 0 {
				c.updateLastEventID(ev.ID)
			}
		}
		return handler(ev)
	})
	return receivedNormal, fatal, streamErr
}

func readSSEStream(r io.Reader, curLastID *uint64, onEvent func(Event) error) (error, bool) {
	br := bufio.NewReaderSize(r, 8192)
	var (
		eventID   uint64
		eventType string
		dataLines []string
	)
	flush := func() (error, bool) {
		if eventType == "" && len(dataLines) == 0 {
			eventID = 0
			return nil, false
		}
		joined := strings.Join(dataLines, "\n")
		var ev Event
		if eventType == EventResyncRequired {
			ev = Event{
				ID:      eventID,
				Topic:   "mesh",
				Type:    EventResyncRequired,
				Payload: json.RawMessage(joined),
			}
		} else if err := json.Unmarshal([]byte(joined), &ev); err != nil {
			ev = Event{
				ID:      eventID,
				Topic:   "mesh",
				Type:    eventType,
				Payload: json.RawMessage(joined),
			}
		}
		if ev.ID == 0 {
			ev.ID = eventID
		}
		if ev.Type == "" {
			ev.Type = eventType
		}
		if ev.ID > *curLastID {
			*curLastID = ev.ID
		}
		eventID = 0
		eventType = ""
		dataLines = dataLines[:0]
		if err := onEvent(ev); err != nil {
			return err, true
		}
		return nil, false
	}

	for {
		line, err := readBoundedSSELine(br, maxSSELineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(dataLines) > 0 || eventType != "" {
					if cbErr, fatal := flush(); cbErr != nil {
						return cbErr, fatal
					}
				}
				return io.EOF, false
			}
			return err, false
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if cbErr, fatal := flush(); cbErr != nil {
				return cbErr, fatal
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, hasColon := strings.Cut(line, ":")
		if !hasColon {
			continue
		}
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "id":
			if parsed, pErr := strconv.ParseUint(strings.TrimSpace(val), 10, 64); pErr == nil {
				eventID = parsed
			}
		case "event":
			eventType = val
		case "data":
			dataLines = append(dataLines, val)
		}
	}
}

func readBoundedSSELine(br *bufio.Reader, limit int) (string, error) {
	var buf bytes.Buffer
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if buf.Len()+len(frag) > limit {
				return "", errors.New("SSE line exceeded maximum size")
			}
			buf.Write(frag)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				return buf.String(), nil
			}
			return "", err
		}
		if !isPrefix {
			return buf.String(), nil
		}
	}
}

func (c *Client) credentialForRead() string {
	if tok := c.NodeToken(); tok != "" {
		return tok
	}
	return c.joinSecret
}

func (c *Client) updateLastEventID(id uint64) {
	c.mu.Lock()
	if id > c.lastEventID {
		c.lastEventID = id
	}
	c.mu.Unlock()
}

func (c *Client) doJSON(ctx context.Context, method, path, bearer string, body any, dst any) (int, error) {
	return c.doJSONAllowStatus(ctx, method, path, bearer, body, dst)
}

func (c *Client) doJSONAllowStatus(ctx context.Context, method, path, bearer string, body any, dst any, extraOK ...int) (int, error) {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxClientRespBytes))
	if err != nil {
		return resp.StatusCode, err
	}

	allowed := resp.StatusCode >= 200 && resp.StatusCode < 300
	if !allowed {
		for _, code := range extraOK {
			if resp.StatusCode == code {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		var ae apiError
		if json.Unmarshal(raw, &ae) == nil && ae.Error != "" {
			return resp.StatusCode, fmt.Errorf("mesh %s %s failed (%d %s): %s", method, path, resp.StatusCode, ae.Code, ae.Error)
		}
		return resp.StatusCode, fmt.Errorf("mesh %s %s failed (%d)", method, path, resp.StatusCode)
	}
	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

func validateCoordinatorURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("coordinator URL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("coordinator URL must be a valid http or https URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("coordinator URL must use http or https scheme")
	}
	return strings.TrimRight(trimmed, "/"), nil
}
