// Package mesh implements zero-dependency HTTP/2 and SSE federation, fail-closed node authentication, and a unified event broker.
package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRingCapacity is the default number of events retained for Last-Event-ID SSE replay.
	DefaultRingCapacity = 2048
	// DefaultMaxEventBytes caps individual serialized event payloads to keep ring memory bounded.
	DefaultMaxEventBytes = 16 * 1024
	// DefaultSubscriberBuffer bounds per-subscriber delivery queues so slow consumers cannot stall publishers.
	DefaultSubscriberBuffer = 64
	// DefaultKeepaliveInterval is the default SSE keepalive comment cadence.
	DefaultKeepaliveInterval = 15 * time.Second
	// EventResyncRequired is emitted when a subscriber falls behind the ring buffer or is evicted as a slow consumer.
	EventResyncRequired = "resync_required"
)

// Event is an immutable monotonic event stored in the Broker ring buffer and streamed over SSE.
type Event struct {
	ID        uint64          `json:"id"`
	Topic     string          `json:"topic"`
	Type      string          `json:"type"`
	Timestamp time.Time       `json:"timestamp"`
	Payload   json.RawMessage `json:"payload"`
}

// BrokerConfig tunes ring retention, payload limits, subscriber buffering, and SSE keepalives.
type BrokerConfig struct {
	RingCapacity      int
	MaxEventBytes     int
	SubscriberBuffer  int
	KeepaliveInterval time.Duration
	DisableKeepalive  bool
	Now               func() time.Time
}

// Broker is a lock-safe monotonic ring-buffer event bus powering both Mesh node SSE and /swarm streams.
type Broker struct {
	mu                sync.RWMutex
	ring              []Event
	ringCap           int
	count             int
	nextID            uint64
	oldestID          uint64
	maxEventBytes     int
	subBuffer         int
	keepaliveInterval time.Duration
	nowFn             func() time.Time
	subs              map[uint64]*subscriber
	nextSubID         uint64
	closed            bool
	closedCh          chan struct{}
}

type subscriber struct {
	id          uint64
	topicFilter string
	ch          chan Event
	evictedCh   chan struct{}
	evicted     bool
}

// Subscription represents an active filtered event stream returned by Broker.Subscribe.
type Subscription struct {
	broker         *Broker
	sub            *subscriber
	replay         []Event
	resyncRequired bool
	stopAfterFunc  func() bool
	unsubOnce      sync.Once
	closeOnce      sync.Once
}

// NewBroker constructs a Broker with bounded ring retention and safe defaults.
func NewBroker(cfg BrokerConfig) *Broker {
	ringCap := cfg.RingCapacity
	if ringCap <= 0 {
		ringCap = DefaultRingCapacity
	}
	maxBytes := cfg.MaxEventBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEventBytes
	}
	subBuf := cfg.SubscriberBuffer
	if subBuf <= 0 {
		subBuf = DefaultSubscriberBuffer
	}
	keepalive := cfg.KeepaliveInterval
	if cfg.DisableKeepalive {
		keepalive = 0
	} else if keepalive <= 0 {
		keepalive = DefaultKeepaliveInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Broker{
		ring:              make([]Event, ringCap),
		ringCap:           ringCap,
		nextID:            1,
		maxEventBytes:     maxBytes,
		subBuffer:         subBuf,
		keepaliveInterval: keepalive,
		nowFn:             nowFn,
		subs:              make(map[uint64]*subscriber),
		closedCh:          make(chan struct{}),
	}
}

// Publish appends an event to the monotonic ring buffer and fans it out without blocking on slow subscribers.
func (b *Broker) Publish(topic, eventType string, payload any) Event {
	cleanTopic := sanitizeSSEToken(topic)
	if cleanTopic == "" {
		cleanTopic = "mesh"
	}
	cleanType := sanitizeSSEToken(eventType)
	if cleanType == "" {
		cleanType = "message"
	}
	rawPayload := b.encodePayload(payload)

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return Event{
			Topic:     cleanTopic,
			Type:      cleanType,
			Timestamp: b.nowFn().UTC(),
			Payload:   rawPayload,
		}
	}

	ev := Event{
		ID:        b.nextID,
		Topic:     cleanTopic,
		Type:      cleanType,
		Timestamp: b.nowFn().UTC(),
		Payload:   rawPayload,
	}
	b.nextID++
	idx := int((ev.ID - 1) % uint64(b.ringCap))
	b.ring[idx] = ev
	if b.count < b.ringCap {
		b.count++
		if b.oldestID == 0 {
			b.oldestID = ev.ID
		}
	} else {
		b.oldestID = ev.ID - uint64(b.ringCap) + 1
	}

	for id, sub := range b.subs {
		if !topicMatches(sub.topicFilter, ev.Topic) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			sub.evicted = true
			delete(b.subs, id)
			select {
			case sub.evictedCh <- struct{}{}:
			default:
			}
		}
	}
	b.mu.Unlock()
	return ev
}

// ReplaySince returns all retained events with ID strictly greater than lastEventID in ascending order.
func (b *Broker) ReplaySince(lastEventID uint64) []Event {
	events, _ := b.ReplaySinceChecked(lastEventID)
	return events
}

// ReplaySinceChecked returns retained events after lastEventID and reports whether requested events were already evicted.
func (b *Broker) ReplaySinceChecked(lastEventID uint64) ([]Event, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.replayLocked("", lastEventID)
}

func (b *Broker) replayLocked(topicFilter string, lastEventID uint64) ([]Event, bool) {
	if b.count == 0 {
		if lastEventID > 0 {
			return nil, true
		}
		return nil, false
	}
	latestID := b.nextID - 1
	if lastEventID == latestID {
		return nil, false
	}
	if lastEventID > latestID {
		return nil, true
	}
	if lastEventID > 0 && b.oldestID > 1 && lastEventID < b.oldestID-1 {
		return nil, true
	}
	startID := b.oldestID
	if lastEventID >= b.oldestID {
		startID = lastEventID + 1
	}
	out := make([]Event, 0, int(latestID-startID+1))
	for id := startID; id <= latestID; id++ {
		ev := b.ring[int((id-1)%uint64(b.ringCap))]
		if topicMatches(topicFilter, ev.Topic) {
			out = append(out, ev)
		}
	}
	return out, false
}

// Subscribe atomically snapshots missed events since lastEventID and registers a live filtered subscriber.
func (b *Broker) Subscribe(ctx context.Context, topicFilter string, lastEventID uint64) *Subscription {
	cleanFilter := strings.TrimSpace(topicFilter)

	b.mu.Lock()
	replay, truncated := b.replayLocked(cleanFilter, lastEventID)
	sub := &subscriber{
		topicFilter: cleanFilter,
		ch:          make(chan Event, b.subBuffer),
		evictedCh:   make(chan struct{}, 1),
	}
	if !b.closed && !truncated && (ctx == nil || ctx.Err() == nil) {
		b.nextSubID++
		sub.id = b.nextSubID
		b.subs[sub.id] = sub
	}
	b.mu.Unlock()

	s := &Subscription{
		broker:         b,
		sub:            sub,
		replay:         replay,
		resyncRequired: truncated,
	}
	if ctx != nil && sub.id != 0 {
		s.stopAfterFunc = context.AfterFunc(ctx, s.unsubscribe)
	}
	return s
}

// Replay returns the ordered backlog of missed events captured at Subscribe time.
func (s *Subscription) Replay() []Event {
	if s == nil || len(s.replay) == 0 {
		return nil
	}
	out := make([]Event, len(s.replay))
	copy(out, s.replay)
	return out
}

// ResyncRequired reports whether lastEventID was older than the retained ring window.
func (s *Subscription) ResyncRequired() bool {
	return s != nil && s.resyncRequired
}

// Events returns the channel delivering live events to this subscriber.
func (s *Subscription) Events() <-chan Event {
	if s == nil || s.sub == nil {
		return nil
	}
	return s.sub.ch
}

// Evicted returns a channel that fires once if the subscriber was dropped for falling behind.
func (s *Subscription) Evicted() <-chan struct{} {
	if s == nil || s.sub == nil {
		return nil
	}
	return s.sub.evictedCh
}

func (s *Subscription) unsubscribe() {
	s.unsubOnce.Do(func() {
		if s.sub != nil && s.sub.id != 0 {
			s.broker.mu.Lock()
			delete(s.broker.subs, s.sub.id)
			s.broker.mu.Unlock()
		}
	})
}

// Close unsubscribes from the broker cleanly and idempotently.
func (s *Subscription) Close() {
	if s == nil || s.broker == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.stopAfterFunc != nil {
			s.stopAfterFunc()
		}
		s.unsubscribe()
	})
}

// LatestID returns the highest published monotonic event ID, or 0 if no events have been published.
func (b *Broker) LatestID() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.nextID <= 1 {
		return 0
	}
	return b.nextID - 1
}

// SubscriberCount returns the number of currently active live subscribers.
func (b *Broker) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}

// Close stops the broker and signals all active SSE handlers to exit cleanly.
func (b *Broker) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	clear(b.subs)
	close(b.closedCh)
	b.mu.Unlock()
}

// ServeSSE streams matching events over Server-Sent Events with Last-Event-ID replay and keepalives.
func (b *Broker) ServeSSE(w http.ResponseWriter, r *http.Request, topicFilter string) {
	rc := http.NewResponseController(w)
	// Clear any server-wide WriteTimeout (e.g. 30s) so long-lived SSE streams stay open.
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	if r.ProtoMajor < 2 {
		w.Header().Set("Connection", "keep-alive")
	}
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	lastEventID := parseLastEventID(r.Header.Get("Last-Event-ID"))
	sub := b.Subscribe(r.Context(), topicFilter, lastEventID)
	defer sub.Close()

	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
		return
	}
	_ = rc.Flush()

	if sub.ResyncRequired() {
		_ = writeResyncFrame(w, rc, "lag_exceeded_ring", b.LatestID())
		return
	}

	for _, ev := range sub.Replay() {
		if err := writeSSEEvent(w, rc, ev); err != nil {
			return
		}
	}

	var ticker *time.Ticker
	var keepaliveCh <-chan time.Time
	if b.keepaliveInterval > 0 {
		ticker = time.NewTicker(b.keepaliveInterval)
		defer ticker.Stop()
		keepaliveCh = ticker.C
	}

	ctxDone := r.Context().Done()
	for {
		select {
		case <-sub.Evicted():
			_ = writeResyncFrame(w, rc, "slow_consumer", b.LatestID())
			return
		default:
		}
		select {
		case <-ctxDone:
			return
		case <-b.closedCh:
			return
		case <-sub.Evicted():
			_ = writeResyncFrame(w, rc, "slow_consumer", b.LatestID())
			return
		case ev := <-sub.Events():
			if err := writeSSEEvent(w, rc, ev); err != nil {
				return
			}
		case <-keepaliveCh:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (b *Broker) encodePayload(payload any) json.RawMessage {
	var raw []byte
	switch v := payload.(type) {
	case nil:
		raw = []byte("{}")
	case json.RawMessage:
		raw = compactOrWrapJSON(v)
	case []byte:
		raw = compactOrWrapJSON(v)
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			raw = []byte(`{"error":"unserializable_payload"}`)
		} else {
			raw = encoded
		}
	}
	if len(raw) > b.maxEventBytes {
		return json.RawMessage(fmt.Sprintf(`{"truncated":true,"original_bytes":%d}`, len(raw)))
	}
	return json.RawMessage(raw)
}

func compactOrWrapJSON(in []byte) []byte {
	trimmed := bytes.TrimSpace(in)
	if len(trimmed) == 0 {
		return []byte("{}")
	}
	if json.Valid(trimmed) {
		var buf bytes.Buffer
		if err := json.Compact(&buf, trimmed); err == nil {
			return buf.Bytes()
		}
	}
	encoded, err := json.Marshal(string(in))
	if err != nil {
		return []byte(`{"error":"invalid_payload"}`)
	}
	return encoded
}

func writeSSEEvent(w http.ResponseWriter, rc *http.ResponseController, ev Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, data); err != nil {
		return err
	}
	_ = rc.Flush()
	return nil
}

func writeResyncFrame(w http.ResponseWriter, rc *http.ResponseController, reason string, latestID uint64) error {
	payload := fmt.Sprintf(`{"reason":%q,"latest_id":%d}`, reason, latestID)
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", EventResyncRequired, payload); err != nil {
		return err
	}
	_ = rc.Flush()
	return nil
}

func parseLastEventID(raw string) uint64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	parsed, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return 0
	}
	return parsed
}

func sanitizeSSEToken(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range strings.TrimSpace(raw) {
		if r == '\r' || r == '\n' || r == 0 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func topicMatches(filter, topic string) bool {
	if filter == "" || filter == "*" {
		return true
	}
	for _, part := range strings.Split(filter, ",") {
		p := strings.TrimSpace(part)
		if p == "" || p == "*" {
			return true
		}
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(topic, strings.TrimSuffix(p, "*")) {
				return true
			}
			continue
		}
		if topic == p {
			return true
		}
	}
	return false
}
