package validator

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

const maxRegistrySessions = 1024

// Registry manages a bounded, concurrency-safe collection of active guard Sessions.
type Registry struct {
	mu       sync.RWMutex
	order    []string
	sessions map[string]*Session
}

// NewRegistry creates an empty bounded session Registry.
func NewRegistry() *Registry {
	return &Registry{
		sessions: make(map[string]*Session),
	}
}

// Create allocates a new Session with a unique ID, evicting the oldest entry when full.
func (r *Registry) Create(plan planner.SwarmPlan) *Session {
	id := generateSessionID()
	sess := NewSession(id, plan)
	r.Put(id, sess)
	return sess
}

// CreateRestored allocates a new Session pre-hydrated from a saved exploration checkpoint.
func (r *Registry) CreateRestored(plan planner.SwarmPlan, st SessionRestoreState) *Session {
	return r.CreateRestoredWithID(NewSessionID(), plan, st)
}

// CreateRestoredWithID registers a pre-hydrated Session under a pre-allocated session ID.
func (r *Registry) CreateRestoredWithID(id string, plan planner.SwarmPlan, st SessionRestoreState) *Session {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		cleanID = NewSessionID()
	}
	sess := NewRestoredSession(cleanID, plan, st)
	r.Put(cleanID, sess)
	return sess
}

// Put inserts or replaces a Session in the bounded Registry.
func (r *Registry) Put(id string, sess *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.sessions[id]; !exists {
		if len(r.order) >= maxRegistrySessions {
			oldest := r.order[0]
			r.order = r.order[1:]
			delete(r.sessions, oldest)
		}
		r.order = append(r.order, id)
	}
	r.sessions[id] = sess
}

// Get retrieves a Session by ID.
func (r *Registry) Get(id string) (*Session, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.sessions[id]
	return s, ok
}

// Count returns the number of active sessions currently stored.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}

// Snapshots returns up to limit most recent SessionSnapshots without holding nested locks.
func (r *Registry) Snapshots(limit int) []SessionSnapshot {
	if r == nil || limit <= 0 {
		return []SessionSnapshot{}
	}
	r.mu.RLock()
	n := len(r.order)
	if n == 0 {
		r.mu.RUnlock()
		return []SessionSnapshot{}
	}
	start := 0
	if n > limit {
		start = n - limit
	}
	list := make([]*Session, 0, n-start)
	for i := n - 1; i >= start; i-- {
		if sess, ok := r.sessions[r.order[i]]; ok && sess != nil {
			list = append(list, sess)
		}
	}
	r.mu.RUnlock()

	out := make([]SessionSnapshot, 0, len(list))
	for _, sess := range list {
		out = append(out, sess.Snapshot())
	}
	return out
}

// NewSessionID generates a unique random guard session identifier.
func NewSessionID() string {
	return generateSessionID()
}

func generateSessionID() string {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	return "copatel-" + hex.EncodeToString(buf[:])
}
