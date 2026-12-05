package apperr

import "sync"

// FIFO is a concurrency-safe bounded insertion-order cache that evicts the oldest key when capacity is reached.
type FIFO[K comparable, V any] struct {
	mu       sync.RWMutex
	capacity int
	order    []K
	items    map[K]V
}

// NewFIFO creates a bounded FIFO cache holding at most capacity entries (minimum 1).
func NewFIFO[K comparable, V any](capacity int) *FIFO[K, V] {
	if capacity <= 0 {
		capacity = 1
	}
	return &FIFO[K, V]{
		capacity: capacity,
		order:    make([]K, 0, min(capacity, 64)),
		items:    make(map[K]V, min(capacity, 64)),
	}
}

// Get retrieves the value associated with key, if present.
func (f *FIFO[K, V]) Get(key K) (V, bool) {
	if f == nil {
		var zero V
		return zero, false
	}
	f.mu.RLock()
	val, ok := f.items[key]
	f.mu.RUnlock()
	return val, ok
}

// Set inserts or replaces key with val, evicting the oldest entry if the cache is at capacity.
func (f *FIFO[K, V]) Set(key K, val V) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.items[key]; !exists {
		if len(f.order) >= f.capacity {
			oldest := f.order[0]
			copy(f.order, f.order[1:])
			f.order = f.order[:len(f.order)-1]
			delete(f.items, oldest)
		}
		f.order = append(f.order, key)
	}
	f.items[key] = val
}

// Delete removes key from the cache and reports whether it was present.
func (f *FIFO[K, V]) Delete(key K) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.items[key]; !exists {
		return false
	}
	delete(f.items, key)
	for i, k := range f.order {
		if k == key {
			copy(f.order[i:], f.order[i+1:])
			f.order = f.order[:len(f.order)-1]
			break
		}
	}
	return true
}

// Len returns the current number of cached entries.
func (f *FIFO[K, V]) Len() int {
	if f == nil {
		return 0
	}
	f.mu.RLock()
	n := len(f.items)
	f.mu.RUnlock()
	return n
}

// Keys returns a snapshot of all keys currently in the cache in FIFO insertion order.
func (f *FIFO[K, V]) Keys() []K {
	if f == nil {
		return nil
	}
	f.mu.RLock()
	out := make([]K, len(f.order))
	copy(out, f.order)
	f.mu.RUnlock()
	return out
}

type fifoEntry[K comparable, V any] struct {
	key K
	val V
}

// Range invokes fn for each entry in FIFO insertion order over a lock-free snapshot until fn returns false.
func (f *FIFO[K, V]) Range(fn func(key K, val V) bool) {
	if f == nil || fn == nil {
		return
	}
	f.mu.RLock()
	snap := make([]fifoEntry[K, V], 0, len(f.order))
	for _, k := range f.order {
		if v, ok := f.items[k]; ok {
			snap = append(snap, fifoEntry[K, V]{key: k, val: v})
		}
	}
	f.mu.RUnlock()
	for _, e := range snap {
		if !fn(e.key, e.val) {
			return
		}
	}
}
