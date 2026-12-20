package paymosjsonfeed

import (
	"container/heap"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	// DefaultReplayMaxEntries is the default bounded capacity of ReplayStore.
	DefaultReplayMaxEntries = 10000

	// DefaultReplayInFlightTTL is how long an acquired in-flight lease stays active
	// before expiring automatically if a worker crashes.
	DefaultReplayInFlightTTL = 30 * time.Second

	// DefaultReplayProcessedTTL is how long processed event IDs remain deduplicated.
	DefaultReplayProcessedTTL = 24 * time.Hour
)

// ReplayAcquireStatus enumerates outcomes of ReplayStore.Acquire.
type ReplayAcquireStatus string

const (
	ReplayAcquired  ReplayAcquireStatus = "acquired"
	ReplayInFlight  ReplayAcquireStatus = "in_flight"
	ReplayProcessed ReplayAcquireStatus = "processed"
	ReplaySaturated ReplayAcquireStatus = "saturated"
)

// ReplayAcquireResult is returned by ReplayStore.Acquire.
type ReplayAcquireResult struct {
	Status ReplayAcquireStatus
	Token  string // 128-bit ownership token populated ONLY when Status == ReplayAcquired
}

// ReplayStoreConfig configures a bounded two-stage ReplayStore.
type ReplayStoreConfig struct {
	MaxEntries   int
	InFlightTTL  time.Duration
	ProcessedTTL time.Duration
	Now          func() time.Time
}

type replayState uint8

const (
	replayStateInFlight replayState = 1
	replayStateDone     replayState = 2
)

type replayEntry struct {
	key       string
	state     replayState
	token     []byte // 16-byte random ownership token while in-flight
	expiresAt time.Time
	heapIdx   int
}

type replayMinHeap []*replayEntry

func (h replayMinHeap) Len() int { return len(h) }
func (h replayMinHeap) Less(i, j int) bool {
	if h[i].expiresAt.Equal(h[j].expiresAt) {
		return h[i].key < h[j].key
	}
	return h[i].expiresAt.Before(h[j].expiresAt)
}
func (h replayMinHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx = i
	h[j].heapIdx = j
}
func (h *replayMinHeap) Push(x any) {
	e := x.(*replayEntry)
	e.heapIdx = len(*h)
	*h = append(*h, e)
}
func (h *replayMinHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.heapIdx = -1
	*h = old[:n-1]
	return e
}

// ReplayStore is a thread-safe, bounded, two-stage webhook deduplication store
// (Acquire -> MarkProcessed / Release) using 128-bit ownership tokens and an
// O(log n) expiration min-heap.
//
// Invariants:
//   - Expired entries (regardless of insertion order or TTL differences) are
//     evicted via the min-heap BEFORE capacity checks or rejecting new keys.
//   - Unexpired entries (both in-flight and processed) are NEVER evicted to make
//     room; when full of live entries, Acquire fails closed with ReplaySaturated
//     so callers return HTTP 503 rather than silently breaking replay protection.
//   - MarkProcessed and Release verify the 128-bit ownership token in constant
//     time and update the existing entry in place via heap.Fix (never failing on
//     capacity).
type ReplayStore struct {
	mu           sync.Mutex
	maxEntries   int
	inFlightTTL  time.Duration
	processedTTL time.Duration
	nowFn        func() time.Time
	entries      map[string]*replayEntry
	expHeap      replayMinHeap
}

// NewReplayStore constructs a ReplayStore with safe defaults.
func NewReplayStore(cfg ReplayStoreConfig) *ReplayStore {
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultReplayMaxEntries
	}
	inFlightTTL := cfg.InFlightTTL
	if inFlightTTL <= 0 {
		inFlightTTL = DefaultReplayInFlightTTL
	}
	processedTTL := cfg.ProcessedTTL
	if processedTTL <= 0 {
		processedTTL = DefaultReplayProcessedTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ReplayStore{
		maxEntries:   maxEntries,
		inFlightTTL:  inFlightTTL,
		processedTTL: processedTTL,
		nowFn:        nowFn,
		entries:      make(map[string]*replayEntry),
		expHeap:      make(replayMinHeap, 0),
	}
}

func (s *ReplayStore) evictExpiredLocked(now time.Time) {
	for len(s.expHeap) > 0 {
		top := s.expHeap[0]
		if top.expiresAt.After(now) {
			break
		}
		heap.Pop(&s.expHeap)
		ZeroBytes(top.token)
		delete(s.entries, top.key)
	}
}

// Acquire attempts to claim an exclusive in-flight lease for key.
func (s *ReplayStore) Acquire(key string) (ReplayAcquireResult, error) {
	if key == "" || len(key) > 256 || ContainsControlChar(key) {
		return ReplayAcquireResult{}, errors.New("replay key must be 1..256 characters without control characters")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	s.evictExpiredLocked(now)

	if existing, ok := s.entries[key]; ok {
		if existing.state == replayStateDone {
			return ReplayAcquireResult{Status: ReplayProcessed}, nil
		}
		return ReplayAcquireResult{Status: ReplayInFlight}, nil
	}

	if len(s.entries) >= s.maxEntries {
		return ReplayAcquireResult{Status: ReplaySaturated}, nil
	}

	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		return ReplayAcquireResult{}, errors.New("failed to generate replay ownership token")
	}

	entry := &replayEntry{
		key:       key,
		state:     replayStateInFlight,
		token:     tok,
		expiresAt: now.Add(s.inFlightTTL),
	}
	s.entries[key] = entry
	heap.Push(&s.expHeap, entry)

	return ReplayAcquireResult{
		Status: ReplayAcquired,
		Token:  hex.EncodeToString(tok),
	}, nil
}

// MarkProcessed transitions an active in-flight lease to processed in place.
// Returns true iff key exists, is still in-flight, and token matches in constant time.
func (s *ReplayStore) MarkProcessed(key, token string) bool {
	tokBytes, err := hex.DecodeString(token)
	if err != nil || len(tokBytes) != 16 {
		return false
	}
	defer ZeroBytes(tokBytes)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	s.evictExpiredLocked(now)

	entry, ok := s.entries[key]
	if !ok || entry.state != replayStateInFlight || len(entry.token) != 16 {
		return false
	}
	if subtle.ConstantTimeCompare(entry.token, tokBytes) != 1 {
		return false
	}

	ZeroBytes(entry.token)
	entry.token = nil
	entry.state = replayStateDone
	entry.expiresAt = now.Add(s.processedTTL)
	heap.Fix(&s.expHeap, entry.heapIdx)
	return true
}

// Release frees an active in-flight lease on transient handler failure so retries can proceed.
// Returns true iff key existed in-flight and token matched in constant time.
func (s *ReplayStore) Release(key, token string) bool {
	tokBytes, err := hex.DecodeString(token)
	if err != nil || len(tokBytes) != 16 {
		return false
	}
	defer ZeroBytes(tokBytes)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	s.evictExpiredLocked(now)

	entry, ok := s.entries[key]
	if !ok || entry.state != replayStateInFlight || len(entry.token) != 16 {
		return false
	}
	if subtle.ConstantTimeCompare(entry.token, tokBytes) != 1 {
		return false
	}

	heap.Remove(&s.expHeap, entry.heapIdx)
	ZeroBytes(entry.token)
	delete(s.entries, key)
	return true
}

// Size returns the number of unexpired entries currently tracked in the store.
func (s *ReplayStore) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(s.nowFn())
	return len(s.entries)
}
