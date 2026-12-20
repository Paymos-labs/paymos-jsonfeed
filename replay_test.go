package paymosjsonfeed

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReplayStoreTwoStageOwnershipAndSaturation(t *testing.T) {
	now := time.Unix(1700000000, 0)
	store := NewReplayStore(ReplayStoreConfig{
		MaxEntries:   2,
		InFlightTTL:  10 * time.Second,
		ProcessedTTL: 1 * time.Hour,
		Now:          func() time.Time { return now },
	})

	// 1. Acquire key A -> MarkProcessed (1 hour TTL).
	a1, err := store.Acquire("live:evt_a")
	if err != nil || a1.Status != ReplayAcquired || a1.Token == "" {
		t.Fatalf("Acquire A failed: err=%v res=%+v", err, a1)
	}
	// Duplicate while in-flight -> ReplayInFlight.
	aDup, _ := store.Acquire("live:evt_a")
	if aDup.Status != ReplayInFlight {
		t.Fatalf("expected ReplayInFlight, got %s", aDup.Status)
	}
	// Wrong ownership token MUST NOT MarkProcessed or Release!
	if store.MarkProcessed("live:evt_a", "00000000000000000000000000000000") {
		t.Fatalf("wrong token must not MarkProcessed")
	}
	if store.Release("live:evt_a", "00000000000000000000000000000000") {
		t.Fatalf("wrong token must not Release")
	}
	// Real token transitions A to processed (1 hour TTL).
	if !store.MarkProcessed("live:evt_a", a1.Token) {
		t.Fatalf("valid token MarkProcessed failed")
	}
	// Replay after processed -> ReplayProcessed.
	aReplay, _ := store.Acquire("live:evt_a")
	if aReplay.Status != ReplayProcessed {
		t.Fatalf("expected ReplayProcessed, got %s", aReplay.Status)
	}

	// 2. Acquire key B (10s TTL) -> store is now at capacity (2/2) with A (1h TTL) + B (10s TTL).
	b1, err := store.Acquire("live:evt_b")
	if err != nil || b1.Status != ReplayAcquired {
		t.Fatalf("Acquire B failed: err=%v res=%+v", err, b1)
	}

	// 3. Store full of UNEXPIRED entries -> C MUST return ReplaySaturated (503) and NEVER evict A or B!
	cSat, err := store.Acquire("live:evt_c")
	if err != nil || cSat.Status != ReplaySaturated {
		t.Fatalf("expected ReplaySaturated, got err=%v status=%s", err, cSat.Status)
	}
	if store.Size() != 2 {
		t.Fatalf("expected Size=2, got %d", store.Size())
	}

	// 4. Advance clock by 11s: B expires BEFORE A even though A was inserted first!
	// Min-heap MUST evict expired B before capacity check while preserving unexpired A!
	now = now.Add(11 * time.Second)
	cOk, err := store.Acquire("live:evt_c")
	if err != nil || cOk.Status != ReplayAcquired {
		t.Fatalf("expected min-heap to evict expired B and allow C: err=%v res=%+v", err, cOk)
	}
	// A MUST still be processed (NOT evicted!).
	aStill, _ := store.Acquire("live:evt_a")
	if aStill.Status != ReplayProcessed {
		t.Fatalf("unexpired A was prematurely evicted: got %s", aStill.Status)
	}
	// MarkProcessed at full capacity (2/2) updates C in place cleanly via heap.Fix!
	if !store.MarkProcessed("live:evt_c", cOk.Token) {
		t.Fatalf("MarkProcessed at full capacity failed")
	}

	// 5. Release frees slot immediately.
	now = now.Add(2 * time.Hour) // expire A & C
	d1, _ := store.Acquire("live:evt_d")
	if d1.Status != ReplayAcquired || !store.Release("live:evt_d", d1.Token) {
		t.Fatalf("Release failed")
	}
	d2, _ := store.Acquire("live:evt_d")
	if d2.Status != ReplayAcquired {
		t.Fatalf("expected re-acquire after Release, got %s", d2.Status)
	}
}

func TestReplayStoreConcurrentRace(t *testing.T) {
	store := NewReplayStore(ReplayStoreConfig{
		MaxEntries:   1000,
		InFlightTTL:  5 * time.Second,
		ProcessedTTL: time.Minute,
	})

	var acquiredCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			res, err := store.Acquire("live:evt_same")
			if err != nil {
				t.Errorf("Acquire err: %v", err)
				return
			}
			if res.Status == ReplayAcquired {
				acquiredCount.Add(1)
				store.MarkProcessed("live:evt_same", res.Token)
			}
			// Also acquire distinct keys concurrently.
			k := fmt.Sprintf("live:evt_worker_%d", id)
			r2, err := store.Acquire(k)
			if err == nil && r2.Status == ReplayAcquired {
				store.MarkProcessed(k, r2.Token)
			}
		}(i)
	}
	wg.Wait()

	if acquiredCount.Load() != 1 {
		t.Fatalf("expected exactly 1 goroutine to acquire live:evt_same, got %d", acquiredCount.Load())
	}
}
