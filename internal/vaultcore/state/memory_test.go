package state

import (
	"testing"
	"time"
)

func TestReleaseFreeMemoryThrottled(t *testing.T) {
	oldFree, oldNow := freeOSMemory, freeMemoryNow
	freeMemoryMu.Lock()
	oldLast := freeMemoryLast
	freeMemoryLast = time.Time{}
	freeMemoryMu.Unlock()
	t.Cleanup(func() {
		freeMemoryMu.Lock()
		freeMemoryLast = oldLast
		freeMemoryMu.Unlock()
		freeOSMemory, freeMemoryNow = oldFree, oldNow
	})

	now := time.Unix(1000, 0)
	calls := 0
	freeMemoryNow = func() time.Time { return now }
	freeOSMemory = func() { calls++ }

	releaseFreeMemory()
	releaseFreeMemory()
	if calls != 1 {
		t.Fatalf("free calls within interval = %d, want 1", calls)
	}
	now = now.Add(freeMemoryInterval)
	releaseFreeMemory()
	if calls != 2 {
		t.Fatalf("free calls after interval = %d, want 2", calls)
	}
}
