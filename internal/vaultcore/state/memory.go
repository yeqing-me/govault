package state

import (
	"runtime/debug"
	"sync"
	"time"
)

// freeMemoryInterval bounds how often heavy vault operations ask the runtime
// to return freed heap pages to the OS.
const freeMemoryInterval = 30 * time.Second

var (
	freeMemoryMu   sync.Mutex
	freeMemoryLast time.Time
	freeOSMemory   = debug.FreeOSMemory
	freeMemoryNow  = time.Now
)

// releaseFreeMemory returns garbage left by decrypting or syncing a large
// vault to the OS. Calls are skipped when one ran recently.
func releaseFreeMemory() {
	freeMemoryMu.Lock()
	now := freeMemoryNow()
	if !freeMemoryLast.IsZero() && now.Sub(freeMemoryLast) < freeMemoryInterval {
		freeMemoryMu.Unlock()
		return
	}
	freeMemoryLast = now
	freeMemoryMu.Unlock()
	freeOSMemory()
}
