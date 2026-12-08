package engine

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

// Cache is where the cache file of a box keeps what it saves, when that is not where the
// settings put it. Since r31 the engine does not fail to start when the file cannot be opened
// (a read-only filesystem, jffs2, a full overlay): it moves the cache to a file in the
// temporary directory (Moved, and Reason: why), also when the file refuses a write while the
// box runs; only when that fails too does the box run without a file (Unopened: why). In RAM,
// what the cache keeps lasts until a reboot: the FakeIP addresses, the choices made in the
// dashboard, the content of the remote lists. Without a file it lasts until the next start of
// sing-box. All empty while the cache is at its path, and for a configuration without one.
type Cache struct {
	Moved    string
	Reason   string
	Unopened string
}

// Cache tells where the cache file of the instance keeps what it saves (see Cache); the zero
// value when it does not run. It may be called from any goroutine.
func (i *Instance) Cache() Cache {
	if !i.enter() {
		return Cache{}
	}
	defer i.leave()
	cacheFile := service.FromContext[adapter.CacheFile](i.ctx)
	if cacheFile == nil {
		return Cache{}
	}
	var state Cache
	if moved, tells := cacheFile.(adapter.CacheFileMoved); tells {
		if path, reason := moved.Moved(); path != "" {
			state.Moved = path
			if reason != nil {
				state.Reason = reason.Error()
			}
		}
	}
	if started, tells := cacheFile.(adapter.CacheFileStartError); tells {
		if err := started.StartError(); err != nil {
			state.Unopened = err.Error()
		}
	}
	return state
}
