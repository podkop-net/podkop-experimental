package ctl

import (
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/api"

	"github.com/stretchr/testify/require"
)

// The global check names a cache file that is not where the settings put it, or that they put in
// RAM, and what that costs; nothing while it is on flash where they put it.
func TestCacheLines(t *testing.T) {
	require.Empty(t, cacheLines(nil))
	moved := cacheLines(&api.Cache{Moved: "/tmp/sing-box-0/cache-1a2b.db", Reason: "open /usr/share/podkop/cache.db: read-only file system"})
	require.Len(t, moved, 1)
	require.Contains(t, moved[0], "⚠️ The cache file is in RAM (/tmp/sing-box-0/cache-1a2b.db) until a reboot")
	require.Contains(t, moved[0], "(open /usr/share/podkop/cache.db: read-only file system)")
	none := cacheLines(&api.Cache{Unopened: "open /tmp/x: no space left on device"})
	require.Len(t, none, 1)
	require.Contains(t, none[0], "❌ Podkop runs without a cache file")
	require.Contains(t, none[0], "no space left on device")
	ram := cacheLines(&api.Cache{RAM: "/var/run/podkop/cache.db"})
	require.Len(t, ram, 1)
	require.Contains(t, ram[0], "⚠️ The cache file is in RAM by the settings (/var/run/podkop/cache.db)")
	require.Contains(t, ram[0], "Cache File Path")
}
