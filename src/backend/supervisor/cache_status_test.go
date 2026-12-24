package supervisor

import (
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"

	"github.com/stretchr/testify/require"
)

// The status tells where the cache file of what runs keeps what it saves when that is not its
// path, read when asked (the engine also moves it while it runs); nothing while it is there,
// and nothing when nothing runs.
func TestStatusTellsTheCache(t *testing.T) {
	saved := onRAM
	t.Cleanup(func() { onRAM = saved })
	onRAM = func(string) bool { return false }
	directory := t.TempDir()
	var log []string
	s, fake, _ := endsFixture(t, directory, &log)
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.Nil(t, s.Status().Cache)
	fake.cache = engine.Cache{Moved: "/tmp/sing-box-0/cache-1a2b.db", Reason: "read-only file system"}
	require.Equal(t, &api.Cache{Moved: "/tmp/sing-box-0/cache-1a2b.db", Reason: "read-only file system"}, s.Status().Cache)
	s.Stop()
	require.Nil(t, s.Status().Cache)
}

// A cache path of the settings in RAM is told while it runs (podkop 0.8.8–0.8.24 wrote one when
// they converted 0.7's settings); a move by the engine is told before it, since then the file is
// not at that path at all.
func TestStatusTellsACachePathInRAM(t *testing.T) {
	saved := onRAM
	t.Cleanup(func() { onRAM = saved })
	var asked []string
	onRAM = func(path string) bool {
		asked = append(asked, path)
		return true
	}
	directory := t.TempDir()
	var log []string
	s, fake, _ := endsFixture(t, directory, &log)
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.NotEmpty(t, asked)
	path := asked[len(asked)-1]
	require.NotEmpty(t, path)
	require.Equal(t, &api.Cache{RAM: path}, s.Status().Cache)
	fake.cache = engine.Cache{Moved: "/tmp/sing-box-0/cache-1a2b.db"}
	require.Equal(t, &api.Cache{Moved: "/tmp/sing-box-0/cache-1a2b.db"}, s.Status().Cache)
	s.Stop()
	require.Nil(t, s.Status().Cache)
}
