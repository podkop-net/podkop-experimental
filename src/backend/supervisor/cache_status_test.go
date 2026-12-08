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
	directory := t.TempDir()
	var log []string
	s, fake, _ := endsFixture(t, directory, &log)
	require.True(t, s.Begin().OK, "%v", log)
	require.Nil(t, s.Status().Cache)
	fake.cache = engine.Cache{Moved: "/tmp/sing-box-0/cache-1a2b.db", Reason: "read-only file system"}
	require.Equal(t, &api.Cache{Moved: "/tmp/sing-box-0/cache-1a2b.db", Reason: "read-only file system"}, s.Status().Cache)
	s.Stop()
	require.Nil(t, s.Status().Cache)
}
