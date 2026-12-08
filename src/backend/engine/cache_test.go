package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A cache file that cannot be opened where the settings put it (here under a regular file,
// so that no directory can be made there either) moves to the temporary directory, and the
// instance tells where and why; one that opens tells nothing, nor does one that does not run.
func TestCacheTellsWhereItMoved(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	path := filepath.Join(blocker, "cache.db")
	config := cachePathIs(t, string(configuration(t, freePort(t), freePort(t))), path)
	instance, err := Build([]byte(config))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	defer instance.Close(10 * time.Second)
	state := instance.Cache()
	require.NotEmpty(t, state.Moved, "the cache did not tell that it moved: %+v", state)
	require.NotEqual(t, path, state.Moved)
	require.NotEmpty(t, state.Reason)
	require.Empty(t, state.Unopened)

	ordinary, err := Build(configuration(t, freePort(t), freePort(t)))
	require.NoError(t, err)
	require.NoError(t, ordinary.Start())
	defer ordinary.Close(10 * time.Second)
	require.Equal(t, Cache{}, ordinary.Cache())

	idle, err := Build(configuration(t, freePort(t), freePort(t)))
	require.NoError(t, err)
	require.Equal(t, Cache{}, idle.Cache())
}

// cachePathIs gives the cache file of a configuration of the test the path.
func cachePathIs(t *testing.T, config string, path string) string {
	start := strings.Index(config, `"cache_file": {`)
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(config[start:], "}") + start
	return config[:start] + fmt.Sprintf(`"cache_file": {"enabled": true, "path": %q, "store_fakeip": true`, path) + config[end:]
}
