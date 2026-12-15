package diag

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// writeFile puts content at path under root, its folders made.
func writeFile(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
	require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
}

// A package is named when it starts at boot and its own switch is on; a missing switch, a
// missing configuration, a package that does not start at boot and an empty root name nothing.
func TestDHCPWriters(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	require.Empty(t, DHCPWriters(root))

	// adblock-fast enabled and started at boot
	writeFile(t, root, "etc/rc.d/S94adblock-fast", "")
	writeFile(t, root, "etc/config/adblock-fast", "config adblock-fast 'config'\n\toption enabled '1'\n")
	// adblock switched on, but not started at boot
	writeFile(t, root, "etc/config/adblock", "config adblock 'global'\n\toption adb_enabled '1'\n")
	// pbr started at boot, its switch off
	writeFile(t, root, "etc/rc.d/S94pbr", "")
	writeFile(t, root, "etc/config/pbr", "config pbr 'config'\n\toption enabled '0'\n")
	require.Equal(t, []string{"adblock-fast"}, DHCPWriters(root))

	// adblock started at boot too; pbr's switch gone: off, as pbr reads it
	writeFile(t, root, "etc/rc.d/S30adblock", "")
	writeFile(t, root, "etc/config/pbr", "config pbr 'config'\n")
	require.Equal(t, []string{"adblock-fast", "adblock"}, DHCPWriters(root))

	// a link without its configuration
	require.NoError(t, os.Remove(filepath.Join(root, "etc/config/adblock-fast")))
	require.Equal(t, []string{"adblock"}, DHCPWriters(root))

	// a test's Paths have no root
	require.Empty(t, DHCPWriters(""))
}
