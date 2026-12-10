package dataplane

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestOnRAM(t *testing.T) {
	require.False(t, OnRAM(""))
	// procfs is not RAM for a file: nothing can be written there anyway
	require.False(t, OnRAM("/proc/cache.db"))
	// directories that are not there yet are judged by the nearest one that is
	var stat unix.Statfs_t
	if unix.Statfs("/dev/shm", &stat) != nil || uint32(stat.Type) != tmpfsMagic {
		t.Skip("no tmpfs at /dev/shm here")
	}
	require.True(t, OnRAM("/dev/shm/cache.db"))
	require.True(t, OnRAM("/dev/shm/podkop-none/a/b/cache.db"))
}
