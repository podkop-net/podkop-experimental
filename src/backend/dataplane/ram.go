package dataplane

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// the filesystems whose files live in memory only (linux/magic.h)
const (
	tmpfsMagic = 0x01021994
	ramfsMagic = 0x858458f6
)

// OnRAM tells whether a file at path is kept in memory only, so that a reboot or a power cut
// takes it: whether the nearest of its directories that exists is on tmpfs or ramfs. On OpenWrt
// /tmp is tmpfs, and /var and /var/run lead there. It asks the filesystem, not the path: a
// device mounted under /tmp is not RAM, and on an image that runs from RAM (initramfs) the
// flash paths are. False when it cannot tell.
func OnRAM(path string) bool {
	if path == "" {
		return false
	}
	dir := filepath.Dir(filepath.Clean(path))
	for {
		var stat unix.Statfs_t
		err := unix.Statfs(dir, &stat)
		if err == nil {
			// the type is int32 on 32-bit Linux (MIPS), int64 on 64-bit, uint32 elsewhere
			magic := uint32(stat.Type)
			return magic == tmpfsMagic || magic == ramfsMagic
		}
		if !errors.Is(err, unix.ENOENT) {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
