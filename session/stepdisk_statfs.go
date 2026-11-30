//go:build linux || darwin

package session

import (
	"io/fs"
	"syscall"
)

// freeBytes is the bytes free to an unprivileged process on the file system of path.
func freeBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// fileID is a file's device and inode: the names of one file share them.
type fileID struct{ dev, ino uint64 }

// fileUsage is the disk space a file takes, its blocks of 512 bytes, its id, and
// whether it has more than one name, so the caller counts it once.
func fileUsage(info fs.FileInfo) (int64, fileID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return info.Size(), fileID{}, false
	}
	return int64(st.Blocks) * 512, fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, st.Nlink > 1
}
