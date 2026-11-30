//go:build !linux && !darwin

package session

import (
	"errors"
	"io/fs"
)

// freeBytes reads no free space on this system: the disk watch counts bytes alone.
func freeBytes(string) (int64, error) {
	return 0, errors.New("no free space reading on this system")
}

// fileID is a file's id; this system reads none, so each name counts.
type fileID struct{}

// fileUsage is a file's length: this system reads no blocks.
func fileUsage(info fs.FileInfo) (int64, fileID, bool) { return info.Size(), fileID{}, false }
