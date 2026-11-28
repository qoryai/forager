//go:build !linux && !darwin

package session

import "errors"

// freeBytes reads no free space on this system: the disk watch counts bytes alone.
func freeBytes(string) (int64, error) {
	return 0, errors.New("no free space reading on this system")
}
