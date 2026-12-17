//go:build !linux

package wall

import "errors"

// nest runs only in a Linux enclosure.
func nest(nestArgs) error {
	return errors.New("nest: nested Docker starts only inside a Linux enclosure")
}
