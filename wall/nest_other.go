//go:build !linux

package wall

import "errors"

// nest runs only in a Linux enclosure.
func nest(bool, string, []string) error {
	return errors.New("nest: nested Docker starts only inside a Linux enclosure")
}
