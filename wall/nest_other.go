//go:build !linux

package wall

import "errors"

// nest runs only in a Linux enclosure.
func nest(bool, string, []string, []string) error {
	return errors.New("nest: nested Docker starts only inside a Linux enclosure")
}

// nestServe runs only in a Linux enclosure.
func nestServe(string, nestOwner) error {
	return errors.New("nest: the filter runs only inside a Linux enclosure")
}
