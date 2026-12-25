package session

import (
	"fmt"
	"slices"
	"testing"

	"github.com/qoryai/forager/mask"
)

// TestTheRunMasksServerValuesUpToTheMaskersCap pins the count bound of the run's masker
// on the server's values over a run: of 1025 different values, the first 1024 by name
// are masked and the last is a Report line with its variable's name; a value the run has
// masked already does not count again; a value under 8 characters is left out without a
// line. clearMaskers clears a masker the run made.
func TestTheRunMasksServerValuesUpToTheMaskersCap(t *testing.T) {
	var lines []string
	r := &Run{masker: mask.New(), madeMasker: true, passwords: &mask.Masker{}, open: OpenSpec{Report: func(l string) { lines = append(lines, l) }}}
	first := map[string]string{"SHORT": "short"}
	for i := range mask.MaxSecrets - 1 {
		first[fmt.Sprintf("EXAMPLE_%04d", i)] = fmt.Sprintf("fake-value-%04d", i)
	}
	r.addServerValues(first)
	r.addServerValues(map[string]string{"AGAIN": "fake-value-0000", "EXAMPLE_1023": "fake-value-1023", "EXAMPLE_1024": "fake-value-1024"})
	if got := r.masker.Replace("fake-value-0000 fake-value-1023 fake-value-1024 short"); got != "*** *** fake-value-1024 short" {
		t.Errorf("Replace: %q", got)
	}
	want := []string{"the server's variable EXAMPLE_1024 is not masked: the run's masker has 1024 values already"}
	if !slices.Equal(lines, want) {
		t.Errorf("the Report lines %q, want %q", lines, want)
	}
	r.clearMaskers()
	if r.masker.Replace("fake-value-0000") != "fake-value-0000" {
		t.Error("clearMaskers left a value")
	}
}

// TestTheRunLeavesItsSystemAndRepositoriesOutOfTheMasker pins addServerValues by name:
// QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES add no value and no Report line, a name that
// differs from them adds its value, and the same value under another name is masked.
func TestTheRunLeavesItsSystemAndRepositoriesOutOfTheMasker(t *testing.T) {
	var lines []string
	r := &Run{masker: mask.New(), madeMasker: true, passwords: &mask.Masker{}, open: OpenSpec{Report: func(l string) { lines = append(lines, l) }}}
	r.addServerValues(map[string]string{envRunSystem: "github.com", envRunRepositories: "example-org/app"})
	if got := r.masker.Replace("github.com example-org/app"); got != "github.com example-org/app" {
		t.Errorf("Replace with the two names alone: %q", got)
	}
	r.addServerValues(map[string]string{"qory_run_system": "fake-host.example", "EXAMPLE_HOST": "github.com"})
	if got := r.masker.Replace("github.com example-org/app fake-host.example"); got != "*** example-org/app ***" {
		t.Errorf("Replace with other names: %q", got)
	}
	if len(lines) != 0 {
		t.Errorf("the Report lines %q", lines)
	}
}

// TestClearMaskersLeavesTheCallersMasker pins a run with OpenSpec.Masker: clearMaskers
// clears the forwarders' passwords alone, and the caller's masker keeps its values.
func TestClearMaskersLeavesTheCallersMasker(t *testing.T) {
	m := mask.New()
	m.AddSecret([]byte("fake-caller-value"))
	r := &Run{masker: m, passwords: &mask.Masker{}}
	r.addPassword("fake-password-0123")
	r.clearMaskers()
	if got := m.Replace("fake-caller-value"); got != "***" {
		t.Errorf("the caller's masker after clearMaskers: %q", got)
	}
	if !r.passwords.Empty() {
		t.Error("clearMaskers left a forwarder's password")
	}
}

// TestTheRunMasksItsSessionSecrets pins addSessionSecrets: every value of 8 characters
// or more is masked, line breaks and all, by any name, QORY_RUN_SYSTEM included; a
// shorter one is left out; and a value past the masker's cap is a Report line with its
// name.
func TestTheRunMasksItsSessionSecrets(t *testing.T) {
	var lines []string
	r := &Run{masker: mask.New(), madeMasker: true, passwords: &mask.Masker{}, open: OpenSpec{Report: func(l string) { lines = append(lines, l) }}}
	r.addSessionSecrets(map[string]string{"SIGNING_KEY": "line-one\r\nline-two", envRunSystem: "fake-host.example", "SHORT": "short"})
	if got := r.masker.Replace("a line-one\r\nline-two b fake-host.example short"); got != "a *** b *** short" {
		t.Errorf("Replace: %q", got)
	}
	full := map[string]string{}
	for i := range mask.MaxSecrets - 1 {
		full[fmt.Sprintf("EXAMPLE_%04d", i)] = fmt.Sprintf("fake-value-%04d", i)
	}
	r.addSessionSecrets(full)
	want := []string{"the session secret EXAMPLE_1022 is not masked: the run's masker has 1024 values already"}
	if !slices.Equal(lines, want) {
		t.Errorf("the Report lines %q, want %q", lines, want)
	}
}

// TestASessionSecretIsMaskedWithoutTheLineBreaksAtItsEnd pins addSessionSecrets for a value
// that ends in line breaks: the masker replaces it, and HasSecret finds it, with them and
// without them. The spaces around it stay part of it, a single line of a longer secret is
// not masked, and neither is what is left when that has under 8 characters.
func TestASessionSecretIsMaskedWithoutTheLineBreaksAtItsEnd(t *testing.T) {
	for _, c := range []struct {
		value, text, want string
		secret            bool
	}{
		{"fake-value\n", "a fake-value b", "a *** b", true},
		{"fake-value\r\n", "a fake-value b", "a *** b", true},
		{"fake-value\r", "a fake-value b", "a *** b", true},
		{"fake-value\n\r\n\n", "a fake-value b", "a *** b", true},
		{"fake/value\n", "a fake%2Fvalue b", "a *** b", true},
		{"fake-value\n", "a fake-value\nb", "a ***b", true},
		{"fake-value\r\n", "a fake-value\r\nb", "a ***b", true},
		{"1234567\n", "a 1234567 b", "a 1234567 b", false},
		{"1234567\n", "a 1234567\nb", "a ***b", true},
		{"12345678\n", "a 12345678 b", "a *** b", true},
		{"fake-line-one\nfake-line-two\n", "a fake-line-one\nfake-line-two b", "a *** b", true},
		{"fake-line-one\nfake-line-two\n", "a fake-line-one b fake-line-two c", "a fake-line-one b fake-line-two c", false},
		{" fake-value \n", "a fake-value b", "a***b", true},
		{"\nfake-value\n", "a fake-value b", "a fake-value b", false},
	} {
		r := &Run{masker: mask.New(), passwords: &mask.Masker{}}
		r.addSessionSecrets(map[string]string{"SIGNING_KEY": c.value})
		if got := r.masker.Replace(c.text); got != c.want {
			t.Errorf("with the secret %q, Replace(%q) = %q, want %q", c.value, c.text, got, c.want)
		}
		if got := r.masker.HasSecret(c.text); got != c.secret {
			t.Errorf("with the secret %q, HasSecret(%q) = %v, want %v", c.value, c.text, got, c.secret)
		}
	}
}

// TestASessionSecretWithALineBreakPastTheCapIsOneReportLine pins a masker with room for no
// value, and for one of a secret's two: one Report line with the secret's name, not its value.
func TestASessionSecretWithALineBreakPastTheCapIsOneReportLine(t *testing.T) {
	for _, room := range []int{0, 1} {
		var lines []string
		r := &Run{masker: mask.New(), passwords: &mask.Masker{}, open: OpenSpec{Report: func(l string) { lines = append(lines, l) }}}
		for i := range mask.MaxSecrets - room {
			r.masker.AddSecret(fmt.Appendf(nil, "fake-filler-%04d", i))
		}
		r.addSessionSecrets(map[string]string{"SIGNING_KEY": "fake-value\n"})
		want := []string{"the session secret SIGNING_KEY is not masked: the run's masker has 1024 values already"}
		if !slices.Equal(lines, want) {
			t.Errorf("with room for %d, the Report lines %q, want %q", room, lines, want)
		}
	}
}
