package runtimes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/session/internal/descriptor"
	"github.com/qoryai/forager/session/internal/runfile"
)

// SettingsFileInstaller is the hooks.install of the installer that every described
// runtime may name with no module: it adds the forwarder to the runtime's hook file, as
// the descriptor's hooks.file, format, at and entry say.
const SettingsFileInstaller = descriptor.InstallSettingsFile

// HookTimeout is the seconds a runtime gives the forwarder before it cancels it.
const HookTimeout = 5

// HomeFile is a file a runtime reads below its home or in a system folder, which a
// walled launch gets in place of the file there: the session has the wall bind Path
// read-only at Under inside.
type HomeFile struct {
	// Under is the file's path below the home, such as .agent/hooks.json, or its absolute
	// path in a system folder, such as /etc/agent/hooks.json.
	Under string
	// HomeVar is the variable of the launch's environment whose value is the home; empty
	// for the home of the agent's user inside.
	HomeVar string
	// Path is the file in the session's directory that Write writes.
	Path string
	// Write writes Path from base, the content of the file at the place inside, nil when
	// there is none.
	Write func(base []byte) error
}

// homeHookFile is the name, in the session's directory, of the hook file the installer
// of settings-file writes.
const homeHookFile = "home-hooks.json"

// settingsFile is the installer of settings-file for the runtime name with the hook
// source h: behind a wall, a launch with a [HomeFile] that adds a hook per event to
// the hook file inside, h.Entry with the forwarder's command and [HookTimeout], at the
// end of the list h.At names; without one, the launch as it is and one line, since
// Forager writes no file of the person who runs it.
func settingsFile(name string, h *descriptor.Hooks, homeVar string) Installer {
	return func(events []string, a Attach) (Launch, error) {
		launch := a.Launch
		if !a.Walled {
			launch.Lines = append(append([]string(nil), launch.Lines...),
				fmt.Sprintf("Run %s behind a wall to record its hook events.", accesskey.ShownName(name, false)))
			return launch, nil
		}
		f := HomeFile{Path: filepath.Join(a.SessionDir, homeHookFile)}
		place := h.File.System
		if place != "" {
			f.Under = place
		} else {
			place = h.File.Home
			var ok bool
			if f.Under, ok = strings.CutPrefix(place, "~/"); !ok {
				f.HomeVar = homeVar
				f.Under = strings.TrimPrefix(place, "${"+homeVar+"}/")
			}
		}
		entry := h.HookEntry(ShellLine(a.Forwarder), HookTimeout)
		f.Write = func(base []byte) error {
			doc := map[string]any{}
			if len(bytes.TrimSpace(base)) > 0 {
				if err := json.Unmarshal(base, &doc); err != nil || doc == nil {
					return notMergeable(place, "", "a JSON object")
				}
			}
			for _, ev := range events {
				if at, want := addAt(doc, strings.Split(h.At, "."), ev, entry); at != "" {
					return notMergeable(place, at, want)
				}
			}
			out, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				return err
			}
			return accesskey.ShownError(runfile.Replace(f.Path, append(out, '\n'), 0o644))
		}
		launch.HomeFiles = append(append([]HomeFile(nil), launch.HomeFiles...), f)
		return launch, nil
	}
}

// notMergeable is the error of a hook file at place whose member at, "" for the whole
// file, is not want. The launch stops, since without the file its hooks would not run.
func notMergeable(place, at, want string) error {
	what := accesskey.ShownValue(place, true)
	if at != "" {
		what = accesskey.ShownValue(at, true) + " in " + what
	}
	return fmt.Errorf("Make %s %s.\nThe session keeps the hooks of that file and adds its hooks to them.", what, want)
}

// addAt appends entry to the list at the names of at in doc, with event in place of the
// name {event}. An object on the way that is missing becomes an empty one, and a list
// that is missing an empty one. A member there that is no object, or no list, is left as
// it is: addAt returns its dotted path and what it must be.
func addAt(doc map[string]any, at []string, event string, entry any) (string, string) {
	m := doc
	var path []string
	for i, n := range at {
		if n == "{event}" {
			n = event
		}
		path = append(path, n)
		old, there := m[n]
		if i == len(at)-1 {
			list, ok := old.([]any)
			if there && !ok {
				return strings.Join(path, "."), "a list"
			}
			m[n] = append(list, entry)
			return "", ""
		}
		next, ok := old.(map[string]any)
		if !ok {
			if there {
				return strings.Join(path, "."), "an object"
			}
			next = map[string]any{}
			m[n] = next
		}
		m = next
	}
	return "", ""
}

// ShellLine quotes a command for a shell, since a command hook runs under sh -c.
func ShellLine(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	return strings.Join(quoted, " ")
}

func shellQuote(w string) string {
	if w != "" && strings.IndexFunc(w, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:@%+,", r))
	}) < 0 {
		return w
	}
	return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
}
