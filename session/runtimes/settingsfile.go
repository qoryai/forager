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
// runtime may name with no module: it adds the forwarder to the runtime's hook file
// below its home, as the descriptor's hooks.file, format, at and entry say.
const SettingsFileInstaller = descriptor.InstallSettingsFile

// HookTimeout is the seconds a runtime gives the forwarder before it cancels it.
const HookTimeout = 5

// HomeFile is a file a runtime reads below its home, which a walled launch gets in
// place of the image's file there: the session has the wall bind Path read-only at
// Under below the home inside.
type HomeFile struct {
	// Under is the file's path below the home, such as .agent/hooks.json.
	Under string
	// HomeVar is the variable of the launch's environment whose value is the home; empty
	// for the home of the agent's user inside.
	HomeVar string
	// Path is the file in the session's directory that Write writes.
	Path string
	// Write writes Path from base, the content of the image's file at the place inside,
	// nil when the image has none.
	Write func(base []byte) error
}

// homeHookFile is the name, in the session's directory, of the hook file the installer
// of settings-file writes.
const homeHookFile = "home-hooks.json"

// settingsFile is the installer of settings-file for the runtime name with the hook
// source h: behind a wall, a launch with a [HomeFile] that adds a hook per event to
// the image's hook file, h.Entry with the forwarder's command and [HookTimeout], at the
// list h.At names; without one, the launch as it is and one line, since Forager writes
// no file of the home of the person who runs it.
func settingsFile(name string, h *descriptor.Hooks, homeVar string) Installer {
	return func(events []string, a Attach) (Launch, error) {
		launch := a.Launch
		if !a.Walled {
			launch.Lines = append(append([]string(nil), launch.Lines...),
				fmt.Sprintf("Run %s behind a wall to record its hook events: without a wall, Forager leaves %s as it is.",
					accesskey.ShownName(name, false), accesskey.ShownValue(h.File.Home, false)))
			return launch, nil
		}
		f := HomeFile{Path: filepath.Join(a.SessionDir, homeHookFile)}
		var ok bool
		if f.Under, ok = strings.CutPrefix(h.File.Home, "~/"); !ok {
			f.HomeVar = homeVar
			f.Under = strings.TrimPrefix(h.File.Home, "${"+homeVar+"}/")
		}
		entry := h.HookEntry(ShellLine(a.Forwarder), HookTimeout)
		f.Write = func(base []byte) error {
			doc := map[string]any{}
			if len(bytes.TrimSpace(base)) > 0 {
				if err := json.Unmarshal(base, &doc); err != nil || doc == nil {
					return fmt.Errorf("Make %s in the image a JSON object. Forager adds %s's hooks to it, and it is no JSON object.",
						accesskey.ShownValue(h.File.Home, true), accesskey.ShownName(name, false))
				}
			}
			for _, ev := range events {
				addAt(doc, strings.Split(h.At, "."), ev, entry)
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

// addAt appends entry to the list at the names of at in doc, with event in place of the
// name {event}. Each object on the way that is missing, or is no object, becomes an
// empty one, and a list that is missing, or is no list, an empty one.
func addAt(doc map[string]any, at []string, event string, entry any) {
	m := doc
	for i, n := range at {
		if n == "{event}" {
			n = event
		}
		if i == len(at)-1 {
			list, _ := m[n].([]any)
			m[n] = append(list, entry)
			return
		}
		next, ok := m[n].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[n] = next
		}
		m = next
	}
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
