package run_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/gateway/internal/run"
)

// TestARunConfigurationsStepsReachTheProxy pins that a run opened from the contract's
// fixture steps-read.json, with a work credential without steps beside its two
// credentials with steps read, gives the run's proxy StepRead on each use of the two
// and on none of the third.
func TestARunConfigurationsStepsReachTheProxy(t *testing.T) {
	b, err := fs.ReadFile(contracts.FS, "fixtures/run-configuration/steps-read.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), `"credentials": [`,
		`"credentials": [{"name": "work-1", "apply": [{"hosts": ["pypi.example.com"], "scheme": "bearer", "paths": ["/other/*"]}]}, `, 1)
	r := open(t, run.Config{RunID: runID, Wall: true, Server: true, Fetched: computed(t, doc, digest('1')), Secrets: (&controlPlane{answer: harnessValue}).fetch})
	want := map[string]bool{"npm-source": true, "pypi-source": true, "work-1": false}
	seen := map[string]bool{}
	for _, u := range r.Uses() {
		seen[u.Name] = true
		if u.StepRead != want[u.Name] {
			t.Errorf("the proxy's use of %s has StepRead %v, want %v", u.Name, u.StepRead, want[u.Name])
		}
	}
	if len(seen) != len(want) {
		t.Errorf("the proxy's uses are of %v, want %v", seen, want)
	}
}
