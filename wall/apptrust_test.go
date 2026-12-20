package wall

import (
	"context"
	"strings"
	"testing"
)

// TestAppTrustMounts requires that the app container binds the copy of the image's
// store at its file, and no store at or inside the app's workspace.
func TestAppTrustMounts(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	storeImage(rec)
	e := appRun(t, rec)
	ctx := context.Background()
	defer e.Close(ctx)
	if _, err := e.CreateApp(ctx, appLaunch(), nil); err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, line := range rec.lines {
		if strings.HasPrefix(line, "docker create --rm --name qory-"+runID+"-app ") {
			seen = true
			if !strings.Contains(line, ",dst=/etc/ssl/certs/ca-certificates.crt,readonly") {
				t.Errorf("the app container has no bind of the store:\n%s", line)
			}
		}
	}
	if !seen {
		t.Errorf("no docker create of the app container:\n%s", strings.Join(rec.lines, "\n"))
	}
	e.stores = append(e.stores, storeBind{appWorkspace + "/ca.pem", "type=bind,src=/p/trust-store-5.pem,dst=" + appWorkspace + "/ca.pem,readonly"})
	if got := strings.Join(e.appTrustMounts(nil), " "); strings.Contains(got, appWorkspace) || !strings.Contains(got, "dst=/etc/ssl/certs/ca-certificates.crt") {
		t.Errorf("appTrustMounts = %s", got)
	}
}
