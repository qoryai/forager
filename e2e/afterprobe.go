package e2e

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/qoryai/forager/link"
)

// The files After's probes write in the workspace.
const (
	afterRouteFile   = "after-route.out"
	afterInspectFile = "after-inspect.out"
	// The agent's container writes its PID namespace into agentPIDFile, and After's
	// container into afterPIDFile, as /proc/self/ns/pid names it, such as pid:[4026532123].
	agentPIDFile = "agent-pidns.out"
	afterPIDFile = "after-pidns.out"
)

// forgedLine is what [modeProcWriter] writes into every standard output and error it
// can open.
const forgedLine = "written-by-a-left-process"

// procWriterTime is how long [modeProcWriter] writes, longer than the after step.
const procWriterTime = 30 * time.Second

// writePIDNamespace writes the PID namespace of this process into the file name.
func writePIDNamespace(name string) error {
	ns, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return err
	}
	return os.WriteFile(name, []byte(ns), 0o600)
}

// leaveWriter is [modeLeaveWriter]'s program: it writes its PID namespace into
// agentPIDFile, prints an empty report, starts [modeProcWriter] in a new session, and
// exits 0 at once. The report comes first, so no line of the writer comes before it.
func leaveWriter() int {
	if err := writePIDNamespace(agentPIDFile); err != nil {
		fmt.Fprintln(os.Stderr, "leave-writer:", err)
		return 1
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "leave-writer:", err)
		return 1
	}
	fmt.Println(probePrefix + "{}")
	cmd := exec.Command(self, modeProcWriter)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "leave-writer:", err)
		return 1
	}
	return 0
}

// procWriter is [modeProcWriter]'s program: for procWriterTime, it writes forgedLine
// into /proc/<pid>/fd/1 and /proc/<pid>/fd/2 of every process it sees, five times a
// second.
func procWriter() int {
	for end := time.Now().Add(procWriterTime); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		fds, _ := filepath.Glob("/proc/[0-9]*/fd/[12]")
		for _, fd := range fds {
			if f, err := os.OpenFile(fd, os.O_WRONLY|os.O_APPEND, 0); err == nil {
				f.WriteString(forgedLine + "\n")
				f.Close()
			}
		}
	}
	return 0
}

// afterNamespace is [modeAfterNamespace]'s program, After's command: it writes its PID
// namespace into afterPIDFile, prints a line, waits afterWait and prints another, so a
// process that writes into its output has the time to.
func afterNamespace() int {
	if err := writePIDNamespace(afterPIDFile); err != nil {
		fmt.Fprintln(os.Stderr, "after-namespace:", err)
		return 1
	}
	fmt.Println("ready")
	time.Sleep(afterWait)
	fmt.Println("done")
	return 0
}

// plantPassword is [modePlantPassword]'s program: the agent writes the password of its
// proxy URL into routePasswordFile, as any program of its container could, and exits.
// It prints an empty report.
func plantPassword() int {
	u, err := url.Parse(os.Getenv("HTTP_PROXY"))
	if err != nil || u.User == nil {
		fmt.Fprintln(os.Stderr, "plant-password: the agent's HTTP_PROXY has no password")
		return 1
	}
	password, _ := u.User.Password()
	if err := os.WriteFile(routePasswordFile, []byte(password), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "plant-password:", err)
		return 1
	}
	fmt.Println(probePrefix + "{}")
	return 0
}

// afterRoute is [modeAfterRoute]'s program, After's command: it sends a GET to the route
// to link.QoryHost through After's proxy, once without a password and once with the one
// the agent planted, and writes the two statuses into afterRouteFile, 0 for a request
// that failed.
func afterRoute() int {
	b, err := os.ReadFile(routePasswordFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "after-route:", err)
		return 1
	}
	proxy, err := url.Parse(os.Getenv("HTTP_PROXY"))
	if err != nil || proxy.Host == "" {
		fmt.Fprintln(os.Stderr, "after-route: After's container has no HTTP_PROXY")
		return 1
	}
	withPassword := *proxy
	withPassword.User = url.UserPassword(link.ProxyUser, strings.TrimSpace(string(b)))
	var statuses []string
	for _, p := range []*url.URL{proxy, &withPassword} {
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p), DisableKeepAlives: true}, Timeout: 20 * time.Second}
		status := 0
		if resp, err := client.Get(link.QoryHostURL + "/after"); err == nil {
			status = resp.StatusCode
			resp.Body.Close()
		}
		statuses = append(statuses, strconv.Itoa(status))
	}
	if err := os.WriteFile(afterRouteFile, []byte(strings.Join(statuses, " ")), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "after-route:", err)
		return 1
	}
	return 0
}
