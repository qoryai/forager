package session

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/qoryai/forager/wall"
	"golang.org/x/sys/unix"
)

// runtimeMounts checks /qory and /qory/runtime by [checkRuntimeLinks], then the
// process's mounts by [checkRuntimeMounts] for program, the path of the program Exec
// starts; a table that cannot be read is an error too.
func runtimeMounts(program string) error {
	if err := checkRuntimeLinks("/"); err != nil {
		return err
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("mount /proc in the enclosure: the check of the mounts over the runtime's installed folder cannot read /proc/self/mountinfo: %w", err)
	}
	return checkRuntimeMounts(string(b), program)
}

// closeInherited closes every file descriptor above 2 of the process, apart from the
// Go runtime's poller, an eventpoll and an eventfd, which reach no file: closing one
// stops the runtime. It reads /proc/self/fd with system calls alone, so it opens no
// descriptor of the poller's.
func closeInherited() {
	dir, err := syscall.Open("/proc/self/fd", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	var fds []int
	buf := make([]byte, 4096)
	for {
		n, err := syscall.ReadDirent(dir, buf)
		if err != nil || n <= 0 {
			break
		}
		_, _, names := syscall.ParseDirent(buf[:n], -1, nil)
		for _, name := range names {
			fd, err := strconv.Atoi(name)
			if err != nil || fd <= 2 || fd == dir {
				continue
			}
			switch target, _ := os.Readlink("/proc/self/fd/" + name); target {
			case "anon_inode:[eventpoll]", "anon_inode:[eventfd]":
				continue
			}
			fds = append(fds, fd)
		}
	}
	syscall.Close(dir)
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

// sigaction is the kernel's struct sigaction on Linux, as the Go runtime declares it
// for amd64 and arm64.
type sigaction struct {
	handler  uintptr
	flags    uint64
	restorer uintptr
	mask     uint64
}

// raise ends the process by sig: it sets no core file, sets sig's action to the
// default, which the Go runtime's handler would not apply for QUIT, ABRT or SEGV,
// unblocks it on this thread and sends it to this thread. It returns only when the
// process outlives the signal.
func raise(sig syscall.Signal) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	var dfl sigaction
	unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&dfl)), 0, unsafe.Sizeof(dfl.mask), 0, 0)
	set := uint64(1) << (uint(sig) - 1)
	unix.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_UNBLOCK, uintptr(unsafe.Pointer(&set)), 0, unsafe.Sizeof(set), 0, 0)
	unix.Tgkill(unix.Getpid(), unix.Gettid(), sig)
}

// ignore keeps sigs from ending the process.
func ignore(sigs []os.Signal) {
	signal.Ignore(sigs...)
}

// prctl is [unix.Prctl], or a test's stand-in.
var prctl = unix.Prctl

// undumpable makes the process not dumpable, so a process of the agent's user cannot
// read its /proc files, trace it or take its descriptors, and returns the error of
// prctl when it cannot.
func undumpable() error {
	return prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

// commandOOMRaise is what [raiseCommands] adds to the program's oom_score_adj, out of
// 1000: the kernel then counts half of the memory limit on top of what a command uses.
const commandOOMRaise = 500

// raiseCommands raises the oom_score_adj of each process of [commands] to
// commandOOMRaise above the program's. No value is lowered, and a process of another
// user, or one that ended, is left as it is. It reaches every process of its PID
// namespace, so call it only [inEnclosure].
//
// shortcut: a command that fills the memory within a second of its start ends before it
// is raised, and one in the program's group never is; replace this when a run is lost to
// either.
func raiseCommands(helper, program int) {
	base, err := oomScoreAdj(program)
	if err != nil {
		return
	}
	want := min(base+commandOOMRaise, 1000)
	for _, pid := range commands(processes(), helper, program) {
		if adj, err := oomScoreAdj(pid); err == nil && adj < want {
			os.WriteFile(oomFile(pid), []byte(strconv.Itoa(want)), 0)
		}
	}
}

// commands are the processes of procs that are not the runtime or the wall's: all but
// the process group of program, the runtime, and helper with its ancestors, PID 1 among
// them; none when program is not in procs. A runtime starts each command in a separate
// group or session, and a launcher shares the group with the program it starts. A
// command whose parent ended is a child of PID 1, so its ancestors do not show that the
// runtime started it.
func commands(procs map[int]procStat, helper, program int) []int {
	runtime, ok := procs[program]
	if !ok {
		return nil
	}
	walls := map[int]bool{1: true}
	for pid := helper; pid != 0 && !walls[pid]; pid = procs[pid].parent {
		walls[pid] = true
	}
	var out []int
	for pid, p := range procs {
		if p.group != runtime.group && !walls[pid] {
			out = append(out, pid)
		}
	}
	return out
}

// inEnclosure reports whether every process this one lists is of a container that the
// wall made: this program is the wall's helper, and the mounts of PID 1 have the helper
// too. Without a wall, or with a PID namespace shared with this machine or a pod, PID 1
// is a process outside the container and has no such mount.
func inEnclosure() bool {
	program, err := os.Executable()
	if err != nil || program != wall.HelperPath {
		return false
	}
	// Unlike the links in /proc/1/ns, this file can be read when PID 1 is root's.
	b, err := os.ReadFile("/proc/1/mountinfo")
	return err == nil && mounted(string(b), wall.HelperPath)
}

// mounted reports whether mountinfo has a mount at the path at.
func mounted(mountinfo, at string) bool {
	for line := range strings.SplitSeq(mountinfo, "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == at {
			return true
		}
	}
	return false
}

// procStat is a process's parent and process group.
type procStat struct{ parent, group int }

// processes are the processes /proc lists, by pid.
func processes() map[int]procStat {
	procs := map[int]procStat{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// The second field is the program's name in parentheses, which may hold spaces
		// and parentheses; the state, the parent and the group follow it.
		f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
		if len(f) < 3 {
			continue
		}
		parent, errParent := strconv.Atoi(f[1])
		group, errGroup := strconv.Atoi(f[2])
		if errParent == nil && errGroup == nil {
			procs[pid] = procStat{parent, group}
		}
	}
	return procs
}

// oomFile is the oom_score_adj file of the process pid, and oomScoreAdj its value.
func oomFile(pid int) string { return "/proc/" + strconv.Itoa(pid) + "/oom_score_adj" }

func oomScoreAdj(pid int) (int, error) {
	b, err := os.ReadFile(oomFile(pid))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// exited waits until the process pid has exited, leaves it to be reaped, and reports
// true.
func exited(pid int) bool {
	var info unix.Siginfo
	for {
		if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil); !errors.Is(err, unix.EINTR) {
			return true
		}
	}
}
