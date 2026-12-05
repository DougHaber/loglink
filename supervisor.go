package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const supervisorArg0 = "loglink (command supervisor)"

// This process owns only the launched workload. As a Linux child subreaper it
// adopts orphaned workers, including those that change session or process group.
func superviseCommand(argv []string) int {
	control := os.NewFile(3, "capture control")
	unix.CloseOnExec(3)
	defer control.Close()
	if len(argv) < 2 || (argv[0] != "trace" && argv[0] != "standalone") {
		return 125
	}
	trace := argv[0] == "trace"
	if trace {
		unix.CloseOnExec(4)
		unix.CloseOnExec(5)
	}
	status, err := runWorkload(argv[1:], control, trace)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return status
}

func runWorkload(argv []string, control *os.File, trace bool) (int, error) {
	self, err := os.Readlink("/proc/self")
	if err != nil {
		return 0, err
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return 0, fmt.Errorf("enable command subreaper: %w", err)
	}
	exits := make(chan os.Signal, 1)
	signal.Notify(exits, syscall.SIGCHLD)
	defer signal.Stop(exits)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	go func() {
		var b [1]byte
		control.Read(b[:])
		cancel()
	}()
	cmd, err := startWorkload(ctx, argv, trace)
	if err != nil {
		return 0, err
	}
	leader := cmd.Process.Pid
	defer cmd.Process.Release()
	var status syscall.WaitStatus
	stopping, stalled := false, false
	for {
		var child syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &child, syscall.WNOHANG|unix.WALL, nil)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.ECHILD):
			if status.Signaled() {
				return 128 + int(status.Signal()), nil
			}
			if stopping && status.ExitStatus() == 0 {
				return 1, nil
			}
			return status.ExitStatus(), nil
		case err != nil:
			return 0, err
		case pid > 0:
			stalled = false
			if pid == leader {
				status = child
				leader = 0
			}
			continue
		}
		if stopping {
			// Killing one generation reparents its surviving children here.
			sent, err := killAdoptedChildren(self)
			if !sent && stalled {
				if err != nil {
					return 0, err
				}
				return 0, errors.New("cannot identify remaining workload children in /proc")
			}
			stalled = !sent
			select {
			case <-exits:
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		select {
		case <-exits:
		case <-ctx.Done():
			stopping = true
		}
	}
}

// Read the supervisor's child lists first. They remain visible when hidepid
// restricts access to a worker's status. Kernels without CONFIG_PROC_CHILDREN
// can still expose parentage in the ordinary process status files.
func childIDs(self string) ([]string, error) {
	threads, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return nil, err
	}
	var ids []string
	haveLists := false
	for _, thread := range threads {
		data, err := os.ReadFile(filepath.Join("/proc/self/task", thread.Name(), "children"))
		if err == nil {
			haveLists = true
			ids = append(ids, strings.Fields(string(data))...)
		}
	}
	if haveLists {
		return ids, nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + entry.Name() + "/status")
		if err == nil && strings.Contains(string(data), "\nPPid:\t"+self+"\n") {
			ids = append(ids, entry.Name())
		}
	}
	return ids, nil
}

func killAdoptedChildren(self string) (bool, error) {
	ids, err := childIDs(self)
	if err != nil {
		return false, err
	}
	// With a local procfs the kernel-provided child IDs can be signaled
	// directly. This supervisor is their only reaper throughout this pass.
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, err
	}
	local := strings.Contains(string(data), "\nNSpid:\t"+self+"\n")
	var sent bool
	var failure error
	for _, id := range ids {
		err := signalWorkloadChild(id, local)
		if err == nil {
			sent = true
		} else if !errors.Is(err, unix.ESRCH) && !errors.Is(err, os.ErrNotExist) {
			failure = fmt.Errorf("stop workload process %s: %w", id, err)
		}
	}
	return sent, failure
}

func signalWorkloadChild(id string, local bool) error {
	if local {
		pid, err := strconv.Atoi(id)
		if err != nil || pid <= 0 {
			return fmt.Errorf("invalid child PID %q", id)
		}
		return unix.Kill(pid, unix.SIGKILL)
	}
	// A proc directory descriptor identifies the same process even when
	// this mount's PID namespace differs from the supervisor's.
	dir, err := os.Open("/proc/" + id)
	if err != nil {
		return err
	}
	defer dir.Close()
	return unix.PidfdSendSignal(int(dir.Fd()), unix.SIGKILL, nil, 0)
}
