package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"syscall"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func resolveUID(value string) (uint32, error) {
	if n, err := strconv.ParseUint(value, 10, 32); err == nil {
		return uint32(n), nil
	}
	account, err := user.Lookup(value)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(account.Uid, 10, 32)
	return uint32(n), err
}

func (o options) matches(e event) bool {
	return (o.pid == 0 || e.PID == o.pid) && (o.process == "" || o.process == e.Process) && (!o.filterUID || e.UID == o.uid)
}

// Resolve the invoking user's credentials before executing the workload.
func invocationIdentity() (*syscall.Credential, *user.User, error) {
	if os.Geteuid() != 0 {
		return nil, nil, nil
	}
	uidText, haveUID := os.LookupEnv("SUDO_UID")
	gidText, haveGID := os.LookupEnv("SUDO_GID")
	if !haveUID && !haveGID && os.Getenv("SUDO_USER") == "" {
		return nil, nil, nil
	}
	uid, err := strconv.ParseUint(uidText, 10, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid SUDO_UID: %w", err)
	}
	gid, err := strconv.ParseUint(gidText, 10, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid SUDO_GID: %w", err)
	}
	u, err := user.LookupId(uidText)
	if err != nil {
		return nil, nil, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, nil, err
	}
	credential := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	for _, id := range ids {
		n, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return nil, nil, err
		}
		credential.Groups = append(credential.Groups, uint32(n))
	}
	return credential, u, nil
}

// A dedicated subreaper keeps the workload's orphaned processes separate from
// any subprocesses created by the collector or its account lookup libraries.
func launchFollowed(ctx context.Context, argv []string, obj *watchObjects) (<-chan error, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	mode := "standalone"
	files := []*os.File{r}
	if obj != nil {
		mode = "trace"
		for _, m := range []*ebpf.Map{obj.Launcher, obj.Followed} {
			fd, err := unix.FcntlInt(uintptr(m.FD()), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				w.Close()
				return nil, err
			}
			f := os.NewFile(uintptr(fd), "command tracking")
			defer f.Close()
			files = append(files, f)
		}
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", append([]string{mode}, argv...)...)
	cmd.Args[0] = supervisorArg0
	cmd.Cancel = w.Close
	cmd.ExtraFiles = files
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		w.Close()
		return nil, err
	}
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		w.Close()
		done <- err
		close(done)
	}()
	return done, nil
}

func startCommand(argv []string, cred *syscall.Credential, u *user.User, register func() error) (*exec.Cmd, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	defer w.Close()
	args := append([]string{"-c", `IFS= read -r ready <&3 || exit 125; exec 3<&-; exec "$@"`, "loglink"}, argv...)
	cmd := exec.Command("/bin/sh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	cmd.ExtraFiles = []*os.File{r}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if u != nil {
		cmd.Env = append(os.Environ(), "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username)
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if register != nil {
		err = register()
	}
	if err == nil {
		_, err = w.WriteString("ready\n")
	}
	if err != nil {
		w.Close()
		_ = cmd.Wait()
		return nil, err
	}
	return cmd, nil
}

// Identify the launching thread in its own PID namespace. The fork hook seeds
// the child using its kernel task pointer even if the namespace uses different PIDs.
func startWorkload(ctx context.Context, argv []string, trace bool) (*exec.Cmd, error) {
	cred, u, err := invocationIdentity()
	if err != nil {
		return nil, err
	}
	if !trace {
		return startCommand(argv, cred, u, ctx.Err)
	}
	launcher, err := ebpf.NewMapFromFD(4)
	if err != nil {
		return nil, err
	}
	defer launcher.Close()
	followed, err := ebpf.NewMapFromFD(5)
	if err != nil {
		return nil, err
	}
	defer followed.Close()
	var stat syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/pid", &stat); err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	type launcherID struct {
		Dev, Ino uint64
		TID, Pad uint32
	}
	id := launcherID{Dev: uint64(stat.Dev), Ino: stat.Ino, TID: uint32(syscall.Gettid())}
	if err := launcher.Put(uint32(0), id); err != nil {
		return nil, err
	}
	defer launcher.Put(uint32(0), launcherID{})
	return startCommand(argv, cred, u, func() error {
		empty, err := taskMapEmpty(followed)
		if err != nil {
			return err
		}
		if empty {
			return errors.New("fork hook did not register the command")
		}
		if err := launcher.Put(uint32(0), launcherID{}); err != nil {
			return err
		}
		return ctx.Err()
	})
}

func taskMapEmpty(tasks *ebpf.Map) (bool, error) {
	var first uint64
	err := tasks.NextKey(nil, &first)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return true, nil
	}
	return false, err
}

func commandExit(err error, stderr io.Writer) int {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		status := exit.Sys().(syscall.WaitStatus)
		if status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exit.ExitCode()
	}
	fmt.Fprintln(stderr, err)
	return 1
}
