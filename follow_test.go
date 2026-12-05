package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// launchFollowed re-executes the current binary, including during tests.
func TestMain(m *testing.M) {
	if os.Args[0] == supervisorArg0 || os.Getenv("LOGLINK_TEST_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestProcessFilters(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	o, err := parse([]string{"--user", u.Username, "--process", "curl", "--pid", "123", "--", "curl", "--user", "literal"})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.argv) != 3 || o.argv[1] != "--user" {
		t.Fatal(o.argv)
	}
	e := event{PID: 123, UID: o.uid, Process: "curl"}
	if !o.matches(e) {
		t.Fatal(e)
	}
	for _, other := range []event{{PID: 124, UID: o.uid, Process: "curl"}, {PID: 123, UID: o.uid + 1, Process: "curl"},
		{PID: 123, UID: o.uid, Process: "other"}} {
		if o.matches(other) {
			t.Fatal(other)
		}
	}
	for _, args := range [][]string{{"--"}, {"curl"}, {"--pid", "0"}, {"foo", "--", "bar"}} {
		if _, err := parse(args); err == nil {
			t.Fatal(args)
		}
	}
}

func TestCommandGate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result")
	args := []string{"sh", "-c", `printf '%s' "$2" > "$1"; exit 7`, "test", path, "$literal; argument"}
	reject := errors.New("registration failed")
	if _, err := startCommand(args, nil, nil, func() error { return reject }); !errors.Is(err, reject) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("command ran before registration")
	}
	cmd, err := startCommand(args, nil, nil, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := commandExit(cmd.Wait(), &stderr); code != 7 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	if code := commandExit(reject, &stderr); code != 1 || stderr.String() != "registration failed\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != args[5] {
		t.Fatal(string(data), err)
	}
}

// Workload fixtures stay writable when the test runner was started under sudo.
func workloadTempDir(t *testing.T) string {
	t.Helper()
	cred, _, err := invocationIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if cred == nil {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp("/tmp", "loglink-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chown(dir, int(cred.Uid), int(cred.Gid)); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCancelCommandTree(t *testing.T) {
	for _, leaderExits := range []bool{false, true} {
		t.Run("leader-already-exited="+strconv.FormatBool(leaderExits), func(t *testing.T) {
			dir := workloadTempDir(t)
			script := `echo $$ > "$1/leader"
setsid sh -c 'echo $$ > "$1/worker"; exec sleep 30' worker "$1" &
`
			if leaderExits {
				script += "exit 0"
			} else {
				script += "wait"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			done, err := launchFollowed(ctx, []string{"sh", "-c", script, "leader", dir}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); <-done }()
			var leader, worker int
			for ctx.Err() == nil {
				a, _ := os.ReadFile(filepath.Join(dir, "leader"))
				b, _ := os.ReadFile(filepath.Join(dir, "worker"))
				leader, _ = strconv.Atoi(strings.TrimSpace(string(a)))
				worker, _ = strconv.Atoi(strings.TrimSpace(string(b)))
				if leader > 0 && worker > 0 && (!leaderExits || errors.Is(syscall.Kill(leader, 0), syscall.ESRCH)) {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if ctx.Err() != nil {
				t.Fatal("workload failed to reach expected state")
			}
			cancel()
			if err := <-done; err == nil {
				t.Fatal("cancellation reported success")
			}
			for _, pid := range []int{leader, worker} {
				if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
					t.Fatalf("PID %d survived cancellation: %v", pid, err)
				}
			}
		})
	}
}

func TestWaitForOrphanKeepsCommandStatus(t *testing.T) {
	dir := workloadTempDir(t)
	script := `sh -c 'while [ ! -e "$1/finish" ]; do sleep 0.02; done; echo finished > "$1/result"; exit 2' worker "$1" &
echo $$ > "$1/leader"
exit 7`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done, err := launchFollowed(ctx, []string{"sh", "-c", script, "leader", dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); <-done }()
	for {
		data, _ := os.ReadFile(filepath.Join(dir, "leader"))
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err == nil && pid > 0 && errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("workload returned before worker finished: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "finish"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := <-done; !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("expected leader exit status 7, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "result")); err != nil {
		t.Fatal(err)
	}
}

func TestEngineFiltersTCPRows(t *testing.T) {
	for _, view := range []string{"events", "connections"} {
		t.Run(view, func(t *testing.T) {
			o, err := parse([]string{"--view", view, "--pid", "2"})
			if err != nil {
				t.Fatal(err)
			}
			var rows []event
			p := newEngine(o, func(e event) { rows = append(rows, e) })
			for _, pid := range []uint32{1, 2} {
				p.consume(watchEvent{Kind: tcpConnect, Socket: uint64(pid)}, event{PID: pid, Time: time.Unix(100, 0)})
			}
			p.finishCapture()
			if len(rows) != 1 || rows[0].PID != 2 {
				t.Fatalf("rows: %+v", rows)
			}
		})
	}
}
