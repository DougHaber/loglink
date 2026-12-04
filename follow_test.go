package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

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
	if _, err := launchCommand(context.Background(), args, func(uint32) error { return reject }); !errors.Is(err, reject) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("command ran before registration")
	}
	done, err := launchCommand(context.Background(), args, func(uint32) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := commandExit(<-done, &stderr); code != 7 || stderr.Len() != 0 {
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
