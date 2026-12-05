package main

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestProcCommandRequiresHostIDs(t *testing.T) {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(data[strings.LastIndexByte(string(data), ')')+1:]))
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	w := watchEvent{Pid: uint32(os.Getpid()), ProcessStart: ticks * 10000000}
	if got := capturedCommand(&w, false); got != "" {
		t.Fatalf("unexpected local procfs lookup %q", got)
	}
	if got := capturedCommand(&w, true); got == "" {
		t.Fatalf("missing command for PID %d", w.Pid)
	}
}
