package main

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

type event struct {
	executable      string
	Host            string     `json:"host,omitempty"`
	App             string     `json:"app,omitempty"`
	Time            time.Time  `json:"time"`
	Event           string     `json:"event"`
	PID             uint32     `json:"pid"`
	UID             uint32     `json:"uid"`
	User            string     `json:"user"`
	Process         string     `json:"process"`
	Source          netip.Addr `json:"source"`
	SourcePort      uint16     `json:"source_port"`
	Destination     netip.Addr `json:"destination"`
	DestinationPort uint16     `json:"destination_port"`
	Detail          string     `json:"detail,omitempty"`
	Command         string     `json:"command,omitempty"`
}

func (e *event) setCommand(raw string) {
	e.executable, _, _ = strings.Cut(raw, "\x00")
	e.Command = strings.ReplaceAll(raw, "\x00", " ")
}

func capturedCommand(w *watchEvent, hostProc bool) string {
	n := min(int(w.ArgvSize), len(w.Argv))
	text := strings.TrimRight(string(w.Argv[:n]), "\x00")
	if n == 0 || int(w.ArgvSize) > n {
		if hostProc {
			if longer := command(w.Pid, w.ProcessStart); longer != "" {
				return longer
			}
		}
		if text != "" {
			return text + "…"
		}
	}
	return text
}

// The kernel reserves this nsfs inode for the initial PID namespace
// (PROC_PID_INIT_INO). PID 1 identifies the namespace of this procfs mount.
func hostProcfs() bool {
	ns, err := os.Readlink("/proc/1/ns/pid")
	return err == nil && ns == "pid:[4026531836]"
}

func command(pid uint32, start uint64) string {
	dir, err := os.OpenRoot(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return ""
	}
	defer dir.Close()
	stat, err := dir.ReadFile("stat")
	if err != nil {
		return ""
	}
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return ""
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 20 {
		return ""
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 || ticks != start/10000000 {
		return ""
	}
	args, err := dir.Open("cmdline")
	if err != nil {
		return ""
	}
	defer args.Close()
	data, err := io.ReadAll(io.LimitReader(args, 8193))
	if err != nil {
		return ""
	}
	suffix := ""
	if len(data) > 8192 {
		data = data[:8192]
		suffix = "…"
	}
	return strings.TrimRight(string(data), "\x00") + suffix
}
