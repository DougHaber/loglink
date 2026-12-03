package main

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/sys/unix"
)

func TestTableTracksTerminalResize(t *testing.T) {
	tty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	defer tty.Close()
	var b bytes.Buffer
	out := newOutput(options{format: "table", view: "connections", app: true, cmdline: true, color: "always"}, &b)
	out.terminal = tty
	e := event{Event: "TCP", Process: "test", Command: strings.Repeat("界", 60), Host: strings.Repeat("a", 100),
		Source: netip.MustParseAddr("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"), Destination: netip.MustParseAddr("::1")}
	e.setCommand(e.Command)
	for i, cols := range []uint16{160, 80, 12, 420} {
		if err := unix.IoctlSetWinsize(int(tty.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: cols}); err != nil {
			t.Fatal(err)
		}
		b.Reset()
		out.write(e)
		lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		if len(lines) != 1 && !(i == 0 && len(lines) == 2) {
			t.Fatalf("unexpected header on resize: %q", lines)
		}
		for _, s := range lines {
			if ansi.StringWidth(s) > int(cols) {
				t.Fatalf("row exceeds %d cells: %q", cols, s)
			}
		}
		if cols == 80 && !strings.Contains(b.String(), "\x1b[38;5;245m…") {
			t.Fatal("missing colored ellipsis")
		}
		if cols == 420 && !strings.Contains(b.String(), e.Host) {
			t.Fatal("host did not expand")
		}
	}
	e.Host = "example.org"
	b.Reset()
	out.write(e)
	if !strings.Contains(b.String(), e.Command) {
		t.Fatal("wide screen clipped command despite spare space")
	}
}

func TestTerminalRowsStayUnderHeader(t *testing.T) {
	tty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	defer tty.Close()
	if err := unix.IoctlSetWinsize(int(tty.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 320}); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	out := newOutput(options{view: "connections", cmdline: true, app: true, color: "always"}, &b)
	out.terminal = tty
	e := event{Event: "TCP", PID: 106876, UID: 1000, User: "doug", App: "TLS", Source: netip.MustParseAddr("192.168.1.145"),
		Destination: netip.MustParseAddr("172.64.155.209"), SourcePort: 41000, DestinationPort: 443}
	for _, cmd := range []string{"brave\x00" + strings.Repeat("界", 500), "curl\x00https://reddit.com"} {
		e.setCommand(cmd)
		e.Host = "example.org"
		if strings.HasPrefix(cmd, "brave") {
			e.Host = "outer-sni=" + strings.Repeat("x", 100)
		}
		out.write(e)
	}
	lines := strings.Split(strings.TrimSpace(ansi.Strip(b.String())), "\n")
	for i, line := range lines[1:] {
		for label, value := range map[string]string{"PROTO": "TCP", "PID": "106876", "UID": "1000", "USER": "doug", "SOURCE": "192.168.", "DESTINATION": "172.64.", "APP": "TLS", "HOST": []string{"outer-sni=", "example.org"}[i]} {
			at := strings.Index(line, value)
			if at < 0 || ansi.StringWidth(line[:at]) != strings.Index(lines[0], label) {
				t.Fatalf("%s misaligned:\n%s", label, b.String())
			}
		}
	}
}
