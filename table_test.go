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
		Source: netip.MustParseAddr("2001:abcd:aaaa:bbbb:cccc:dddd:eeee:ffff"), SourcePort: 65535,
		Destination: netip.MustParseAddr("2606:4700:aaaa:bbbb:cccc:dddd:ac42:93f3"), DestinationPort: 54321}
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
		row := ansi.Strip(lines[len(lines)-1])
		if cols == 160 && (!strings.Contains(row, "…") || !strings.Contains(row, "ffff]:65535") || !strings.Contains(row, "93f3]:54321")) {
			t.Errorf("expected shortened endpoints with both ports: %q", row)
		}
		if cols == 420 {
			for _, endpoint := range []netip.AddrPort{netip.AddrPortFrom(e.Source, e.SourcePort), netip.AddrPortFrom(e.Destination, e.DestinationPort)} {
				if !strings.Contains(row, endpoint.String()) {
					t.Errorf("wide terminal clipped %s: %q", endpoint, row)
				}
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

func TestEndpointClipping(t *testing.T) {
	for _, tt := range []struct {
		ip    string
		port  uint16
		width int
		want  string
	}{
		{"2606:4700:10::ac42:93f3", 443, 24, "[2606:4700…c42:93f3]:443"},
		{"2001:db8::abcd", 65535, 9, "[…]:65535"},
		{"2001:db8::abcd", 65535, 11, "[2…d]:65535"},
		{"192.168.12.234", 49152, 13, "192…234:49152"},
		{"::", 0, 9, "[::]:0"},
		{"2001:db8::abcd", 443, 20, "[2001:db8::abcd]:443"},
	} {
		ip := netip.MustParseAddr(tt.ip)
		for _, color := range []bool{false, true} {
			out := output{color: color}
			got := out.endpoint(ip, tt.port, tt.width)
			if ansi.Strip(got) != tt.want || ansi.StringWidth(got) > tt.width {
				t.Errorf("endpoint(%s, %d, %d), color=%t: got %q, want %q", ip, tt.port, tt.width, color, got, tt.want)
			}
			if color && !strings.Contains(got, out.ephemeral.shade(tt.port)) {
				t.Errorf("lost port styling in %q", got)
			}
		}
	}
}

func TestIPv6ConnectionTable(t *testing.T) {
	tty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	defer tty.Close()
	for _, cols := range []uint16{120, 180} {
		if err := unix.IoctlSetWinsize(int(tty.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: cols}); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		out := newOutput(options{view: "connections"}, &b)
		out.terminal = tty
		for _, ip := range []string{"2606:4700:10::ac42:93f3", "2606:4700:10::6814:1793"} {
			out.write(event{Event: "TCP", Source: netip.IPv6Unspecified(), Destination: netip.MustParseAddr(ip), DestinationPort: 443, Host: "≈example.com"})
			row := strings.Split(strings.TrimSpace(b.String()), "\n")
			header, latest := row[0], row[len(row)-1]
			beforeDest, _, hasDest := strings.Cut(header, "DESTINATION")
			beforeHost, _, hasHost := strings.Cut(header, "HOST")
			start, end := ansi.StringWidth(beforeDest), ansi.StringWidth(beforeHost)
			if !strings.Contains(latest, "[::]:0") || !hasDest || !hasHost || end <= start || end > ansi.StringWidth(latest) {
				t.Fatalf("unexpected table at %d columns:\n%s", cols, b.String())
			}
			got := strings.TrimSpace(ansi.Cut(latest, start, end))
			if cols == 180 && got != "["+ip+"]:443" {
				t.Errorf("wide terminal destination = %q", got)
			}
			if cols == 120 && (!strings.Contains(got, "…") || !strings.HasSuffix(got, ip[len(ip)-4:]+"]:443")) {
				t.Errorf("narrow terminal destination = %q", got)
			}
		}
	}
}
