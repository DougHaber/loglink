package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"

	"hash/fnv"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"
	"golang.org/x/sys/unix"
)

type output struct {
	terminal      *os.File
	ephemeral     portRange
	widths        [8]int
	o             options
	w             io.Writer
	csv           *csv.Writer
	color, header bool
	start         time.Time
	err           error
}

func newOutput(o options, w io.Writer) *output {
	tty := false
	if file, ok := w.(*os.File); ok {
		_, err := unix.IoctlGetTermios(int(file.Fd()), unix.TCGETS)
		tty = err == nil
	}
	out := &output{widths: [8]int{19, 10, 7, 7, 15, 16, 24, 24}, o: o, w: w, color: o.color == "always" || o.color == "auto" && tty, start: time.Now()}
	if tty {
		out.terminal = w.(*os.File)
	}
	if out.color && one(o.format, "table", "detail", "") {
		out.ephemeral = localPortRange()
	}
	if one(o.format, "csv", "tsv") {
		out.csv = csv.NewWriter(w)
		if o.format == "tsv" {
			out.csv.Comma = '\t'
		}
	}
	return out
}
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '�'
		}
		return r
	}, s)
}

var regularPalette = [...]int{38, 39, 44, 45, 69, 75, 78, 80, 105, 111, 141, 147}
var privatePalette = [...]int{239, 240, 241, 242, 243, 244, 240, 242, 239, 243, 241, 244}

func shade(s string) string { return paletteShade(s, regularPalette) }

func paletteShade(s string, palette [12]int) string {
	h := fnv.New32a()
	_, _ = io.WriteString(h, s)
	return fmt.Sprintf("\x1b[38;5;%dm%s\x1b[0m", palette[h.Sum32()%12], s)
}

type portRange struct{ first, last uint16 }

func localPortRange() portRange {
	var r portRange
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err == nil {
		_, err = fmt.Sscan(string(data), &r.first, &r.last)
		if err == nil && r.first > 0 && r.first <= r.last {
			return r
		}
	}
	return portRange{49152, 65535}
}

func (r portRange) shade(port uint16) string {
	text := strconv.Itoa(int(port))
	var color int
	switch port {
	case 22:
		color = 80
	case 53, 853:
		color = 141
	case 80, 8080:
		color = 75
	case 443, 8443:
		color = 39
	case 123:
		color = 78
	default:
		if port >= r.first && port <= r.last {
			return "\x1b[2m" + text + "\x1b[0m"
		}
		return "\x1b[1m" + shade(text)
	}
	return fmt.Sprintf("\x1b[38;5;%dm%s\x1b[0m", color, text)
}

// Give common event families distinct hues so their labels stay easy to scan.
func eventShade(label string) string {
	var color int
	switch label {
	case "TCP", "CONNECT", "ACCEPT":
		color = 39
	case "UDP":
		color = 78
	case "DNS", "DNS_QUERY", "DNS_REPLY":
		color = 141
	case "QUIC":
		color = 147
	case "TLS":
		color = 45
	case "HTTP":
		color = 111
	default:
		return shade(label)
	}
	return fmt.Sprintf("\x1b[38;5;%dm%s\x1b[0m", color, label)
}

func (out *output) writeDelimited(e event, pid, uid string) {
	if !out.header {
		columns := strings.Fields("time event pid uid user process source source_port destination destination_port detail command")
		if out.o.view == "connections" {
			columns = append(columns, "host")
			if out.o.app {
				columns = append(columns, "app")
			}
		}
		out.err = out.csv.Write(columns)
		out.header = true
	}
	if out.err == nil {
		values := []string{e.Time.Format(time.RFC3339Nano), e.Event, pid, uid, e.User, e.Process, e.Source.String(),
			strconv.Itoa(int(e.SourcePort)), e.Destination.String(), strconv.Itoa(int(e.DestinationPort)), e.Detail, e.Command}
		if out.o.view == "connections" {
			values = append(values, e.Host)
			if out.o.app {
				values = append(values, e.App)
			}
		}
		for i, value := range values {
			values[i] = strings.Map(func(r rune) rune {
				if r != '\t' && r != '\n' && r != '\r' && unicode.IsControl(r) {
					return '�'
				}
				return r
			}, value)
		}
		out.err = out.csv.Write(values)
	}
	out.csv.Flush()
	if out.err == nil {
		out.err = out.csv.Error()
	}
}

func (out *output) write(e event) {
	if out.err != nil {
		return
	}
	if out.o.format == "json" {
		out.err = json.NewEncoder(out.w).Encode(e)
		return
	}
	pid := strconv.FormatUint(uint64(e.PID), 10)
	uid := strconv.FormatUint(uint64(e.UID), 10)
	if out.csv != nil {
		out.writeDelimited(e, pid, uid)
		return
	}

	out.writeHuman(e, pid, uid)
}

func (out *output) paint(s string) string {
	if out.color {
		return shade(s)
	}
	return s
}

// A zero width requests the full endpoint.
func (out *output) endpoint(ip netip.Addr, port uint16, width int) string {
	if !ip.IsValid() && !out.color {
		return netip.AddrPortFrom(ip, port).String()
	}
	addr := ip.String()
	portText := strconv.Itoa(int(port))
	if out.color {
		palette := regularPalette
		scope := ip.Unmap()
		if !out.o.noDimPrivate && (scope.IsPrivate() || scope.IsLoopback() || scope.IsLinkLocalUnicast()) {
			palette = privatePalette
		}
		addr = paletteShade(addr, palette)
		portText = out.ephemeral.shade(port)
	}
	if width > 0 {
		available := width - 1 - ansi.StringWidth(portText)
		if ip.Is6() {
			available -= 2 // brackets
		}
		if n := ansi.StringWidth(addr); n > available {
			// Both endpoint column minima allow brackets, an ellipsis and :65535.
			keep := available - 1
			addr = ansi.Cut(addr, 0, (keep+1)/2) + "…" + ansi.Cut(addr, n-keep/2, n)
		}
	}
	if ip.Is6() {
		addr = "[" + addr + "]"
	}
	return addr + ":" + portText
}

func (out *output) writeHuman(e event, pid, uid string) {
	stamp := e.Time.Local().Format("2006-01-02 15:04:05")
	if out.o.millis {
		stamp += e.Time.Format(".000")
	}
	if out.o.relative {
		stamp = fmt.Sprintf("%.3f", e.Time.Sub(out.start).Seconds())
	}
	user, proc := clean(e.User), clean(e.Process)
	plain := [8]string{stamp, e.Event, pid, uid, user, proc,
		netip.AddrPortFrom(e.Source, e.SourcePort).String(), netip.AddrPortFrom(e.Destination, e.DestinationPort).String()}
	cells := [8]string{stamp, e.Event, out.paint(pid), out.paint(uid), out.paint(user), out.paint(proc)}
	if out.color {
		cells[0] = "\x1b[38;5;242m" + stamp + "\x1b[0m"
		cells[1] = eventShade(e.Event)
	}
	detail := clean(e.Detail)
	if out.o.view == "connections" && one(e.Event, "TCP", "UDP") {
		detail = clean(e.Host)
		if detail == "" {
			detail = "—"
			if out.color {
				detail = "\x1b[38;5;240m—\x1b[0m"
			}
		}
	}
	app := clean(e.App)
	coloredApp := app
	if app != "" {
		coloredApp = out.paint(app)
	}
	if out.o.format == "detail" {
		command := clean(e.Command)
		if command == "" && out.o.cmdline {
			command = "—"
		}
		var extra strings.Builder
		if out.showAppColumn() {
			fmt.Fprintf(&extra, "  App      %s\n", coloredApp)
		}
		if out.o.cmdline {
			fmt.Fprintf(&extra, "  Command  %s\n", command)
		}
		_, out.err = fmt.Fprintf(out.w, "%s  %s\n  Process  %s (%s)\n  User     %s (%s)\n  From     %s\n  To       %s\n%s  Detail   %s\n\n",
			cells[0], cells[1], cells[5], cells[2], cells[4], cells[3],
			out.endpoint(e.Source, e.SourcePort, 0), out.endpoint(e.Destination, e.DestinationPort, 0), extra.String(), detail)
		return
	}
	out.writeTable(e, plain, cells, detail, coloredApp)
}

func (out *output) showAppColumn() bool {
	return out.o.view == "connections" && out.o.app
}

func (out *output) writeTable(e event, plain, cells [8]string, detail, coloredApp string) {
	if !out.o.fullDNS && (strings.HasPrefix(e.Event, "DNS") || strings.HasPrefix(detail, "dns≈")) {
		suffix := ""
		if i := strings.LastIndex(detail, " ("); i >= 0 && strings.HasSuffix(detail, ")") {
			detail, suffix = detail[:i], detail[i:]
		}
		detail = runewidth.Truncate(detail, max(1, 80-runewidth.StringWidth(suffix)), "…") + suffix
	}
	headers := [8]string{"TIME", "EVENT", "PID", "UID", "USER", "PROCESS", "SOURCE", "DESTINATION"}
	if out.o.cmdline {
		headers[5] = "COMMAND"
		if e.executable != "" {
			name := clean(filepath.Base(e.executable))
			args := clean(strings.TrimPrefix(e.Command, e.executable))
			plain[5], cells[5] = name+args, out.paint(name)+args
		} else if plain[5] == "" {
			plain[5], cells[5] = "—", "—"
		}
	}
	lastHeader := "DETAIL"
	if out.o.view == "connections" && !out.o.selected[categoryDNS] && !out.o.selected[categoryTLS] && !out.o.selected[categoryHTTP] && !out.o.selected[categoryQUIC] {
		headers[1] = "PROTO"
		lastHeader = "HOST"
	} else if out.o.view == "connections" && (out.o.selected[categoryTCP] || out.o.selected[categoryUDP]) {
		lastHeader = "HOST / DETAIL"
	}

	sizes, screen := out.tableWidths(plain, headers[1] == "PROTO", max(len(lastHeader), ansi.StringWidth(detail)))
	cells[6] = out.endpoint(e.Source, e.SourcePort, sizes[6])
	cells[7] = out.endpoint(e.Destination, e.DestinationPort, sizes[7])
	labels, values := headers[:], cells[:]
	if out.showAppColumn() {
		labels = append(labels, "APP")
		values = append(values, coloredApp)
	}
	labels = append(labels, lastHeader)
	values = append(values, detail)
	render := func(row []string) string { return tableLine(row, sizes, screen, out.color) }
	if !out.header {
		_, out.err = fmt.Fprintln(out.w, render(labels))
		out.header = true
	}
	if out.err == nil {
		_, out.err = fmt.Fprintln(out.w, render(values))
	}
}

func (out *output) tableWidths(plain [8]string, proto bool, detailWidth int) ([]int, int) {
	screen := 0
	if out.terminal != nil {
		if size, err := unix.IoctlGetWinsize(int(out.terminal.Fd()), unix.TIOCGWINSZ); err == nil {
			screen = int(size.Col)
		}
	}
	if screen == 0 {
		for i, value := range plain {
			out.widths[i] = max(out.widths[i], ansi.StringWidth(value))
		}
	}
	widths := out.widths
	if screen > 0 {
		// A full IPv6 endpoint needs 39 address cells plus brackets and ":65535".
		widths = [8]int{19, 10, 7, 7, 12, 16, 47, 47}
		if proto {
			widths[1] = 5
		}
		if out.o.millis && !out.o.relative {
			widths[0] = 23
		}
		if out.o.cmdline {
			widths[5] = 32
		}
	}
	sizes := widths[:]
	minimum := []int{10, 3, 4, 3, 4, 7, 9, 11}
	if out.showAppColumn() {
		sizes = append(sizes, 5)
		minimum = append(minimum, 3)
	}
	sizes = append(sizes, detailWidth)
	minimum = append(minimum, 12)
	if screen > 0 {
		// Terminal column boundaries depend only on geometry and selected columns.
		last := len(sizes) - 1
		sizes[last] = 32
		if out.o.cmdline {
			available := screen - 2*(len(sizes)-1)
			for _, size := range sizes {
				available -= size
			}
			if available > 0 {
				// Share the remaining space between COMMAND and HOST / DETAIL.
				sizes[5] += available / 2
			}
		}
		fitColumns(sizes, minimum, screen)
	}
	return sizes, screen
}

// Shrink the widest surplus first, stopping at the supplied minima.
func fitColumns(widths, minimum []int, screen int) {
	used := 2 * (len(widths) - 1)
	for _, n := range widths {
		used += n
	}
	if used < screen {
		widths[len(widths)-1] += screen - used
		return
	}
	for used > screen {
		best, spare := 0, 0
		for i, n := range widths {
			if n-minimum[i] > spare {
				best, spare = i, n-minimum[i]
			}
		}
		if spare == 0 {
			return
		}

		widths[best]--
		used--
	}
}

func tableLine(cells []string, widths []int, screen int, color bool) string {
	tail := "…"
	if color {
		tail = "\x1b[38;5;245m…\x1b[0m"
	}
	for i, s := range cells {
		if screen > 0 {
			s = ansi.Truncate(s, widths[i], tail)
		}
		if i < len(cells)-1 {
			s += strings.Repeat(" ", max(0, widths[i]-ansi.StringWidth(s)))
		}
		cells[i] = s
	}
	line := strings.Join(cells, "  ")
	if screen > 0 {
		return ansi.Truncate(line, screen, tail)
	}
	return line
}
