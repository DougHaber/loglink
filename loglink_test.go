package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/csv"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSelectors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want selection
	}{
		{nil, selection{categoryTCP: true, categoryUDP: true}},
		{[]string{"--view", "events"}, selection{true, true, true, true, true, true}},
		{[]string{"-t"}, selection{categoryTCP: true}},
		{[]string{"-u"}, selection{categoryUDP: true}},
		{[]string{"-d"}, selection{categoryDNS: true}},
		{[]string{"-T"}, selection{categoryTLS: true}},
		{[]string{"-H"}, selection{categoryHTTP: true}},
		{[]string{"-q"}, selection{categoryQUIC: true}},
		{[]string{"--tcp=true", "-t", "--dns=1"}, selection{categoryTCP: true, categoryDNS: true}},
		{[]string{"-tdt"}, selection{categoryTCP: true, categoryDNS: true}},
		{[]string{"--dns", "--tcp"}, selection{categoryTCP: true, categoryDNS: true}},
	} {
		o, err := parse(tc.args)
		if err != nil || o.selected != tc.want {
			t.Errorf("parse(%v): selected %v, error %v; want %v", tc.args, o.selected, err, tc.want)
		}
	}
	for _, arg := range []string{"--internet", "--internet_only", "-thing", "-test.example", "-ttest.example"} {
		if _, err := parse([]string{arg}); err == nil {
			t.Fatal(arg)
		}
	}
}
func TestRejectFalseSelectors(t *testing.T) {
	for _, args := range [][]string{
		{"--tcp=false"}, {"--view", "events", "--tcp=false"},
		{"-u=0"}, {"--tcp", "--tcp=false"}, {"--tcp=false", "--tcp"},
		{"-td", "--dns=false"}, {"--quic=invalid"},
	} {
		if _, err := parse(args); err == nil {
			t.Errorf("parse(%v) succeeded", args)
		}
	}
}

func TestLiteralTestSwitch(t *testing.T) {
	for _, args := range [][]string{{"--process", "-test.example"}, {"-tP", "-test.example"}, {"--", "program", "-test.example"}} {
		if _, err := parse(args); err != nil {
			t.Errorf("parse(%v): %v", args, err)
		}
	}
}
func TestOwnerOutput(t *testing.T) {
	e := event{User: "alice", UID: 42, Source: netip.MustParseAddr("127.0.0.1"), Destination: netip.MustParseAddr("::1")}
	for _, format := range []string{"table", "detail", "json", "csv", "tsv"} {
		var b bytes.Buffer
		o := options{color: "always", format: format}
		newOutput(o, &b).write(e)
		if !strings.Contains(b.String(), "alice") || strings.Contains(b.String(), shade("alice")) != one(format, "table", "detail") {
			t.Fatal(b.String())
		}
	}
}
func TestUDP(t *testing.T) {
	o, _ := parse([]string{"--view", "events"})
	var got []event
	p := newEngine(o, func(e event) { got = append(got, e) })
	e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("1.1.1.1")}
	w := watchEvent{Kind: 3}
	p.consume(w, e)
	e.Time = e.Time.Add(time.Second)
	p.consume(w, e)
	e.Time = e.Time.Add(time.Minute)
	p.consume(w, e)
	if len(got) != 2 || !strings.Contains(got[1].Detail, "1 suppressed") {
		t.Fatal(got)
	}
}
func TestDNS(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		o, _ := parse([]string{"--view", "events"})
		var got []event
		p := newEngine(o, func(e event) { got = append(got, e) })
		name := dnsmessage.MustNewName("example.org.")
		m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		e := event{Time: time.Now(), Source: netip.MustParseAddr("::1"), Destination: netip.MustParseAddr("::1"), SourcePort: 1234, DestinationPort: 53}
		data, _ := m.Pack()
		p.dns(watchEvent{}, e, data, true, tcp)
		m.Response = true
		e.SourcePort, e.DestinationPort = 53, 1234
		data, _ = m.Pack()
		p.dns(watchEvent{}, e, data, true, tcp)
		if len(got) != 1 || len(p.pending) != 0 {
			t.Fatal(got)
		}
	}
}

func TestSplitHTTPAndKeepAlive(t *testing.T) {
	o, _ := parse([]string{"--view", "events"})
	var got []event
	p := newEngine(o, func(e event) { got = append(got, e) })
	w := watchEvent{Kind: 5}
	e := event{Destination: netip.MustParseAddr("1.1.1.1")}
	for _, part := range []string{"GE", "T /a HTTP/1.1\r\nHost: test\r\n\r\nGET /b HTTP/1.1\r\nHost: test\r\n\r\n"} {
		w.Captured = uint32(copy(w.Data[:], part))
		w.Size = w.Captured
		p.consume(w, e)
	}
	if len(got) != 2 || got[1].Detail != "GET test/b" {
		t.Fatal(got)
	}
}

func clientHelloRecord(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}).Handshake()
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(header, body...)
}
func TestClientHello(t *testing.T) {
	record := clientHelloRecord(t, "example.org")
	if _, n, ok := hello(record[:len(record)-1]); ok || n != 0 {
		t.Fatal(n)
	}
	if _, _, ok := hello([]byte{22, 3, 3, 0, 4, 1, 0, 0, 0}); ok {
		t.Fatal("recognized malformed ClientHello")
	}
	if got, n, ok := hello(record); !ok || got != "sni=example.org" || n != len(record) {
		t.Fatal(got, n)
	}
}

func TestTableWidthsAndDNS(t *testing.T) {
	e := event{User: "systemd-resolve", Process: "resolver", PID: 1126, UID: 101, Event: "DNS",
		Source: netip.MustParseAddr("127.0.0.1"), Destination: netip.MustParseAddr("192.168.1.1"),
		SourcePort: 14102, DestinationPort: 53, Detail: strings.Repeat("answer, ", 20) + " (15ms)"}
	var plain, colored bytes.Buffer
	newOutput(options{}, &plain).write(e)
	newOutput(options{color: "always"}, &colored).write(e)
	lines := strings.Split(plain.String(), "\n")
	if !strings.HasPrefix(lines[1][19:], "  DNS") || strings.Index(lines[0], "PROCESS") != strings.Index(lines[1], "resolver") ||
		!strings.Contains(lines[1], "… (15ms)") {
		t.Fatal(lines)
	}
	for _, field := range []string{"1126", "101", "resolver"} {
		if !strings.Contains(colored.String(), shade(field)) {
			t.Fatal(field, colored.String())
		}
	}
	if !strings.Contains(colored.String(), eventShade("DNS")) {
		t.Fatal(colored.String())
	}
	var full bytes.Buffer
	o, err := parse([]string{"--full-dns"})
	if err != nil {
		t.Fatal(err)
	}
	newOutput(o, &full).write(e)
	if !strings.Contains(full.String(), e.Detail) {
		t.Fatal(full.String())
	}
}

func TestEndpointColors(t *testing.T) {
	var b bytes.Buffer
	out := newOutput(options{color: "always", format: "table"}, &b)
	out.ephemeral = portRange{40000, 50000}
	e := event{Source: netip.MustParseAddr("fd00::1"), Destination: netip.MustParseAddr("1.1.1.1"),
		SourcePort: 40000, DestinationPort: 53}
	out.write(e)
	for _, want := range []string{"[" + paletteShade("fd00::1", privatePalette) + "]", "\x1b[2m40000\x1b[0m",
		shade("1.1.1.1"), "\x1b[38;5;141m53\x1b[0m"} {
		if !strings.Contains(b.String(), want) {
			t.Fatal(b.String())
		}
	}
	if got := out.ephemeral.shade(3123); got != "\x1b[1m"+shade("3123") {
		t.Fatal(got)
	}
}

func TestPrivateColorsAndSingleHeader(t *testing.T) {
	for _, disable := range []bool{false, true} {
		args := []string{"--color", "always"}
		if disable {
			args = append(args, "--no-dim-private")
		}
		o, err := parse(args)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		out := newOutput(o, &b)
		ip := netip.MustParseAddr("127.0.0.1")
		e := event{Source: ip, Destination: netip.MustParseAddr("1.1.1.1")}
		out.write(e)
		e.User = strings.Repeat("x", 32)
		out.write(e)
		want := paletteShade(ip.String(), privatePalette)
		if disable {
			want = shade(ip.String())
		}
		if strings.Count(b.String(), "TIME") != 1 || !strings.Contains(b.String(), want) {
			t.Fatal(b.String())
		}
	}
}

func TestConnectionHost(t *testing.T) {
	o, _ := parse(nil)
	var got []event
	p := newEngine(o, func(e event) { got = append(got, e) })
	e := event{Time: time.Now(), PID: 10, Destination: netip.MustParseAddr("1.1.1.1"), DestinationPort: 443}
	w := watchEvent{Kind: 1}
	p.remember(0, 10, e.Destination, "dns.example", e.Time.Add(time.Minute))
	p.consume(w, e)
	k := flow{peer: netip.AddrPortFrom(e.Destination, 443), kind: 5}
	p.observe(k, e, "TLS", "sni.example")
	p.consume(w, e)
	p.observe(k, e, "TLS", "outer-sni=cover.example")
	p.consume(w, e)
	p.flushConnections(e.Time.Add(enrichmentWindow))
	if len(got) != 3 || got[0].Host != "sni.example" || got[1].Host != "≈dns.example" || got[2].Host != "≈dns.example" {
		t.Fatal(got)
	}
}

func TestOutputFlagsAndCommandColumn(t *testing.T) {
	o, err := parse([]string{"-TD", "-U", "0", "-V", "connections", "-C", "always", "-o", "table", "--app", "--cmdline"})
	if err != nil || !o.selected[categoryTLS] || !o.fullDNS || !o.filterUID || o.uid != 0 {
		t.Fatal(o, err)
	}
	var b bytes.Buffer
	e := event{Event: "TCP", App: "TLS", Host: "example.org"}
	e.setCommand("/path with spaces/bin/curl\x00example.org")
	newOutput(o, &b).write(e)
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "COMMAND") || !strings.Contains(lines[1], shade("TLS")) ||
		!strings.Contains(lines[1], shade("curl")+" example.org") || strings.Contains(lines[0], "PROCESS") || strings.Contains(lines[1], "/path") {
		t.Fatal(b.String())
	}
}

func TestCapturedCommandAfterExit(t *testing.T) {
	w := watchEvent{Pid: 0}
	w.ArgvSize = uint32(copy(w.Argv[:], "curl\x00example.org\x00"))
	if got := capturedCommand(&w, false); got != "curl\x00example.org" {
		t.Fatal(got)
	}
	for i := range w.Argv {
		w.Argv[i] = 'x'
	}
	w.ArgvSize = uint32(len(w.Argv) + 1)
	if got := capturedCommand(&w, false); got != strings.Repeat("x", len(w.Argv))+"…" {
		t.Fatal(got)
	}
}

func TestJSONIncludesCommandByDefault(t *testing.T) {
	for _, args := range [][]string{{"--json"}, {"-o", "json"}} {
		o, err := parse(args)
		if err != nil || !o.cmdline || !o.app {
			t.Fatal(args, o, err)
		}
		e := event{Process: "codex", App: "TLS"}
		e.setCommand("/opt/releases/bin/codex\x00app-server\x00daemon")
		var b bytes.Buffer
		newOutput(o, &b).write(e)
		if !strings.Contains(b.String(), `"command":"/opt/releases/bin/codex app-server daemon"`) ||
			!strings.Contains(b.String(), `"process":"codex"`) {
			t.Fatal(b.String())
		}
	}
}

func TestNoColor(t *testing.T) {
	for _, tc := range []struct {
		env  string
		args []string
		want string
	}{
		{"", nil, "auto"},
		{"0", nil, "never"},
		{"1", []string{"--color=always"}, "always"},
		{"1", []string{"-C", "auto"}, "auto"},
	} {
		t.Setenv("NO_COLOR", tc.env)
		o, err := parse(tc.args)
		if err != nil || o.color != tc.want {
			t.Fatalf("NO_COLOR=%q args=%v: got color %q, err %v; want %q", tc.env, tc.args, o.color, err, tc.want)
		}
	}
}

func TestPort53Selection(t *testing.T) {
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	data, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, flags, want string
		connect, payload  uint16
		local, remote     uint16
		data              []byte
	}{
		{"resolver dial", "-t", "TCP", 1, 5, 49152, 53, data},
		{"resolver accept", "-t", "TCP", 2, 6, 53, 49152, data},
		{"resolver query", "-d", "DNS_QUERY", 1, 5, 49152, 53, data},
		{"resolver dial and query", "-td", "DNS_QUERY TCP", 1, 5, 49152, 53, data},
		{"UDP query", "-ud", "DNS_QUERY", 0, 3, 49152, 53, data},
		{"other UDP payload", "-ud", "UDP", 0, 3, 49152, 53, []byte("hello")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parse([]string{tc.flags, "--dns-mode", "split"})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			p := newEngine(o, func(e event) { got = append(got, e.Event) })
			e := event{Time: time.Unix(100, 0), Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: tc.local, DestinationPort: tc.remote}
			payload := tc.data
			if tc.connect != 0 {
				p.consume(watchEvent{Kind: tc.connect}, e)
				payload = append(binary.BigEndian.AppendUint16(nil, uint16(len(payload))), payload...)
			}
			w := watchEvent{Kind: tc.payload}
			w.Captured = uint32(copy(w.Data[:], payload))
			w.Size = w.Captured
			p.consume(w, e)
			p.flushConnections(time.Time{})
			if strings.Join(got, " ") != tc.want {
				t.Fatalf("got %v, want %s", got, tc.want)
			}
		})
	}
}

func capturedPayload(kind uint16, data []byte) watchEvent {
	w := watchEvent{Kind: kind, Size: uint32(len(data))}
	w.Captured = uint32(copy(w.Data[:], data))
	return w
}

func TestTLSConnectionTiming(t *testing.T) {
	for _, tc := range []struct {
		name, sni string
		delay     time.Duration
		app, host string
	}{
		{"buffered named hello", "example.org", time.Millisecond, "TLS", "example.org"},
		{"buffered unnamed hello", "", time.Millisecond, "TLS", "≈cached.example"},
		{"late hello", "example.org", enrichmentWindow + time.Millisecond, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parse([]string{"-tT", "--app"})
			if err != nil {
				t.Fatal(err)
			}
			var got []event
			p := newEngine(o, func(e event) { got = append(got, e) })
			e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("1.1.1.1"), DestinationPort: 443}
			if tc.sni == "" {
				p.remember(0, e.PID, e.Destination, "cached.example", e.Time.Add(time.Minute))
			}
			p.consume(watchEvent{Kind: 1}, e)
			e.Time = e.Time.Add(tc.delay)
			p.consume(capturedPayload(5, clientHelloRecord(t, tc.sni)), e)
			p.finishCapture()
			if len(got) != 2 || got[0].Event != "TCP" || got[0].App != tc.app || got[0].Host != tc.host || got[1].Event != "TLS" {
				t.Fatalf("rows: %+v", got)
			}
		})
	}
}

func TestDNSCaptureEnd(t *testing.T) {
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		flags        []string
		expire       bool
		kind, suffix string
	}{
		{"summary", []string{"-d"}, false, "DNS", "(no reply observed before capture ended)"},
		{"timeout", []string{"-d"}, true, "DNS", "(unanswered)"},
		{"split", []string{"-d", "--dns-mode", "split"}, false, "DNS_QUERY", "example.org"},
		{"hidden", []string{"-dI"}, false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parse(tc.flags)
			if err != nil {
				t.Fatal(err)
			}
			var got []event
			p := newEngine(o, func(e event) { got = append(got, e) })
			e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("10.0.0.1"), DestinationPort: 53}
			p.consume(capturedPayload(3, data), e)
			if tc.expire {
				p.advance(e.Time.Add(5 * time.Second))
			}
			p.finishCapture()
			p.finishCapture()
			if len(p.pending) != 0 {
				t.Fatal("pending queries left after shutdown")
			}
			if tc.kind == "" && len(got) == 0 {
				return
			}
			if len(got) != 1 || got[0].Event != tc.kind || !strings.HasSuffix(got[0].Detail, tc.suffix) {
				t.Fatalf("rows: %+v", got)
			}
		})
	}
}

func TestHiddenDNSReplyEnrichesPublicConnection(t *testing.T) {
	o, err := parse([]string{"-tdI"})
	if err != nil {
		t.Fatal(err)
	}
	var got []event
	p := newEngine(o, func(e event) { got = append(got, e) })
	name := dnsmessage.MustNewName("example.org.")
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	e := event{Time: time.Unix(100, 0), PID: 42, Source: netip.MustParseAddr("10.0.0.2"), Destination: netip.MustParseAddr("10.0.0.1"), SourcePort: 12345, DestinationPort: 53}
	for _, kind := range []uint16{3, 4} {
		if kind == 4 {
			m.Response = true
			alias := dnsmessage.MustNewName("Alias.example.org.")
			header := func(n dnsmessage.Name) dnsmessage.ResourceHeader {
				return dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}
			}
			m.Answers = []dnsmessage.Resource{
				{Header: header(alias), Body: &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}},
				{Header: header(dnsmessage.MustNewName("unrelated.org.")), Body: &dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}}},
				{Header: header(name), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias.example.org.")}},
			}
		}
		data, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		p.consume(capturedPayload(kind, data), e)
	}
	e.Destination = netip.MustParseAddr("1.1.1.1")
	e.DestinationPort = 443
	p.consume(watchEvent{Kind: 1}, e)
	p.advance(e.Time.Add(enrichmentWindow))
	if len(got) != 1 || got[0].Event != "TCP" || got[0].Host != "≈example.org" {
		t.Fatalf("rows: %+v", got)
	}
	e.Destination = netip.MustParseAddr("8.8.8.8")
	p.consume(watchEvent{Kind: tcpConnect}, e)
	p.advance(e.Time.Add(enrichmentWindow))
	if len(got) != 2 || got[1].Host != "" || p.hint(0, e.Destination, e.Time) != "" {
		t.Fatalf("unrelated DNS answer supplied a hint: %+v", got)
	}

}

func TestDelimitedControlCharacters(t *testing.T) {
	for _, format := range []string{"csv", "tsv"} {
		var buf bytes.Buffer
		out := newOutput(options{format: format, color: "always"}, &buf)
		out.write(event{Command: "arg,\tline\n\x1b[31mred"})
		r := csv.NewReader(&buf)
		if format == "tsv" {
			r.Comma = '\t'
		}
		rows, err := r.ReadAll()
		if err != nil || len(rows) != 2 || rows[1][11] != "arg,\tline\n�[31mred" {
			t.Fatalf("%s: rows %q, err %v", format, rows, err)
		}
	}
}

func TestDNSPendingLimit(t *testing.T) {
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	for _, mode := range []string{"summary", "split"} {
		t.Run(mode, func(t *testing.T) {
			o, err := parse([]string{"-d", "--dns-mode", mode})
			if err != nil {
				t.Fatal(err)
			}
			var got []event
			p := newEngine(o, func(e event) { got = append(got, e) })
			e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("10.0.0.1"), DestinationPort: 53}
			for i := 0; i <= maxPendingDNS; i++ {
				m.ID = uint16(i)
				data, err := m.Pack()
				if err != nil {
					t.Fatal(err)
				}
				e.PID = uint32(i + 1)
				p.consume(capturedPayload(udpSend, data), e)
			}
			if len(p.pending) != maxPendingDNS || p.pendingOrder.Len() != maxPendingDNS {
				t.Fatal("pending limit not enforced")
			}
			if mode == "summary" && (len(got) != 1 || got[0].PID != 1 || !strings.Contains(got[0].Detail, "tracking limit")) {
				t.Fatal("missing capacity summary for oldest query")
			}
			p.finishCapture()
			if len(got) != maxPendingDNS+1 || p.pendingOrder.Len() != 0 {
				t.Fatalf("finished with %d rows and %d pending", len(got), p.pendingOrder.Len())
			}
		})
	}
}

func TestPublicSpecialPurposePeers(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"192.0.0.8", false}, {"192.0.0.9", true}, {"192.0.0.10", true}, {"192.0.0.11", false},
		{"::ffff:192.0.0.9", true}, {"::ffff:192.0.0.8", false},
		{"2001:1::3", true}, {"2001:1::4", false}, {"2001:3::123", true}, {"2001:2::123", false},
		{"64:ff9b::1", true}, {"64:ff9b:1::1", false}, {"3fff:fff::1", false}, {"3fff:1000::1", true},
		{"100:0:0:1::1", false}, {"5f00::1", false},
	} {
		if got := public(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("public(%s) = %t, want %t", tc.ip, got, tc.want)
		}
	}
}

func TestDNSCaseInsensitiveCorrelation(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			o, _ := parse([]string{"-d"})
			var rows []event
			p := newEngine(o, func(e event) { rows = append(rows, e) })
			ip := netip.MustParseAddr("192.0.2.9")
			client := event{Time: time.Unix(100, 0), PID: 42, Source: netip.MustParseAddr("127.0.0.1"), SourcePort: 1234, Destination: netip.MustParseAddr("127.0.0.2"), DestinationPort: 53}
			server := client
			server.Source, server.Destination = client.Destination, client.Source
			server.SourcePort, server.DestinationPort = 53, 1234
			server.Time = client.Time.Add(time.Millisecond)
			for _, pair := range [][2]string{{"Example.org.", "EXAMPLE.Org."}, {"EXample.ORG.", "example.org."}} {
				q := dnsmessage.Question{Name: dnsmessage.MustNewName(pair[0]), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
				m := dnsmessage.Message{Questions: []dnsmessage.Question{q}}
				for _, e := range []event{client, server} {
					if e.SourcePort == 53 {
						m.Response = true
						m.Questions[0].Name = dnsmessage.MustNewName(pair[1])
						m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: ip.As4()}}}
					}
					data, err := m.Pack()
					if err != nil {
						t.Fatal(err)
					}
					p.dns(watchEvent{}, e, data, true, transport == "tcp")
				}
			}
			p.finishCapture()
			if len(rows) != 2 || rows[0].Time != client.Time || !strings.Contains(rows[0].Detail, "(1ms)") {
				t.Fatalf("summaries: %+v", rows)
			}
			if got := p.connectionHost(flow{peer: netip.AddrPortFrom(ip, 443)}, client); got != "≈example.org" {
				t.Fatal(got)
			}
			if got := p.hint(0, ip, server.Time); got != "dns≈example.org" {
				t.Fatal(got)
			}
		})
	}
}
