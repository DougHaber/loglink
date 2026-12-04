package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestHTTPUploadEnrichment(t *testing.T) {
	const embedded = "GET /body HTTP/1.1\r\nHost: example.org\r\n\r\n"
	for _, tc := range []struct {
		name, framing string
		fragments     []string
		missing       uint32
	}{
		{"malformed chunk", "Transfer-Encoding: chunked", []string{"bad-size\r\n"}, 0},
		{"fixed", "Content-Length: 70000", []string{embedded}, uint32(70000 - len(embedded))},
		{"chunked", "Transfer-Encoding: chunked", []string{"3;ext=x\r", "\nabc", "\r\n0\r\nX-Foo: yes\r", "\n\r\n"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parse([]string{"-tH"})
			if err != nil {
				t.Fatal(err)
			}
			var rows []event
			p := newEngine(o, func(e event) { rows = append(rows, e) })
			e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("192.0.2.1")}
			p.consume(watchEvent{Kind: 1, Socket: 1}, e)
			send := func(data string, missing uint32) {
				w := watchEvent{Kind: 5, Socket: 1}
				w.Captured = uint32(copy(w.Data[:], data))
				w.Size = w.Captured + missing
				p.consume(w, e)
			}
			send("POST /upload HTTP/1.1\r\nHost: example.org\r\n"+tc.framing+"\r\n\r\n", 0)
			if len(rows) != 2 || rows[0].Event != "TCP" || rows[0].Host != "example.org" || rows[1].Event != "HTTP" {
				t.Fatalf("at headers: %+v", rows)
			}
			e.Time = e.Time.Add(time.Second)
			for _, part := range tc.fragments {
				send(part, tc.missing)
			}
			send("GET /next HTTP/1.1\r\nHost: example.org\r\n\r\n", 0)
			if len(rows) != 3 || !strings.HasSuffix(rows[2].Detail, "/next") {
				t.Fatalf("after upload: %+v", rows)
			}
		})
	}
}

func TestHTTPResponseDirection(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		open, request, response uint16
	}{
		{"outbound", tcpConnect, tcpSend, tcpReceive},
		{"accepted", tcpAccept, tcpReceive, tcpSend},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, _ := parse([]string{"-tH"})
			var rows []event
			p := newEngine(o, func(e event) { rows = append(rows, e) })
			e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("192.0.2.1")}
			p.consume(watchEvent{Kind: tc.open}, e)
			p.consume(capturedPayload(tc.request, []byte("HTTP/1.1 200 OK\r\n")), e) // upload fragment
			p.consume(watchEvent{Kind: tc.response, Size: 128}, e)                   // status line went uncaptured
			p.consume(capturedPayload(tc.response, []byte("GET /example HTTP/1.1\r\nHost: embedded.example\r\n\r\n")), e)
			p.consume(capturedPayload(tc.request, []byte("GET /next HTTP/1.1\r\nHost: real.example\r\n\r\n")), e)
			if len(rows) != 2 || rows[0].Host != "real.example" || rows[1].Detail != "GET real.example/next" {
				t.Fatalf("rows: %+v", rows)
			}
		})
	}
}

func TestHTTPResponseOnExistingConnection(t *testing.T) {
	o, _ := parse([]string{"-H"})
	var rows []event
	p := newEngine(o, func(e event) { rows = append(rows, e) })
	e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("192.0.2.1")}
	for _, piece := range []string{"HTTP/", "1.1 2", "00 OK\r\n\r\n"} {
		p.consume(capturedPayload(tcpReceive, []byte(piece)), e)
	}
	e.Time = e.Time.Add(3 * time.Minute)
	request := []byte("GET /example HTTP/1.1\r\nHost: example.org\r\n\r\n")
	p.consume(capturedPayload(tcpReceive, request), e)
	p.consume(capturedPayload(tcpSend, request), e)
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
}

// Midstream request-like data alone cannot establish the direction.
func TestHTTPMidstreamUploadExample(t *testing.T) {
	o, _ := parse([]string{"-H"})
	var rows []event
	p := newEngine(o, func(e event) { rows = append(rows, e) })
	e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("192.0.2.1")}
	p.consume(capturedPayload(tcpReceive, []byte("POST /embedded HTTP/1.1\r\nHost: sample\r\nContent-Length: 4096\r\n\r\n")), e)
	p.consume(capturedPayload(tcpSend, []byte("GET /real HTTP/1.1\r\nHost: example.org\r\n\r\n")), e)
	if len(rows) != 2 || rows[1].Detail != "GET example.org/real" {
		t.Fatal(rows)
	}
}
