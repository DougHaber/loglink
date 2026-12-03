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
