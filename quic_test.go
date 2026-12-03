package main

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestQUICClientInitial(t *testing.T) {
	for file, version := range map[string]string{"rfc9001": "v1", "rfc9369": "v2"} {
		packet, err := os.ReadFile("testdata/" + file + "-initial.bin")
		if err != nil {
			t.Fatal(err)
		}
		o, err := parse([]string{"-q"})
		if err != nil {
			t.Fatal(err)
		}
		var got []event
		p := newEngine(o, func(e event) { got = append(got, e) })
		e := event{Time: time.Now(), Destination: netip.MustParseAddr("1.1.1.1"), DestinationPort: 443}
		w := watchEvent{Kind: 3, Size: uint32(len(packet)), Captured: uint32(len(packet))}
		copy(w.Data[:], packet)
		w.Data[len(packet)-1] ^= 1
		p.consume(w, e)
		if len(p.initials) != 0 || len(got) != 0 {
			t.Fatal("accepted invalid authentication tag")
		}
		copy(w.Data[:], packet)
		p.consume(w, e)
		p.consume(w, e)
		if len(got) != 1 || got[0].Event != "QUIC" || got[0].Detail != version+" sni=example.com alpn=alpn" {
			t.Fatal(got)
		}
	}
}

func TestCryptoReassembly(t *testing.T) {
	var s initialState
	s.frames(wire{6, 2, 2, 'c', 'd'})
	s.frames(wire{6, 2, 2, 'c', 'd'})
	if s.contiguous != 0 {
		t.Fatal(s.contiguous)
	}
	s.frames(wire{6, 0, 2, 'a', 'b'})
	if s.contiguous != 4 || string(s.data) != "abcd" {
		t.Fatal(s)
	}
}

func TestTimestampGray(t *testing.T) {
	for _, format := range []string{"table", "detail", "json", "csv", "tsv"} {
		var b bytes.Buffer
		newOutput(options{format: format, color: "always"}, &b).write(event{Time: time.Now()})
		if strings.Contains(b.String(), "\x1b[38;5;242m") != one(format, "table", "detail") {
			t.Fatal(format, b.String())
		}
	}
}

func TestConnectionQUICAndReply(t *testing.T) {
	packet, err := os.ReadFile("testdata/rfc9001-initial.bin")
	if err != nil {
		t.Fatal(err)
	}
	o, _ := parse([]string{"--app"})
	var got []event
	p := newEngine(o, func(e event) { got = append(got, e) })
	e := event{Time: time.Now(), Destination: netip.MustParseAddr("1.1.1.1"), DestinationPort: 443}
	w := watchEvent{Kind: 3, Captured: uint32(len(packet)), Size: uint32(len(packet))}
	copy(w.Data[:], packet)
	p.consume(w, e)
	w.Kind = 4
	w.Captured = 0
	p.consume(w, e)
	p.flushConnections(time.Time{})
	if len(got) != 1 || got[0].Event != "UDP" || got[0].Host != "example.com" || got[0].App != "QUIC" {
		t.Fatal(got)
	}
}
