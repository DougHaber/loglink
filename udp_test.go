package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestSharedUDPSocketDisplayFilter(t *testing.T) {
	for _, view := range []string{"connections", "events"} {
		for _, filter := range [][]string{{"--pid", "2"}, {"--user", "2"}, {"--process", "child"}} {
			t.Run(view+"/"+filter[0], func(t *testing.T) {
				o, err := parse(append([]string{"--view", view}, filter...))
				if err != nil {
					t.Fatal(err)
				}
				var got []event
				p := newEngine(o, func(e event) {
					if o.matches(e) {
						got = append(got, e)
					}
				})
				e := event{Time: time.Unix(100, 0), PID: 1, UID: 1, Process: "parent", Destination: netip.MustParseAddr("192.0.2.1")}
				w := watchEvent{Kind: 3, Socket: 1}
				p.consume(w, e)
				e.Time = e.Time.Add(time.Second)
				e.PID, e.UID, e.Process = 2, 2, "child"
				p.consume(w, e)
				p.consume(w, e)
				p.finishCapture()
				if len(got) != 1 || got[0].PID != 2 {
					t.Fatalf("rows: %+v", got)
				}
			})
		}
	}
}

func TestUDPNewSocketSamePeer(t *testing.T) {
	for _, view := range []string{"connections", "events"} {
		o, err := parse([]string{"--udp", "--view", view})
		if err != nil {
			t.Fatal(err)
		}
		var rows []event
		p := newEngine(o, func(e event) { rows = append(rows, e) })
		e := event{Time: time.Unix(100, 0), Destination: netip.MustParseAddr("192.0.2.1"), DestinationPort: 123}
		for _, inode := range []uint64{41, 41, 42} {
			p.consume(watchEvent{Kind: udpSend, Socket: inode}, e)
			e.Time = e.Time.Add(time.Millisecond)
		}
		p.finishCapture()
		if len(rows) != 2 {
			t.Errorf("%s: got %d rows, want two socket lifetimes", view, len(rows))
		}
	}
}
