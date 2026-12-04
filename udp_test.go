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

func TestUDPHistoryEvictsLeastRecentlyObserved(t *testing.T) {
	for _, view := range []string{"connections", "events"} {
		t.Run(view, func(t *testing.T) {
			o, err := parse([]string{"--udp", "--view", view, "--udp-idle", "10s"})
			if err != nil {
				t.Fatal(err)
			}
			var rows []event
			p := newEngine(o, func(e event) { rows = append(rows, e) })
			p.udpLimit = 2
			peer := netip.MustParseAddr("192.0.2.1")
			send := func(second int64, port uint16) {
				p.consume(watchEvent{Kind: udpSend, Socket: 1}, event{
					Time: time.Unix(100+second, 0), Destination: peer, DestinationPort: port,
				})
			}
			send(0, 1)
			send(1, 2)
			send(2, 1) // A suppressed hit makes peer 1 newer than peer 2.
			send(3, 3)
			send(4, 1)
			send(5, 2) // Peer 2 was evicted and must be shown again.
			send(14, 1)
			p.finishCapture()
			want := []uint16{1, 2, 3, 2, 1}
			if len(rows) != len(want) {
				t.Fatalf("got %d rows, want %d: %+v", len(rows), len(want), rows)
			}
			for i, port := range want {
				if rows[i].DestinationPort != port {
					t.Fatalf("row %d: got port %d, want %d", i, rows[i].DestinationPort, port)
				}
			}
			if view == "events" && rows[4].Detail != "last seen 10s ago, 2 suppressed" {
				t.Errorf("unexpected suppression detail %q", rows[4].Detail)
			}
		})
	}
}
