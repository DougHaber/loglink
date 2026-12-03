package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// Run with LOGLINK_TEST_BPF=1 on a host with tracing privileges.
func TestTruncatedUDPReceive(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	var obj watchObjects
	if err := loadWatchObjects(&obj, nil); err != nil {
		t.Fatal(err)
	}
	defer obj.Close()
	r, err := ringbuf.NewReader(obj.Events)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	exit, err := link.Kretprobe("udp_recvmsg", obj.UdpReceived, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	entry, err := link.Kprobe("udp_recvmsg", obj.IoEntry, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	sender, err := net.DialUDP("udp4", nil, recv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	file, err := recv.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	payload := bytes.Repeat([]byte("X"), 128)
	if _, err = sender.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	n, _, err := unix.Recvfrom(int(file.Fd()), buf[:8], unix.MSG_TRUNC)
	if err != nil || n != len(payload) {
		t.Fatalf("recvfrom returned %d, %v", n, err)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &ns); err != nil {
		t.Fatal(err)
	}
	r.SetDeadline(time.Now().Add(3 * time.Second))
	for {
		rec, err := r.Read()
		if err != nil {
			t.Fatal(err)
		}
		var w watchEvent
		if err = binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &w); err != nil {
			t.Fatal(err)
		}
		if w.Ns != uint32(ns.Ino) || w.LocalPort != uint16(recv.LocalAddr().(*net.UDPAddr).Port) {
			continue
		}
		if w.Size != uint32(n) || w.Captured != 8 || !bytes.Equal(w.Data[:8], payload[:8]) {
			t.Fatalf("size %d captured %d prefix %x", w.Size, w.Captured, w.Data[:8])
		}
		break
	}
}
