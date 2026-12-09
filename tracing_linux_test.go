package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func TestRecordDecoderLayout(t *testing.T) {
	want := watchEvent{Time: 17, Socket: 23, ProcessStart: 45, ArgvSize: 2, Pid: 1234, Uid: 51,
		Ns: 7, Size: 4097, Captured: 4096, LocalPort: 23456, PeerPort: 53, Family: 10, Kind: udpReceive}
	want.Argv[511], want.Comm[15], want.Local[15], want.Peer[15], want.Data[4095] = 1, -2, 3, 4, 5
	// Independent little-endian encoding, deliberately starting at an odd offset.
	sample, err := binary.Append([]byte{0}, binary.LittleEndian, want)
	if err != nil {
		t.Fatal(err)
	}
	sample = sample[1:]
	d := recordDecoder{names: map[uint32]string{51: "test"}}
	var got watchEvent
	if _, ok, err := d.decode(sample, &got); err != nil || !ok || got != want {
		t.Fatalf("record layout mismatch (accepted %v, error %v)", ok, err)
	}
	if _, _, err := d.decode(sample[:len(sample)-1], &got); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short sample returned %v", err)
	}
}

func BenchmarkRecordDecode(b *testing.B) {
	w := watchEvent{Kind: tcpConnect, Family: 2, Comm: [16]int8{'c', 'u', 'r', 'l'}}
	sample, err := binary.Append(nil, binary.LittleEndian, w)
	if err != nil {
		b.Fatal(err)
	}
	d := recordDecoder{names: map[uint32]string{0: "root"}}
	b.ReportAllocs()
	for b.Loop() {
		if _, ok, err := d.decode(sample, &w); err != nil || !ok {
			b.Fatal(err)
		}
	}
}

func TestCaptureTimeAfterSuspend(t *testing.T) {
	start := time.Now()
	uptime := 3 * time.Hour
	elapsed := time.Hour + time.Second // one hour asleep, one second awake
	captured := captureEpoch(start, uptime).Add(uptime + elapsed)
	resumed := start.Round(0).Add(elapsed)
	if captured != resumed {
		t.Fatalf("capture time %v, want wall time %v", captured, resumed)
	}
	if until := captured.Add(enrichmentWindow).Sub(resumed); until != enrichmentWindow {
		t.Fatalf("enrichment window after resume = %v", until)
	}
}

// Run with LOGLINK_TEST_BPF=1 on a host with tracing privileges.
func TestUDPReceiveModes(t *testing.T) {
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
	entry, err := link.Kprobe("udp_recvmsg", obj.UdpRecvEntry, nil)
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
	// A peek would produce a full-length record ahead of the truncated read.
	if _, _, err := unix.Recvfrom(int(file.Fd()), buf, unix.MSG_PEEK); err != nil {
		t.Fatal(err)
	}
	n, _, err := unix.Recvfrom(int(file.Fd()), buf[:8], unix.MSG_TRUNC)
	if err != nil || n != len(payload) {
		t.Fatalf("recvfrom returned %d, %v", n, err)
	}
	var socket unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &socket); err != nil {
		t.Fatal(err)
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
		if w.Socket != socket.Ino {
			t.Fatalf("UDP socket identity %d, want inode %d", w.Socket, socket.Ino)
		}
		if w.Size != uint32(n) || w.Captured != 8 || !bytes.Equal(w.Data[:8], payload[:8]) {
			t.Fatalf("size %d captured %d prefix %x", w.Size, w.Captured, w.Data[:8])
		}
		break
	}
}

func TestExitReclaimsMissedReturn(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	for _, follow := range []uint8{0, 1} {
		t.Run(fmt.Sprintf("follow=%d", follow), func(t *testing.T) {
			spec, err := loadWatch()
			if err != nil {
				t.Fatal(err)
			}
			if err := spec.Variables["follow_only"].Set(follow); err != nil {
				t.Fatal(err)
			}
			// Keep the real entry and attachment paths but omit UDP send return processing.
			spec.Programs["udp_sent"].Instructions = asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
			var obj watchObjects
			if err := spec.LoadAndAssign(&obj, nil); err != nil {
				t.Fatal(err)
			}
			defer obj.Close()
			var links probeLinks
			defer links.close()
			if err := links.attachNetwork(&obj); err != nil {
				t.Fatal(err)
			}
			// Use the fork hook in both cases to obtain just the child's task key.
			if err := links.attachTaskHook("sched_process_fork", obj.FollowFork); err != nil {
				t.Fatal(err)
			}
			listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			const script = `import signal, socket, sys
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', int(sys.argv[1])))
signal.pause()`
			port := listener.LocalAddr().(*net.UDPAddr).Port
			done, err := launchFollowed(ctx, []string{"python3", "-c", script, fmt.Sprint(port)}, &obj)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); <-done }()
			deadline, _ := ctx.Deadline()
			listener.SetReadDeadline(deadline)
			if _, _, err := listener.ReadFromUDP(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			// The launch shell may fork short-lived helpers. Only the UDP sender
			// has a pending socket call when its datagram reaches the listener.
			var task, key uint64
			var followed uint8
			tasks := obj.Followed.Iterate()
			for tasks.Next(&key, &followed) {
				data, err := obj.Pending.LookupBytes(watchPendingKey{Task: key})
				if err != nil {
					t.Fatal(err)
				}
				if data != nil {
					if task != 0 {
						t.Fatal("multiple followed tasks have pending socket calls")
					}
					task = key
				}
			}
			if err := tasks.Err(); err != nil {
				t.Fatal(err)
			}
			if task == 0 {
				t.Fatal("missing UDP send entry before exit")
			}
			cancel()
			<-done
			if data, err := obj.Pending.LookupBytes(watchPendingKey{Task: task}); err != nil || data != nil {
				t.Fatalf("pending entry after exit: %x, %v", data, err)
			}
		})
	}
}

// Python's worker thread execs a new image without forking first.
func TestFollowWorkerExec(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("worker exec fixture requires python3")
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.LocalAddr().(*net.UDPAddr).Port
	sender := fmt.Sprintf("import socket, sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', %d)); sys.exit(7)", port)
	path := filepath.Join(t.TempDir(), "events")
	o, err := parse([]string{"-u", "-o", "json", "-O", path, "--", python, "-c",
		"import os, sys, threading; t = threading.Thread(target=os.execv, args=(sys.executable, [sys.executable, '-c', sys.argv[1]])); t.start(); t.join()", sender})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err = run(ctx, o)
	if ctx.Err() != nil || commandExit(err, os.Stderr) != 7 {
		t.Fatalf("follow returned %v (context %v)", err, ctx.Err())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var row event
	if err := json.Unmarshal(data, &row); err != nil || row.Event != "UDP" || int(row.DestinationPort) != port {
		t.Fatalf("expected post-exec UDP traffic to port %d, got %q (%v)", port, data, err)
	}
}

type queuedReader struct {
	timeout bool
	records []ringbuf.Record
	flushed bool
}

func (*queuedReader) SetDeadline(time.Time) {}
func (r *queuedReader) Flush() error        { r.flushed = true; return nil }
func (r *queuedReader) ReadInto(record *ringbuf.Record) error {
	if !r.flushed {
		return errors.New("reader was not flushed")
	}
	if r.timeout {
		r.timeout = false
		return os.ErrDeadlineExceeded
	}
	if len(r.records) == 0 {
		return ringbuf.ErrFlushed
	}
	*record = r.records[0]
	r.records = r.records[1:]
	return nil
}

func TestDrainCapturePairsQueuedDNSReply(t *testing.T) {
	o, err := parse([]string{"-d"})
	if err != nil {
		t.Fatal(err)
	}
	var rows []event
	p := newEngine(o, func(e event) { rows = append(rows, e) })
	e := event{Time: time.Now(), Source: netip.MustParseAddr("10.0.0.2"), Destination: netip.MustParseAddr("10.0.0.1"), SourcePort: 12345, DestinationPort: 53}
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	p.consume(capturedPayload(udpSend, query), e)
	m.Response = true
	m.RCode = dnsmessage.RCodeNameError
	reply, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	r := &queuedReader{timeout: true, records: []ringbuf.Record{{RawSample: reply}}}
	err = drainCapture(r, func(rec ringbuf.Record) error {
		p.consume(capturedPayload(udpReceive, rec.RawSample), e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	p.finishCapture()
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, m.RCode.String()) {
		t.Fatalf("expected a single matched DNS reply, got %+v", rows)
	}
}

func TestMappedTCPConnect(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peer := listener.Addr().(*net.TCPAddr)
	dir := t.TempDir()
	localFile := filepath.Join(dir, "local-port")
	output := filepath.Join(dir, "events")
	script := `import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.connect(("::ffff:127.0.0.1", int(sys.argv[1])))
with open(sys.argv[2], "w") as f:
    f.write(str(s.getsockname()[1]))`
	o, err := parse([]string{"--view", "events", "-t", "-o", "json", "-O", output,
		"--", "python3", "-c", script, fmt.Sprint(peer.Port), localFile})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := run(ctx, o); err != nil {
		t.Fatal(err)
	}
	port, err := os.ReadFile(localFile)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	// Unmarshal also rejects a second row from a nested connect probe.
	var row event
	if err := json.Unmarshal(rows, &row); err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	if row.Event != "CONNECT" || row.Source != loopback || row.Destination != loopback ||
		int(row.DestinationPort) != peer.Port || fmt.Sprint(row.SourcePort) != string(port) {
		t.Fatalf("unexpected mapped connection: %+v", row)
	}
}

func TestTCPFastOpenInitialWrite(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	setting, err := os.ReadFile("/proc/sys/net/ipv4/tcp_fastopen")
	if err != nil {
		t.Fatal(err)
	}
	flags, err := strconv.Atoi(strings.TrimSpace(string(setting)))
	if err != nil {
		t.Fatal(err)
	}
	if flags&1 == 0 {
		t.Skip("client TCP Fast Open is disabled")
	}
	const request = "GET /first HTTP/1.1\r\nHost: fastopen.example\r\n\r\n"
	const script = `import socket, sys
v6 = ":" in sys.argv[1]
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
if v6:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
data = sys.argv[3].encode()
assert s.sendto(data, socket.MSG_FASTOPEN, (sys.argv[1], int(sys.argv[2]))) == len(data)`
	for _, addr := range []string{"127.0.0.1", "::ffff:127.0.0.1"} {
		t.Run(addr, func(t *testing.T) {
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			output := filepath.Join(t.TempDir(), "events")
			port := l.Addr().(*net.TCPAddr).Port
			o, err := parse([]string{"--view", "events", "-tH", "-o", "json", "-O", output,
				"--", "python3", "-c", script, addr, strconv.Itoa(port), request})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := run(ctx, o); err != nil {
				t.Fatal(err)
			}
			l.SetDeadline(time.Now().Add(2 * time.Second))
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if data, err := io.ReadAll(c); err != nil || string(data) != request {
				t.Fatalf("peer received %q, error %v", data, err)
			}
			rows, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			d := json.NewDecoder(bytes.NewReader(rows))
			var connect, httpEvent, extra event
			if err := d.Decode(&connect); err != nil || connect.Event != "CONNECT" || int(connect.DestinationPort) != port {
				t.Fatalf("unexpected connect row: %+v (%v)", connect, err)
			}
			if err := d.Decode(&httpEvent); err != nil || httpEvent.Event != "HTTP" || httpEvent.Detail != "GET fastopen.example/first" ||
				connect.PID != httpEvent.PID || connect.SourcePort != httpEvent.SourcePort || int(httpEvent.DestinationPort) != port {
				t.Fatalf("unexpected initial write: %+v (%v)", httpEvent, err)
			}
			if err := d.Decode(&extra); err != io.EOF {
				t.Fatalf("unexpected trailing row: %+v (%v)", extra, err)
			}
		})
	}
}

func TestFollowOutputFailureReapsChild(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	pidFile := filepath.Join(workloadTempDir(t), "pid")
	script := `import os, socket, sys, time
with open(sys.argv[1], "w") as f:
    f.write(str(os.getpid()))
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", 9999))
time.sleep(30)`
	o, err := parse([]string{"--view", "events", "-u", "-o", "json", "-O", "/dev/full",
		"--", "python3", "-c", script, pidFile})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := run(ctx, o); !errors.Is(err, unix.ENOSPC) || ctx.Err() != nil {
		t.Fatalf("collector returned %v (context %v)", err, ctx.Err())
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Kill(pid, 0); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("child %d still exists after collector failure: %v", pid, err)
	}
}

func TestFollowBrokenPipe(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	pidFile := filepath.Join(workloadTempDir(t), "worker")
	const script = `import os, socket, sys, time
if os.fork():
    sys.exit(0)
os.setsid()
with open(sys.argv[1], "w") as f:
    f.write(str(os.getpid()))
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', 9999))
time.sleep(30)`
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-u", "--view", "events", "--", "python3", "-c", script, pidFile)
	cmd.Env = append(os.Environ(), "LOGLINK_TEST_MAIN=1")
	cmd.Stdout, cmd.Stderr = w, os.Stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() <= 0 || ctx.Err() != nil {
		t.Fatalf("expected an orderly failure for a closed output pipe, got %v", err)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Kill(pid, 0); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("worker %d survived broken pipe: %v", pid, err)
	}
}

// Both ends of this loopback connection are followed. Give each process a
// distinct comm so tests can select or identify the socket operation it made.
const tcpRequestFixture = `import os, socket, sys
def exchange(send_requests, receive_requests):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        addr = listener.getsockname()
        pid = os.fork()
        if pid == 0:
            listener.close()
            with open("/proc/self/comm", "w") as f:
                f.write("fixture-client")
            with socket.create_connection(addr) as client:
                send_requests(client)
            sys.exit(0)
        with open("/proc/self/comm", "w") as f:
            f.write("fixture-server")
        server, _ = listener.accept()
        with server:
            receive_requests(server)
        assert os.waitpid(pid, 0)[1] == 0
`

func TestTCPReceiveModes(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	const script = tcpRequestFixture + `
peek = b"GET /probe HTTP/1.1\r\nHost: example.org\r\n\r\n"
stale = b"GET /stale HTTP/1.1\r\nHost: example.org\r\n\r\n"
normal = b"GET /normal HTTP/1.1\r\nHost: example.org\r\n\r\n"

def send(s):
    s.sendall(peek + normal)

def receive(s):
    assert s.recv(len(peek), socket.MSG_PEEK | socket.MSG_WAITALL) == peek
    buf = bytearray(stale)
    assert len(buf) == len(peek)
    assert s.recv_into(buf, len(buf), socket.MSG_TRUNC | socket.MSG_WAITALL) == len(peek)
    assert buf == stale
    assert s.recv(len(normal), socket.MSG_WAITALL) == normal

exchange(send, receive)`
	output := filepath.Join(t.TempDir(), "events")
	o, err := parse([]string{"-H", "--process", "fixture-server", "-o", "json", "-O", output, "--", "python3", "-c", script})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := run(ctx, o); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var row event
	if err := json.Unmarshal(data, &row); err != nil || row.Process != "fixture-server" || row.Event != "HTTP" || row.Detail != "GET example.org/normal" {
		t.Fatalf("expected exactly one ordinary server receive, got %q (%v)", data, err)
	}
}

func TestTCPVectorPayload(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_BPF") != "1" {
		t.Skip("requires live BPF tracing")
	}
	const script = tcpRequestFixture + `
flat = b"GET /flat HTTP/1.1\r\nHost: example.org\r\n\r\n"
vector = b"GET /vector HTTP/1.1\r\nHost: example.org\r\n\r\n"
parts = [vector[:2], b"", vector[2:7], vector[7:]]

def send(s):
    s.sendall(flat)
    assert s.sendmsg(parts) == len(vector)

def receive(s):
    assert s.recv(len(flat), socket.MSG_WAITALL) == flat
    buffers = [bytearray(len(part)) for part in parts]
    assert s.recvmsg_into(buffers, 0, socket.MSG_WAITALL)[0] == len(vector)
    assert b"".join(buffers) == vector

exchange(send, receive)`
	path := filepath.Join(t.TempDir(), "events")
	o, err := parse([]string{"-H", "-o", "json", "-O", path, "--", "python3", "-c", script})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := run(ctx, o); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	byProcess := make(map[string][]string)
	for {
		var row event
		err := decoder.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil || row.Event != "HTTP" || (row.Process != "fixture-client" && row.Process != "fixture-server") {
			t.Fatalf("unexpected capture row %+v (%v)", row, err)
		}
		byProcess[row.Process] = append(byProcess[row.Process], row.Detail)
	}
	want := []string{"GET example.org/flat", "GET example.org/vector"}
	for _, process := range []string{"fixture-client", "fixture-server"} {
		if got := byProcess[process]; !slices.Equal(got, want) {
			t.Errorf("%s captured %q, want %q", process, got, want)
		}
	}
}

type trackedProbe struct {
	link.Link
	name  string
	order *[]string
	err   error
}

func (p trackedProbe) Close() error {
	*p.order = append(*p.order, p.name)
	return p.err
}

func TestProbeLinksCleanup(t *testing.T) {
	var order []string
	failure := errors.New("detach failed")
	// A later entry attachment failed after its return probe was attached.
	links := probeLinks{
		entries: []link.Link{trackedProbe{name: "entry", order: &order, err: failure}},
		returns: []link.Link{trackedProbe{name: "return1", order: &order}, trackedProbe{name: "return2", order: &order}},
	}
	if err := links.close(); !errors.Is(err, failure) {
		t.Fatalf("first close returned %v", err)
	}
	if err := links.close(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order, ","); got != "entry,return1,return2" {
		t.Fatalf("detach order = %s", got)
	}
}

func TestReturnMissReporting(t *testing.T) {
	var count uint64 = 3
	links := probeLinks{misses: []returnMissCounter{
		{name: "udp_recvmsg", read: func() (uint64, error) { return count, nil }},
		{name: "recv", read: func() (uint64, error) { return 0, errors.New("read failed") }},
	}}
	var out bytes.Buffer
	if links.reportMisses(&out) || !strings.Contains(out.String(), "missed 3 udp_recvmsg") || !strings.Contains(out.String(), "cannot monitor missed recv") {
		t.Fatal(out.String())
	}
	out.Reset()
	if links.reportMisses(&out) || out.Len() != 0 {
		t.Fatal(out.String())
	}
	count++
	links.misses[0].name = "tcp_recvmsg"
	if !links.reportMisses(&out) || !strings.Contains(out.String(), "missed 1 tcp_recvmsg") {
		t.Fatal(out.String())
	}
}

type probeWithoutCounters struct {
	link.Link
}

func (probeWithoutCounters) Info() (*link.Info, error) {
	return &link.Info{}, nil
}

func TestUnsupportedReturnMissCounters(t *testing.T) {
	links := probeLinks{misses: []returnMissCounter{
		{name: "tcp_sendmsg", read: func() (uint64, error) { return readReturnMisses(probeWithoutCounters{}) }},
		{name: "tcp_recvmsg", read: func() (uint64, error) { return 0, fmt.Errorf("link info: %w", link.ErrNotSupported) }},
	}}
	var out bytes.Buffer
	if links.reportMisses(&out) || out.Len() != 0 {
		t.Fatalf("unsupported counters reported a gap or diagnostic: %q", out.String())
	}
	for _, counter := range links.misses {
		if counter.read != nil {
			t.Errorf("still polling unsupported counter for %s", counter.name)
		}
	}
}
