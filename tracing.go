package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

func address(raw [16]byte, f uint16) netip.Addr {
	if f == 2 {
		return netip.AddrFrom4([4]byte(raw[:4]))
	}
	return netip.AddrFrom16(raw).Unmap()
}
func probeLoadError(err error) error {
	var verifier *ebpf.VerifierError
	if !errors.As(err, &verifier) && (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) {
		return errors.New("ERROR: Permission denied while starting network tracing")
	}
	return fmt.Errorf("loglink: could not load network tracing probes: %w", err)
}

// Probe timestamps include suspend time. Drop Go's suspend-excluding monotonic
// reading so comparisons with wall-clock deadlines use the same timeline.
func captureEpoch(now time.Time, uptime time.Duration) time.Time {
	return now.Round(0).Add(-uptime)
}

type probeLinks struct {
	entries, returns []link.Link
	misses           []returnMissCounter
}

// The kernel counts missed kretprobe invocations before the BPF program runs.
type returnMissCounter struct {
	name string
	read func() (uint64, error)
	last uint64
}

func readReturnMisses(l link.Link) (uint64, error) {
	info, err := l.Info()
	if err != nil {
		return 0, err
	}
	perf := info.PerfEvent()
	if perf == nil || perf.Kprobe() == nil {
		return 0, link.ErrNotSupported
	}
	return perf.Kprobe().Missed, nil
}

func (links *probeLinks) reportMisses(w io.Writer) bool {
	tcpStreamGap := false
	for i := range links.misses {
		counter := &links.misses[i]
		if counter.read == nil {
			continue
		}
		count, err := counter.read()
		if err != nil {
			if !errors.Is(err, link.ErrNotSupported) {
				fmt.Fprintf(w, "cannot monitor missed %s return probes: %v\n", counter.name, err)
			}
			counter.read = nil
			continue
		}
		if count > counter.last {
			fmt.Fprintf(w, "kernel missed %d %s return probes; capture may be incomplete\n", count-counter.last, counter.name)
			if counter.name == "tcp_sendmsg" || counter.name == "tcp_recvmsg" {
				tcpStreamGap = true
			}
		}
		counter.last = count
	}
	return tcpStreamGap
}

// Detach entries first so they cannot start new observations during shutdown.
// Clearing both groups makes deferred cleanup safe after an explicit close.
func (links *probeLinks) close() error {
	var err error
	for _, group := range [][]link.Link{links.entries, links.returns} {
		for _, probe := range group {
			err = errors.Join(err, probe.Close())
		}
	}
	links.entries, links.returns = nil, nil
	return err
}

func (links *probeLinks) attachTaskHook(name string, prog *ebpf.Program) error {
	l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: name, Program: prog})
	if err != nil {
		return fmt.Errorf("attach %s: %w", name, err)
	}
	links.entries = append(links.entries, l)
	return nil
}

func (links *probeLinks) attachNetwork(obj *watchObjects) error {
	if err := links.attachTaskHook("sched_process_exit", obj.TaskExit); err != nil {
		return err
	}
	// File teardown can perform more socket I/O after sched_process_exit.
	if err := links.attachTaskHook("sched_process_free", obj.TaskExit); err != nil {
		return err
	}
	for _, p := range []struct {
		name        string
		entry, exit *ebpf.Program
	}{
		{"tcp_v4_connect", obj.Connect4Entry, obj.Connected4}, {"tcp_v6_connect", obj.ConnectEntry, obj.Connected},
		{"inet_csk_accept", nil, obj.Accepted}, {"udp_sendmsg", obj.IoEntry, obj.UdpSent}, {"udpv6_sendmsg", obj.IoEntry, obj.UdpSent},
		{"udp_recvmsg", obj.UdpRecvEntry, obj.UdpReceived}, {"udpv6_recvmsg", obj.UdpRecvEntry, obj.UdpReceived},
		{"tcp_sendmsg", obj.IoEntry, obj.TcpSent}, {"tcp_recvmsg", obj.TcpRecvEntry, obj.TcpReceived},
	} {
		l, err := link.Kretprobe(p.name, p.exit, nil)
		if err != nil {
			return fmt.Errorf("attach %s return: %w", p.name, err)
		}
		links.returns = append(links.returns, l)
		ret := l
		links.misses = append(links.misses, returnMissCounter{name: p.name, read: func() (uint64, error) { return readReturnMisses(ret) }})
		if p.entry != nil {
			l, err := link.Kprobe(p.name, p.entry, nil)
			if err != nil {
				return fmt.Errorf("attach %s: %w", p.name, err)
			}
			links.entries = append(links.entries, l)
		}
	}
	for name, prog := range map[string]*ebpf.Program{
		"skb_consume_udp": obj.UdpIn, "ip_send_skb": obj.UdpOut4, "ip6_send_skb": obj.UdpOut6,
	} {
		l, err := link.Kprobe(name, prog, nil)
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		links.entries = append(links.entries, l)
	}
	return nil
}

type recordDecoder struct {
	base     time.Time
	cmdline  bool
	hostProc bool
	names    map[uint32]string
}

func (d *recordDecoder) decode(sample []byte, w *watchEvent) (event, bool, error) {
	// bpf2go gives this pointer-free event host layout on the little-endian
	// targets selected by the embedded object. Copy into aligned storage so
	// samples need no alignment and the next ring read can reuse its buffer.
	dst := unsafe.Slice((*byte)(unsafe.Pointer(w)), unsafe.Sizeof(*w))
	if len(sample) < len(dst) {
		if len(sample) == 0 {
			return event{}, false, io.EOF
		}
		return event{}, false, io.ErrUnexpectedEOF
	}
	copy(dst, sample)
	if w.Captured > uint32(len(w.Data)) || w.Kind < tcpConnect || w.Kind > tcpReceive {
		return event{}, false, nil
	}
	name, ok := d.names[w.Uid]
	if !ok {
		name = strconv.FormatUint(uint64(w.Uid), 10)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
		d.names[w.Uid] = name
	}
	var comm []byte
	for _, c := range w.Comm {
		if c == 0 {
			break
		}
		comm = append(comm, byte(c))
	}
	e := event{Time: d.base.Add(time.Duration(w.Time)), PID: w.Pid, UID: w.Uid, User: name, Process: string(comm),
		Source: address(w.Local, w.Family), Destination: address(w.Peer, w.Family), SourcePort: w.LocalPort, DestinationPort: w.PeerPort}
	if d.cmdline {
		e.setCommand(capturedCommand(w, d.hostProc))
	}
	return e, true, nil
}

// Resolve every component in the kernel so a symlink swap cannot redirect
// a privileged overwrite between path validation and opening the file.
func openCaptureFile(ctx context.Context, path string, follow bool) (*os.File, error) {
	flags := uint64(unix.O_WRONLY | unix.O_CREAT | unix.O_CLOEXEC | unix.O_NONBLOCK)
	if !follow {
		flags |= unix.O_TRUNC
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   flags,
		Mode:    0600,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if errors.Is(err, unix.ENXIO) {
		fd, err = waitForFIFOReader(ctx, path)
	}
	if err == nil {
		if err = unix.SetNonblock(fd, false); err != nil {
			unix.Close(fd)
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open capture", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// Pin the FIFO while waiting so retries cannot redirect output to a replacement.
func waitForFIFOReader(ctx context.Context, path string) (int, error) {
	target, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, err
	}
	defer unix.Close(target)
	var stat unix.Stat_t
	if err := unix.Fstat(target, &stat); err != nil {
		return -1, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFIFO {
		return -1, unix.ENXIO
	}
	pinned := fmt.Sprintf("/proc/self/fd/%d", target)
	for {
		if err := ctx.Err(); err != nil {
			return -1, err
		}
		fd, err := unix.Open(pinned, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if !errors.Is(err, unix.ENXIO) {
			return fd, err
		}
		select {
		case <-ctx.Done():
			return -1, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// A followed command can fail before producing a capture, including when the
// launch shell cannot exec it. Keep an existing regular file intact until the
// first row or until a successful empty capture finishes.
type followedCaptureFile struct {
	file    *os.File
	started bool
}

func (f *followedCaptureFile) start() error {
	if !f.started {
		if err := f.file.Truncate(0); err != nil {
			return err
		}
		f.started = true
	}
	return nil
}

func (f *followedCaptureFile) finish(captureErr error) error {
	if captureErr != nil {
		return captureErr
	}
	return f.start()
}

func (f *followedCaptureFile) Write(p []byte) (int, error) {
	if err := f.start(); err != nil {
		return 0, err
	}
	return f.file.Write(p)
}

func run(ctx context.Context, o options) (runErr error) {
	var obj watchObjects
	spec, err := loadWatch()
	if err != nil {
		return err
	}
	if o.cmdline {
		if err := spec.Variables["capture_argv"].Set(uint8(1)); err != nil {
			return err
		}
	}
	if len(o.argv) > 0 {
		if err := spec.Variables["follow_only"].Set(uint8(1)); err != nil {
			return err
		}
	}
	if err := spec.LoadAndAssign(&obj, nil); err != nil {
		return probeLoadError(err)
	}
	defer obj.Close()
	reader, err := ringbuf.NewReader(obj.Events)
	if err != nil {
		return err
	}
	defer reader.Close()
	var links probeLinks
	defer links.close()
	if err := links.attachNetwork(&obj); err != nil {
		return err
	}
	var uptime unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &uptime); err != nil {
		return err
	}
	base := captureEpoch(time.Now(), time.Duration(uptime.Nano()))
	follow := len(o.argv) > 0
	if follow {
		if err := links.attachTaskHook("sched_process_fork", obj.FollowFork); err != nil {
			return err
		}
	}
	var destination io.Writer = os.Stdout
	if o.outputFile != "" {
		file, err := openCaptureFile(ctx, o.outputFile, follow)
		if err != nil {
			return err
		}
		defer func() {
			if err := file.Close(); runErr == nil {
				runErr = err
			}
		}()
		destination = file
		if follow {
			info, err := file.Stat()
			if err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				capture := &followedCaptureFile{file: file}
				destination = capture
				defer func() { runErr = capture.finish(runErr) }()
			}
		}
	}
	if file, ok := destination.(*os.File); ok {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeNamedPipe != 0 {
			pipe, err := newPipeOutput(ctx, file)
			if err != nil {
				return err
			}
			defer pipe.close()
			destination = pipe
		}
	}
	display := newOutput(o, destination)
	engine := newEngine(o, display.write)
	var done <-chan error
	var childErr error

	if follow {
		childCtx, cancel := context.WithCancel(ctx)
		// Closing the launch pipe tells the supervisor to terminate and reap the
		// workload. Preserve any error that stopped the collector.
		defer func() {
			cancel()
			if done != nil {
				err := <-done
				if runErr == nil {
					runErr = err
				}
			}
		}()
		done, err = launchFollowed(childCtx, o.argv, &obj)
		if err != nil {
			return err
		}
	}
	decoder := recordDecoder{base: base, hostProc: o.cmdline && hostProcfs(), cmdline: o.cmdline, names: make(map[uint32]string)}
	consume := func(record ringbuf.Record) error {
		var w watchEvent
		e, ok, err := decoder.decode(record.RawSample, &w)
		if err != nil || !ok {
			return err
		}
		engine.consume(w, e)
		return display.err
	}
	next := time.Now()
	var lost uint64
	var followErr error
	reportDrops := func() error {
		var count uint64
		if len(o.argv) > 0 {
			if err := obj.Drops.Lookup(uint32(1), &count); err != nil {
				return err
			}
			if count != 0 && followErr == nil {
				fmt.Fprintln(os.Stderr, "stopping capture because descendant tracking failed")
				followErr = fmt.Errorf("lost track of command descendants (%d failed fork registrations)", count)
			}
		}
		if err := obj.Drops.Lookup(uint32(0), &count); err != nil {
			return err
		}
		if count != lost {
			fmt.Fprintf(os.Stderr, "lost %d capture events\n", count-lost)
			lost = count
			clear(engine.streams)
		}
		return nil
	}
	var record ringbuf.Record
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			if len(o.argv) > 0 {
				select {
				case childErr = <-done:
					done = nil
				default:
				}
				if done == nil {
					empty, err := taskMapEmpty(obj.Followed)
					if err != nil {
						return err
					}
					if empty {
						break
					}
				}
			}
			if links.reportMisses(os.Stderr) {
				clear(engine.streams)
			}
			if err := reportDrops(); err != nil {
				return err
			}
			if followErr != nil {
				break
			}
			next = time.Now().Add(250 * time.Millisecond)
		}
		if display.err != nil {
			return display.err
		}
		deadline := next
		if el := engine.queue.Front(); el != nil {
			if due := el.Value.(connection).deadline; due.Before(deadline) {
				deadline = due
			}
		}
		reader.SetDeadline(deadline)
		err := reader.ReadInto(&record)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// The reader can deliver a previous timeout after draining records.
			// Advance only once the current deadline has passed and the ring is empty.
			if !time.Now().Before(deadline) && reader.AvailableBytes() == 0 {
				engine.advance(deadline)
			}
			continue
		}
		if err != nil {
			return err
		}
		if err := consume(record); err != nil {
			return err
		}
	}
	if links.reportMisses(os.Stderr) {
		clear(engine.streams)
	}
	if err := links.close(); err != nil {
		return err
	}
	if err := reportDrops(); err != nil {
		return err
	}
	if err := drainCapture(reader, consume); err != nil {
		return err
	}
	engine.finishCapture()
	if display.err != nil {
		return display.err
	}
	if followErr != nil {
		return followErr
	}
	return childErr
}

func drainCapture(reader interface {
	SetDeadline(time.Time)
	Flush() error
	ReadInto(*ringbuf.Record) error
}, consume func(ringbuf.Record) error) error {
	reader.SetDeadline(time.Time{})
	if err := reader.Flush(); err != nil {
		return err
	}
	var record ringbuf.Record
	for {
		err := reader.ReadInto(&record)
		switch {
		case errors.Is(err, ringbuf.ErrFlushed):
			return nil
		case errors.Is(err, os.ErrDeadlineExceeded):
			// The reader may still have a timeout pending from the capture loop.
			continue
		case err != nil:
			return err
		}
		if err := consume(record); err != nil {
			return err
		}
	}
}
