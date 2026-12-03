package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"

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
	for _, p := range []struct {
		name        string
		entry, exit *ebpf.Program
	}{
		{"tcp_v4_connect", obj.ConnectEntry, obj.Connected}, {"tcp_v6_connect", obj.ConnectEntry, obj.Connected},
		{"inet_csk_accept", nil, obj.Accepted}, {"udp_sendmsg", obj.IoEntry, obj.UdpSent}, {"udpv6_sendmsg", obj.IoEntry, obj.UdpSent},
		{"udp_recvmsg", obj.IoEntry, obj.UdpReceived}, {"udpv6_recvmsg", obj.IoEntry, obj.UdpReceived},
		{"tcp_sendmsg", obj.IoEntry, obj.TcpSent}, {"tcp_recvmsg", obj.IoEntry, obj.TcpReceived},
	} {
		l, err := link.Kretprobe(p.name, p.exit, nil)
		if err != nil {
			return fmt.Errorf("attach %s return: %w", p.name, err)
		}
		defer l.Close()
		if p.entry != nil {
			l, err := link.Kprobe(p.name, p.entry, nil)
			if err != nil {
				return fmt.Errorf("attach %s: %w", p.name, err)
			}
			defer l.Close()
		}
	}
	for name, prog := range map[string]*ebpf.Program{
		"skb_consume_udp": obj.UdpIn, "ip_send_skb": obj.UdpOut4, "ip6_send_skb": obj.UdpOut6,
	} {
		l, err := link.Kprobe(name, prog, nil)
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		defer l.Close()
	}
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return err
	}
	base := time.Now().Add(-time.Duration(mono.Nano()))
	destination := os.Stdout
	if o.outputFile != "" {
		destination, err = os.OpenFile(o.outputFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		defer func() {
			if err := destination.Close(); runErr == nil {
				runErr = err
			}
		}()
	}
	display := newOutput(o, destination)
	engine := newEngine(o, func(e event) {
		if o.matches(e) {
			display.write(e)
		}
	})
	var done <-chan error
	var childErr error
	var draining bool
	if len(o.argv) > 0 {
		for name, prog := range map[string]*ebpf.Program{"sched_process_fork": obj.FollowFork, "sched_process_exit": obj.FollowExit} {
			l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: name, Program: prog})
			if err != nil {
				return fmt.Errorf("attach %s: %w", name, err)
			}
			defer l.Close()
		}
		childCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done, err = launchFollowed(childCtx, o.argv, &obj)
		if err != nil {
			return err
		}
	}
	names := map[uint32]string{}
	next := time.Now()
	var lost uint64
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			if len(o.argv) > 0 && !draining {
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
						draining = true
						if err := reader.Flush(); err != nil {
							return err
						}
					}
				}
			}
			var count uint64
			if err := obj.Drops.Lookup(uint32(0), &count); err != nil {
				return err
			}
			if count != lost {
				fmt.Fprintf(os.Stderr, "lost %d capture events\n", count-lost)
				lost = count
				clear(engine.streams)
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
		record, err := reader.Read()
		if draining && errors.Is(err, ringbuf.ErrFlushed) {
			break
		}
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
		var w watchEvent
		if err = binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &w); err != nil {
			return err
		}
		if w.Captured > uint32(len(w.Data)) || w.Kind < tcpConnect || w.Kind > tcpReceive {
			continue
		}
		name, ok := names[w.Uid]
		if !ok {
			name = strconv.FormatUint(uint64(w.Uid), 10)
			if u, err := user.LookupId(name); err == nil {
				name = u.Username
			}
			names[w.Uid] = name
		}
		var comm []byte
		for _, c := range w.Comm {
			if c == 0 {
				break
			}
			comm = append(comm, byte(c))
		}
		e := event{Time: base.Add(time.Duration(w.Time)), PID: w.Pid, UID: w.Uid, User: name, Process: string(comm),
			Source: address(w.Local, w.Family), Destination: address(w.Peer, w.Family), SourcePort: w.LocalPort, DestinationPort: w.PeerPort}
		if o.cmdline {
			e.setCommand(capturedCommand(&w))
		}
		engine.consume(w, e)
	}
	engine.finishCapture()
	if display.err != nil {
		return display.err
	}
	if done != nil {
		childErr = <-done
	}
	return childErr
}
