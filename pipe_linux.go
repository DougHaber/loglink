package main

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// A nonblocking splice can write to an inherited blocking pipe without
// changing the open-file flags shared with the parent shell.
type pipeOutput struct {
	ctx   context.Context
	fd    int
	stage [2]int
}

func newPipeOutput(ctx context.Context, file *os.File) (*pipeOutput, error) {
	p := &pipeOutput{ctx: ctx, fd: int(file.Fd())}
	if err := unix.Pipe2(p.stage[:], unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *pipeOutput) close() {
	unix.Close(p.stage[0])
	unix.Close(p.stage[1])
}

func (p *pipeOutput) Write(data []byte) (int, error) {
	total := 0
	for total < len(data) {
		// The staging pipe is empty here. One Linux PIPE_BUF always fits.
		n, err := unix.Write(p.stage[1], data[total:total+min(4096, len(data)-total)])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return total, err
		}
		for n > 0 {
			moved, err := unix.Splice(p.stage[0], nil, p.fd, nil, n, unix.SPLICE_F_NONBLOCK)
			switch {
			case errors.Is(err, unix.EINTR):
				continue
			case errors.Is(err, unix.EAGAIN):
				if err := p.ctx.Err(); err != nil {
					return total, err
				}
				_, err = unix.Poll([]unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLOUT}}, 100)
				if err != nil && !errors.Is(err, unix.EINTR) {
					return total, err
				}
			case err != nil:
				return total, err
			default:
				n -= int(moved)
				total += int(moved)
			}
		}
	}
	return total, nil
}
