package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/spf13/pflag"
)

func main() {
	if os.Args[0] == supervisorArg0 {
		os.Exit(superviseCommand(os.Args[1:]))
	}
	o, err := parse(os.Args[1:])
	if errors.Is(err, pflag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if o.version {
		version := "(devel)"
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
			version = info.Main.Version
		}
		fmt.Println("loglink", version)
		return
	}
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if len(o.argv) != 0 {
		// A closed stdout pipe must run workload cleanup before main exits.
		signals = append(signals, syscall.SIGPIPE)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), signals...)
	defer cancel()
	if err := run(ctx, o); err != nil {
		os.Exit(captureExit(o, err))
	}
}

func captureExit(o options, err error) int {
	// A shell pipeline expects quiet SIGPIPE status when its reader exits.
	if len(o.argv) == 0 && o.outputFile == "" && errors.Is(err, syscall.EPIPE) {
		return 128 + int(syscall.SIGPIPE)
	}
	return commandExit(err, os.Stderr)
}
