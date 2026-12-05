package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestPipeOutput(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := newPipeOutput(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	data := bytes.Repeat([]byte("pipe output"), 200000)
	done := make(chan error, 1)
	go func() { _, err := p.Write(data); done <- err }()
	buf := make([]byte, len(data))
	if _, err := io.ReadFull(r, buf); err != nil || !bytes.Equal(data, buf) {
		t.Fatal("pipe transfer", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go func() { _, err := p.Write(data); done <- err }()
	if _, err := r.Read(buf[:1]); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		r.Close()
		<-done
		t.Fatal("write remained blocked")
	}
}

func TestPipeReaderExit(t *testing.T) {
	if os.Getenv("LOGLINK_TEST_PIPE_EXIT") == "1" {
		p, err := newPipeOutput(context.Background(), os.Stdout)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.Write([]byte("row\n"))
		p.close()
		if err == nil {
			t.Fatal("expected closed pipe")
		}
		os.Exit(captureExit(options{}, err))
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPipeReaderExit$")
	cmd.Env = append(os.Environ(), "LOGLINK_TEST_PIPE_EXIT=1")
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 141 || stderr.Len() != 0 {
		t.Fatalf("exit %v, stderr %q", err, stderr.String())
	}
}
