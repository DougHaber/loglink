package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenCaptureFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "capture")
	f, err := openCaptureFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("new capture permissions %o", info.Mode().Perm())
	}
	if err := os.WriteFile(target, []byte("previous capture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0640); err != nil {
		t.Fatal(err)
	}
	for name, dest := range map[string]string{"file-link": target, "dir-link": dir} {
		path := filepath.Join(dir, name)
		if err := os.Symlink(dest, path); err != nil {
			t.Fatal(err)
		}
		if dest == dir {
			path = filepath.Join(path, "capture")
		}
		if file, err := openCaptureFile(path); !errors.Is(err, unix.ELOOP) {
			if file != nil {
				file.Close()
			}
			t.Fatalf("open %s: got %v, want ELOOP", path, err)
		}
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "previous capture" {
		t.Fatalf("after symlink opens: data %q, error %v", data, err)
	}
	f, err = openCaptureFile(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 || info.Mode().Perm() != 0640 {
		t.Fatalf("overwritten capture: size %d, mode %o", info.Size(), info.Mode().Perm())
	}
}
