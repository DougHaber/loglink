package main

//go:generate sh -c "go run github.com/cilium/ebpf/cmd/bpf2go -no-global-types -target bpfel -type event -type pending_key watch bpf/watch.c -- -O2 -g -I/usr/include/$(gcc -dumpmachine)"
