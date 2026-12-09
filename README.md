# loglink

loglink is a tool for monitoring network connections and identifying the processes that open or accept them. It uses eBPF on Linux and can also show DNS queries and server names from TLS handshakes (SNI).

![Colored loglink output showing curl resolving example.com, connecting to port 443, and sending example.com as TLS SNI.](docs/images/curl-events.png)

## Build and run

Build on Linux with Go 1.26.11 or later. You can also install the command with `go install .`.

```sh
go build .
sudo ./loglink
```

For the latest tagged release, use `go install github.com/DougHaber/loglink@latest` once a release tag is published. A local `go build .` builds the checked-out commit. Run `loglink --version` (or `./loglink --version` for a local build) to see its version.

With no arguments, loglink streams a table of TCP connections and UDP conversations. Press Ctrl-C to stop.

Example output

```text
TIME                 PROTO  PID   UID   USER   PROCESS  SOURCE             DESTINATION      HOST
2026-12-03 14:05:09  TCP    4821  1000  alice  curl     192.0.2.10:51842   192.0.2.80:443   example.org
```

Live tracing targets amd64 and arm64 Linux kernels with ring buffers, kprobes, and the socket hooks used in Linux 6.8. The running kernel must expose its type information (BTF), usually at `/sys/kernel/btf/vmlinux`. Run with `sudo`, or grant the collector BPF and performance-monitoring privileges and access to perf events.

The kernel can miss return probes when many socket operations block concurrently. Loglink reports increases in these system-wide probe counters on stderr, including when following a command. On kernels that do not expose these counters, loglink silently skips the counter checks and continues tracing.

## Examples

```sh
# See what a command connects to, including its child processes
sudo ./loglink -- curl -s -o /dev/null https://example.com

# Watch an existing process by host PID
sudo ./loglink --pid 1234

# Show DNS queries and replies as separate rows
sudo ./loglink --dns --dns-mode split

# Write one JSON object per line to log.json (overwrites the file)
sudo ./loglink -o json -O log.json

# Stream internet connections as JSON, one object per line
sudo ./loglink --internet-only --output-mode json | jq -c .
```

When you launch a command with `--`, tracing starts before the command runs. Under `sudo`, the command runs as the invoking user. Its output goes to stderr so you can pipe loglink’s rows to another program. loglink waits for the command and its descendants, then returns the command’s exit status. If tracing is interrupted or capture output fails, loglink terminates the launched command and its remaining descendants, including workers that started a new session. If a worker changes credentials and the collector lacks permission to signal it, loglink reports the cleanup failure on stderr.

PID and UID columns and numeric filters use host IDs, including when loglink runs in a container. Usernames come from the collector’s account database. With a container-local procfs, command arguments are limited to the snapshot taken by the probe.

The Linux release archives use `/etc/passwd` and `/etc/group` for account lookups. If your account comes only from a directory service such as LDAP, the USER column shows your numeric UID. Use `--user UID` to show that account’s events. For a directory-only account, `sudo ./loglink -- command` fails before the command starts. Even for a local account, the child can lack supplementary groups supplied by a directory service. On a host that resolves these users or groups through NSS, check out the source for your release tag and run `CGO_ENABLED=1 go build .` from the repository root with a C compiler installed. That build uses the system’s account lookups.

## Reading the output

By default, loglink prints a row for each TCP connect attempt or accept. For UDP, it prints one row per socket and peer, then shows that peer again after an idle interval. Use `--udp-idle 0` to disable suppression of repeated UDP rows. Decoded DNS traffic over UDP counts as DNS, so a DNS-only lookup over UDP can produce no rows by default. Use `-tud` to include DNS alongside TCP and UDP.

In the connections view, loglink can add a TLS, HTTP, or QUIC hostname observed within 200 ms of the connection event. A leading `≈` marks a hostname inferred from a recent DNS answer. The IP endpoints appear even when no hostname is available. In table output, use `--app` to see the observed protocol or `--cmdline` to see process arguments when available.

With Go’s strict FIPS mode enabled (`GODEBUG=fips140=only`), loglink reports UDP conversations without QUIC Initial decryption or QUIC-derived hostnames.

Use `--view events` to show all supported event categories. The default DNS summary pairs queries with replies, and the UDP idle interval still applies. You can narrow either view to TCP (`-t`), UDP (`-u`), DNS (`-d`), TLS (`-T`), HTTP (`-H`), or QUIC (`-q`). The first selector replaces the default selection. Stack switches to combine categories. Selectors accept positive forms such as `-t` and `--tcp=true`. An explicit false selector is an error. A decoded DNS message counts as DNS over either TCP or UDP. For example, `-tdI` shows TCP and DNS activity with public remote endpoints. Run `./loglink --help` for all options.

The output path must be free of symbolic links, including its parent directories. Use a directory you trust when running with elevated privileges. New capture files are private to their owner. Overwriting an existing file preserves its permissions. When following a command, the first output row replaces the previous contents of a regular file. A successful run with no rows empties the file. A failed run with no rows preserves its previous contents.

Review captures before sharing them. JSON always includes all available event fields, including process arguments and the observed application protocol, regardless of the `--cmdline` and `--app` settings. Command arguments can contain credentials. In any output mode, HTTP event details include the request URI. Its path or query string can expose access tokens or signed URL parameters.

## Development

```sh
go fmt ./...
go vet ./...
go test ./...
go build .
```

A normal build uses the embedded BPF object. The default tests run without root. After editing `bpf/watch.c`, run `go generate ./...` and commit the generated Go bindings and BPF object together. Regeneration requires Clang, LLVM, GCC, and the Linux and libbpf headers.

Run `make dist` to build Linux amd64 and arm64 tarballs in `dist/`. Each filename includes the version Go embeds in the executable. For a release, build from a clean checkout of the version tag.

### Running the live probe tests

The live tests attach probes to the running kernel and generate traffic on loopback. You can run them on a Linux host with tracing privileges or as root inside a Linux 6.8 VM. In a VM, the probes attach to the guest kernel, so the host user needs no BPF privileges. With Go and Python 3 installed, use a root shell in the guest to check the kernel version and BTF file, then run the suite from the repository root.

```sh
uname -r
ls /sys/kernel/btf/vmlinux
LOGLINK_TEST_BPF=1 go test -v -count=1 ./...
```

For a guest without Go, build the test executable on the host. This example targets an amd64 guest.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o /tmp/loglink.test .
```

Copy `loglink.test` and the repository’s `testdata/` directory into the same guest directory. From there, run `LOGLINK_TEST_BPF=1 ./loglink.test -test.v` as root.

For a minimal QEMU setup, you can use the standalone amd64 `vmlinuz-generic` image from Ubuntu’s 24.04 cloud builds. With your chosen kernel saved as `vmlinuz` and your test initramfs packed as `initramfs.cpio.gz`, the following boots the guest on a serial console. The `tcg` accelerator works without KVM. [Ubuntu kernel images](https://cloud-images.ubuntu.com/noble/current/unpacked/) · [QEMU direct Linux boot guide](https://www.qemu.org/docs/master/system/linuxboot.html)

```sh
qemu-system-x86_64 -accel tcg -cpu max -m 768 -smp 2 \
  -nodefaults -display none -serial stdio -no-reboot \
  -kernel vmlinuz -initrd initramfs.cpio.gz -append 'console=ttyS0 rdinit=/init'
```

The guest’s `/init` script launches the tests. Include Python 3, `/bin/sh`, `sleep`, `setsid`, and root account entries in the initramfs. Have `/init` mount procfs, sysfs, tracefs, devtmpfs, and devpts, make `/tmp` writable, and bring up loopback with `ip link set lo up`. Then change to the directory containing `testdata/`, run the test executable, and print its exit status to the serial console before powering off.

## Name

I named loglink by flipping the name of [LinkLog](https://github.com/DougHaber/LinkLog/), a tool I wrote years ago to generate logs from Linksys SNMP data.

## License

Loglink’s Go code uses the [BSD 3-Clause license](LICENSE). The eBPF probe
is available under either [BSD 3-Clause](LICENSE) or
[GPL version 2 only](LICENSES/GPL-2.0-only.txt), at your option.

[Third-party notices](THIRD_PARTY_NOTICES) credit the dependencies and include
their license texts for binary distributions. The [QUIC test vector notice](testdata/NOTICE)
credits the published examples used by the tests.
