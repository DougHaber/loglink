# loglink

loglink is a Linux command-line monitor that streams process-attributed network activity. The executable is named `loglink`.

## Go development

- Keep an independent Go module in this directory with a root `main` package and a module path ending in `/loglink`. From this directory, `go build .` must produce `./loglink`, and `go install .` must install the same command.
- Use idiomatic Go and standard Go tooling. Use `github.com/cilium/ebpf` for tracing and `bpf2go` for small C probes. Include the generated bindings and embedded BPF objects needed for a clean Go build. When probes change, regenerate with `go generate ./...`.
- Format with `go fmt ./...`. Validate with `go vet ./...`, `go test ./...`, and `go build .`. Keep parser, filtering, and rendering tests runnable without elevated privileges. Document the kernel and privilege requirements for live tracing in the project README.

## Command-line contract

- Use `github.com/spf13/pflag`. Long options require two dashes and an exact kebab-case name. Reject abbreviated names, underscore variants, and unknown flags. Single-dash switches are one letter each and can be stacked.
- Default to one enriched row per TCP connection or UDP conversation. With --view events and no selectors, display all supported event categories. Provide `-t/--tcp`, `-u/--udp`, and `-d/--dns`. Once any selector is supplied, display the union of the selected categories. Order and repetition have no effect.
- Apply selection to the event being reported. A decoded DNS query or response is a DNS event regardless of transport. A TCP connection to a resolver is a TCP event in its own right. Selecting overlapping categories must never print the same event twice.
- Keep display filters independent of collection. In particular, `-I/--internet-only` filters on the remote endpoint, so a private local source can still appear. DNS observations hidden by a display filter can still supply hostname hints.
- Cover the CLI contract with table-driven tests, including the default, single selectors, stacked and repeated selectors, rejected spellings, and DNS over both transports.

## Output

- Default to a one-line columnar display with local event timestamps formatted as `YYYY-MM-DD HH:MM:SS`. Offer fractional seconds and relative time as options. Show the event kind, PID, real UID, username, process name, and both IP endpoints with ports. Offer full command-line details when available.
- Use color automatically on a terminal. Hash each username and each normalized IP into a stable palette independent of port, column, and run. Reserve warning and error colors for conditions that merit attention.
- Name the streaming JSON format `--output-mode json`. Emit one complete JSON object per line so consumers can process events as they arrive. Keep JSON, CSV, and TSV free of terminal escapes and send diagnostics to stderr.
- When adding protocol details, distinguish an observed TLS hostname from a hostname inferred from recent DNS answers. Preserve the connection event when a hostname or command line is unavailable.

## Versions and release builds

- Store release versions in Git tags of the form `vMAJOR.MINOR.PATCH`. The tagged commit is the release. Development continues on master with ordinary commits. Go derives the binary's module version from the tag or commit, including a dirty suffix for local modifications when VCS information is available.
- To prepare a release, validate the intended commit, tag it with the chosen version, and run `make dist` from the clean tagged checkout. Check the version with `./loglink --version` after building. Publish the tag and archives when requested. Use a new tag for each release.
- Keep `--version` and the names of both Linux release archives tied to Go's embedded module version. Builds from a plain source directory without version metadata can report `(devel)`.
