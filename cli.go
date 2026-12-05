package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

type options struct {
	version                             bool
	pid, uid                            uint32
	process                             string
	filterUID                           bool
	argv                                []string
	view                                string
	app                                 bool
	noDimPrivate                        bool
	fullDNS                             bool
	selected                            selection
	internet, cmdline, millis, relative bool
	format, color, dns, outputFile      string
	idle                                time.Duration
}

type eventCategory int

const (
	categoryTCP eventCategory = iota
	categoryUDP
	categoryDNS
	categoryTLS
	categoryHTTP
	categoryQUIC
	categoryCount
)

type selection [categoryCount]bool

var categoryFlags = [categoryCount]struct{ name, short string }{
	categoryTCP:  {"tcp", "t"},
	categoryUDP:  {"udp", "u"},
	categoryDNS:  {"dns", "d"},
	categoryTLS:  {"tls", "T"},
	categoryHTTP: {"http", "H"},
	categoryQUIC: {"quic", "q"},
}

// pflag silently ignores Go test switches, even inside shorthand stacks.
// Walk option names only so flag values and child arguments stay literal.
func rejectTestSwitches(f *pflag.FlagSet, args []string) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		name, _, attached := strings.Cut(arg, "=")
		if long, ok := strings.CutPrefix(name, "--"); ok {
			if flag := f.Lookup(long); flag != nil && flag.NoOptDefVal == "" && !attached {
				i++
			}
			continue
		}
		short, ok := strings.CutPrefix(name, "-")
		for ok && len(short) > 0 {
			if strings.HasPrefix(short, "test.") {
				return fmt.Errorf("unknown switch: %s", arg)
			}
			flag := f.ShorthandLookup(short[:1])
			short = short[1:]
			if flag == nil {
				break
			}
			if flag.NoOptDefVal == "" {
				if short == "" && !attached {
					i++
				}
				break
			}
		}
	}
	return nil
}

func parse(args []string) (options, error) {
	var o options
	f := pflag.NewFlagSet("loglink", pflag.ContinueOnError)
	f.Usage = func() { fmt.Fprintln(os.Stderr, "Usage: loglink [flags] [-- command [args...]]"); f.PrintDefaults() }
	f.BoolVar(&o.version, "version", false, "print the loglink build version and exit")
	var jsonMode bool
	f.BoolVarP(&jsonMode, "json", "j", false, "emit all available event fields as JSON (same as -o json)")
	var owner string
	f.Uint32VarP(&o.pid, "pid", "p", 0, "show only network activity from the process with this host `PID`")
	f.StringVarP(&o.process, "process", "P", "", "show only network activity from processes with this exact kernel `name`")
	f.StringVarP(&owner, "user", "U", "", "filter host UIDs by number or by name in the collector’s account database")
	for category, flag := range categoryFlags {
		f.BoolFuncP(flag.name, flag.short, "show "+flag.name+" events", func(value string) error {
			enabled, err := strconv.ParseBool(value)
			if err != nil {
				return err
			}
			if !enabled {
				return fmt.Errorf("--%s selects a category and cannot be false", flag.name)
			}
			o.selected[category] = true
			return nil
		})
	}
	f.StringVarP(&o.view, "view", "V", "connections", "connections or events")
	f.BoolVarP(&o.app, "app", "a", false, "include observed application protocol in connection rows")
	f.BoolVarP(&o.internet, "internet-only", "I", false, "show public remote peers")
	f.BoolVarP(&o.fullDNS, "full-dns", "D", false, "show full DNS details in the table")
	f.BoolVarP(&o.cmdline, "cmdline", "c", false, "include process arguments")
	f.BoolVar(&o.millis, "milliseconds", false, "show milliseconds")
	f.BoolVarP(&o.relative, "relative", "r", false, "show seconds since startup")
	f.StringVarP(&o.format, "output-mode", "o", "table", "table, detail, json (all available fields), csv or tsv")
	f.StringVarP(&o.outputFile, "output-file", "O", "", "write rows to `path` (overwrite existing file)")
	f.BoolVar(&o.noDimPrivate, "no-dim-private", false, "use the regular IP palette for private and local addresses")
	defaultColor := "auto"
	if os.Getenv("NO_COLOR") != "" {
		defaultColor = "never"
	}
	f.StringVarP(&o.color, "color", "C", defaultColor, "auto, always or never (NO_COLOR disables color by default)")
	f.StringVar(&o.dns, "dns-mode", "summary", "summary or split")
	f.DurationVar(&o.idle, "udp-idle", time.Minute, "idle interval before repeating a UDP peer")
	if err := rejectTestSwitches(f, args); err != nil {
		return o, err
	}
	if err := f.Parse(args); err != nil {
		return o, err
	}
	if f.Changed("output-file") && o.outputFile == "" {
		return o, errors.New("--output-file requires a path")
	}
	if jsonMode {
		if f.Changed("output-mode") && o.format != "json" {
			return o, errors.New("--json conflicts with the selected output mode")
		}
		o.format = "json"
	}
	if o.format == "json" {
		o.cmdline = true
		o.app = true
	}
	if dash := f.ArgsLenAtDash(); dash >= 0 {
		if dash != 0 || f.NArg() == 0 {
			return o, errors.New("expected -- command [args...]")
		}
		o.argv = f.Args()
	} else if f.NArg() > 0 {
		return o, errors.New("put -- before the command")
	}
	if f.Changed("pid") && o.pid == 0 {
		return o, errors.New("--pid must be positive")
	}
	if f.Changed("process") && o.process == "" {
		return o, errors.New("--process requires a name")
	}
	if f.Changed("user") {
		uid, err := resolveUID(owner)
		if err != nil {
			return o, fmt.Errorf("--user: %w", err)
		}
		o.uid = uid
		o.filterUID = true
	}
	if !one(o.view, "connections", "events") || o.idle < 0 || !one(o.format, "table", "detail", "csv", "tsv", "json") ||
		!one(o.color, "always", "auto", "never") || !one(o.dns, "split", "summary") {
		return o, errors.New("invalid arguments (see --help)")
	}
	if o.selected == (selection{}) {
		for cat := eventCategory(0); cat < categoryCount; cat++ {
			o.selected[cat] = o.view == "events" || cat == categoryTCP || cat == categoryUDP
		}
	}
	return o, nil
}
func one(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}
