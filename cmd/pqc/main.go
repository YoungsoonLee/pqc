// Command pqc helps teams migrate to post-quantum cryptography:
//
//	pqc scan  [path...]        find quantum-vulnerable crypto in code, configs and certificates
//	pqc fix   [path...]        propose (or apply) safe configuration fixes as a diff
//	pqc tls   host[:port]...   check whether TLS servers use a PQC hybrid key exchange
//	pqc proxy                  put a PQC TLS front in front of an existing server
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/YoungsoonLee/pqc/internal/finding"
	"github.com/YoungsoonLee/pqc/internal/fix"
	"github.com/YoungsoonLee/pqc/internal/probe"
	"github.com/YoungsoonLee/pqc/internal/proxy"
	"github.com/YoungsoonLee/pqc/internal/report"
	"github.com/YoungsoonLee/pqc/internal/scan"
)

// version is set with -ldflags "-X main.version=..." for release builds;
// otherwise the module version from "go install ...@vX.Y.Z" is used.
var version = ""

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "devel"
}

const usage = `pqc - post-quantum cryptography (PQC) migration helper

Usage:
  pqc scan  [path...]         find quantum-vulnerable crypto in code, configs and certificates (default: .)
  pqc fix   [path...]         show safe automatic fixes as a diff; --write applies them
  pqc tls   host[:port]...    check whether TLS servers use a PQC hybrid key exchange
  pqc proxy [flags]           run a PQC TLS proxy in front of an existing server (no code changes)
  pqc version

Run "pqc <command> -h" for the flags of each command.

Examples:
  pqc scan .
  pqc scan --format json --fail-on high ./src     # fail CI when HIGH findings exist
  pqc fix . > pqc.patch && git apply pqc.patch      # review, then apply
  pqc tls example.com github.com:443
  pqc proxy --listen :8443 --backend 127.0.0.1:8080 --cert cert.pem --key key.pem
`

// exit codes
const (
	exitOK       = 0
	exitFindings = 1 // --fail-on threshold reached
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	cmd, rest := args[0], args[1:]
	var err error
	code := exitOK
	switch cmd {
	case "fix":
		code, err = runFix(rest, stdout, stderr)
	case "scan":
		code, err = runScan(rest, stdout, stderr)
	case "tls", "probe":
		code, err = runTLS(rest, stdout, stderr)
	case "proxy":
		err = runProxy(rest, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "pqc", versionString())
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n\n%s", cmd, usage)
		return exitError
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	return code
}

// parseInterspersed lets flags appear before or after positional arguments
// ("pqc scan . --format json"), which the flag package does not do by itself.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

type outputFlags struct {
	format, failOn, minSev string
	verbose, noColor, kpqc bool
	sarif                  bool // whether --format sarif is allowed
}

func (o *outputFlags) register(fs *flag.FlagSet, sarif bool) {
	o.sarif = sarif
	formats := "text | json"
	if sarif {
		formats += " | sarif (GitHub code scanning)"
	}
	fs.StringVar(&o.format, "format", "text", "output format: "+formats)
	fs.BoolVar(&o.kpqc, "kpqc", false, "add the Korean KpqC algorithms (SMAUG-T, NTRU+, HAETAE, AIMer) to the advice")
	fs.StringVar(&o.failOn, "fail-on", "", "exit with code 1 if any finding is at or above this severity (e.g. high, medium) — for CI")
	fs.StringVar(&o.minSev, "min-severity", "ok", "hide findings below this severity (ok, info, low, medium, high)")
	fs.BoolVar(&o.verbose, "verbose", false, "print the fix under each finding instead of a numbered list at the end")
	fs.BoolVar(&o.noColor, "no-color", false, "disable colors")
}

func (o *outputFlags) render(w io.Writer, title string, fs []finding.Finding, textExtra []string, jsonExtra map[string]any) (int, error) {
	minSev, err := finding.ParseSeverity(o.minSev)
	if err != nil {
		return exitError, err
	}
	if o.kpqc {
		scan.AddKpqCAdvice(fs)
	}
	switch o.format {
	case "sarif":
		if !o.sarif {
			return exitError, errors.New("--format sarif needs file locations and is only available for pqc scan")
		}
		if err := report.SARIF(w, fs, versionString(), minSev); err != nil {
			return exitError, err
		}
	case "json":
		if err := report.JSON(w, fs, jsonExtra); err != nil {
			return exitError, err
		}
	case "text":
		report.Text(w, title, fs, textExtra, report.Options{
			Color: !o.noColor && report.IsTerminal(w), MinSeverity: minSev, Verbose: o.verbose,
		})
	default:
		return exitError, fmt.Errorf("unknown format %q", o.format)
	}
	if o.failOn != "" {
		th, err := finding.ParseSeverity(o.failOn)
		if err != nil {
			return exitError, err
		}
		for _, f := range fs {
			if f.Severity >= th && f.Severity > finding.OK {
				return exitFindings, nil
			}
		}
	}
	return exitOK, nil
}

// count formats n with the singular or plural noun.
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

const excludeHelp = "skip files and directories matching a pattern: a name (examples, *.pb.go) or a path (internal/gen/*); repeat or separate with commas"

// patternList is a repeatable, comma-separated flag value.
type patternList []string

func (p *patternList) String() string { return strings.Join(*p, ",") }

func (p *patternList) Set(v string) error {
	for s := range strings.SplitSeq(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*p = append(*p, s)
		}
	}
	return nil
}

func runScan(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("pqc scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out outputFlags
	out.register(fs, true)
	var opts scan.Options
	fs.BoolVar(&opts.IncludeVendor, "include-vendor", false, "also scan vendor/ and node_modules/")
	fs.BoolVar(&opts.IncludeTests, "include-tests", false, "also scan test code and fixtures (test/, tests/, __tests__/, src/test/, testdata/, *_test.go, *.spec.ts, test_*.py, ...)")
	fs.Var((*patternList)(&opts.Exclude), "exclude", excludeHelp)
	fs.Usage = func() {
		fmt.Fprintln(stderr, `Usage: pqc scan [flags] [path...]

Finds quantum-vulnerable cryptography in code (Go via AST; Java, Python, Node, .NET and more via patterns),
configs (nginx, sshd, Dockerfile, GODEBUG) and certificate/key files.

Flags:`)
		fs.PrintDefaults()
	}
	paths, err := parseInterspersed(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	res, err := scan.Paths(paths, opts)
	if err != nil {
		return exitError, err
	}
	extra := []string{fmt.Sprintf("Scanned %d files (%s)", res.FilesScanned, strings.Join(paths, ", "))}
	if sk := res.Skipped; sk.TestDirs+sk.TestFiles > 0 {
		extra = append(extra, fmt.Sprintf("Skipped test code: %s, %s (use --include-tests to scan them)", count(sk.TestDirs, "directory", "directories"), count(sk.TestFiles, "file", "files")))
	}
	if n := res.Skipped.Excluded; n > 0 {
		extra = append(extra, fmt.Sprintf("Excluded: %s (--exclude)", count(n, "path", "paths")))
	}
	if len(res.Errors) > 0 {
		extra = append(extra, fmt.Sprintf("%d files could not be read or parsed (see --format json)", len(res.Errors)))
	}
	return out.render(stdout, "PQC migration report", res.Findings, extra, map[string]any{
		"files_scanned": res.FilesScanned, "errors": res.Errors, "paths": paths, "skipped": res.Skipped,
	})
}

func runFix(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("pqc fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	write := fs.Bool("write", false, "apply the changes to the files instead of printing a diff")
	check := fs.Bool("check", false, "exit with code 1 if any automatic fix is available (for CI)")
	quiet := fs.Bool("quiet", false, "print only the diff, without the summary")
	var opts scan.Options
	fs.BoolVar(&opts.IncludeVendor, "include-vendor", false, "also look in vendor/ and node_modules/")
	fs.BoolVar(&opts.IncludeTests, "include-tests", false, "also look in test code and fixtures")
	fs.Var((*patternList)(&opts.Exclude), "exclude", excludeHelp)
	fs.Usage = func() {
		fmt.Fprintln(stderr, `Usage: pqc fix [flags] [path...]

Proposes mechanical changes that turn on post-quantum key exchange:
  - Go: put tls.X25519MLKEM768 first in tls.Config.CurvePreferences, raise MaxVersion to TLS 1.3
  - tlsmlkem=0 -> tlsmlkem=1 (go.mod godebug, //go:debug, GODEBUG in Dockerfiles, env, YAML)
  - nginx: ssl_ecdh_curve, ssl_protocols
  - OpenSSH: KexAlgorithms

By default nothing is changed: the unified diff goes to stdout and a summary to stderr,
so "pqc fix > pqc.patch" gives a patch for "git apply". Use --write to change the files.
Changes that need a design decision (e.g. replacing RSA encryption) are listed, not made.

Flags:`)
		fs.PrintDefaults()
	}
	paths, err := parseInterspersed(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	res, err := fix.Suggest(paths, opts)
	if err != nil {
		return exitError, err
	}
	// Scan before writing so we can tell which findings remain manual.
	sr, err := scan.Paths(paths, opts)
	if err != nil {
		return exitError, err
	}

	var writeErrs []string
	if *write {
		for _, f := range res.Files {
			if err := f.Write(); err != nil {
				writeErrs = append(writeErrs, err.Error())
			}
		}
	} else {
		for _, f := range res.Files {
			fmt.Fprint(stdout, f.Diff())
		}
	}

	if !*quiet {
		w := stderr
		fmt.Fprintln(w, strings.Repeat("─", 60))
		if res.Count() == 0 {
			fmt.Fprintln(w, "No automatic fixes needed.")
		} else {
			verb := "Proposed"
			if *write {
				verb = "Applied"
			}
			fmt.Fprintf(w, "%s %d automatic fixes in %d files:\n", verb, res.Count(), len(res.Files))
			var cautions []string
			seen := map[string]bool{}
			for _, f := range res.Files {
				for _, e := range f.Edits {
					fmt.Fprintf(w, "  %s:%d  %s\n", f.Display, e.Line, e.Message)
					if e.Caution != "" && !seen[e.Caution] {
						seen[e.Caution] = true
						cautions = append(cautions, e.Caution)
					}
				}
			}
			if len(cautions) > 0 {
				fmt.Fprintln(w, "\nCheck before deploying:")
				for _, c := range cautions {
					fmt.Fprintln(w, "  ! "+c)
				}
			}
		}

		var manual []finding.Finding
		for _, f := range sr.Findings {
			if f.Severity >= finding.Medium && !res.Covers(f.File, f.Line) {
				manual = append(manual, f)
			}
		}
		if len(manual) > 0 {
			fmt.Fprintf(w, "\n%d findings need code or design changes (run \"pqc scan\" for advice):\n", len(manual))
			for _, f := range manual {
				fmt.Fprintf(w, "  %-6s %-20s %s\n", strings.ToUpper(f.Severity.String()), f.Algorithm, f.Location())
			}
		}
		for _, e := range append(res.Errors, writeErrs...) {
			fmt.Fprintln(w, "error:", e)
		}
		if !*write && res.Count() > 0 {
			fmt.Fprintln(w, "\nReview the diff, then run \"pqc fix --write\" (or: pqc fix > pqc.patch && git apply pqc.patch).")
		}
	}

	if len(writeErrs) > 0 {
		return exitError, nil
	}
	if *check && res.Count() > 0 {
		return exitFindings, nil
	}
	return exitOK, nil
}

func runTLS(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("pqc tls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out outputFlags
	out.register(fs, false)
	timeout := fs.Duration("timeout", 10*time.Second, "connection timeout")
	sni := fs.String("sni", "", "SNI server name (default: the host name)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, `Usage: pqc tls [flags] host[:port]...

Connects to TLS servers and reports whether they negotiate a PQC hybrid key exchange
(X25519MLKEM768, ...) and which certificate algorithm they use.

Flags:`)
		fs.PrintDefaults()
	}
	targets, err := parseInterspersed(fs, args)
	if err != nil {
		return exitError, err
	}
	if len(targets) == 0 {
		fs.Usage()
		return exitError, errors.New("no host given")
	}

	var all []finding.Finding
	var results []*probe.Result
	var extra []string
	failed := 0
	for _, t := range targets {
		r, err := probe.Probe(context.Background(), t, probe.Options{Timeout: *timeout, ServerName: *sni})
		if err != nil {
			failed++
			all = append(all, finding.Finding{
				Severity: finding.Info, Category: finding.TLSConfig, Algorithm: "connect failed",
				Target: probe.NormalizeTarget(t), Message: err.Error(), Source: "tls-probe",
			})
			continue
		}
		results = append(results, r)
		mark := "✗ not PQC"
		if r.PQC {
			mark = "✓ PQC"
		}
		extra = append(extra, fmt.Sprintf("  %-32s %-8s %-20s %s", r.Target, r.TLSVersion, r.KeyExchange, mark))
		all = append(all, r.Findings...)
	}
	finding.Sort(all)
	if len(extra) > 0 {
		extra = append([]string{"Summary:"}, extra...)
	}
	code, err := out.render(stdout, "TLS PQC check", all, extra, map[string]any{"targets": results})
	if err == nil && failed == len(targets) {
		return exitError, nil
	}
	return code, err
}

func runProxy(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("pqc proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg proxy.Config
	fs.StringVar(&cfg.Listen, "listen", ":8443", "address to listen on")
	fs.StringVar(&cfg.Backend, "backend", "", "existing server address, e.g. 127.0.0.1:8080 [required]")
	fs.StringVar(&cfg.CertFile, "cert", "", "TLS certificate file (PEM)")
	fs.StringVar(&cfg.KeyFile, "key", "", "TLS private key file (PEM)")
	selfSigned := fs.Bool("self-signed", false, "generate a self-signed certificate for testing")
	fs.BoolVar(&cfg.PQCOnly, "pqc-only", false, "refuse clients that cannot do a PQC hybrid key exchange")
	fs.BoolVar(&cfg.BackendTLS, "backend-tls", false, "connect to the backend over TLS (e.g. an existing HTTPS server)")
	fs.BoolVar(&cfg.BackendInsecure, "backend-insecure", false, "skip backend certificate verification (with --backend-tls)")
	jsonLog := fs.Bool("json-log", false, "log as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, `Usage: pqc proxy --backend addr [flags]

Terminates TLS in front of an existing server and talks to clients with a PQC hybrid
key exchange (X25519MLKEM768). The existing server needs no code changes.

  client ──(TLS 1.3 + X25519MLKEM768)──▶ pqc proxy ──(as before)──▶ existing server

Examples:
  pqc proxy --backend 127.0.0.1:8080 --cert cert.pem --key key.pem
  pqc proxy --backend 127.0.0.1:8080 --self-signed          # quick test
  pqc proxy --backend legacy.internal:443 --backend-tls --cert c.pem --key k.pem

Flags:`)
		fs.PrintDefaults()
	}
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if cfg.Backend == "" {
		fs.Usage()
		return errors.New("--backend is required")
	}
	if *selfSigned {
		if cfg.CertFile != "" {
			return errors.New("--self-signed and --cert are mutually exclusive")
		}
		c, err := proxy.SelfSigned()
		if err != nil {
			return err
		}
		cfg.Certificate = c
	}
	var h slog.Handler = slog.NewTextHandler(stderr, nil)
	if *jsonLog {
		h = slog.NewJSONHandler(stderr, nil)
	}
	cfg.Logger = slog.New(h)
	if *selfSigned {
		cfg.Logger.Warn("using a self-signed test certificate; pass --cert/--key in production")
	}

	p, err := proxy.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = p.Serve(ctx)
	cfg.Logger.Info("proxy stopped",
		"total", p.Stats.Total.Load(), "pqc", p.Stats.PQC.Load(),
		"classical", p.Stats.Classical.Load(), "failed", p.Stats.Failed.Load())
	return err
}
