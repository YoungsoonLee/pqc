// Package report renders findings as human-readable text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// Options control rendering.
type Options struct {
	Color bool
	// MinSeverity hides findings below this level (summary still counts all).
	MinSeverity finding.Severity
	// Verbose shows remediation advice for every finding instead of once per group.
	Verbose bool
}

// IsTerminal reports whether w is an interactive terminal (enables color).
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

var colors = map[finding.Severity]string{
	finding.High:   "\033[1;31m",
	finding.Medium: "\033[33m",
	finding.Low:    "\033[36m",
	finding.Info:   "\033[37m",
	finding.OK:     "\033[32m",
}

var labels = map[finding.Severity]string{
	finding.High:   "HIGH  ",
	finding.Medium: "MEDIUM",
	finding.Low:    "LOW   ",
	finding.Info:   "INFO  ",
	finding.OK:     "OK    ",
}

// Text writes a grouped, human-readable report.
func Text(w io.Writer, title string, fs []finding.Finding, extra []string, opts Options) {
	c := func(s finding.Severity, text string) string {
		if !opts.Color {
			return text
		}
		return colors[s] + text + "\033[0m"
	}
	bold := func(t string) string {
		if !opts.Color {
			return t
		}
		return "\033[1m" + t + "\033[0m"
	}

	fmt.Fprintln(w, bold(title))
	fmt.Fprintln(w, strings.Repeat("─", 60))

	// Remediation advice is shared by many findings; number each distinct
	// piece of advice once and refer to it, unless Verbose.
	var fixes []string
	fixNo := map[string]int{}
	shown := 0
	for _, f := range fs {
		if f.Severity < opts.MinSeverity {
			continue
		}
		shown++
		fmt.Fprintf(w, "%s %-22s %s\n", c(f.Severity, labels[f.Severity]), f.Algorithm, f.Location())
		msg := f.Message
		if f.Fix != "" && !opts.Verbose {
			n, ok := fixNo[f.Fix]
			if !ok {
				fixes = append(fixes, f.Fix)
				n = len(fixes)
				fixNo[f.Fix] = n
			}
			msg += c(finding.OK, fmt.Sprintf(" [fix %d]", n))
		}
		fmt.Fprintf(w, "       %s\n", msg)
		if f.Snippet != "" {
			fmt.Fprintf(w, "       └ %s\n", f.Snippet)
		}
		if f.Fix != "" && opts.Verbose {
			fmt.Fprintf(w, "       %s %s\n", c(finding.OK, "→ fix:"), f.Fix)
		}
	}
	if shown == 0 {
		fmt.Fprintln(w, "Nothing to show.")
	}
	if len(fixes) > 0 {
		fmt.Fprintln(w, strings.Repeat("─", 60))
		fmt.Fprintln(w, bold("How to fix"))
		for i, fx := range fixes {
			fmt.Fprintf(w, "%s %s\n", c(finding.OK, fmt.Sprintf("[%d]", i+1)), fx)
		}
	}

	s := finding.Summarize(fs)
	fmt.Fprintln(w, strings.Repeat("─", 60))
	fmt.Fprintf(w, "Total %d  %s %d  %s %d  %s %d  %s %d  %s %d\n", s.Total,
		c(finding.High, "HIGH"), s.Counts["high"],
		c(finding.Medium, "MEDIUM"), s.Counts["medium"],
		c(finding.Low, "LOW"), s.Counts["low"],
		c(finding.Info, "INFO"), s.Counts["info"],
		c(finding.OK, "OK"), s.Counts["ok"])
	for _, e := range extra {
		fmt.Fprintln(w, e)
	}
	fmt.Fprintln(w, bold("Verdict: ")+c(s.Highest, s.Verdict))
}

// JSON writes {"summary":..., "findings":[...], ...extra}.
func JSON(w io.Writer, fs []finding.Finding, extra map[string]any) error {
	if fs == nil {
		fs = []finding.Finding{}
	}
	out := map[string]any{"summary": finding.Summarize(fs), "findings": fs}
	for k, v := range extra {
		out[k] = v
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
