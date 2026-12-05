// Package finding defines the result model shared by every scanner.
package finding

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Severity ranks how urgently a finding needs PQC migration work.
type Severity int

const (
	// OK marks something that is already quantum-resistant.
	OK Severity = iota
	Info
	Low
	Medium
	High
)

var severityNames = []string{"ok", "info", "low", "medium", "high"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// ParseSeverity converts a name such as "high" into a Severity.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(name, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", name, strings.Join(severityNames, ", "))
}

// Category groups findings by the role the cryptography plays.
type Category string

const (
	KeyExchange   Category = "key-exchange" // harvest-now-decrypt-later risk
	Encryption    Category = "encryption"   // harvest-now-decrypt-later risk
	Signature     Category = "signature"
	KeyGeneration Category = "key-generation"
	Certificate   Category = "certificate"
	PrivateKey    Category = "private-key"
	TLSConfig     Category = "tls-config"
	SSHConfig     Category = "ssh-config"
	Toolchain     Category = "toolchain"
	WeakClassical Category = "weak-classical" // broken even without quantum computers
	PQC           Category = "pqc"            // already quantum-resistant
)

// Finding is one place where cryptography relevant to PQC migration was seen.
type Finding struct {
	Severity  Severity `json:"severity"`
	Category  Category `json:"category"`
	Algorithm string   `json:"algorithm"`
	// Location: either File/Line (source scan) or Target (network probe).
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Target  string `json:"target,omitempty"`
	Snippet string `json:"snippet,omitempty"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
	Source  string `json:"source"` // which scanner produced it
}

// Location renders File:Line or Target.
func (f Finding) Location() string {
	switch {
	case f.Target != "":
		return f.Target
	case f.Line > 0:
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	default:
		return f.File
	}
}

// Sort orders findings by severity (highest first), then location.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Location() != b.Location() {
			if a.File == b.File {
				return a.Line < b.Line
			}
			return a.Location() < b.Location()
		}
		return a.Algorithm < b.Algorithm
	})
}

// Summary counts findings per severity.
type Summary struct {
	Total   int            `json:"total"`
	Counts  map[string]int `json:"counts"`
	Verdict string         `json:"verdict"`
	Highest Severity       `json:"highest"`
}

func Summarize(fs []Finding) Summary {
	s := Summary{Counts: map[string]int{}}
	for _, n := range severityNames {
		s.Counts[n] = 0
	}
	for _, f := range fs {
		s.Total++
		s.Counts[f.Severity.String()]++
		if f.Severity > s.Highest {
			s.Highest = f.Severity
		}
	}
	switch {
	case s.Total == 0:
		s.Verdict = "No cryptography found."
	case s.Highest >= High:
		s.Verdict = "Act now: some data or traffic recorded today could be decrypted in the future (HNDL)."
	case s.Highest >= Medium:
		s.Verdict = "Plan migration: non-quantum-resistant signature/authentication algorithms are in use."
	case s.Highest >= Low:
		s.Verdict = "Minor: only items worth a quick review."
	default:
		s.Verdict = "Good: everything found is quantum-resistant or informational."
	}
	return s
}
