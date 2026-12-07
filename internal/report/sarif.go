package report

import (
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// SARIF 2.1.0, the format GitHub code scanning and most IDEs import.
// Only the subset this tool needs is modelled.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration map[string]any `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

var categoryText = map[finding.Category]string{
	finding.KeyExchange:   "Key exchange that is not quantum-resistant. Traffic recorded today can be decrypted once a large quantum computer exists (harvest now, decrypt later).",
	finding.Encryption:    "Public-key encryption that is not quantum-resistant. Data encrypted today can be decrypted once a large quantum computer exists (harvest now, decrypt later).",
	finding.Signature:     "Digital signature that a large quantum computer could forge.",
	finding.KeyGeneration: "Generation of a key for a quantum-vulnerable public-key algorithm.",
	finding.Certificate:   "Certificate whose public key is not quantum-resistant.",
	finding.PrivateKey:    "Key file for a quantum-vulnerable public-key algorithm.",
	finding.TLSConfig:     "TLS configuration that prevents a post-quantum hybrid key exchange.",
	finding.SSHConfig:     "SSH configuration or key that is not quantum-resistant.",
	finding.Toolchain:     "Toolchain version that does not enable post-quantum TLS by default.",
	finding.WeakClassical: "Algorithm that is weak even without quantum computers.",
}

func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.High:
		return "error"
	case finding.Medium:
		return "warning"
	}
	return "note"
}

// GitHub orders alerts by this score (critical >= 9, high >= 7, medium >= 4).
func securitySeverity(s finding.Severity) string {
	switch s {
	case finding.High:
		return "8.0"
	case finding.Medium:
		return "5.0"
	case finding.Low:
		return "3.0"
	}
	return "1.0"
}

// RuleID gives a stable identifier for the kind of finding, e.g.
// "pqc/key-exchange/x25519". Version numbers are dropped so that a toolchain
// finding keeps the same rule when the version changes.
func RuleID(f finding.Finding) string {
	if f.Category == finding.Toolchain {
		return "pqc/toolchain/go-version"
	}
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(f.Algorithm) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return "pqc/" + string(f.Category) + "/" + strings.TrimSuffix(b.String(), "-")
}

// SARIF writes findings with a file location as a SARIF 2.1.0 log.
// Findings below minSev and OK findings (nothing to fix) are left out.
func SARIF(w io.Writer, fs []finding.Finding, version string, minSev finding.Severity) error {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "pqc",
			InformationURI: "https://github.com/YoungsoonLee/pqc",
			Version:        version,
			Rules:          []sarifRule{},
		}},
		Results: []sarifResult{},
	}
	index := map[string]int{}
	for _, f := range fs {
		if f.Severity == finding.OK || f.Severity < minSev || f.File == "" {
			continue
		}
		id := RuleID(f)
		i, ok := index[id]
		if !ok {
			i = len(run.Tool.Driver.Rules)
			index[id] = i
			// One rule can cover findings from different files and scanners
			// (e.g. Go and nginx TLS groups), so its text is generic; the
			// specific message and fix go into each result.
			desc := categoryText[f.Category]
			if desc == "" {
				desc = "Cryptography relevant to post-quantum migration."
			}
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
				ID:               id,
				Name:             f.Algorithm,
				ShortDescription: sarifText{Text: f.Algorithm + " (" + string(f.Category) + ")"},
				FullDescription:  sarifText{Text: desc},
				Help: sarifText{Text: desc + "\n\nEach alert explains what was found and how to fix it. " +
					"Run `pqc scan` locally for the full report, or `pqc fix` for automatic configuration fixes. " +
					"https://github.com/YoungsoonLee/pqc"},
				DefaultConfiguration: map[string]any{"level": sarifLevel(f.Severity)},
				Properties: map[string]any{
					"tags":              []string{"security", "cryptography", "post-quantum", string(f.Category)},
					"security-severity": securitySeverity(f.Severity),
				},
			})
		}
		msg := f.Message
		if f.Snippet != "" {
			msg += " (" + f.Snippet + ")"
		}
		if f.Fix != "" {
			msg += "\n\nHow to fix: " + f.Fix
		}
		line := max(f.Line, 1)
		run.Results = append(run.Results, sarifResult{
			RuleID: id, RuleIndex: i, Level: sarifLevel(f.Severity),
			Message: sarifText{Text: msg},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: sarifURI(f.File), URIBaseID: "%SRCROOT%"},
				Region:           sarifRegion{StartLine: line},
			}}},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}

// sarifURI makes a path relative to the working directory, which is the
// repository root when run in CI.
func sarifURI(p string) string {
	if filepath.IsAbs(p) {
		if wd, err := filepath.Abs("."); err == nil {
			if rel, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(rel, "..") {
				p = rel
			}
		}
	}
	return strings.TrimPrefix(filepath.ToSlash(p), "./")
}
