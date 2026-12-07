package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

func TestSARIF(t *testing.T) {
	abs, _ := filepath.Abs("sub/b.go")
	fs := []finding.Finding{
		{Severity: finding.High, Category: finding.TLSConfig, Algorithm: "TLS groups", File: "a.go", Line: 3, Message: "go msg", Fix: "go fix", Snippet: "CurvePreferences: [X25519]"},
		{Severity: finding.High, Category: finding.TLSConfig, Algorithm: "TLS groups", File: "./nginx.conf", Line: 7, Message: "nginx msg"},
		{Severity: finding.Medium, Category: finding.Toolchain, Algorithm: "Go 1.22", File: abs, Line: 0, Message: "old go"},
		{Severity: finding.Low, Category: finding.WeakClassical, Algorithm: "MD5", File: "c.go", Line: 1, Message: "md5"},
		{Severity: finding.OK, Category: finding.PQC, Algorithm: "ML-KEM", File: "d.go", Line: 1, Message: "fine"},
		{Severity: finding.High, Category: finding.KeyExchange, Algorithm: "X25519", Target: "example.com:443", Message: "no file"},
	}
	var buf bytes.Buffer
	if err := SARIF(&buf, fs, "v9.9.9", finding.Medium); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad log header: %+v", log)
	}
	run := log.Runs[0]
	// LOW is below minSev, OK has nothing to fix, the TLS probe result has no file.
	if len(run.Results) != 3 {
		t.Fatalf("results = %d, want 3:\n%s", len(run.Results), buf.String())
	}
	// Both TLS group findings share one rule.
	if len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(run.Tool.Driver.Rules))
	}
	r0, r1, r2 := run.Results[0], run.Results[1], run.Results[2]
	if r0.RuleID != "pqc/tls-config/tls-groups" || r0.RuleID != r1.RuleID || r0.RuleIndex != r1.RuleIndex {
		t.Errorf("rule ids: %q %q", r0.RuleID, r1.RuleID)
	}
	if r0.Level != "error" || r2.Level != "warning" {
		t.Errorf("levels: %s %s", r0.Level, r2.Level)
	}
	if !strings.Contains(r0.Message.Text, "go fix") || !strings.Contains(r0.Message.Text, "CurvePreferences") {
		t.Errorf("result message lacks fix/snippet: %q", r0.Message.Text)
	}
	if strings.Contains(run.Tool.Driver.Rules[0].FullDescription.Text, "go msg") {
		t.Error("rule description is copied from one finding")
	}
	uris := []string{
		r0.Locations[0].PhysicalLocation.ArtifactLocation.URI,
		r1.Locations[0].PhysicalLocation.ArtifactLocation.URI,
		r2.Locations[0].PhysicalLocation.ArtifactLocation.URI,
	}
	if uris[0] != "a.go" || uris[1] != "nginx.conf" || uris[2] != "sub/b.go" {
		t.Errorf("uris = %v", uris)
	}
	if r2.RuleID != "pqc/toolchain/go-version" || r2.Locations[0].PhysicalLocation.Region.StartLine != 1 {
		t.Errorf("toolchain result: %+v", r2)
	}
	if run.Tool.Driver.Version != "v9.9.9" {
		t.Errorf("version = %q", run.Tool.Driver.Version)
	}
}
