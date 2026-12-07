package fix

import (
	"bytes"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YoungsoonLee/pqc/internal/finding"
	"github.com/YoungsoonLee/pqc/internal/scan"
)

var fixtures = map[string]struct{ before, after string }{
	"server.go": {
		before: `//go:debug tlsmlkem=0
package main

import (
	"crypto/tls"
)

func single() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		MaxVersion:       tls.VersionTLS12,
	}
}

func multi() *tls.Config {
	cfg := &tls.Config{}
	cfg.CurvePreferences = []tls.CurveID{
		tls.CurveP256,
		tls.X25519,
	}
	return cfg
}

func empty() *tls.Config { return &tls.Config{CurvePreferences: []tls.CurveID{}} }

func alreadyPQC() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}
`,
		after: `//go:debug tlsmlkem=1
package main

import (
	"crypto/tls"
)

func single() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		MaxVersion:       tls.VersionTLS13,
	}
}

func multi() *tls.Config {
	cfg := &tls.Config{}
	cfg.CurvePreferences = []tls.CurveID{
		tls.X25519MLKEM768,
		tls.CurveP256,
		tls.X25519,
	}
	return cfg
}

func empty() *tls.Config { return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }

func alreadyPQC() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}
`,
	},
	"alias.go": {
		before: "package main\n\nimport ctls \"crypto/tls\"\n\nvar c = ctls.Config{CurvePreferences: []ctls.CurveID{ctls.CurveP384}}\n",
		after:  "package main\n\nimport ctls \"crypto/tls\"\n\nvar c = ctls.Config{CurvePreferences: []ctls.CurveID{ctls.X25519MLKEM768, ctls.CurveP384}}\n",
	},
	"go.mod": {
		before: "module example.com/x\n\ngo 1.25\n\ngodebug tlsmlkem=0\n",
		after:  "module example.com/x\n\ngo 1.25\n\ngodebug tlsmlkem=1\n",
	},
	"nginx.conf": {
		before: `server {
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve X25519:prime256v1;
}
server {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
}
server {
    # ssl_protocols TLSv1;
    ssl_ecdh_curve auto;
}
`,
		after: `server {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
}
server {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
}
server {
    # ssl_protocols TLSv1;
    ssl_ecdh_curve auto;
}
`,
	},
	// No trailing newline on purpose.
	"sshd_config": {
		before: "Port 22\nKexAlgorithms +diffie-hellman-group14-sha256\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256",
		after:  "Port 22\nKexAlgorithms +diffie-hellman-group14-sha256\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256",
	},
	"Dockerfile": {
		before: "FROM golang:1.25\nENV GODEBUG=http2client=0,tlsmlkem=0\n",
		after:  "FROM golang:1.25\nENV GODEBUG=http2client=0,tlsmlkem=1\n",
	},
	"untouched.go": {
		before: "package main\n\nimport \"crypto/rsa\"\n\nvar _ = rsa.GenerateKey\n",
		after:  "package main\n\nimport \"crypto/rsa\"\n\nvar _ = rsa.GenerateKey\n",
	},
}

func writeFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, f := range fixtures {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(f.before), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSuggest(t *testing.T) {
	dir := writeFixtures(t)
	res, err := Suggest([]string{dir}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) > 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	got := map[string]*FileFix{}
	for _, f := range res.Files {
		got[filepath.Base(f.Path)] = f
	}
	for name, want := range fixtures {
		f := got[name]
		if want.before == want.after {
			if f != nil {
				t.Errorf("%s: unexpected fix:\n%s", name, f.Diff())
			}
			continue
		}
		if f == nil {
			t.Errorf("%s: no fix proposed", name)
			continue
		}
		if string(f.New) != want.after {
			t.Errorf("%s: got\n%s\nwant\n%s", name, f.New, want.after)
		}
		if strings.HasSuffix(name, ".go") {
			if formatted, err := format.Source(f.New); err != nil || !bytes.Equal(formatted, f.New) {
				t.Errorf("%s: fixed code is not gofmt-clean (err=%v)", name, err)
			}
		}
	}
	if n := res.Count(); n != 11 {
		t.Errorf("Count() = %d, want 11", n)
	}
}

// The diff must be a real patch: git apply on the original gives the fixed file.
func TestDiffAppliesWithGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Chdir(writeFixtures(t))
	res, err := Suggest([]string{"."}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var patch strings.Builder
	for _, f := range res.Files {
		patch.WriteString(f.Diff())
	}
	if err := os.WriteFile("fix.patch", []byte(patch.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "apply", "--unsafe-paths", "--verbose", "fix.patch")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git apply failed: %v\n%s\npatch:\n%s", err, out, patch.String())
	}
	for name, want := range fixtures {
		b, _ := os.ReadFile(name)
		if string(b) != want.after {
			t.Errorf("%s after git apply:\n%s\nwant\n%s", name, b, want.after)
		}
	}
}

func TestWriteIsIdempotentAndSilencesScan(t *testing.T) {
	dir := writeFixtures(t)
	res, _ := Suggest([]string{dir}, scan.Options{})
	for _, f := range res.Files {
		if err := f.Write(); err != nil {
			t.Fatal(err)
		}
	}
	info, _ := os.Stat(filepath.Join(dir, "server.go"))
	if info.Mode().Perm() != 0o640 {
		t.Errorf("permissions changed to %v", info.Mode().Perm())
	}
	again, _ := Suggest([]string{dir}, scan.Options{})
	if again.Count() != 0 {
		for _, f := range again.Files {
			t.Errorf("second run still proposes:\n%s", f.Diff())
		}
	}
	// Everything the fixer handles must be gone from the scan; only the
	// manual RSA finding remains above INFO.
	sr, _ := scan.Paths([]string{dir}, scan.Options{})
	for _, f := range sr.Findings {
		if f.Severity >= finding.Medium && !strings.HasSuffix(f.File, "untouched.go") {
			t.Errorf("scan still reports after fix: %+v", f)
		}
	}
}

func TestWriteRefusesChangedFile(t *testing.T) {
	dir := writeFixtures(t)
	res, _ := Suggest([]string{dir}, scan.Options{})
	f := res.Files[0]
	os.WriteFile(f.Path, append(f.Old, '\n'), 0o640)
	if err := f.Write(); err == nil {
		t.Fatal("Write overwrote a file that changed after analysis")
	}
}

func TestCovers(t *testing.T) {
	dir := writeFixtures(t)
	res, _ := Suggest([]string{dir}, scan.Options{})
	sr, _ := scan.Paths([]string{dir}, scan.Options{})
	for _, f := range sr.Findings {
		if f.Category == finding.TLSConfig || f.Category == finding.SSHConfig {
			if !res.Covers(f.File, f.Line) {
				t.Errorf("finding not covered by a fix: %s %s", f.Location(), f.Message)
			}
		}
	}
}
