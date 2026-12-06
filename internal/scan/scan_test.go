package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// has reports whether a finding exists at file:line (line 0 = any) with the
// given severity and an algorithm containing algo.
func has(fs []finding.Finding, file string, line int, sev finding.Severity, algo string) bool {
	for _, f := range fs {
		if strings.HasSuffix(f.File, file) && (line == 0 || f.Line == line) && f.Severity == sev && strings.Contains(f.Algorithm, algo) {
			return true
		}
	}
	return false
}

func dump(fs []finding.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "  %-6s %-20s %s  %s\n", f.Severity, f.Algorithm, f.Location(), f.Snippet)
	}
	return b.String()
}

func TestScanSample(t *testing.T) {
	res, err := Paths([]string{"testdata/sample"}, Options{IncludeTests: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) > 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	fs := res.Findings

	cases := []struct {
		file string
		line int
		sev  finding.Severity
		algo string
	}{
		// go.mod
		{"go.mod", 3, finding.High, "Go 1.22"},
		{"go.mod", 5, finding.High, "PQC disabled"},
		// Go AST
		{"legacy/legacy.go", 14, finding.High, "RSA"},   // EncryptOAEP
		{"legacy/legacy.go", 18, finding.Medium, "RSA"}, // GenerateKey
		{"legacy/legacy.go", 20, finding.Medium, "ECDSA"},
		{"legacy/legacy.go", 22, finding.High, "X25519"},
		{"legacy/legacy.go", 28, finding.High, "TLS"}, // CurvePreferences without MLKEM
		{"legacy/legacy.go", 29, finding.High, "TLS"}, // MaxVersion TLS 1.2
		{"modern/modern.go", 0, finding.OK, "ML-KEM"},
		{"modern/modern.go", 0, finding.Info, "X25519"}, // hybrid: downgraded
		// Java / Python / Node
		{"Crypto.java", 3, finding.Medium, "RSA"},
		{"Crypto.java", 4, finding.High, "RSA"},
		{"Crypto.java", 5, finding.Medium, "ECDSA"},
		{"app.py", 2, finding.Medium, "RSA"},
		{"app.py", 3, finding.High, "X25519"},
		{"server.js", 2, finding.Medium, "RSA"},
		{"server.js", 3, finding.High, "ECDH"},
		// configs
		{"nginx.conf", 2, finding.High, "TLS version"},
		{"nginx.conf", 3, finding.High, "TLS groups"},
		{"sshd_config", 1, finding.High, "SSH KEX"},
		{"Dockerfile", 2, finding.High, "PQC disabled"},
		{"Dockerfile", 3, finding.Medium, "RSA"},
	}
	for _, c := range cases {
		if !has(fs, c.file, c.line, c.sev, c.algo) {
			t.Errorf("missing %s %s at %s:%d\nall findings:\n%s", c.sev, c.algo, c.file, c.line, dump(fs))
		}
	}

	// Things that must NOT be reported.
	for _, f := range fs {
		if strings.HasSuffix(f.File, "nginx.conf") && (f.Line == 6 || f.Line == 7) {
			t.Errorf("nginx PQC-ready server block flagged: %+v", f)
		}
		if strings.HasSuffix(f.File, "modern/modern.go") && f.Severity > finding.Info {
			t.Errorf("modern.go flagged: %+v", f)
		}
		if strings.HasSuffix(f.File, "legacy/legacy.go") && strings.Contains(f.Snippet, "sha256") {
			t.Errorf("sha256 should not be flagged: %+v", f)
		}
	}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func selfSigned(t *testing.T, pub, priv any, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestScanCertificates(t *testing.T) {
	dir := t.TempDir()

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	writePEM(t, filepath.Join(dir, "rsa.crt"), "CERTIFICATE", selfSigned(t, &rk.PublicKey, rk, time.Now().AddDate(1, 0, 0)))
	writePEM(t, filepath.Join(dir, "long.crt"), "CERTIFICATE", selfSigned(t, &rk.PublicKey, rk, time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)))

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ek)
	writePEM(t, filepath.Join(dir, "ec.key"), "PRIVATE KEY", der)

	mk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "mldsa.crt"), "CERTIFICATE", selfSigned(t, mk.Public(), mk, time.Now().AddDate(1, 0, 0)))

	os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA user@host\n"), 0o600)

	res, err := Paths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs := res.Findings
	for _, c := range []struct {
		file string
		sev  finding.Severity
		algo string
	}{
		{"rsa.crt", finding.Medium, "RSA-2048"},
		{"long.crt", finding.High, "RSA-2048"},
		{"ec.key", finding.Medium, "ECDSA P-256"},
		{"mldsa.crt", finding.OK, "ML-DSA"},
		{"authorized_keys", finding.Medium, "Ed25519"},
	} {
		if !has(fs, c.file, 0, c.sev, c.algo) {
			t.Errorf("missing %s %s in %s\nall:\n%s", c.sev, c.algo, c.file, dump(fs))
		}
	}
	for _, f := range fs {
		if strings.Contains(f.Snippet, "PRIVATE") || strings.Contains(f.Message, "MII") {
			t.Errorf("key material leaked into finding: %+v", f)
		}
	}
}
