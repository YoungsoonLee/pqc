package scan

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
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

// Regressions found by scanning real repositories (caddy, vault, gitea, jjwt,
// jose, pyjwt, paramiko, node-jsonwebtoken, nginx configs).
func TestRealWorldRegressions(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// WebCrypto (jose).
	write("src/webcrypto.ts", `
const k = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, ['encrypt'])
const e = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256)
const s = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data)
const h = { name: 'HMAC' }
`)
	// Python cryptography with directly imported classes (pyjwt).
	write("src/algorithms.py", `
sig = key.sign(msg, ec.ECDSA(hashes.SHA256()))
sig = key.sign(msg, padding.PSS(mgf=padding.MGF1(h), salt_length=32), h)
k = Ed25519PrivateKey.from_private_bytes(raw)
`)
	// JCA names passed through variables or helpers (jjwt).
	write("src/main/java/Jca.java", `
class Jca {
  static final String OAEP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
  Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
  static final String KA = "XDH";
}
`)
	// Hybrid KEX implemented next to ML-KEM (paramiko kex_mlkem.py).
	write("src/kex_mlkem.py", "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nNAME = 'mlkem768x25519-sha256'\nk = X25519PrivateKey.generate()\n")
	// Curve-name constants are not algorithm use (jjwt Jwks.java).
	write("src/main/java/Curves.java", "class Curves { static final Curve X25519 = forKey(\"X25519\"); }\n")
	// Type-only use of a package (vault helper/pkcs7).
	write("src/keys.go", `package keys

import "crypto/dsa"

func isDSA(k any) bool { _, ok := k.(*dsa.PublicKey); return ok }
`)
	// Test code and fixtures in several conventions: all skipped by default.
	write("test/fixtures/server.go", "package x\nimport \"crypto/rsa\"\nvar _ = rsa.EncryptOAEP\n")
	write("src/test/java/FooTest.java", `class FooTest { Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); }`)
	write("src/main/java/FooTest.java", `class FooTest { Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); }`)
	write("web/app.spec.ts", "const k = { name: 'RSA-OAEP' }\n")
	write("py/test_jwt.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	write("cfg/test-fixtures/old.go", "package x\nimport \"crypto/rsa\"\nvar _ = rsa.EncryptOAEP\n")

	res, err := Paths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs := res.Findings
	for _, c := range []struct {
		file string
		line int
		sev  finding.Severity
		algo string
	}{
		{"src/webcrypto.ts", 2, finding.High, "RSA"},
		{"src/webcrypto.ts", 3, finding.High, "ECDH"},
		{"src/webcrypto.ts", 4, finding.Medium, "ECDSA"},
		{"src/algorithms.py", 2, finding.Medium, "ECDSA"},
		{"src/algorithms.py", 3, finding.Medium, "RSA"},
		{"src/algorithms.py", 4, finding.Medium, "Ed25519"},
		{"Jca.java", 3, finding.High, "RSA"},
		{"Jca.java", 4, finding.High, "RSA"},
		{"Jca.java", 5, finding.High, "XDH"},
		{"src/keys.go", 3, finding.Low, "DSA"},
		{"src/kex_mlkem.py", 3, finding.Info, "X25519"},
	} {
		if !has(fs, c.file, c.line, c.sev, c.algo) {
			t.Errorf("missing %s %s at %s:%d\nall:\n%s", c.sev, c.algo, c.file, c.line, dump(fs))
		}
	}
	perLine := map[string]int{}
	for _, f := range fs {
		perLine[f.Location()]++
		if strings.Contains(f.File, "test") || strings.HasSuffix(f.File, ".spec.ts") {
			t.Errorf("test code not skipped: %s", f.Location())
		}
		if strings.HasSuffix(f.File, "Curves.java") {
			t.Errorf("curve-name constant flagged: %+v", f)
		}
		if strings.HasSuffix(f.File, "webcrypto.ts") && f.Line == 5 {
			t.Errorf("HMAC flagged: %+v", f)
		}
	}
	if n := perLine[filepath.ToSlash(filepath.Join(dir, "src/main/java/Jca.java"))+":4"]; n != 1 {
		t.Errorf("Cipher.getInstance + literal on one line reported %d times, want 1", n)
	}
	// 3 dirs (test/, src/test/, cfg/test-fixtures/) and 3 files (FooTest.java in main, app.spec.ts, test_jwt.py).
	if res.Skipped.TestDirs != 3 || res.Skipped.TestFiles != 3 {
		t.Errorf("Skipped = %+v, want 3 dirs and 3 files", res.Skipped)
	}

	all, _ := Paths([]string{dir}, Options{IncludeTests: true})
	if !has(all.Findings, "test/fixtures/server.go", 0, finding.High, "RSA") || !has(all.Findings, "app.spec.ts", 0, finding.High, "RSA") {
		t.Errorf("--include-tests did not scan test code:\n%s", dump(all.Findings))
	}
}

func TestCertificateEdgeCases(t *testing.T) {
	dir := t.TempDir()
	_, signer, _ := ed25519.GenerateKey(rand.Reader)

	// X25519 public key: crypto/x509 reports an unknown algorithm (jjwt
	// fixtures). Go cannot create such a certificate, so make an Ed25519 one
	// and change only the OID inside its SubjectPublicKeyInfo (1.3.101.112 ->
	// 1.3.101.110). Parsing does not check the signature.
	edCert := selfSigned(t, signer.Public(), signer, time.Now().AddDate(1, 0, 0))
	parsed, err := x509.ParseCertificate(edCert)
	if err != nil {
		t.Fatal(err)
	}
	spki := parsed.RawSubjectPublicKeyInfo
	at := bytes.Index(edCert, spki)
	oid := bytes.Index(spki, []byte{0x06, 0x03, 0x2b, 0x65, 0x70})
	if at < 0 || oid < 0 {
		t.Fatal("SPKI or Ed25519 OID not found")
	}
	edCert[at+oid+4] = 0x6e
	writePEM(t, filepath.Join(dir, "x25519.crt"), "CERTIFICATE", edCert)

	// Expired RSA certificate (caddy test fixture from 2005).
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Date(2004, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2005, 8, 14, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, "expired.crt"), "CERTIFICATE", der)

	// DSA public key (node-jsonwebtoken fixture) used to print as "*dsa.PublicKey".
	var params dsa.Parameters
	dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160)
	dk := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: params}}
	dsa.GenerateKey(dk, rand.Reader)
	pub, err := x509.MarshalPKIXPublicKey(&dk.PublicKey)
	if err == nil {
		writePEM(t, filepath.Join(dir, "dsa.pem"), "PUBLIC KEY", pub)
	}

	res, _ := Paths([]string{dir}, Options{})
	if !has(res.Findings, "x25519.crt", 0, finding.Medium, "X25519") {
		t.Errorf("X25519 certificate not named from its OID:\n%s", dump(res.Findings))
	}
	if !has(res.Findings, "expired.crt", 0, finding.Low, "RSA-2048") {
		t.Errorf("expired certificate not downgraded:\n%s", dump(res.Findings))
	}
	if err == nil && !has(res.Findings, "dsa.pem", 0, finding.Medium, "DSA") {
		t.Errorf("DSA key not named:\n%s", dump(res.Findings))
	}
	for _, f := range res.Findings {
		if f.Algorithm == "0" || strings.HasPrefix(f.Algorithm, "*") {
			t.Errorf("raw algorithm name leaked: %+v", f)
		}
	}
}

func TestExclude(t *testing.T) {
	for _, tc := range []struct {
		path     string
		patterns []string
		want     bool
	}{
		{"examples", []string{"examples"}, true},
		{"./examples", []string{"examples/"}, true},
		{"src/examples", []string{"examples"}, true},
		{"api/v1/x.pb.go", []string{"*.pb.go"}, true},
		{"internal/gen/a.go", []string{"internal/gen/*"}, true},
		{"internal/gen", []string{"./internal/gen"}, true},
		{"internal/genx/a.go", []string{"internal/gen/*"}, false},
		{"server/tls.go", []string{"examples", ""}, false},
	} {
		if got := Excluded(tc.path, tc.patterns); got != tc.want {
			t.Errorf("Excluded(%q, %q) = %v, want %v", tc.path, tc.patterns, got, tc.want)
		}
	}

	dir := t.TempDir()
	for name, body := range map[string]string{
		"app/tls.go":           "package app\nimport \"crypto/rsa\"\nvar _ = rsa.EncryptPKCS1v15\n",
		"examples/demo/key.go": "package demo\nimport \"crypto/rsa\"\nvar _ = rsa.EncryptPKCS1v15\n",
		"gen/x.pb.go":          "package gen\nimport \"crypto/rsa\"\nvar _ = rsa.EncryptPKCS1v15\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Paths([]string{dir}, Options{Exclude: []string{"examples", "*.pb.go"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 1 || res.Skipped.Excluded != 2 {
		t.Fatalf("scanned %d files, excluded %d; want 1 and 2", res.FilesScanned, res.Skipped.Excluded)
	}
}

// The README shows the output for examples/vulnerable-app; keep them in sync.
func TestReadmeExample(t *testing.T) {
	res, err := Paths([]string{"../../examples/vulnerable-app"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := finding.Summarize(res.Findings)
	if res.FilesScanned != 5 || s.Counts["high"] != 5 || s.Counts["medium"] != 2 || s.Total != 7 {
		t.Fatalf("examples/vulnerable-app: %d files, %+v; README expects 5 files, 5 HIGH, 2 MEDIUM, 7 total (update the README if this changed on purpose)", res.FilesScanned, s)
	}
}
