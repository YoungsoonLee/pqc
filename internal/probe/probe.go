// Package probe connects to TLS servers and reports whether they negotiate a
// post-quantum hybrid key exchange.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/YoungsoonLee/pqc/internal/finding"
	"github.com/YoungsoonLee/pqc/internal/scan"
)

// PQCGroups are the hybrid post-quantum key exchange groups Go supports,
// offered first so that a capable server will pick one.
var PQCGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// IsPQC reports whether a negotiated group is quantum-resistant.
func IsPQC(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	return false
}

// Result describes one probed endpoint.
type Result struct {
	Target      string            `json:"target"`
	TLSVersion  string            `json:"tls_version"`
	KeyExchange string            `json:"key_exchange"`
	PQC         bool              `json:"pqc"`
	CipherSuite string            `json:"cipher_suite"`
	Findings    []finding.Finding `json:"findings"`
}

// Options control a probe.
type Options struct {
	Timeout time.Duration
	// ServerName overrides SNI (defaults to the host part of the target).
	ServerName string
}

// NormalizeTarget accepts "host", "host:port" or "https://host[:port]/path".
func NormalizeTarget(t string) string {
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "tls://")
	if i := strings.IndexByte(t, '/'); i >= 0 {
		t = t[:i]
	}
	if _, _, err := net.SplitHostPort(t); err != nil {
		t = net.JoinHostPort(strings.Trim(t, "[]"), "443")
	}
	return t
}

// Probe performs one TLS handshake against target and classifies it.
func Probe(ctx context.Context, target string, opts Options) (*Result, error) {
	target = NormalizeTarget(target)
	host, _, _ := net.SplitHostPort(target)
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	sni := opts.ServerName
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}

	cfg := &tls.Config{
		ServerName: sni,
		// We only inspect the server; chain validity is reported separately
		// so that internal/self-signed servers can still be inventoried.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   append(append([]tls.CurveID{}, PQCGroups...), tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521),
	}
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: opts.Timeout}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("%s: TLS connection failed: %w", target, err)
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()

	r := &Result{
		Target:      target,
		TLSVersion:  tls.VersionName(st.Version),
		KeyExchange: curveName(st.CurveID),
		PQC:         IsPQC(st.CurveID),
		CipherSuite: tls.CipherSuiteName(st.CipherSuite),
	}

	add := func(f finding.Finding) {
		f.Target, f.Source = target, "tls-probe"
		r.Findings = append(r.Findings, f)
	}
	switch {
	case r.PQC:
		add(finding.Finding{Severity: finding.OK, Category: finding.PQC, Algorithm: r.KeyExchange,
			Snippet: r.TLSVersion + " / " + r.CipherSuite,
			Message: "Uses a PQC hybrid key exchange. Traffic is protected against HNDL."})
	case st.Version < tls.VersionTLS13:
		add(finding.Finding{Severity: finding.High, Category: finding.TLSConfig, Algorithm: r.TLSVersion,
			Snippet: r.TLSVersion + " / " + r.CipherSuite,
			Message: "No TLS 1.3, so a PQC hybrid key exchange is impossible (HNDL risk).",
			Fix:     "Enable TLS 1.3 and the X25519MLKEM768 group on the server. If the server cannot be changed soon, put `pqc proxy` in front of it."})
	default:
		add(finding.Finding{Severity: finding.High, Category: finding.KeyExchange, Algorithm: r.KeyExchange,
			Snippet: r.TLSVersion + " / " + r.CipherSuite,
			Message: "Key exchange is not quantum-resistant (" + r.KeyExchange + "): traffic recorded today can be decrypted in the future (HNDL).",
			Fix:     "Upgrade the server TLS library to a PQC-capable version and enable X25519MLKEM768 (Go 1.24+, OpenSSL 3.5+, BoringSSL, nginx with OpenSSL 3.5, ...). If the server cannot be changed soon, put `pqc proxy` in front of it."})
	}

	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		add(scan.CertFinding(leaf, "", target, "tls-probe"))
		if err := verifyChain(st.PeerCertificates, sni); err != nil {
			add(finding.Finding{Severity: finding.Info, Category: finding.Certificate, Algorithm: "X.509",
				Message: "Certificate chain verification failed (may be an internal/self-signed certificate): " + err.Error()})
		}
	}
	finding.Sort(r.Findings)
	return r, nil
}

func verifyChain(certs []*x509.Certificate, name string) error {
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: name, Intermediates: inter})
	return err
}

func curveName(id tls.CurveID) string {
	if id == 0 {
		return "RSA/static key exchange (no group)"
	}
	return id.String()
}
